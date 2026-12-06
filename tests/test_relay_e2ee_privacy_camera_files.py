from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner
import uvicorn
import websockets

import strain.camera as camera_mod
import strain.laptop as laptop_mod
from strain.cli import app as cli_app
from strain.config import StateStore
from strain.e2ee import (
    E2EE_DEFAULT_AAD,
    E2EEError,
    ReplayGuard,
    b64_decode,
    b64_encode,
    decrypt_envelope,
    derive_e2e_key,
    encrypt_envelope,
)
from strain.relay import create_relay_app
from strain.server import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_e2ee_roundtrip_replay_tamper_and_expiry() -> None:
    token = "strain-super-secret-pairing-token-01"
    key = derive_e2e_key(token)
    other_key = derive_e2e_key("another-secret-pairing-token-99")

    payload = {"method": "GET", "path": "/api/v1/overview", "ts": time.time()}
    env = encrypt_envelope(key, payload)
    assert decrypt_envelope(key, env) == payload

    with pytest.raises(E2EEError):
        decrypt_envelope(other_key, env)

    tampered = dict(env)
    raw_ct = bytearray(b64_decode(tampered["ct"]))
    raw_ct[0] ^= 0xFF
    tampered["ct"] = b64_encode(bytes(raw_ct))
    with pytest.raises(E2EEError):
        decrypt_envelope(key, tampered)

    wrong_aad = dict(env)
    wrong_aad["aad"] = "tampered-context"
    with pytest.raises(E2EEError):
        decrypt_envelope(key, wrong_aad)

    guard = ReplayGuard(max_nonces=16, max_skew_seconds=60.0)
    guard.check_and_record(env["nonce"], payload["ts"])
    with pytest.raises(E2EEError):
        guard.check_and_record(env["nonce"], payload["ts"])

    stale_env = encrypt_envelope(key, {"ts": time.time() - 500})
    with pytest.raises(E2EEError):
        guard.check_and_record(stale_env["nonce"], time.time() - 500)


def test_privacy_policy_enforcement_and_audit_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    (home / "Documents").mkdir(parents=True)
    (home / "Documents" / "notes.txt").write_text("hello", encoding="utf-8")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_text("SECRETKEY", encoding="utf-8")
    (home / ".password-store").mkdir()
    (home / ".password-store" / "email.gpg").write_bytes(b"gpg")
    (home / ".env").write_text("API_KEY=xyz", encoding="utf-8")

    # Mock lock/unlock commands cleanly (including Popen/os.kill so real hyprlock never runs in tests).
    monkeypatch.setattr(laptop_mod.shutil, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in {"loginctl", "hyprlock", "hyprctl", "qdeck-brightness"} else None)
    monkeypatch.setattr(laptop_mod, "_running_locker_procs", lambda: [])
    monkeypatch.setattr(
        laptop_mod.subprocess,
        "Popen",
        lambda *a, **k: type("DummyProc", (), {"pid": 99998})(),
    )
    monkeypatch.setattr(
        laptop_mod.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(args=a[0], returncode=0, stdout="", stderr=""),
    )

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=home, enable_relay_client=False)
    headers = {"Authorization": f"Bearer {tok}"}

    with TestClient(app) as client:
        # Secret paths must remain blocked at read & download levels.
        for blocked in [
            str(home / ".ssh" / "id_ed25519"),
            str(home / ".password-store" / "email.gpg"),
            str(home / ".env"),
        ]:
            assert client.get("/api/v1/laptop/file", params={"path": blocked}, headers=headers).status_code == 403
            assert client.get("/api/v1/laptop/file/raw", params={"path": blocked}, headers=headers).status_code == 403

        # Privacy self-check must pass cleanly.
        priv = client.get("/api/v1/privacy/status", headers=headers)
        assert priv.status_code == 200
        assert priv.json()["all_passed"] is True

        # Disable sensitive toggles one by one and confirm enforcement.
        upd = client.post(
            "/api/v1/privacy/policy",
            json={
                "camera_enabled": False,
                "remote_unlock_enabled": False,
                "files_read_enabled": False,
                "files_write_enabled": False,
                "clipboard_enabled": False,
            },
            headers=headers,
        )
        assert upd.status_code == 200

        assert client.get("/api/v1/camera/devices", headers=headers).status_code == 403
        assert client.get("/api/v1/camera/snapshot", headers=headers).status_code == 403
        assert client.post("/api/v1/laptop/quick", json={"action": "unlock"}, headers=headers).status_code == 403
        # Lock still works cleanly even when remote unlock is disabled!
        assert client.post("/api/v1/laptop/quick", json={"action": "lock"}, headers=headers).status_code == 200
        assert client.get("/api/v1/laptop/fs", headers=headers).status_code == 403
        assert client.get("/api/v1/laptop/screenshots", headers=headers).status_code == 403
        assert (
            client.post(
                "/api/v1/laptop/upload",
                json={"dir": "~/Documents", "filename": "x.txt", "content_b64": b64_encode(b"hi")},
                headers=headers,
            ).status_code
            == 403
        )
        assert client.get("/api/v1/laptop/clipboard", headers=headers).status_code == 403
        assert client.post("/api/v1/laptop/clipboard", json={"text": "abc"}, headers=headers).status_code == 403

        audit = client.get("/api/v1/privacy/audit", headers=headers).json()["audit"]
        assert any(row["action"] == "unlock" and row["outcome"] == "blocked" for row in audit)
        assert any(row["action"] == "camera_snapshot" and row["outcome"] == "blocked" for row in audit)
        # Never leak bearer token in audit log!
        assert tok not in json.dumps(audit)

    # Confirm 0600 permissions on state files
    for fname in ["token", "state.json", "audit.json"]:
        p = store.state_dir / fname
        if p.exists():
            assert (p.stat().st_mode & 0o777) == 0o600


def test_files_upload_download_screenshots_and_clipboard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    (home / "Documents").mkdir(parents=True)
    shots = home / "Pictures" / "Screenshots"
    shots.mkdir(parents=True)
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"strain-fake-png-payload"
    (shots / "screen-1.png").write_bytes(png_bytes)

    clip_store = {"text": "initial laptop clip"}

    def fake_which(cmd: str) -> str | None:
        return f"/usr/bin/{cmd}" if cmd in {"wl-paste", "wl-copy"} else None

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        prog = os.path.basename(cmd[0])
        if prog == "wl-paste":
            out = clip_store["text"] if kwargs.get("text") else clip_store["text"].encode("utf-8")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=out, stderr=b"" if not kwargs.get("text") else "")
        if prog == "wl-copy":
            raw_in = kwargs.get("input") or ""
            clip_store["text"] = raw_in.decode("utf-8") if isinstance(raw_in, bytes) else raw_in
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=b"" if not kwargs.get("text") else "", stderr=b"" if not kwargs.get("text") else "")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(laptop_mod.shutil, "which", fake_which)
    monkeypatch.setattr(laptop_mod.subprocess, "run", fake_run)

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=home, enable_relay_client=False)
    headers = {"Authorization": f"Bearer {tok}"}

    with TestClient(app) as client:
        # Upload valid binary file
        sample = b"\x89PNG\r\n\x1a\nupload-bytes-test"
        up = client.post(
            "/api/v1/laptop/upload",
            json={"dir": "~/Documents", "filename": "photo.png", "content_b64": b64_encode(sample)},
            headers=headers,
        )
        assert up.status_code == 201
        uploaded_path = up.json()["path"]

        # Secret/traversal filenames rejected
        bad_up = client.post(
            "/api/v1/laptop/upload",
            json={"dir": "~/Documents", "filename": ".env", "content_b64": b64_encode(b"bad")},
            headers=headers,
        )
        assert bad_up.status_code == 403

        bad_trav = client.post(
            "/api/v1/laptop/upload",
            json={"dir": "~/Documents", "filename": "../escape.txt", "content_b64": b64_encode(b"bad")},
            headers=headers,
        )
        assert bad_trav.status_code == 422

        # Exact byte download
        dl = client.get("/api/v1/laptop/file/raw", params={"path": uploaded_path, "download": "1"}, headers=headers)
        assert dl.status_code == 200
        assert dl.content == sample
        assert "attachment" in dl.headers.get("content-disposition", "")

        # Screenshots listing + image streaming
        sc = client.get("/api/v1/laptop/screenshots", headers=headers)
        assert sc.status_code == 200
        assert sc.json()["count"] >= 1
        assert sc.json()["screenshots"][0]["name"] == "screen-1.png"

        # Clipboard read/write sync
        cget = client.get("/api/v1/laptop/clipboard", headers=headers)
        assert cget.status_code == 200
        assert cget.json()["text"] == "initial laptop clip"

        cset = client.post("/api/v1/laptop/clipboard", json={"text": "from mobile phone"}, headers=headers)
        assert cset.status_code == 200
        assert clip_store["text"] == "from mobile phone"


def test_camera_privacy_and_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Check sanitized camera labels never expose hardware model/serial strings.
    v4l_dir = tmp_path / "sys_v4l"
    (v4l_dir / "video0").mkdir(parents=True)
    (v4l_dir / "video0" / "name").write_text("Vendor-Private-Model-Serial-9999", encoding="utf-8")
    (v4l_dir / "video1").mkdir(parents=True)
    (v4l_dir / "video1" / "name").write_text("MetadataNode", encoding="utf-8")

    monkeypatch.setattr(camera_mod, "_has_video_capture", lambda dev: dev == "/dev/video0")
    orig_exists = camera_mod.Path.exists
    monkeypatch.setattr(
        camera_mod.Path,
        "exists",
        lambda p: True if str(p) in {"/dev/video0", "/dev/video1"} else orig_exists(p),
    )
    cams = camera_mod.list_cameras(sys_v4l_dir=v4l_dir)
    assert any(c == {"device": "/dev/video0", "label": "Camera 0"} for c in cams)
    assert "Vendor" not in json.dumps(cams)
    assert "9999" not in json.dumps(cams)

    # API test with mocked snapshot bytes
    fake_jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\xff\xd9"
    monkeypatch.setattr("strain.server.list_cameras", lambda: cams)
    monkeypatch.setattr("strain.server.capture_snapshot", lambda device=None: (fake_jpeg, "/dev/video0"))

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=tmp_path, enable_relay_client=False)
    headers = {"Authorization": f"Bearer {tok}"}

    with TestClient(app) as client:
        snap = client.get("/api/v1/camera/snapshot", headers=headers)
        assert snap.status_code == 200
        assert snap.headers["content-type"].startswith("image/jpeg")
        assert snap.headers.get("cache-control") == "no-store"
        assert snap.content == fake_jpeg


def test_real_camera_device_if_available(monkeypatch: pytest.MonkeyPatch) -> None:
    # Real webcam hardware triggers an optical LED and must be explicitly opt-in (`STRAIN_TEST_REAL_CAMERA=1`).
    if os.environ.get("STRAIN_TEST_REAL_CAMERA") == "1":
        if not Path("/dev/video0").exists() or not shutil.which("ffmpeg"):
            return
        cams = camera_mod.list_cameras()
        assert any(c["device"] == "/dev/video0" for c in cams)
        jpeg, dev = camera_mod.capture_snapshot("/dev/video0")
        assert dev == "/dev/video0"
        assert jpeg.startswith(b"\xff\xd8\xff")
        assert len(jpeg) > 512
        return

    # Otherwise verify capture_snapshot pipeline safely without waking real camera hardware.
    fake_jpg = b"\xff\xd8\xff\xe0" + b"0" * 600 + b"\xff\xd9"
    monkeypatch.setattr(camera_mod.shutil, "which", lambda cmd: "/usr/bin/ffmpeg" if cmd == "ffmpeg" else None)
    monkeypatch.setattr(camera_mod, "validate_camera_device", lambda dev=None: "/dev/video0")
    monkeypatch.setattr(
        camera_mod.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(args=a[0], returncode=0, stdout=fake_jpg, stderr=b""),
    )
    jpeg, dev = camera_mod.capture_snapshot("/dev/video0")
    assert dev == "/dev/video0"
    assert jpeg.startswith(b"\xff\xd8\xff")
    assert len(jpeg) > 512


def test_feedback_crud_and_cli_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=home, enable_relay_client=False)
    headers = {"Authorization": f"Bearer {tok}"}

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/feedback",
            json={
                "category": "ui",
                "rating": 5,
                "keep_notes": "Clean card layout",
                "change_notes": "Refine accent contrast later",
            },
            headers=headers,
        )
        assert created.status_code == 201
        fid = created.json()["entry"]["id"]

        listed = client.get("/api/v1/feedback", headers=headers)
        assert listed.status_code == 200
        assert len(listed.json()["entries"]) == 1

        deleted = client.delete(f"/api/v1/feedback/{fid}", headers=headers)
        assert deleted.status_code == 200
        assert client.get("/api/v1/feedback", headers=headers).json()["entries"] == []

    monkeypatch.setenv("STRAIN_STATE_DIR", str(tmp_path / "cli_state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg_state"))
    runner = CliRunner()
    res_check = runner.invoke(cli_app, ["privacy", "check", "--json"])
    assert res_check.exit_code == 0, res_check.output
    parsed = json.loads(res_check.output)
    assert parsed["all_passed"] is True

    res_add = runner.invoke(cli_app, ["feedback", "add", "--keep", "Fast controls", "--change", "More themes", "--rating", "5"])
    assert res_add.exit_code == 0
    res_list = runner.invoke(cli_app, ["feedback", "list"])
    assert res_list.exit_code == 0
    assert "Fast controls" in res_list.output


class _ServerThread:
    def __init__(self, asgi_app: Any, port: int) -> None:
        config = uvicorn.Config(asgi_app, host="127.0.0.1", port=port, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_ServerThread":
        self.thread.start()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.server.started:
                return self
            time.sleep(0.05)
        raise RuntimeError("Server failed to start")

    def __exit__(self, *args: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


def test_live_render_relay_e2ee_and_ws_cross_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import strain.server as server_mod

    home = tmp_path / "home"
    (home / "Documents").mkdir(parents=True)
    (home / "Documents" / "hello.txt").write_text("remote-e2ee-doc", encoding="utf-8")

    # Mock lock/unlock + tmux calls cleanly for cross-network E2EE verification.
    actions_called: list[str] = []

    def fake_quick(action: str, *, home_dir: Path | None = None) -> dict[str, Any]:
        actions_called.append(action)
        return {"action": action, "reply": f"executed:{action}", "volume": 50, "muted": False}

    tmux_keys_seen: list[str] = []
    monkeypatch.setattr(server_mod, "quick_control", fake_quick)
    monkeypatch.setattr(server_mod, "capture_tmux_pane", lambda name, lines=250: f"pane:{name}:{','.join(tmux_keys_seen)}")
    monkeypatch.setattr(
        server_mod,
        "send_tmux_keys",
        lambda name, keys, literal=True, press_enter=True: tmux_keys_seen.append(keys),
    )

    relay_port = _free_port()
    pc_port = _free_port()
    relay_secret = "shared-relay-secret-42"
    relay_app = create_relay_app(shared_secret=relay_secret)

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    e2e_key = derive_e2e_key(tok)
    relay_cfg = store.configure_relay(
        relay_url=f"http://127.0.0.1:{relay_port}",
        enabled=True,
        shared_secret=relay_secret,
    )
    device_id = relay_cfg.device_id
    pc_app = create_app(state_store=store, home_dir=home, listen_port=pc_port, enable_relay_client=True)

    import urllib.request
    import urllib.error

    def _http_req(url: str, *, method: str = "GET", json_body: dict[str, Any] | None = None) -> tuple[int, dict[str, str], bytes]:
        data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, resp.read()
        except urllib.error.HTTPError as err:
            hdrs = {k.lower(): v for k, v in err.headers.items()}
            return err.code, hdrs, err.read()

    with _ServerThread(relay_app, relay_port), _ServerThread(pc_app, pc_port):
        # Wait briefly for outbound RelayTunnelClient registration
        deadline = time.time() + 10.0
        while time.time() < deadline:
            st, _, raw = _http_req(f"http://127.0.0.1:{relay_port}/healthz")
            if st == 200 and json.loads(raw)["connected_devices"] >= 1:
                break
            time.sleep(0.05)
        else:
            pytest.fail("RelayTunnelClient did not connect to Render relay in time")

        base_relay = f"http://127.0.0.1:{relay_port}/d/{device_id}"

        # 1. Verify subpath HTML/SW/Manifest rewriting via Relay
        st_idx, _, raw_idx = _http_req(f"{base_relay}/")
        assert st_idx == 200
        html_text = raw_idx.decode("utf-8")
        assert f'href="/d/{device_id}/static/styles.css?v=2.3.0"' in html_text
        assert f'src="/d/{device_id}/static/app.js?v=2.3.0"' in html_text

        # 2. Plaintext sensitive API requests over Relay must be BLOCKED (require_e2e_for_relay=True)
        st_plain_ov, _, _ = _http_req(f"{base_relay}/api/v1/overview")
        assert st_plain_ov == 403
        st_plain_login, _, _ = _http_req(
            f"{base_relay}/api/v1/auth/login",
            method="POST",
            json_body={"token": tok},
        )
        assert st_plain_login == 403

        # 3. E2EE RPC over Relay: auth_status -> shows relay=True & e2e=True
        def _e2e_call(method: str, path: str, *, query: str = "", body_obj: dict[str, Any] | None = None) -> tuple[int, bytes]:
            inner = {
                "id": "t1",
                "ts": time.time(),
                "method": method,
                "path": path,
                "query": query,
                "headers": [["content-type", "application/json"]],
                "body_b64": b64_encode(json.dumps(body_obj).encode("utf-8")) if body_obj is not None else "",
            }
            st_outer, _, raw_outer = _http_req(
                f"{base_relay}/api/v1/e2e/rpc",
                method="POST",
                json_body=encrypt_envelope(e2e_key, inner),
            )
            assert st_outer == 200
            dec = decrypt_envelope(e2e_key, json.loads(raw_outer), expected_aad=E2EE_DEFAULT_AAD)
            return int(dec["status"]), b64_decode(dec["body_b64"]) if dec["body_b64"] else b""

        st_auth, raw_auth = _e2e_call("GET", "/api/v1/auth/status")
        assert st_auth == 200
        auth_json = json.loads(raw_auth)
        assert auth_json["authenticated"] is True
        assert auth_json["relay"] is True
        assert auth_json["e2e"] is True

        # 4. E2EE lock + unlock + remote file download across relay
        st_lock, _ = _e2e_call("POST", "/api/v1/laptop/quick", body_obj={"action": "lock"})
        assert st_lock == 200
        st_unlock, _ = _e2e_call("POST", "/api/v1/laptop/quick", body_obj={"action": "unlock"})
        assert st_unlock == 200
        assert actions_called == ["lock", "unlock"]

        st_file, raw_file = _e2e_call("GET", "/api/v1/laptop/file/raw", query="path=~/Documents/hello.txt")
        assert st_file == 200
        assert raw_file == b"remote-e2ee-doc"

        # 5. Relay must block rogue agent impersonating same device_id with wrong secret!
        async def _ws_checks() -> None:
            with pytest.raises(Exception):
                async with websockets.connect(
                    f"ws://127.0.0.1:{relay_port}/relay/agent?device_id={device_id}",
                    additional_headers={
                        "x-strain-relay-secret": relay_secret,
                        "x-strain-agent-secret": "rogue-attacker-secret-0000",
                    },
                ) as bad_ws:
                    await bad_ws.recv()

            # 6. Plaintext tmux WS over relay rejected; E2EE tmux WS over relay succeeds!
            ws_url = f"ws://127.0.0.1:{relay_port}/d/{device_id}/ws/v1/tmux/dev"
            async with websockets.connect(ws_url) as plain_ws:
                await plain_ws.send(json.dumps({"type": "auth", "token": tok}))
                with pytest.raises(websockets.exceptions.ConnectionClosed):
                    await plain_ws.recv()

            async with websockets.connect(ws_url) as e2e_ws:
                await e2e_ws.send(
                    json.dumps(
                        {
                            "type": "auth_e2e",
                            **encrypt_envelope(e2e_key, {"action": "auth", "ts": time.time()}),
                        }
                    )
                )
                first_raw = json.loads(await e2e_ws.recv())
                assert first_raw["type"] == "e2e"
                ready = decrypt_envelope(e2e_key, first_raw)
                assert ready["type"] == "ready" and ready["e2e"] is True

                cmd_env = encrypt_envelope(
                    e2e_key,
                    {"type": "keys", "keys": "ls -la", "literal": True, "press_enter": True, "ts": time.time()},
                )
                await e2e_ws.send(json.dumps({"type": "e2e", **cmd_env}))

                deadline_ws = time.time() + 5.0
                got_pane = False
                while time.time() < deadline_ws:
                    frame_raw = json.loads(await asyncio.wait_for(e2e_ws.recv(), timeout=3.0))
                    assert frame_raw["type"] == "e2e"
                    frame = decrypt_envelope(e2e_key, frame_raw)
                    if frame["type"] == "pane" and "ls -la" in frame["output"]:
                        got_pane = True
                        break
                assert got_pane

        asyncio.run(_ws_checks())
