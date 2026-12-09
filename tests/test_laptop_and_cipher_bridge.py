from __future__ import annotations

import asyncio
import os
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import httpx
import psutil
import pytest
from starlette.testclient import TestClient

from strain.cipher_bridge import CipherBridge, CipherPrivacyError, discover_cipher_dir, validate_local_cipher_url
from strain.config import StateStore
from strain.crypto_net import ensure_tls_certs
from strain.laptop import (
    LaptopPathError,
    LaptopPermissionError,
    create_directory,
    launch_app_or_url,
    list_directory,
    list_processes,
    read_file_preview,
    terminate_process,
    write_text_file,
)
from strain.server import create_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "dev@example.local"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Dev"], check=True)
    (path / "app.py").write_text("VALUE = 'OLD'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)


def test_laptop_fs_security_boundaries_and_editing(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")

    proj = home / "projects" / "demo"
    proj.mkdir(parents=True)
    (proj / ".env").write_text("SECRET_KEY=do_not_leak", encoding="utf-8")
    (proj / ".env.example").write_text("SECRET_KEY=placeholder\n", encoding="utf-8")
    (proj / "notes.txt").write_text("hello world\n", encoding="utf-8")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id_ed25519").write_text("PRIVATE KEY", encoding="utf-8")
    (proj / "escape_link.txt").symlink_to(outside)

    with pytest.raises(LaptopPathError):
        list_directory(str(tmp_path), home_dir=home)

    listing = list_directory(str(proj), home_dir=home, include_hidden=True)
    by_name = {e["name"]: e for e in listing["entries"]}
    assert by_name[".env"]["blocked"] is True
    assert by_name["escape_link.txt"]["blocked"] is True
    assert by_name[".env.example"]["blocked"] is False

    with pytest.raises(LaptopPermissionError):
        read_file_preview(str(proj / ".env"), home_dir=home)

    with pytest.raises(LaptopPermissionError):
        read_file_preview(str(home / ".ssh" / "id_ed25519"), home_dir=home)

    with pytest.raises(LaptopPathError):
        read_file_preview(str(proj / "escape_link.txt"), home_dir=home)

    example = read_file_preview(str(proj / ".env.example"), home_dir=home)
    assert example["editable"] is True
    assert "placeholder" in example["content"]

    created = create_directory(str(proj / "sub"), home_dir=home)
    assert Path(created["path"]).is_dir()

    written = write_text_file(str(proj / "sub" / "hello.py"), "print('hi')\n", home_dir=home)
    assert written["size"] == len("print('hi')\n")
    assert read_file_preview(str(proj / "sub" / "hello.py"), home_dir=home)["content"] == "print('hi')\n"

    with pytest.raises(LaptopPermissionError):
        write_text_file(str(proj / ".env"), "OVERWRITE=1", home_dir=home)

    bin_file = proj / "blob.bin"
    bin_file.write_bytes(b"\x00\x01\x02binary")
    bin_prev = read_file_preview(str(bin_file), home_dir=home)
    assert bin_prev["binary"] is True
    assert bin_prev["editable"] is False


def test_laptop_process_guards_and_launcher(monkeypatch: pytest.MonkeyPatch) -> None:
    import strain.laptop as laptop_mod

    procs = list_processes(limit=10)
    assert procs

    with pytest.raises(LaptopPermissionError):
        terminate_process(1)

    with pytest.raises(LaptopPermissionError):
        terminate_process(os.getpid())

    with pytest.raises(LaptopPermissionError):
        terminate_process(os.getppid())

    with pytest.raises(LaptopPathError):
        launch_app_or_url("bash; rm -rf /", dry_run=True)

    dry = launch_app_or_url("https://127.0.0.1:8420", dry_run=True)
    assert dry["kind"] == "url"
    assert dry["command"][-1] == "https://127.0.0.1:8420"

    # Never invoke real Hyprland closewindow against the desktop when killing a headless process
    hypr_calls: list[tuple[object, ...]] = []
    monkeypatch.setattr(laptop_mod, "_hypr_clients", lambda: [])
    monkeypatch.setattr(laptop_mod, "_hypr_dispatch", lambda *a, **k: hypr_calls.append(a))

    # Spawn a real stubborn process that ignores SIGTERM; verify terminate_process escalates and kills it!
    stubborn = subprocess.Popen(
        [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"]
    )
    try:
        time.sleep(0.12)
        res = terminate_process(stubborn.pid, force=True)
        assert res["closed"] is True
        assert res["signal"] == "SIGTERM+SIGKILL"
        assert not psutil.pid_exists(stubborn.pid)
        assert hypr_calls == []
    finally:
        if psutil.pid_exists(stubborn.pid):
            stubborn.kill()
            stubborn.wait()


def test_cipher_bridge_loopback_policy_and_standalone_fallback(tmp_path: Path) -> None:
    with pytest.raises(CipherPrivacyError):
        validate_local_cipher_url("https://evil.example:5000")

    with pytest.raises(CipherPrivacyError):
        validate_local_cipher_url("http://8.8.8.8:5000")

    assert validate_local_cipher_url("http://127.0.0.1:5000") == "http://127.0.0.1:5000"
    assert discover_cipher_dir() is not None

    state_dir = tmp_path / "state"
    home = tmp_path / "home"
    home.mkdir()
    (home / "readme.txt").write_text("ok", encoding="utf-8")

    unused_port = _free_port()
    bridge = CipherBridge(base_url=f"http://127.0.0.1:{unused_port}", cipher_dir=tmp_path / "missing")
    store = StateStore(state_dir=state_dir)
    token = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=home, cipher_bridge=bridge)

    with TestClient(app) as client:
        # Unauthenticated laptop/cipher routes must reject
        assert client.get("/api/v1/laptop/fs").status_code == 401
        assert client.get("/api/v1/cipher/status").status_code == 401

        assert client.post("/api/v1/auth/login", json={"token": token}).status_code == 200
        # Strain keeps working standalone even when CIPHER is offline
        fs = client.get("/api/v1/laptop/fs").json()
        assert any(e["name"] == "readme.txt" for e in fs["entries"])

        apps = client.get("/api/v1/laptop/apps").json()
        assert "windows" in apps and "background_apps" in apps

        cst = client.get("/api/v1/cipher/status").json()
        assert cst["online"] is False

        chat = client.post("/api/v1/cipher/chat", json={"message": "hello"})
        assert chat.status_code == 503


def test_strain_pwa_assets_csp_and_no_inline_styles() -> None:
    from strain.cli import _render_user_service_unit

    web_dir = Path(__file__).resolve().parents[1] / "src" / "strain" / "web"
    html = (web_dir / "index.html").read_text(encoding="utf-8")
    js = (web_dir / "app.js").read_text(encoding="utf-8")
    sw = (web_dir / "sw.js").read_text(encoding="utf-8")

    assert 'style="' not in html
    assert 'id="panel-home"' in html
    assert 'id="panel-files"' in html
    assert 'id="panel-cipher"' in html
    assert 'id="panel-system"' in html
    assert 'id="file-editor-dialog"' in html
    assert 'data-action="lock"' in html
    assert 'data-action="unlock"' in html
    assert "innerHTML" not in js
    assert "fetchWithTimeout" in js
    assert "copyText" in js
    assert 'data-focus="gpu"' in html
    assert 'data-focus="storage"' in html
    assert 'id="home-vitals-inspector"' in html
    assert 'id="cipher-provider-select"' in html
    assert 'id="cipher-privacy-select"' in html
    assert 'id="cipher-vault-list"' in html
    assert 'id="home-agy-btn"' in html
    assert 'id="cipher-agy-btn"' in html
    assert 'id="clear-phone-memory-btn"' in html
    assert 'id="dev-console-details"' in html
    assert 'autocomplete="off"' in html
    assert "strain-pwa-v2-3-0" in sw
    assert "/static/app.js?v=2.3.0" in html

    unit = _render_user_service_unit(port=8420, tls=False, with_cipher=True)
    assert "--bind 0.0.0.0 --allow-lan --port 8420 --with-cipher" in unit
    assert "--tls" not in unit


def test_window_close_and_quick_controls_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    import strain.laptop as laptop_mod
    from strain.probe import default_runner, probe_adb

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    home = tmp_path / "home"
    home.mkdir()
    app = create_app(state_store=store, home_dir=home)

    t0 = time.monotonic()
    adb_res = probe_adb(default_runner)
    elapsed_ms = (time.monotonic() - t0) * 1000
    assert elapsed_ms < 500 or adb_res.devices is not None

    # Isolate Hyprland window queries/dispatchers so killing stubborn never touches real desktop windows
    hypr_close_calls: list[tuple[object, ...]] = []
    monkeypatch.setattr(laptop_mod, "_hypr_clients", lambda: [])
    monkeypatch.setattr(laptop_mod, "_hypr_dispatch", lambda *a, **k: hypr_close_calls.append(a))

    stubborn = subprocess.Popen(
        [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"]
    )
    try:
        time.sleep(0.12)
        with TestClient(app) as client:
            assert client.post("/api/v1/auth/login", json={"token": tok}).status_code == 200

            close_res = client.post(
                "/api/v1/laptop/windows/close",
                json={"pid": stubborn.pid, "force_kill": True},
            )
            assert close_res.status_code == 200
            assert close_res.json()["closed"] is True
            assert not psutil.pid_exists(stubborn.pid)
            assert hypr_close_calls == []

            monkeypatch.undo()

            vol = client.post("/api/v1/laptop/quick", json={"action": "volume_status"})
            assert vol.status_code == 200

            bad_act = client.post("/api/v1/laptop/quick", json={"action": "rm_everything"})
            assert bad_act.status_code == 422

            # Verify Lock + Unlock quick actions cleanly with mocked Wayland/logind calls
            calls: list[tuple[str, object]] = []
            monkeypatch.setattr(laptop_mod.shutil, "which", lambda name: f"/usr/bin/{name}" if name in {"hyprlock", "loginctl", "hyprctl"} else None)
            monkeypatch.setattr(laptop_mod, "_running_locker_procs", lambda: [])
            monkeypatch.setattr(
                laptop_mod.subprocess,
                "Popen",
                lambda args, **kw: calls.append(("popen", list(args))) or SimpleNamespace(pid=99999),
            )
            monkeypatch.setattr(
                laptop_mod.subprocess,
                "run",
                lambda args, **kw: calls.append(("run", list(args))) or SimpleNamespace(returncode=0, stdout="", stderr=""),
            )
            locked_res = client.post("/api/v1/laptop/quick", json={"action": "lock"})
            assert locked_res.status_code == 200
            assert locked_res.json()["locked"] is True
            assert ("popen", ["/usr/bin/hyprlock"]) in calls

            fake_proc = SimpleNamespace(pid=43210, info={"name": "hyprlock"})
            monkeypatch.setattr(laptop_mod, "_running_locker_procs", lambda: [fake_proc])
            monkeypatch.setattr(laptop_mod.os, "kill", lambda pid, sig: calls.append(("kill", (pid, sig))))
            unlocked_res = client.post("/api/v1/laptop/quick", json={"action": "unlock"})
            assert unlocked_res.status_code == 200
            assert unlocked_res.json()["locked"] is False
            assert "hyprlock" in unlocked_res.json()["unlocked"]
            assert ("kill", (43210, signal.SIGUSR1)) in calls
            assert any(c[0] == "run" and "unlock-session" in c[1] for c in calls)
            assert any(c[0] == "run" and "dpms" in c[1] for c in calls)

            # Verify Hyprland Lua fallback for focus_window and 404 on missing window
            lua_focus_calls: list[list[str]] = []

            def fake_focus_run(args, **kw):
                lua_focus_calls.append(list(args))
                if len(args) >= 4 and args[2] == "focuswindow":
                    return SimpleNamespace(returncode=7, stdout="", stderr="Note: dispatch in lua is a shorthand for hl.dispatch(...)")
                if args == ["/usr/bin/hyprctl", "dispatch", 'hl.dsp.focus({ window = "address:0xdead" })']:
                    return SimpleNamespace(returncode=0, stdout="warning: hl.focus: window not found\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

            monkeypatch.setattr(laptop_mod.subprocess, "run", fake_focus_run)
            foc_ok = client.post("/api/v1/laptop/windows/focus", json={"address": "0x1234"})
            assert foc_ok.status_code == 200
            assert ["/usr/bin/hyprctl", "dispatch", 'hl.dsp.focus({ window = "address:0x1234" })'] in lua_focus_calls
            foc_miss = client.post("/api/v1/laptop/windows/focus", json={"address": "0xdead"})
            assert foc_miss.status_code == 404

            # Verify closing one Antigravity window does NOT kill shared PID or other Antigravity windows!
            antigravity_pid = 888777
            open_windows_state = [
                {"address": "0xaaaa", "pid": antigravity_pid, "class": "antigravity-ide", "title": "Win 1 - Antigravity IDE"},
                {"address": "0xbbbb", "pid": antigravity_pid, "class": "antigravity-ide", "title": "Win 2 - Antigravity IDE"},
            ]
            killed_pids: list[int] = []
            monkeypatch.setattr(laptop_mod, "_hypr_clients", lambda: list(open_windows_state))
            monkeypatch.setattr(
                laptop_mod,
                "_kill_process_tree",
                lambda p, force=True: killed_pids.append(p) or ("antigravity-ide", 1, True),
            )

            def fake_close_run(args, **kw):
                if len(args) >= 4 and args[2] == "closewindow":
                    target_addr = args[3].removeprefix("address:")
                    open_windows_state[:] = [w for w in open_windows_state if w["address"] != target_addr]
                    return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

            monkeypatch.setattr(laptop_mod.subprocess, "run", fake_close_run)
            closed_one = client.post(
                "/api/v1/laptop/windows/close",
                json={"address": "0xaaaa", "pid": antigravity_pid, "force_kill": True},
            )
            assert closed_one.status_code == 200
            assert closed_one.json()["closed"] is True
            assert [w["address"] for w in open_windows_state] == ["0xbbbb"]
            assert killed_pids == []

            # Even if window refuses WM close while another window shares the same PID, shared PID is NOT killed!
            monkeypatch.setattr(
                laptop_mod,
                "_hypr_dispatch",
                lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="refused"),
            )
            shared_res = laptop_mod.close_window_or_app(address="0xbbbb", pid=antigravity_pid, force_kill=True)
            assert shared_res["closed"] is False
            assert shared_res["method"] == "window_shared_pid"
            assert killed_pids == []

            # Verify Shell Here works on non-Git folder inside home_dir and adds window if tmux session exists
            non_git_dir = home / "Downloads"
            non_git_dir.mkdir(exist_ok=True)
            tmux_calls: list[list[str]] = []
            monkeypatch.setattr("strain.sessions.list_tmux_sessions", lambda: [])
            monkeypatch.setattr(
                laptop_mod,
                "start_tmux_session",
                lambda name, ws, **kw: tmux_calls.append([name, ws, str(kw.get("require_git"))])
                or SimpleNamespace(name=name),
            )
            term1 = client.post("/api/v1/laptop/terminal", json={"path": str(non_git_dir), "session": "laptop"})
            assert term1.status_code == 200
            assert tmux_calls == [["laptop", str(non_git_dir.resolve()), "False"]]

            # Verify antigravity launch alias prefers GUI IDE binary over headless CLI `agy`
            monkeypatch.setattr(
                laptop_mod.shutil,
                "which",
                lambda cmd: f"/usr/bin/{cmd}" if cmd in {"antigravity-ide", "agy"} else None,
            )
            launch_ag = laptop_mod.launch_app_or_url("antigravity", dry_run=True)
            assert launch_ag["command"] == ["/usr/bin/antigravity-ide"]
    finally:
        if psutil.pid_exists(stubborn.pid):
            stubborn.kill()
            stubborn.wait()


def test_close_window_lua_table_syntax_and_no_stray_pid_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace
    import strain.laptop as laptop_mod

    lua_close_calls: list[list[str]] = []
    close_state = [{"address": "0x5555", "pid": 777666, "class": "kitty", "title": "Term"}]
    monkeypatch.setattr(laptop_mod.shutil, "which", lambda name: "/usr/bin/hyprctl" if name == "hyprctl" else None)
    monkeypatch.setattr(laptop_mod, "_hypr_clients", lambda: list(close_state))

    def fake_lua_close_run(args, **kw):
        lua_close_calls.append(list(args))
        if len(args) >= 4 and args[2] == "closewindow":
            return SimpleNamespace(returncode=7, stdout="", stderr="Note: dispatch in lua is a shorthand for hl.dispatch(...)")
        if args == ["/usr/bin/hyprctl", "dispatch", 'hl.dsp.window.close({ window = "address:0x5555" })']:
            close_state.clear()
            return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

    monkeypatch.setattr(laptop_mod.subprocess, "run", fake_lua_close_run)
    closed_lua = laptop_mod.close_window_or_app(address="0x5555")
    assert closed_lua["closed"] is True
    assert ["/usr/bin/hyprctl", "dispatch", 'hl.dsp.window.close({ window = "address:0x5555" })'] in lua_close_calls

    lua_close_calls.clear()
    with pytest.raises(FileNotFoundError):
        laptop_mod.close_window_or_app(address="0xdead")
    missing_pid_res = laptop_mod.close_window_or_app(pid=999999)
    assert missing_pid_res["closed"] is True
    assert lua_close_calls == []

    # PID that actually owns a window resolves to its verified address rather than bare pid:...
    close_state[:] = [{"address": "0x5555", "pid": 777666, "class": "kitty", "title": "Term"}]
    closed_by_pid = laptop_mod.close_window_or_app(pid=777666)
    assert closed_by_pid["closed"] is True
    assert ["/usr/bin/hyprctl", "dispatch", 'hl.dsp.window.close({ window = "address:0x5555" })'] in lua_close_calls


@pytest.mark.asyncio
async def test_live_strain_and_cipher_two_process_integration(tmp_path: Path) -> None:
    cipher_dir = discover_cipher_dir()
    assert cipher_dir is not None, "CIPHER repo must be present for cross-verification"

    home = tmp_path / "home"
    home.mkdir()
    repo = home / "demo-project"
    _init_git_repo(repo)
    (repo / "test_app.py").write_text(
        "import unittest\nimport app\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_val(self):\n"
        "        self.assertEqual(app.VALUE, 'NEW_VERIFIED')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "test_app.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "add test"], check=True)

    # Create a tiny local fake `agy` CLI script on PATH so CIPHER runs a real 2-iteration
    # build -> test (FAIL) -> feedback -> rebuild -> test (PASS) loop cleanly without external calls!
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    counter_file = tmp_path / "agy_calls.txt"
    fake_agy = fake_bin / "agy"
    fake_agy.write_text(
        f"""#!/usr/bin/env python3
import pathlib, sys
if "--help" in sys.argv:
    print("Usage: agy [options]\\n  --mode accept-edits\\n  --output-format stream-json\\n  --sandbox")
    sys.exit(0)
if "--version" in sys.argv:
    print("1.1.16-test")
    sys.exit(0)
p = pathlib.Path({str(counter_file)!r})
n = int(p.read_text()) + 1 if p.is_file() else 1
p.write_text(str(n))
target = pathlib.Path.cwd() / "app.py"
if n == 1:
    target.write_text("VALUE = 'BROKEN'\\n", encoding="utf-8")
else:
    target.write_text("VALUE = 'NEW_VERIFIED'\\n", encoding="utf-8")
print('{{"type": "done"}}')
""",
        encoding="utf-8",
    )
    os.chmod(fake_agy, 0o755)

    cipher_port = _free_port()
    strain_port = _free_port()
    cipher_data = tmp_path / "cipher_data"
    cipher_data.mkdir()

    cipher_env = os.environ.copy()
    cipher_env["CIPHER_TESTING"] = "1"
    cipher_env["CIPHER_HOST"] = "127.0.0.1"
    cipher_env["CIPHER_PORT"] = str(cipher_port)
    cipher_env["CIPHER_DATA_DIR"] = str(cipher_data)
    cipher_env["PATH"] = f"{fake_bin}:{cipher_env.get('PATH', '')}"

    cipher_py = cipher_dir / ".venv" / "bin" / "python"
    py_exe = str(cipher_py) if cipher_py.is_file() else sys.executable

    cipher_proc = subprocess.Popen(
        [py_exe, str(cipher_dir / "server.py"), "--host", "127.0.0.1", "--port", str(cipher_port)],
        cwd=str(cipher_dir),
        env=cipher_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    state_dir = tmp_path / "strain_state"
    store = StateStore(state_dir=state_dir)
    token = store.get_or_create_token()
    certs = ensure_tls_certs(store)

    boot_strain = (
        "import uvicorn; from pathlib import Path; "
        "from strain.cipher_bridge import CipherBridge; "
        "from strain.config import StateStore; from strain.server import create_app; "
        f"store = StateStore(state_dir=Path({str(state_dir)!r})); "
        f"bridge = CipherBridge(base_url='http://127.0.0.1:{cipher_port}', cipher_dir=Path({str(cipher_dir)!r})); "
        f"app = create_app(state_store=store, home_dir=Path({str(home)!r}), tls_enabled=True, listen_port={strain_port}, cipher_bridge=bridge); "
        f"uvicorn.run(app, host='127.0.0.1', port={strain_port}, ssl_certfile={certs.server_cert_path!r}, ssl_keyfile={certs.server_key_path!r}, log_level='warning')"
    )
    strain_proc = subprocess.Popen(
        [sys.executable, "-c", boot_strain],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    ssl_ctx = ssl.create_default_context(cafile=certs.ca_cert_path)
    try:
        async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{strain_port}", verify=ssl_ctx, timeout=15.0) as client:
            # Wait for Strain + CIPHER both ready
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    h = await client.get("/api/v1/health")
                    if h.status_code == 200:
                        break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    await asyncio.sleep(0.15)

            assert (await client.post("/api/v1/auth/login", json={"token": token})).status_code == 200

            # Poll CIPHER status via Strain
            cst = {}
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                cst = (await client.get("/api/v1/cipher/status")).json()
                if cst.get("online"):
                    break
                await asyncio.sleep(0.15)
            assert cst["online"] is True

            # Laptop remote file edit & inspect
            fs = (await client.get(f"/api/v1/laptop/fs?path={repo}")).json()
            assert any(e["name"] == "app.py" for e in fs["entries"])

            # CIPHER math/intent through Strain bridge
            chat = await client.post("/api/v1/cipher/chat", json={"message": "calculate 19 * 7"})
            assert chat.status_code == 200
            assert "133" in chat.json()["reply"]

            # Workspace guard across bridge (refuses home directory!)
            bad_loop = await client.post(
                "/api/v1/cipher/loops",
                json={"workspace": str(home), "goal": "nope"},
            )
            assert bad_loop.status_code == 422

            # Full end-to-end Strain -> CIPHER -> fake agy -> verify unittest -> feedback -> pass!
            loop_res = await client.post(
                "/api/v1/cipher/loops",
                json={
                    "workspace": str(repo),
                    "goal": "Set VALUE to NEW_VERIFIED",
                    "user_script": "Run unittest test_app.py and ensure VALUE == NEW_VERIFIED",
                    "verify_commands": [f"{shlex.quote(py_exe)} -m unittest test_app.py"],
                    "max_iterations": 3,
                    "model": "llama3.2:3b",
                    "sync": False,
                },
            )
            assert loop_res.status_code == 200
            loop_id = loop_res.json()["loop"]["id"]
            job = loop_res.json()["loop"]
            deadline = time.monotonic() + 45.0
            while job.get("status") in {"queued", "running"} and time.monotonic() < deadline:
                await asyncio.sleep(0.25)
                job = (await client.get(f"/api/v1/cipher/loops/{loop_id}")).json()["loop"]
            assert job["status"] == "passed", repr(job)
            assert len(job["iterations"]) == 2
            assert job["iterations"][0]["verdict"] == "FAIL"
            assert job["iterations"][1]["verdict"] == "PASS"
    finally:
        for p in (strain_proc, cipher_proc):
            p.terminate()
            try:
                p.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                p.kill()


def test_gpu_storage_telemetry_and_inspector_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import strain.laptop as laptop_mod

    home = tmp_path / "home"
    big_dir = home / "BigFolder"
    big_dir.mkdir(parents=True)
    (big_dir / "blob.bin").write_bytes(b"x" * 65536)

    monkeypatch.setattr(laptop_mod.shutil, "which", lambda name: "/usr/bin/nvidia-smi" if name == "nvidia-smi" else None)
    monkeypatch.setattr(
        laptop_mod.subprocess,
        "check_output",
        lambda *a, **kw: "NVIDIA GeForce RTX 4060, 27, 1024, 8188, 54.0\n",
    )

    gpu = laptop_mod.get_gpu_stats(force_refresh=True)
    assert gpu["available"] is True
    assert gpu["name"] == "NVIDIA GeForce RTX 4060"
    assert gpu["utilization_percent"] == 27
    assert gpu["memory_used_mb"] == 1024
    assert gpu["memory_total_mb"] == 8188
    assert gpu["temperature_c"] == 54.0

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=home)

    with TestClient(app) as client:
        assert client.get("/api/v1/laptop/telemetry").status_code == 401
        assert client.post("/api/v1/auth/login", json={"token": tok}).status_code == 200

        meta = client.get("/api/v1/meta").json()
        assert {"gpu-telemetry", "cipher-providers", "cipher-vault", "cipher-stream"}.issubset(set(meta["capabilities"]))

        ov = client.get("/api/v1/overview").json()
        assert ov["metrics"]["gpu"]["name"] == "NVIDIA GeForce RTX 4060"
        assert "disk_used_gb" in ov["metrics"]

        for focus in ("cpu", "ram", "gpu", "storage", "battery", "audio"):
            r = client.get(f"/api/v1/laptop/telemetry?focus={focus}")
            assert r.status_code == 200
            data = r.json()
            assert data["focus"] == focus
            if focus == "storage":
                assert any(item["name"] == "BigFolder" for item in data["items"])
                assert data["mounts"]


def test_cipher_providers_vault_and_streaming_routes(tmp_path: Path) -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    state_box: dict[str, object] = {
        "preferred_provider": "auto",
        "privacy_mode": "hybrid",
        "cache_enabled": True,
        "vault_records": [
            {
                "id": "v1",
                "prompt": "hello redacted",
                "reply": "hi there",
                "provider": "openai",
                "model": "gpt-4o-mini",
                "latency_ms": 42.5,
                "cached": False,
            }
        ],
    }

    class _MockCipherHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "local_llm": {"available": True, "chat_model": "qwen2.5"}})
            elif self.path == "/api/v1/providers":
                self._send_json(
                    200,
                    {
                        "providers": [
                            {"id": "ollama", "label": "Local Ollama", "available": True, "local_only": True},
                            {"id": "openai", "label": "OpenAI (ChatGPT API)", "available": True, "local_only": False},
                        ],
                        "settings": {
                            "preferred_provider": state_box["preferred_provider"],
                            "privacy_mode": state_box["privacy_mode"],
                            "cache_enabled": state_box["cache_enabled"],
                        },
                        "vault": {"enabled": True, "records": len(state_box["vault_records"]), "cache_entries": 1},
                    },
                )
            elif self.path.startswith("/api/v1/vault"):
                recs = state_box["vault_records"]
                self._send_json(
                    200,
                    {
                        "stats": {"enabled": True, "records": len(recs), "cache_entries": 1},
                        "recent": recs,
                    },
                )
            else:
                self._send_json(404, {"error": "not found"})

        def do_DELETE(self) -> None:
            if self.path.startswith("/api/v1/vault"):
                cleared = len(state_box["vault_records"])
                state_box["vault_records"] = []
                self._send_json(200, {"cleared_records": cleared, "stats": {"enabled": True, "records": 0, "cache_entries": 0}})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/api/v1/providers":
                if body.get("preferred_provider") is not None:
                    state_box["preferred_provider"] = body["preferred_provider"]
                if body.get("privacy_mode") is not None:
                    state_box["privacy_mode"] = body["privacy_mode"]
                if body.get("cache_enabled") is not None:
                    state_box["cache_enabled"] = bool(body["cache_enabled"])
                self._send_json(
                    200,
                    {
                        "settings": {
                            "preferred_provider": state_box["preferred_provider"],
                            "privacy_mode": state_box["privacy_mode"],
                            "cache_enabled": state_box["cache_enabled"],
                        },
                        "providers": [
                            {"id": "ollama", "label": "Local Ollama", "available": True, "local_only": True},
                            {"id": "openai", "label": "OpenAI (ChatGPT API)", "available": state_box["privacy_mode"] != "local_only", "local_only": False},
                        ],
                    },
                )
            elif self.path == "/api/v1/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                prov = body.get("provider") or "openai"
                frames = (
                    f'event: meta\ndata: {{"provider": "{prov}", "model": "gpt-4o-mini"}}\n\n'
                    'event: token\ndata: {"delta": "Hello "}\n\n'
                    'event: token\ndata: {"delta": "Strain!"}\n\n'
                    f'event: done\ndata: {{"reply": "Hello Strain!", "provider": "{prov}", "model": "gpt-4o-mini", "latency_ms": 12.3}}\n\n'
                ).encode("utf-8")
                self.wfile.write(frames)
                self.wfile.flush()
            elif self.path == "/chat":
                self._send_json(
                    200,
                    {
                        "reply": f"Mock reply ({body.get('provider') or 'auto'})",
                        "provider": body.get("provider") or "auto",
                        "model": body.get("model") or "qwen2.5",
                    },
                )
            else:
                self._send_json(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockCipherHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    try:
        store = StateStore(state_dir=tmp_path / "state")
        tok = store.get_or_create_token()
        home = tmp_path / "home"
        home.mkdir()
        bridge = CipherBridge(base_url=f"http://127.0.0.1:{port}", cipher_dir=tmp_path / "missing")
        app = create_app(state_store=store, home_dir=home, cipher_bridge=bridge)

        with TestClient(app) as client:
            assert client.get("/api/v1/cipher/providers").status_code == 401
            assert client.get("/api/v1/cipher/vault").status_code == 401
            assert client.post("/api/v1/auth/login", json={"token": tok}).status_code == 200

            p_res = client.get("/api/v1/cipher/providers")
            assert p_res.status_code == 200
            p_json = p_res.json()
            assert p_json["supported"] is True
            assert p_json["settings"]["privacy_mode"] == "hybrid"

            upd = client.post(
                "/api/v1/cipher/providers",
                json={"preferred_provider": "ollama", "privacy_mode": "local_only", "cache_enabled": False},
            )
            assert upd.status_code == 200
            assert upd.json()["settings"]["privacy_mode"] == "local_only"
            assert upd.json()["settings"]["preferred_provider"] == "ollama"

            v_res = client.get("/api/v1/cipher/vault")
            assert v_res.status_code == 200
            assert v_res.json()["stats"]["records"] == 1

            del_res = client.delete("/api/v1/cipher/vault")
            assert del_res.status_code == 200
            assert del_res.json()["cleared_records"] == 1

            c_res = client.post("/api/v1/cipher/chat", json={"message": "hi", "provider": "openai"})
            assert c_res.status_code == 200
            assert c_res.json()["provider"] == "openai"

            s_res = client.post("/api/v1/cipher/stream", json={"message": "hi", "provider": "openai"})
            assert s_res.status_code == 200
            assert "text/event-stream" in s_res.headers.get("content-type", "")
            assert "Hello Strain!" in s_res.text
            assert '"delta": "Hello "' in s_res.text
    finally:
        srv.shutdown()
        srv.server_close()


def test_mobile_antigravity_command_and_ide_handoff_memory_wipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import strain.server as server_mod
    import strain.sessions as sessions_mod

    home = tmp_path / "home"
    home.mkdir()
    repo = home / "proj"
    _init_git_repo(repo)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_agy = bin_dir / "agy"
    clean_log = tmp_path / "cleaned.txt"
    fake_agy.write_text(
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:2] == ["conversations", "clean"]:
    with open({str(clean_log)!r}, "a", encoding="utf-8") as fh:
        fh.write(" ".join(args) + "\\n")
    sys.exit(0)
if "--version" in args:
    print("agy 1.0.0-test")
    sys.exit(0)
if "--help" in args:
    print("Usage: agy --mode (accept-edits, auto, plan) --sandbox")
    sys.exit(0)
print(json.dumps({{"event": "init", "conversation_id": "conv-mobile-123", "init": {{"permission_mode": "accept-edits"}}}}))
print(json.dumps({{"event": "step_update", "step_update": {{"text_delta": "Hello from "}}}}))
print(json.dumps({{"event": "result", "result": {{"conversation_id": "conv-mobile-123", "status": "SUCCESS", "response": "Hello from Antigravity"}}}}))
""",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH', '')}")

    reset_calls: list[str] = []

    class _ResetHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            raw = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            if self.path == "/reset":
                reset_calls.append("reset")
                raw = json.dumps({"status": "reset"}).encode("utf-8")
            else:
                raw = json.dumps({"reply": "cipher ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ResetHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    try:
        store = StateStore(state_dir=tmp_path / "state")
        tok = store.get_or_create_token()
        store.add_project(str(repo), activate=True)
        bridge = CipherBridge(base_url=f"http://127.0.0.1:{port}", cipher_dir=tmp_path / "missing")
        app = create_app(state_store=store, home_dir=home, cipher_bridge=bridge)

        with TestClient(app) as client:
            assert client.post("/api/v1/auth/login", json={"token": tok}).status_code == 200
            mob_hdr = {"X-Strain-Client": "mobile"}

            # Mobile runs Antigravity without passing workspace explicitly -> auto-resolves active project
            run_res = client.post("/api/v1/agy/run", json={"prompt": "check repo"}, headers=mob_hdr)
            assert run_res.status_code == 200
            job_id = run_res.json()["job_id"]
            assert Path(run_res.json()["workspace"]) == repo.resolve()

            job = {}
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                job = client.get(f"/api/v1/agy/jobs/{job_id}").json()
                if job["status"] != "running":
                    break
                time.sleep(0.05)
            assert job["status"] == "completed"
            assert job["reply"] == "Hello from Antigravity"
            assert job["conversation_id"] == "conv-mobile-123"

            assert client.post("/api/v1/cipher/chat", json={"message": "hi"}, headers=mob_hdr).status_code == 200

            # Now desktop/IDE opens Strain -> previous mobile memory is automatically deleted
            ov = client.get("/api/v1/overview", headers={"X-Strain-Client": "desktop"})
            assert ov.status_code == 200
            assert ov.json()["mobile_memory_cleared"] is True
            assert client.get(f"/api/v1/agy/jobs/{job_id}").status_code == 404
            assert "conv-mobile-123" in clean_log.read_text(encoding="utf-8")
            assert reset_calls == ["reset"]

            # Second desktop load should be a clean no-op
            ov2 = client.get("/api/v1/overview", headers={"X-Strain-Client": "desktop"}).json()
            assert ov2["mobile_memory_cleared"] is False

            # Explicit manual wipe works too
            clr = client.post("/api/v1/session/clear-mobile-memory")
            assert clr.status_code == 200
            assert clr.json()["cleared"] is True
    finally:
        srv.shutdown()
        srv.server_close()
