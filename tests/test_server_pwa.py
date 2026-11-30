from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from strain.config import StateStore
from strain.crypto_net import ensure_tls_certs
from strain.server import COOKIE_HTTP, COOKIE_TLS, create_app, resolve_bind_host


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "dev@example.local"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Dev"], check=True)
    (path / "file.txt").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "file.txt"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)


def test_resolve_bind_host_safety() -> None:
    assert resolve_bind_host("localhost") == "127.0.0.1"
    assert resolve_bind_host("192.168.1.50") == "192.168.1.50"
    with pytest.raises(RuntimeError):
        resolve_bind_host("0.0.0.0", allow_lan=False)
    assert resolve_bind_host("0.0.0.0", allow_lan=True) == "0.0.0.0"


def test_pwa_assets_security_headers_and_meta(tmp_path: Path) -> None:
    store = StateStore(state_dir=tmp_path)
    app = create_app(state_store=store, tls_enabled=False)
    client = TestClient(app)

    for path, ctype in [
        ("/", "text/html"),
        ("/manifest.webmanifest", "application/manifest+json"),
        ("/sw.js", "application/javascript"),
        ("/static/styles.css", "text/css"),
        ("/static/app.js", "javascript"),
        ("/static/icon.svg", "image/svg+xml"),
        ("/static/icon-maskable.svg", "image/svg+xml"),
        ("/static/icon-192.png", "image/png"),
        ("/static/icon-512.png", "image/png"),
    ]:
        resp = client.get(path)
        assert resp.status_code == 200
        assert ctype in resp.headers["content-type"]
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["referrer-policy"] == "no-referrer"
        assert "object-src 'none'" in resp.headers["content-security-policy"]

    # Fetch Metadata middleware blocks cross-site API requests
    blocked_xs = client.post(
        "/api/v1/auth/login",
        json={"token": "x"},
        headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"},
    )
    assert blocked_xs.status_code == 403

    meta = client.get("/api/v1/meta")
    assert meta.status_code == 200
    assert meta.headers["x-strain-api-version"] == "1"
    body = meta.json()
    assert body["api_version"] == "1"
    assert body["ws_protocol"] == "strain-ws-v1"
    assert body["privacy"]["third_party_cloud"] is False
    assert body["privacy"]["telemetry"] is False

    # Unauthenticated endpoints must reject private routes with 401
    assert client.get("/api/v1/overview").status_code == 401
    assert client.get("/api/v1/mobile/pairing").status_code == 401


def test_auth_rate_limit_and_tls_cookie_hardening(tmp_path: Path) -> None:
    store = StateStore(state_dir=tmp_path)
    tok = store.get_or_create_token()
    ensure_tls_certs(store)
    app = create_app(state_store=store, tls_enabled=True)
    client = TestClient(app, base_url="https://testserver")

    ca = client.get("/api/v1/tls/ca.crt")
    assert ca.status_code == 200
    assert b"BEGIN CERTIFICATE" in ca.content

    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"token": "bad-token"})
        assert r.status_code == 401

    locked = client.post("/api/v1/auth/login", json={"token": tok})
    assert locked.status_code == 429
    assert "retry-after" in locked.headers

    # Valid login from another client clears smoothly on fresh app
    app2 = create_app(state_store=store, tls_enabled=True)
    c2 = TestClient(app2, base_url="https://testserver")
    ok = c2.post("/api/v1/auth/login", json={"token": tok})
    assert ok.status_code == 200
    set_cookie = ok.headers["set-cookie"]
    assert COOKIE_TLS in set_cookie
    assert "Secure" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=strict" in set_cookie

    out = c2.post("/api/v1/auth/logout")
    assert out.status_code == 200
    assert '"cookies", "storage", "cache"' in out.headers["clear-site-data"]


def test_authenticated_mobile_wg_projects_git_wol_and_tmux_ws(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = home / "demo-repo"
    _init_git_repo(repo)

    store = StateStore(state_dir=tmp_path / "state")
    tok = store.get_or_create_token()
    app = create_app(state_store=store, home_dir=home, tls_enabled=False)
    client = TestClient(app)

    login = client.post("/api/v1/auth/login", json={"token": tok})
    assert login.status_code == 200
    assert COOKIE_HTTP in login.headers["set-cookie"]

    # Reject home directory, allow dedicated git repo
    assert client.post("/api/v1/projects", json={"path": str(home)}).status_code == 422
    added = client.post("/api/v1/projects", json={"path": str(repo)})
    assert added.status_code == 200

    # Git diff & revert flow
    (repo / "file.txt").write_text("changed\n", encoding="utf-8")
    diff = client.get(f"/api/v1/git/diff?workspace={repo}")
    assert diff.status_code == 200
    assert "+changed" in diff.json()["diff"]
    rev = client.post("/api/v1/git/revert", json={"workspace": str(repo), "paths": ["file.txt"]})
    assert rev.status_code == 200
    assert (repo / "file.txt").read_text(encoding="utf-8") == "hello\n"

    # WireGuard init + add-peer + masked status
    wg_init = client.post("/api/v1/wireguard/init", json={"endpoint": "vpn.example.org", "listen_port": 51820})
    assert wg_init.status_code == 200
    wg_peer = client.post("/api/v1/wireguard/peers", json={"name": "pixel8"})
    assert wg_peer.status_code == 200
    peer_json = wg_peer.json()
    assert "Endpoint = vpn.example.org:51820" in peer_json["config"]
    assert "<svg" in peer_json["qr_svg"]

    wg_status = client.get("/api/v1/wireguard/status").json()
    assert "private_key" not in wg_status["configured"]
    assert "client_private_key" not in wg_status["configured"]["peers"][0]

    # Pairing QR endpoint
    pair = client.get("/api/v1/mobile/pairing").json()
    assert f"#pair={tok}" in pair["preferred_url"]
    assert "<svg" in pair["qr_svg"]

    # WoL CRUD
    assert client.post("/api/v1/wol/targets", json={"name": "box", "mac": "aa:bb:cc:dd:ee:ff"}).status_code == 200
    assert len(client.get("/api/v1/wol/targets").json()["saved_targets"]) == 1
    assert client.delete("/api/v1/wol/targets/box").status_code == 200

    # WebSocket Origin & Auth checks + live tmux stream
    with pytest.raises(WebSocketDisconnect) as exc_origin:
        with client.websocket_connect("/ws/v1/tmux/nope", headers={"Origin": "https://evil.example"}):
            pass
    assert exc_origin.value.code == 4403

    sess_name = f"strain-test-{uuid.uuid4().hex[:6]}"
    started = client.post(
        "/api/v1/tmux/sessions",
        json={"name": sess_name, "workspace": str(repo), "launch_agy": False},
    )
    assert started.status_code == 200

    try:
        with client.websocket_connect(f"/ws/v1/tmux/{sess_name}") as ws:
            ready = ws.receive_json()
            assert ready["type"] == "ready"
            assert ready["protocol"] == "strain-ws-v1"
            ws.send_json({"type": "ping"})
            msg = ws.receive_json()
            while msg["type"] != "pong":
                msg = ws.receive_json()
            assert msg["type"] == "pong"
            ws.send_json({"type": "keys", "keys": "echo STRAIN_WS_OK", "literal": True, "press_enter": True})
            pane = ws.receive_json()
            while "STRAIN_WS_OK" not in pane.get("output", ""):
                pane = ws.receive_json()
            assert "STRAIN_WS_OK" in pane["output"]
    finally:
        client.delete(f"/api/v1/tmux/sessions/{sess_name}")

    # Fresh unauthenticated client using first-message WebSocket auth
    anon = TestClient(app)
    with pytest.raises(WebSocketDisconnect) as exc_auth:
        with anon.websocket_connect(f"/ws/v1/tmux/{sess_name}") as ws:
            ws.send_json({"type": "auth", "token": "wrong-token"})
            ws.receive_json()
    assert exc_auth.value.code == 4401
