from __future__ import annotations

import asyncio
import json
import socket
import ssl
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
import websockets

from strain.config import StateStore
from strain.crypto_net import ensure_tls_certs


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "dev@example.local"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Dev"], check=True)
    (path / "app.txt").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app.txt"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)


@pytest.mark.asyncio
async def test_live_uvicorn_https_pwa_and_wss_tmux_end_to_end(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    repo = home_dir / "live-repo"
    _init_git_repo(repo)

    store = StateStore(state_dir=state_dir)
    token = store.get_or_create_token()
    certs = ensure_tls_certs(store)
    port = _free_port()

    boot_code = (
        "import uvicorn; from pathlib import Path; "
        "from strain.config import StateStore; from strain.server import create_app; "
        f"store = StateStore(state_dir=Path({str(state_dir)!r})); "
        f"app = create_app(state_store=store, home_dir=Path({str(home_dir)!r}), tls_enabled=True, listen_port={port}); "
        f"uvicorn.run(app, host='127.0.0.1', port={port}, ssl_certfile={certs.server_cert_path!r}, ssl_keyfile={certs.server_key_path!r}, log_level='warning')"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", boot_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    ssl_ctx = ssl.create_default_context(cafile=certs.ca_cert_path)
    base = f"https://127.0.0.1:{port}"
    sess_name = f"live-{uuid.uuid4().hex[:6]}"
    try:
        async with httpx.AsyncClient(base_url=base, verify=ssl_ctx, timeout=5.0) as client:
            deadline = time.monotonic() + 8.0
            while True:
                try:
                    health = await client.get("/api/v1/health")
                    if health.status_code == 200:
                        break
                except Exception:
                    if time.monotonic() > deadline:
                        raise
                    await asyncio.sleep(0.1)

            meta = (await client.get("/api/v1/meta")).json()
            assert meta["api_version"] == "1"
            assert meta["tls_enabled"] is True

            manifest = await client.get("/manifest.webmanifest")
            assert manifest.status_code == 200
            assert "icon-192.png" in manifest.text

            login = await client.post("/api/v1/auth/login", json={"token": token})
            assert login.status_code == 200

            pairing = (await client.get("/api/v1/mobile/pairing")).json()
            assert pairing["preferred_url"].startswith("https://")
            assert "<svg" in pairing["qr_svg"]

            started = await client.post(
                "/api/v1/tmux/sessions",
                json={"name": sess_name, "workspace": str(repo), "launch_agy": False},
            )
            assert started.status_code == 200

            try:
                ws_url = f"wss://127.0.0.1:{port}/ws/v1/tmux/{sess_name}"
                async with websockets.connect(
                    ws_url,
                    ssl=ssl_ctx,
                    additional_headers={"Authorization": f"Bearer {token}"},
                ) as ws:
                    ready = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
                    assert ready["type"] == "ready"
                    assert ready["protocol"] == "strain-ws-v1"

                    await ws.send(json.dumps({"type": "keys", "keys": "echo LIVE_TLS_WSS_OK", "literal": True, "press_enter": True}))
                    deadline = time.monotonic() + 5.0
                    seen = False
                    while time.monotonic() < deadline:
                        frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                        if frame.get("type") == "pane" and "LIVE_TLS_WSS_OK" in frame.get("output", ""):
                            seen = True
                            break
                    assert seen is True
            finally:
                await client.delete(f"/api/v1/tmux/sessions/{sess_name}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4.0)
        except subprocess.TimeoutExpired:
            proc.kill()
