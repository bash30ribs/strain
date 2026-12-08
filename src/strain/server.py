"""Versioned Starlette HTTP/HTTPS & WebSocket server for Strain Mobile PWA."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shlex
import subprocess
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import psutil
from pydantic import BaseModel, Field
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket, WebSocketDisconnect

from strain import API_VERSION, MIN_MOBILE_VERSION, WS_PROTOCOL, __version__
from strain.camera import CameraError, capture_snapshot, list_cameras
from strain.cipher_bridge import CipherBridge, CipherPrivacyError, CipherUnavailableError
from strain.config import StateStore, WolTarget, utc_now_iso
from strain.crypto_net import (
    add_wireguard_peer,
    ensure_tls_certs,
    init_wireguard,
    remove_wireguard_peer,
    render_qr_svg,
    render_wireguard_peer_conf,
)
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
from strain.laptop import (
    LaptopPathError,
    LaptopPermissionError,
    close_window_or_app,
    create_directory,
    focus_window,
    get_clipboard_text,
    get_gpu_stats,
    inspect_telemetry,
    launch_app_or_url,
    list_directory,
    list_processes,
    list_running_apps,
    list_screenshots,
    list_user_services,
    open_terminal_in_dir,
    quick_control,
    read_cpu_percent,
    read_file_preview,
    resolve_download_file,
    run_privacy_self_check,
    save_uploaded_file,
    set_clipboard_text,
    terminate_process,
    write_text_file,
)
from strain.probe import HostReport, default_runner, probe_agy, probe_host
from strain.provision import ProvisionOptions, build_artifacts, diff_artifact
from strain.relay import RelayTunnelClient, asgi_dispatch_http
from strain.sessions import (
    InhibitHandle,
    WorkspaceGuardError,
    build_agy_invocation,
    capture_tmux_pane,
    get_git_diff,
    get_git_status,
    kill_tmux_session,
    list_tmux_sessions,
    revert_git_paths,
    send_tmux_keys,
    setup_adb_reverse,
    start_tmux_session,
    validate_workspace,
)
from strain.wol import normalize_mac, send_magic_packet

WEB_DIR = Path(__file__).parent / "web"
COOKIE_HTTP = "strain_session"
COOKIE_TLS = "__Host-strain_session"


@dataclass
class AgyJob:
    """Tracks a background `agy -p` headless job."""

    id: str
    workspace: str
    prompt: str
    mode: str
    sandbox: bool
    started_at: str
    status: str = "running"
    returncode: int | None = None
    lines: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    finished_at: str | None = None


class LoginRateLimiter:
    """In-memory per-IP login rate limiter protecting against token brute forcing."""

    def __init__(self, max_failures: int = 5, window_seconds: float = 60.0) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = defaultdict(list)

    def retry_after(self, client_key: str) -> int:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        recent = [t for t in self._failures.get(client_key, []) if t > cutoff]
        self._failures[client_key] = recent
        if len(recent) >= self.max_failures:
            return max(1, int(self.window_seconds - (now - recent[0])) + 1)
        return 0

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        recent = [t for t in self._failures.get(client_key, []) if t > cutoff]
        recent.append(now)
        self._failures[client_key] = recent

    def clear(self, client_key: str) -> None:
        self._failures.pop(client_key, None)


class LoginPayload(BaseModel):
    token: str


class ProjectPayload(BaseModel):
    path: str
    activate: bool = True


class TmuxStartPayload(BaseModel):
    name: str = "strain"
    workspace: str
    launch_agy: bool = True
    mode: str = "accept-edits"
    isolation: str = "agy-sandbox"
    prompt: str | None = None
    inhibit_sleep: bool = False


class TmuxKeysPayload(BaseModel):
    keys: str
    literal: bool = True
    press_enter: bool = True


class AgyRunPayload(BaseModel):
    workspace: str
    prompt: str = Field(min_length=1)
    mode: str = "accept-edits"
    sandbox: bool = True


class GitRevertPayload(BaseModel):
    workspace: str
    paths: list[str] = Field(min_length=1)


class WolSendPayload(BaseModel):
    mac: str
    broadcast: str = "255.255.255.255"
    port: int = 9


class WolTargetPayload(BaseModel):
    name: str = Field(min_length=1, max_length=48)
    mac: str
    broadcast: str = "255.255.255.255"
    port: int = 9


class WireGuardInitPayload(BaseModel):
    endpoint: str = ""
    listen_port: int = 51820
    address: str = "10.66.0.1/24"
    interface: str = "wg0"
    rotate: bool = False


class WireGuardPeerPayload(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    dns: str = ""
    allowed_ips: str | None = None
    persistent_keepalive: int = Field(default=25, ge=0, le=300)


class AdbReversePayload(BaseModel):
    port: int | None = None
    serial: str | None = None


class PathPayload(BaseModel):
    path: str = Field(min_length=1)


class FileWritePayload(BaseModel):
    path: str = Field(min_length=1)
    content: str


class TerminalDirPayload(BaseModel):
    path: str | None = None
    session: str = Field(default="laptop", min_length=1, max_length=64)


class PidPayload(BaseModel):
    pid: int = Field(ge=2)


class LaunchTargetPayload(BaseModel):
    target: str = Field(min_length=1, max_length=512)


class WindowFocusPayload(BaseModel):
    address: str = Field(min_length=3, max_length=64)


class WindowClosePayload(BaseModel):
    address: str | None = None
    pid: int | None = None
    app_name: str | None = None
    force_kill: bool = True


class QuickControlPayload(BaseModel):
    action: str = Field(min_length=1, max_length=32)


class FileUploadPayload(BaseModel):
    dir: str | None = None
    filename: str = Field(min_length=1, max_length=255)
    content_b64: str = ""


class ClipboardPayload(BaseModel):
    text: str = Field(max_length=262144)


class PrivacyPolicyPayload(BaseModel):
    camera_enabled: bool | None = None
    remote_unlock_enabled: bool | None = None
    files_read_enabled: bool | None = None
    files_write_enabled: bool | None = None
    clipboard_enabled: bool | None = None
    require_e2e_for_relay: bool | None = None
    camera_notify: bool | None = None


class RelayConfigPayload(BaseModel):
    relay_url: str = ""
    enabled: bool = True
    shared_secret: str | None = None
    rotate_device: bool = False


class FeedbackCreatePayload(BaseModel):
    category: str = Field(default="feature", max_length=32)
    rating: int = Field(default=5, ge=1, le=5)
    keep_notes: str = Field(default="", max_length=4000)
    change_notes: str = Field(default="", max_length=4000)


class E2EEnvelopePayload(BaseModel):
    v: int = 1
    alg: str = "A256GCM"
    nonce: str = Field(min_length=1)
    ct: str = Field(min_length=1)
    aad: str = E2EE_DEFAULT_AAD


class CipherChatPayload(BaseModel):
    message: str = Field(min_length=1)
    model: str | None = None
    provider: str | None = None


class CipherProviderConfigPayload(BaseModel):
    preferred_provider: str | None = None
    privacy_mode: str | None = None
    cache_enabled: bool | None = None


class CipherModelConfigPayload(BaseModel):
    chat_model: str | None = None
    critic_model: str | None = None


class CipherLoopPayload(BaseModel):
    workspace: str = Field(min_length=1)
    goal: str = Field(min_length=1)
    user_script: str = ""
    verify_commands: list[str] = Field(default_factory=list)
    launch_probe: dict[str, Any] | None = None
    max_iterations: int = Field(default=3, ge=1, le=6)
    model: str | None = None
    mode: str = "accept-edits"
    sandbox: bool = True
    sync: bool = False


def resolve_bind_host(
    bind: str,
    allow_lan: bool = False,
    store: StateStore | None = None,
) -> str:
    """Resolve bind target (`127.0.0.1`, `lan`, `wg`, explicit IP, or `0.0.0.0` with `--allow-lan`)."""
    cleaned = bind.strip().lower()
    if cleaned in {"127.0.0.1", "localhost"}:
        return "127.0.0.1"
    if cleaned == "lan":
        report = probe_host()
        if not report.network.lan_ips:
            raise RuntimeError("No active non-loopback LAN IPv4 address detected.")
        return report.network.lan_ips[0]
    if cleaned in {"wg", "wireguard"}:
        report = probe_host()
        if report.wireguard.wg_ips:
            return report.wireguard.wg_ips[0]
        if store is not None:
            cfg = store.load_config()
            if cfg.wireguard and cfg.wireguard.address:
                raise RuntimeError(
                    f"WireGuard interface `{cfg.wireguard.interface}` is not up yet. "
                    f"Install & start it with `sudo systemctl enable --now wg-quick@{cfg.wireguard.interface}`, "
                    "or bind to `lan` / `127.0.0.1`."
                )
        raise RuntimeError("No active WireGuard interface IP found.")
    if cleaned in {"0.0.0.0", "::"} and not allow_lan:
        raise RuntimeError(
            "Refusing to bind wildcard (`0.0.0.0`/`::`) without explicit `--allow-lan`."
        )
    return bind.strip()


def _extract_bearer(header: str | None) -> str | None:
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _is_authenticated(request: Request, store: StateStore) -> bool:
    if bool(request.scope.get("strain_e2e_verified")):
        return True
    bearer = _extract_bearer(request.headers.get("authorization"))
    if bearer and store.verify_token(bearer):
        return True
    for name in (COOKIE_TLS, COOKIE_HTTP):
        if store.verify_session_cookie(request.cookies.get(name)):
            return True
    return False


def _transport_mode(request: Request | WebSocket) -> tuple[str, bool]:
    from_relay = bool(request.scope.get("strain_from_relay"))
    e2e_ok = bool(request.scope.get("strain_e2e_verified"))
    return ("relay" if from_relay else "direct"), e2e_ok


def _client_rate_key(request: Request) -> str:
    if request.scope.get("strain_from_relay"):
        xff = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        return f"relay:{xff or 'unknown'}"
    return request.client.host if request.client else "unknown"


def _ws_has_valid_auth(ws: WebSocket, store: StateStore) -> bool:
    bearer = _extract_bearer(ws.headers.get("authorization"))
    if bearer and store.verify_token(bearer):
        return True
    for name in (COOKIE_TLS, COOKIE_HTTP):
        if store.verify_session_cookie(ws.cookies.get(name)):
            return True
    return False


def _ws_origin_allowed(ws: WebSocket) -> bool:
    origin = ws.headers.get("origin")
    if not origin:
        return True
    host_header = (ws.headers.get("host") or "").strip().lower()
    if not host_header:
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    return parsed.netloc.lower() == host_header


def _bad_request(detail: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse({"ok": False, "api_version": API_VERSION, "detail": detail}, status_code=status_code)


def _ok_json(payload: dict[str, Any], status_code: int = 200) -> JSONResponse:
    return JSONResponse({"ok": True, "api_version": API_VERSION, **payload}, status_code=status_code)


def _safe_qr_svg(payload: str) -> tuple[str | None, str | None]:
    try:
        return render_qr_svg(payload), None
    except Exception as exc:
        return None, str(exc)


def create_app(
    state_store: StateStore | None = None,
    sys_root: Path | None = None,
    home_dir: Path | None = None,
    tls_enabled: bool = False,
    listen_port: int = 8420,
    cipher_bridge: CipherBridge | None = None,
    enable_relay_client: bool = True,
) -> Starlette:
    """Create configured Starlette application for Strain Mobile PWA & v1 API."""
    store = state_store or StateStore()
    store.get_or_create_token()
    rate_limiter = LoginRateLimiter()
    replay_guard = ReplayGuard()
    bridge = cipher_bridge or CipherBridge(log_dir=store.state_dir)

    @asynccontextmanager
    async def lifespan(app_inst: Starlette):
        relay_client: RelayTunnelClient | None = getattr(app_inst.state, "relay_client", None)
        if (
            relay_client is not None
            and enable_relay_client
            and os.environ.get("STRAIN_DISABLE_RELAY_CLIENT") != "1"
        ):
            relay_client.start()
        yield
        if relay_client is not None:
            await relay_client.stop()
        app_inst.state.inhibit.stop()
        await asyncio.to_thread(bridge.stop_local)
        for task in list(app_inst.state.agy_tasks):
            if not task.done():
                task.cancel()

    async def index_page(request: Request) -> Response:
        index_file = WEB_DIR / "index.html"
        return Response(
            index_file.read_text(encoding="utf-8"),
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    async def manifest_page(request: Request) -> Response:
        manifest_file = WEB_DIR / "manifest.webmanifest"
        return Response(
            manifest_file.read_text(encoding="utf-8"),
            media_type="application/manifest+json; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    async def sw_page(request: Request) -> Response:
        sw_file = WEB_DIR / "sw.js"
        return Response(
            sw_file.read_text(encoding="utf-8"),
            media_type="application/javascript; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    async def api_health(request: Request) -> JSONResponse:
        return _ok_json({"server_version": __version__, "ws_protocol": WS_PROTOCOL})

    async def api_v1_meta(request: Request) -> JSONResponse:
        priv = store.get_privacy()
        relay_cfg = store.get_relay()
        relay_client: RelayTunnelClient | None = getattr(request.app.state, "relay_client", None)
        return _ok_json(
            {
                "server_version": __version__,
                "min_mobile_version": MIN_MOBILE_VERSION,
                "ws_protocol": WS_PROTOCOL,
                "tls_enabled": tls_enabled,
                "auth_modes": ["cookie", "bearer", "e2e-aesgcm"],
                "capabilities": [
                    "pwa",
                    "qr-pairing",
                    "wireguard",
                    "adb-reverse",
                    "render-relay",
                    "e2e-aesgcm",
                    "tmux-ws",
                    "agy-cli",
                    "git-diff",
                    "wol",
                    "laptop-files",
                    "file-transfer",
                    "screenshots",
                    "clipboard-sync",
                    "camera-peek",
                    "privacy-shield",
                    "feedback",
                    "laptop-processes",
                    "gpu-telemetry",
                    "cipher-jarvis",
                    "cipher-providers",
                    "cipher-vault",
                    "cipher-stream",
                    "cipher-verify-loop",
                ],
                "privacy": {
                    "third_party_cloud": False,
                    "telemetry": False,
                    "external_assets": False,
                    "e2e_over_relay": priv.require_e2e_for_relay,
                    "relay_enabled": relay_cfg.enabled,
                    "relay_connected": bool(relay_client and relay_client.connected),
                },
            }
        )

    async def api_tls_ca(request: Request) -> Response:
        ca_file = store.certs_dir / "strain-ca.crt"
        if not ca_file.is_file():
            return _bad_request("Local TLS CA certificate has not been generated yet.", status_code=404)
        return Response(
            ca_file.read_bytes(),
            media_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": 'attachment; filename="strain-ca.crt"'},
        )

    async def api_auth_status(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        priv = store.get_privacy()
        return _ok_json(
            {
                "authenticated": _is_authenticated(request, store),
                "transport": transport,
                "relay": transport == "relay",
                "e2e": e2e_used,
                "e2e_required": transport == "relay" and priv.require_e2e_for_relay,
            }
        )

    async def api_e2e_rpc(request: Request) -> JSONResponse:
        transport, _ = _transport_mode(request)
        client_key = _client_rate_key(request)
        wait_secs = rate_limiter.retry_after(client_key)
        if wait_secs > 0:
            resp = _bad_request(f"Too many failed pairing attempts. Try again in {wait_secs}s.", status_code=429)
            resp.headers["Retry-After"] = str(wait_secs)
            return resp

        try:
            envelope = E2EEnvelopePayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid E2EE envelope: {exc}", status_code=400)

        e2e_key = derive_e2e_key(store.get_or_create_token())
        try:
            inner = decrypt_envelope(e2e_key, envelope.model_dump(), expected_aad=E2EE_DEFAULT_AAD)
            replay_guard.check_and_record(envelope.nonce, inner.get("ts"))
        except E2EEError as exc:
            rate_limiter.record_failure(client_key)
            store.append_audit(
                action="e2e_rpc",
                outcome="blocked",
                transport=transport,
                e2e=False,
                detail=str(exc),
            )
            return _bad_request(str(exc), status_code=401)

        rate_limiter.clear(client_key)

        method = str(inner.get("method") or "GET").upper()
        if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
            return _bad_request("Unsupported inner HTTP method.", status_code=400)

        raw_path = str(inner.get("path") or "")
        if not raw_path.startswith("/api/") or raw_path == "/api/v1/e2e/rpc" or ".." in raw_path:
            return _bad_request("Unsupported inner API path.", status_code=400)

        query = str(inner.get("query") or "")
        raw_headers = inner.get("headers") or []
        inner_headers: list[tuple[str, str]] = []
        if isinstance(raw_headers, list):
            for pair in raw_headers:
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    hk = str(pair[0]).lower()
                    if hk in {"content-type", "accept"}:
                        inner_headers.append((hk, str(pair[1])))
        elif isinstance(raw_headers, dict):
            for hk, hv in raw_headers.items():
                lhk = str(hk).lower()
                if lhk in {"content-type", "accept"}:
                    inner_headers.append((lhk, str(hv)))
        host_header = request.headers.get("host") or "strain.local"
        inner_headers.append(("host", host_header))

        body_b64 = str(inner.get("body_b64") or "")
        try:
            inner_body = b64_decode(body_b64) if body_b64 else b""
        except E2EEError as exc:
            return _bad_request(str(exc), status_code=400)

        scheme = "https" if (tls_enabled or request.url.scheme == "https") else "http"
        status, resp_headers, resp_body = await asgi_dispatch_http(
            request.app,
            method=method,
            path=raw_path,
            query_string=query,
            scheme=scheme,
            headers=inner_headers,
            body=inner_body,
            extra_scope={
                "strain_from_relay": bool(request.scope.get("strain_from_relay")),
                "strain_e2e_verified": True,
            },
        )
        safe_headers = [
            [k, v]
            for k, v in resp_headers
            if k.lower() in {"content-type", "content-disposition", "x-camera-device", "retry-after", "x-strain-api-version"}
        ]
        out_payload = {
            "id": inner.get("id"),
            "ts": time.time(),
            "status": status,
            "headers": safe_headers,
            "body_b64": b64_encode(resp_body) if resp_body else "",
        }
        return JSONResponse(encrypt_envelope(e2e_key, out_payload, aad=E2EE_DEFAULT_AAD), status_code=200)

    async def api_auth_login(request: Request) -> JSONResponse:
        client_ip = request.client.host if request.client else "unknown"
        wait_secs = rate_limiter.retry_after(client_ip)
        if wait_secs > 0:
            resp = _bad_request(f"Too many failed pairing attempts. Try again in {wait_secs}s.", status_code=429)
            resp.headers["Retry-After"] = str(wait_secs)
            return resp
        try:
            body = LoginPayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid login payload: {exc}")

        if not store.verify_token(body.token.strip()):
            rate_limiter.record_failure(client_ip)
            return _bad_request("Invalid pairing token.", status_code=401)

        rate_limiter.clear(client_ip)
        is_https = tls_enabled or request.url.scheme == "https"
        cookie_name = COOKIE_TLS if is_https else COOKIE_HTTP
        resp = _ok_json({"authenticated": True})
        resp.set_cookie(
            cookie_name,
            store.session_cookie_value(),
            httponly=True,
            samesite="strict",
            secure=is_https,
            path="/",
        )
        return resp

    async def api_auth_logout(request: Request) -> JSONResponse:
        resp = _ok_json({"authenticated": False})
        resp.delete_cookie(COOKIE_HTTP, path="/")
        resp.delete_cookie(COOKIE_TLS, path="/")
        if tls_enabled or request.url.scheme == "https":
            resp.headers["Clear-Site-Data"] = '"cookies", "storage", "cache"'
        return resp

    async def api_overview(request: Request) -> JSONResponse:
        report: HostReport = await asyncio.to_thread(probe_host, sys_root=sys_root, home_dir=home_dir)
        cfg = store.load_config()
        sessions = await asyncio.to_thread(list_tmux_sessions)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage(str(home_dir or Path.home()))
        bat = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
        vol_info = await asyncio.to_thread(quick_control, "volume_status", home_dir=home_dir)
        uptime_secs = max(0, int(time.time() - psutil.boot_time()))
        cpu = read_cpu_percent()
        cpu_cores = psutil.cpu_count(logical=True) or 0
        gpu = await asyncio.to_thread(get_gpu_stats)
        return _ok_json(
            {
                "server_version": __version__,
                "host": report.model_dump(),
                "metrics": {
                    "cpu_percent": cpu,
                    "cpu_cores": cpu_cores,
                    "memory_percent": mem.percent,
                    "memory_used_gb": round(mem.used / (1024**3), 1),
                    "memory_total_gb": round(mem.total / (1024**3), 1),
                    "disk_percent": round(disk.percent, 1),
                    "disk_used_gb": round(disk.used / (1024**3), 1),
                    "disk_total_gb": round(disk.total / (1024**3), 1),
                    "gpu": gpu,
                    "battery_percent": round(bat.percent) if bat else None,
                    "battery_plugged": bool(bat.power_plugged) if bat else None,
                    "volume_percent": vol_info.get("volume"),
                    "muted": vol_info.get("muted"),
                    "uptime_seconds": uptime_secs,
                },
                "inhibit": {
                    "active": request.app.state.inhibit.active,
                    "pid": request.app.state.inhibit.pid,
                },
                "projects": cfg.projects,
                "active_project": cfg.active_project,
                "tmux_sessions": [s.model_dump() for s in sessions],
            }
        )

    async def api_projects_list(request: Request) -> JSONResponse:
        cfg = store.load_config()
        return _ok_json({"projects": cfg.projects, "active_project": cfg.active_project})

    async def api_projects_add(request: Request) -> JSONResponse:
        try:
            payload = ProjectPayload.model_validate(await request.json())
            ws = await asyncio.to_thread(validate_workspace, payload.path, True, home_dir=home_dir)
            cfg = store.add_project(ws.path, activate=payload.activate)
        except WorkspaceGuardError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))
        return _ok_json(
            {
                "workspace": ws.model_dump(),
                "projects": cfg.projects,
                "active_project": cfg.active_project,
            }
        )

    async def api_projects_delete(request: Request) -> JSONResponse:
        path = request.query_params.get("path", "")
        if not path:
            return _bad_request("Missing `path` query parameter.")
        cfg = store.remove_project(path)
        return _ok_json({"projects": cfg.projects, "active_project": cfg.active_project})

    async def api_inhibit_toggle(request: Request) -> JSONResponse:
        handle: InhibitHandle = request.app.state.inhibit
        try:
            if handle.active:
                handle.stop()
            else:
                handle.start("Strain mobile workstation control session")
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=422)
        return _ok_json({"active": handle.active, "pid": handle.pid})

    async def api_tmux_list(request: Request) -> JSONResponse:
        sessions = await asyncio.to_thread(list_tmux_sessions)
        return _ok_json({"sessions": [s.model_dump() for s in sessions]})

    async def api_tmux_start(request: Request) -> JSONResponse:
        try:
            payload = TmuxStartPayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid payload: {exc}")

        if payload.isolation not in {"agy-sandbox", "bwrap", "host"}:
            return _bad_request("isolation must be one of: agy-sandbox, bwrap, host")

        warnings: list[str] = []
        cmd: list[str] | None = None
        try:
            if payload.launch_agy:
                spec = await asyncio.to_thread(
                    build_agy_invocation,
                    payload.workspace,
                    session_name=payload.name,
                    mode=payload.mode,
                    isolation=payload.isolation,  # type: ignore[arg-type]
                    prompt=payload.prompt,
                    inhibit_sleep=payload.inhibit_sleep,
                    home_dir=home_dir,
                )
                cmd = spec.command
                warnings = spec.warnings
            session = await asyncio.to_thread(
                start_tmux_session,
                payload.name,
                payload.workspace,
                command=cmd,
                require_git=True,
                home_dir=home_dir,
            )
            store.add_project(payload.workspace, activate=True)
        except (WorkspaceGuardError, FileNotFoundError) as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))

        return _ok_json(
            {
                "session": session.model_dump(),
                "warnings": warnings,
                "command": shlex.join(cmd) if cmd else None,
            }
        )

    async def api_tmux_capture(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        try:
            lines = int(request.query_params.get("lines", "250"))
            output = await asyncio.to_thread(capture_tmux_pane, name, lines)
        except Exception as exc:
            return _bad_request(str(exc), status_code=404)
        return _ok_json({"name": name, "output": output})

    async def api_tmux_keys(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        try:
            payload = TmuxKeysPayload.model_validate(await request.json())
            await asyncio.to_thread(
                send_tmux_keys,
                name,
                payload.keys,
                literal=payload.literal,
                press_enter=payload.press_enter,
            )
        except Exception as exc:
            return _bad_request(str(exc))
        return _ok_json({"sent": True})

    async def api_tmux_kill(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        try:
            killed = await asyncio.to_thread(kill_tmux_session, name)
        except ValueError as exc:
            return _bad_request(str(exc))
        return _ok_json({"killed": killed})

    async def ws_tmux_stream(websocket: WebSocket) -> None:
        if not _ws_origin_allowed(websocket):
            await websocket.close(code=4403, reason="Origin forbidden")
            return

        from_relay = bool(websocket.scope.get("strain_from_relay"))
        require_e2e = store.get_privacy().require_e2e_for_relay
        authenticated = _ws_has_valid_auth(websocket, store) and not (from_relay and require_e2e)
        e2e_mode = False
        e2e_key: bytes | None = None

        await websocket.accept()

        if not authenticated:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=5.0)
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    await websocket.close(code=4401, reason="Unauthorized")
                    return
                mtype = msg.get("type")
                if mtype == "auth_e2e":
                    cand_key = derive_e2e_key(store.get_or_create_token())
                    dec = decrypt_envelope(cand_key, msg, expected_aad=E2EE_DEFAULT_AAD)
                    replay_guard.check_and_record(str(msg.get("nonce") or ""), dec.get("ts"))
                    if dec.get("action") != "auth":
                        await websocket.close(code=4401, reason="Unauthorized")
                        return
                    e2e_mode = True
                    e2e_key = cand_key
                elif mtype == "auth":
                    if from_relay and require_e2e:
                        await websocket.close(code=4403, reason="E2EE required over remote relay")
                        return
                    if not store.verify_token(str(msg.get("token", ""))):
                        await websocket.close(code=4401, reason="Unauthorized")
                        return
                else:
                    await websocket.close(code=4401, reason="Unauthorized")
                    return
            except Exception:
                await websocket.close(code=4401, reason="Unauthorized")
                return

        async def _send_ws(payload: dict[str, Any]) -> None:
            if e2e_mode and e2e_key is not None:
                env = encrypt_envelope(e2e_key, {**payload, "ts": time.time()}, aad=E2EE_DEFAULT_AAD)
                await websocket.send_json({"type": "e2e", **env})
            else:
                await websocket.send_json(payload)

        name = websocket.path_params["name"]
        await _send_ws({"type": "ready", "protocol": WS_PROTOCOL, "session": name, "e2e": e2e_mode})
        force_capture = asyncio.Event()
        force_capture.set()

        async def _reader() -> None:
            while True:
                raw = await websocket.receive_text()
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type")
                if mtype == "e2e":
                    if not e2e_mode or e2e_key is None:
                        continue
                    try:
                        dec = decrypt_envelope(e2e_key, msg, expected_aad=E2EE_DEFAULT_AAD)
                        replay_guard.check_and_record(str(msg.get("nonce") or ""), dec.get("ts"))
                    except E2EEError:
                        await _send_ws({"type": "error", "detail": "Invalid E2EE frame"})
                        continue
                    msg = dec
                    mtype = msg.get("type")
                elif e2e_mode:
                    # Reject unencrypted frames once WS session is bound to E2EE.
                    continue

                if mtype == "ping":
                    await _send_ws({"type": "pong", "ts": time.time()})
                elif mtype == "capture":
                    force_capture.set()
                elif mtype == "keys":
                    keys = str(msg.get("keys", ""))
                    if keys:
                        try:
                            await asyncio.to_thread(
                                send_tmux_keys,
                                name,
                                keys,
                                literal=bool(msg.get("literal", True)),
                                press_enter=bool(msg.get("press_enter", True)),
                            )
                            force_capture.set()
                        except Exception as exc:
                            await _send_ws({"type": "error", "detail": str(exc)})

        reader_task = asyncio.create_task(_reader())
        last_output: str | None = None
        try:
            while True:
                if reader_task.done():
                    reader_task.result()
                    break
                try:
                    output = await asyncio.to_thread(capture_tmux_pane, name, 250)
                    if output != last_output or force_capture.is_set():
                        force_capture.clear()
                        last_output = output
                        await _send_ws({"type": "pane", "name": name, "output": output})
                except Exception as exc:
                    await _send_ws({"type": "error", "detail": str(exc)})
                    break
                try:
                    await asyncio.wait_for(force_capture.wait(), timeout=0.8)
                except asyncio.TimeoutError:
                    pass
        except WebSocketDisconnect:
            pass
        finally:
            reader_task.cancel()

    async def _run_agy_job(job: AgyJob, ws_path: str) -> None:
        agy_info = await asyncio.to_thread(probe_agy, default_runner)
        if not agy_info.installed or not agy_info.path:
            job.status = "failed"
            job.lines.append("Antigravity CLI (`agy`) is not installed.")
            job.finished_at = utc_now_iso()
            return
        chosen_mode = (
            job.mode
            if (not agy_info.supported_modes or job.mode in agy_info.supported_modes)
            else agy_info.supported_modes[0]
        )
        cmd = [agy_info.path, "-p", job.prompt, "--mode", chosen_mode, "--output-format", "stream-json"]
        if job.sandbox and agy_info.supports_sandbox:
            cmd.append("--sandbox")
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=ws_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            assert proc.stdout is not None
            while True:
                raw_line = await proc.stdout.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\n")
                job.lines.append(line)
                if len(job.lines) > 1000:
                    job.lines = job.lines[-1000:]
                try:
                    parsed = json.loads(line)
                    if isinstance(parsed, dict):
                        job.events.append(parsed)
                except json.JSONDecodeError:
                    pass
            rc = await proc.wait()
            job.returncode = rc
            job.status = "completed" if rc == 0 else "failed"
        except asyncio.CancelledError:
            job.status = "cancelled"
            raise
        except Exception as exc:
            job.lines.append(str(exc))
            job.status = "failed"
        finally:
            job.finished_at = utc_now_iso()

    async def api_agy_run(request: Request) -> JSONResponse:
        try:
            payload = AgyRunPayload.model_validate(await request.json())
            ws = await asyncio.to_thread(validate_workspace, payload.workspace, True, home_dir=home_dir)
        except WorkspaceGuardError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))

        job_id = uuid.uuid4().hex[:12]
        job = AgyJob(
            id=job_id,
            workspace=ws.path,
            prompt=payload.prompt,
            mode=payload.mode,
            sandbox=payload.sandbox,
            started_at=utc_now_iso(),
        )
        request.app.state.agy_jobs[job_id] = job
        task = asyncio.create_task(_run_agy_job(job, ws.path))
        request.app.state.agy_tasks.add(task)
        task.add_done_callback(request.app.state.agy_tasks.discard)
        return _ok_json({"job_id": job_id, "status": job.status, "workspace": ws.path})

    async def api_agy_job(request: Request) -> JSONResponse:
        job_id = request.path_params["job_id"]
        job: AgyJob | None = request.app.state.agy_jobs.get(job_id)
        if not job:
            return _bad_request(f"Unknown job id: {job_id}", status_code=404)
        return _ok_json(
            {
                "id": job.id,
                "workspace": job.workspace,
                "prompt": job.prompt,
                "status": job.status,
                "returncode": job.returncode,
                "started_at": job.started_at,
                "finished_at": job.finished_at,
                "lines": job.lines,
                "events": job.events,
            }
        )

    async def api_git_status(request: Request) -> JSONResponse:
        ws_path = request.query_params.get("workspace") or store.load_config().active_project
        if not ws_path:
            return _bad_request("Select or register a Git project first.")
        try:
            st = await asyncio.to_thread(get_git_status, ws_path, home_dir=home_dir)
            return _ok_json(st.model_dump())
        except WorkspaceGuardError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))

    async def api_git_diff(request: Request) -> JSONResponse:
        ws_path = request.query_params.get("workspace") or store.load_config().active_project
        if not ws_path:
            return _bad_request("Select or register a Git project first.")
        file_path = request.query_params.get("path") or None
        try:
            diff_data = await asyncio.to_thread(get_git_diff, ws_path, file_path, home_dir=home_dir)
            return _ok_json(diff_data)
        except WorkspaceGuardError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))

    async def api_git_revert(request: Request) -> JSONResponse:
        try:
            payload = GitRevertPayload.model_validate(await request.json())
            reverted = await asyncio.to_thread(revert_git_paths, payload.workspace, payload.paths, home_dir=home_dir)
            return _ok_json({"reverted": reverted})
        except WorkspaceGuardError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))

    async def api_mobile_pairing(request: Request) -> JSONResponse:
        report = await asyncio.to_thread(probe_host, sys_root=sys_root, home_dir=home_dir)
        cfg = store.load_config()
        tok = store.get_or_create_token()
        scheme = "https" if (tls_enabled or request.url.scheme == "https") else "http"
        port = request.url.port or listen_port

        wg_ips = list(report.wireguard.wg_ips)
        if not wg_ips and cfg.wireguard and cfg.wireguard.address:
            wg_ips = [cfg.wireguard.address.split("/", 1)[0]]

        lan_urls = [f"{scheme}://{ip}:{port}/#pair={tok}" for ip in report.network.lan_ips]
        wg_urls = [f"{scheme}://{ip}:{port}/#pair={tok}" for ip in wg_ips]
        adb_url = f"{scheme}://127.0.0.1:{port}/#pair={tok}"

        relay_cfg = store.get_relay()
        remote_url = (
            f"{relay_cfg.relay_url.rstrip('/')}/d/{relay_cfg.device_id}/#pair={tok}"
            if relay_cfg.relay_url
            else ""
        )

        preferred = (
            remote_url
            if (relay_cfg.enabled and remote_url)
            else (wg_urls[0] if wg_urls and report.wireguard.wg_ips else (lan_urls[0] if lan_urls else adb_url))
        )
        target = request.query_params.get("target", "auto")
        target_note = None
        if target == "relay":
            if remote_url:
                preferred = remote_url
            else:
                target_note = "Remote Relay URL not configured yet. Configure it below first."
        elif target == "wg":
            if wg_urls:
                preferred = wg_urls[0]
            else:
                target_note = "WireGuard is not configured yet. Initialize WireGuard below first."
        elif target == "lan" and lan_urls:
            preferred = lan_urls[0]
        elif target == "adb":
            preferred = adb_url

        qr_svg, qr_error = await asyncio.to_thread(_safe_qr_svg, preferred)
        ca_cert = store.certs_dir / "strain-ca.crt"
        return _ok_json(
            {
                "preferred_url": preferred,
                "adb_url": adb_url,
                "lan_urls": lan_urls,
                "wg_urls": wg_urls,
                "remote_url": remote_url,
                "relay_enabled": relay_cfg.enabled,
                "qr_svg": qr_svg,
                "qr_error": qr_error,
                "target_note": target_note,
                "tls_enabled": tls_enabled,
                "ca_available": ca_cert.is_file(),
                "adb": report.adb.model_dump(),
            }
        )

    async def api_mobile_adb_reverse(request: Request) -> JSONResponse:
        try:
            raw = await request.body()
            payload = AdbReversePayload.model_validate(json.loads(raw) if raw else {})
        except Exception as exc:
            return _bad_request(f"Invalid payload: {exc}")
        target_port = payload.port or listen_port
        try:
            res = await asyncio.to_thread(
                setup_adb_reverse,
                port=target_port,
                serial=payload.serial,
                use_tls=tls_enabled,
                token=store.get_or_create_token(),
            )
            qr_svg, _ = await asyncio.to_thread(_safe_qr_svg, res.local_url)
            return _ok_json({"adb_reverse": res.model_dump(), "qr_svg": qr_svg})
        except (FileNotFoundError, RuntimeError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_wg_status(request: Request) -> JSONResponse:
        report = await asyncio.to_thread(probe_host, sys_root=sys_root, home_dir=home_dir)
        cfg = store.load_config()
        wg_cfg = cfg.wireguard
        masked: dict[str, Any] | None = None
        if wg_cfg:
            masked = {
                "interface": wg_cfg.interface,
                "address": wg_cfg.address,
                "listen_port": wg_cfg.listen_port,
                "endpoint": wg_cfg.endpoint,
                "public_key": wg_cfg.public_key,
                "updated_at": wg_cfg.updated_at,
                "peers": [
                    {
                        "name": p.name,
                        "address": p.address,
                        "public_key": p.public_key,
                        "allowed_ips": p.allowed_ips,
                        "dns": p.dns,
                        "persistent_keepalive": p.persistent_keepalive,
                        "created_at": p.created_at,
                    }
                    for p in wg_cfg.peers
                ],
            }
        return _ok_json({"runtime": report.wireguard.model_dump(), "configured": masked})

    async def api_wg_init(request: Request) -> JSONResponse:
        try:
            payload = WireGuardInitPayload.model_validate(await request.json())
            state = init_wireguard(
                store,
                endpoint=payload.endpoint,
                listen_port=payload.listen_port,
                address=payload.address,
                interface=payload.interface,
                rotate=payload.rotate,
            )
        except Exception as exc:
            return _bad_request(str(exc), status_code=422)
        return _ok_json(
            {
                "interface": state.interface,
                "address": state.address,
                "listen_port": state.listen_port,
                "endpoint": state.endpoint,
                "public_key": state.public_key,
            }
        )

    async def api_wg_add_peer(request: Request) -> JSONResponse:
        try:
            payload = WireGuardPeerPayload.model_validate(await request.json())
            peer = add_wireguard_peer(
                store,
                name=payload.name,
                dns=payload.dns,
                allowed_ips=payload.allowed_ips,
                persistent_keepalive=payload.persistent_keepalive,
            )
            wg_state = store.load_config().wireguard
            assert wg_state is not None
            conf = render_wireguard_peer_conf(wg_state, peer)
            qr_svg, qr_error = await asyncio.to_thread(_safe_qr_svg, conf)
        except Exception as exc:
            return _bad_request(str(exc), status_code=422)
        return _ok_json(
            {
                "peer": {
                    "name": peer.name,
                    "address": peer.address,
                    "public_key": peer.public_key,
                    "allowed_ips": peer.allowed_ips,
                    "created_at": peer.created_at,
                },
                "config": conf,
                "qr_svg": qr_svg,
                "qr_error": qr_error,
            }
        )

    async def api_wg_peer_config(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        wg_state = store.load_config().wireguard
        if not wg_state:
            return _bad_request("WireGuard is not initialized yet.", status_code=404)
        peer = next((p for p in wg_state.peers if p.name == name), None)
        if not peer:
            return _bad_request(f"WireGuard peer '{name}' not found.", status_code=404)
        conf = render_wireguard_peer_conf(wg_state, peer)
        qr_svg, qr_error = await asyncio.to_thread(_safe_qr_svg, conf)
        return _ok_json({"name": peer.name, "address": peer.address, "config": conf, "qr_svg": qr_svg, "qr_error": qr_error})

    async def api_wg_delete_peer(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        removed = remove_wireguard_peer(store, name)
        if not removed:
            return _bad_request(f"WireGuard peer '{name}' not found.", status_code=404)
        return _ok_json({"removed": name})

    async def api_provision_plan(request: Request) -> JSONResponse:
        user = os.environ.get("USER") or "ribs"
        report = await asyncio.to_thread(probe_host, sys_root=sys_root, home_dir=home_dir)
        wol_iface = report.network.wired_nics[0].name if report.network.wired_nics else "enp67s0"
        opts = ProvisionOptions(ssh_user=user, wol_interface=wol_iface, control_port=listen_port)
        artifacts = build_artifacts(opts, store=store)
        items = []
        for art in artifacts:
            diff = diff_artifact(art, sys_root=sys_root)
            items.append({**art.model_dump(), "diff_status": diff.status, "diff": diff.diff})
        return _ok_json({"options": opts.model_dump(), "artifacts": items})

    async def api_wol_targets(request: Request) -> JSONResponse:
        cfg = store.load_config()
        report = await asyncio.to_thread(probe_host, sys_root=sys_root, home_dir=home_dir)
        return _ok_json(
            {
                "saved_targets": [t.model_dump() for t in cfg.wol_targets],
                "detected_nics": [n.model_dump() for n in report.network.wired_nics],
            }
        )

    async def api_wol_upsert(request: Request) -> JSONResponse:
        try:
            payload = WolTargetPayload.model_validate(await request.json())
            target = WolTarget(
                name=payload.name.strip(),
                mac=normalize_mac(payload.mac),
                broadcast=payload.broadcast,
                port=payload.port,
            )
            cfg = store.upsert_wol_target(target)
            return _ok_json({"saved_targets": [t.model_dump() for t in cfg.wol_targets]})
        except Exception as exc:
            return _bad_request(str(exc))

    async def api_wol_delete(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        cfg = store.delete_wol_target(name)
        return _ok_json({"saved_targets": [t.model_dump() for t in cfg.wol_targets]})

    async def api_wol_send(request: Request) -> JSONResponse:
        try:
            payload = WolSendPayload.model_validate(await request.json())
            res = await asyncio.to_thread(
                send_magic_packet,
                payload.mac,
                broadcast=payload.broadcast,
                port=payload.port,
            )
            return _ok_json(res.model_dump())
        except Exception as exc:
            return _bad_request(str(exc))

    # ── Laptop Access (Host Explorer, Processes, Services, App Launch) ──

    async def api_laptop_fs(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_read_enabled:
            store.append_audit(
                action="files_list",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="File read disabled by privacy policy",
            )
            return _bad_request("File access disabled by Privacy Shield.", status_code=403)
        raw_path = request.query_params.get("path")
        include_hidden = request.query_params.get("hidden") in {"1", "true", "yes"}
        try:
            data = await asyncio.to_thread(
                list_directory,
                raw_path,
                home_dir=home_dir,
                include_hidden=include_hidden,
            )
            return _ok_json(data)
        except LaptopPermissionError as exc:
            return _bad_request(str(exc), status_code=403)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except LaptopPathError as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_file_get(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_read_enabled:
            store.append_audit(
                action="file_read",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="File read disabled by privacy policy",
            )
            return _bad_request("File access disabled by Privacy Shield.", status_code=403)
        raw_path = request.query_params.get("path") or ""
        if not raw_path:
            return _bad_request("Missing query parameter `path`.", status_code=400)
        try:
            data = await asyncio.to_thread(read_file_preview, raw_path, home_dir=home_dir)
            store.append_audit(
                action="file_read",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=Path(raw_path).name,
            )
            return _ok_json(data)
        except LaptopPermissionError as exc:
            store.append_audit(
                action="file_read",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail=str(exc),
            )
            return _bad_request(str(exc), status_code=403)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except LaptopPathError as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_file_raw(request: Request) -> Response:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_read_enabled:
            store.append_audit(
                action="file_download",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="File download disabled by privacy policy",
            )
            return _bad_request("File access disabled by Privacy Shield.", status_code=403)
        raw_path = request.query_params.get("path") or ""
        if not raw_path:
            return _bad_request("Missing query parameter `path`.", status_code=400)
        as_download = request.query_params.get("download") in {"1", "true", "yes"}
        try:
            target, mime, _size = await asyncio.to_thread(resolve_download_file, raw_path, home_dir=home_dir)
            content = await asyncio.to_thread(target.read_bytes)
            store.append_audit(
                action="file_download",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=target.name,
            )
            disposition = "attachment" if as_download else "inline"
            safe_name = target.name.replace('"', "")
            return Response(
                content=content,
                media_type=mime,
                headers={
                    "Content-Disposition": f'{disposition}; filename="{safe_name}"',
                    "Cache-Control": "no-store",
                },
            )
        except LaptopPermissionError as exc:
            store.append_audit(
                action="file_download",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail=str(exc),
            )
            return _bad_request(str(exc), status_code=403)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except LaptopPathError as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_file_write(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_write_enabled:
            store.append_audit(
                action="file_write",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="File write disabled by privacy policy",
            )
            return _bad_request("File writes disabled by Privacy Shield.", status_code=403)
        try:
            payload = FileWritePayload.model_validate(await request.json())
            data = await asyncio.to_thread(write_text_file, payload.path, payload.content, home_dir=home_dir)
            store.append_audit(
                action="file_write",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=Path(payload.path).name,
            )
            return _ok_json(data)
        except LaptopPermissionError as exc:
            store.append_audit(
                action="file_write",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail=str(exc),
            )
            return _bad_request(str(exc), status_code=403)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except (LaptopPathError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_upload(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_write_enabled:
            store.append_audit(
                action="file_upload",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="File upload disabled by privacy policy",
            )
            return _bad_request("File uploads disabled by Privacy Shield.", status_code=403)
        try:
            payload = FileUploadPayload.model_validate(await request.json())
            raw_bytes = b64_decode(payload.content_b64) if payload.content_b64 else b""
            data = await asyncio.to_thread(
                save_uploaded_file,
                payload.dir,
                payload.filename,
                raw_bytes,
                home_dir=home_dir,
            )
            store.append_audit(
                action="file_upload",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=data["name"],
            )
            return _ok_json(data, status_code=201)
        except E2EEError as exc:
            return _bad_request(f"Invalid base64 upload payload: {exc}", status_code=400)
        except LaptopPermissionError as exc:
            store.append_audit(
                action="file_upload",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail=str(exc),
            )
            return _bad_request(str(exc), status_code=403)
        except (LaptopPathError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_screenshots(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_read_enabled:
            store.append_audit(
                action="screenshots_list",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="Screenshots disabled by privacy policy",
            )
            return _bad_request("File access disabled by Privacy Shield.", status_code=403)
        try:
            limit = int(request.query_params.get("limit") or "40")
        except ValueError:
            limit = 40
        data = await asyncio.to_thread(list_screenshots, home_dir=home_dir, limit=limit)
        return _ok_json(data)

    async def api_laptop_clipboard_get(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().clipboard_enabled:
            store.append_audit(
                action="clipboard_read",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="Clipboard sync disabled by privacy policy",
            )
            return _bad_request("Clipboard sync disabled by Privacy Shield.", status_code=403)
        try:
            data = await asyncio.to_thread(get_clipboard_text)
            store.append_audit(
                action="clipboard_read",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=f"{len(data.get('text') or '')} chars",
            )
            return _ok_json(data)
        except RuntimeError as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_clipboard_set(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().clipboard_enabled:
            store.append_audit(
                action="clipboard_write",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="Clipboard sync disabled by privacy policy",
            )
            return _bad_request("Clipboard sync disabled by Privacy Shield.", status_code=403)
        try:
            payload = ClipboardPayload.model_validate(await request.json())
            data = await asyncio.to_thread(set_clipboard_text, payload.text)
            store.append_audit(
                action="clipboard_write",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=f"{data.get('bytes', 0)} bytes",
            )
            return _ok_json(data)
        except Exception as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_mkdir(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().files_write_enabled:
            store.append_audit(
                action="mkdir",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="File modifications disabled by privacy policy",
            )
            return _bad_request("File modifications disabled by Privacy Shield.", status_code=403)
        try:
            payload = PathPayload.model_validate(await request.json())
            data = await asyncio.to_thread(create_directory, payload.path, home_dir=home_dir)
            return _ok_json(data)
        except LaptopPermissionError as exc:
            return _bad_request(str(exc), status_code=403)
        except (LaptopPathError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_terminal(request: Request) -> JSONResponse:
        try:
            payload = TerminalDirPayload.model_validate(await request.json())
            data = await asyncio.to_thread(
                open_terminal_in_dir,
                payload.path,
                session_name=payload.session,
                home_dir=home_dir,
            )
            return _ok_json(data)
        except LaptopPermissionError as exc:
            return _bad_request(str(exc), status_code=403)
        except (LaptopPathError, FileNotFoundError, RuntimeError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_processes(request: Request) -> JSONResponse:
        search = request.query_params.get("search") or ""
        try:
            limit = int(request.query_params.get("limit") or "35")
        except ValueError:
            limit = 35
        procs = await asyncio.to_thread(list_processes, limit=limit, search=search)
        return _ok_json({"processes": procs})

    async def api_laptop_telemetry(request: Request) -> JSONResponse:
        focus = request.query_params.get("focus") or "cpu"
        data = await asyncio.to_thread(inspect_telemetry, focus, home_dir=home_dir)
        return _ok_json(data)

    async def api_laptop_process_kill(request: Request) -> JSONResponse:
        try:
            payload = PidPayload.model_validate(await request.json())
            res = await asyncio.to_thread(terminate_process, payload.pid)
            return _ok_json(res)
        except LaptopPermissionError as exc:
            return _bad_request(str(exc), status_code=403)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except Exception as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_services(request: Request) -> JSONResponse:
        res = await asyncio.to_thread(list_user_services)
        return _ok_json(res)

    async def api_laptop_launch(request: Request) -> JSONResponse:
        try:
            payload = LaunchTargetPayload.model_validate(await request.json())
            res = await asyncio.to_thread(launch_app_or_url, payload.target, home_dir=home_dir)
            return _ok_json(res)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except (LaptopPathError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_apps(request: Request) -> JSONResponse:
        data = await asyncio.to_thread(list_running_apps)
        return _ok_json(data)

    async def api_laptop_window_focus(request: Request) -> JSONResponse:
        try:
            payload = WindowFocusPayload.model_validate(await request.json())
            res = await asyncio.to_thread(focus_window, payload.address)
            return _ok_json(res)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except (LaptopPathError, ValueError, RuntimeError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_window_close(request: Request) -> JSONResponse:
        try:
            payload = WindowClosePayload.model_validate(await request.json())
            if not any([payload.address, payload.pid is not None, payload.app_name]):
                return _bad_request("Provide `address`, `pid`, or `app_name`.", status_code=400)
            res = await asyncio.to_thread(
                close_window_or_app,
                address=payload.address,
                pid=payload.pid,
                app_name=payload.app_name,
                force_kill=payload.force_kill,
            )
            return _ok_json(res)
        except LaptopPermissionError as exc:
            return _bad_request(str(exc), status_code=403)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except (LaptopPathError, ValueError) as exc:
            return _bad_request(str(exc), status_code=422)

    async def api_laptop_quick(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        try:
            payload = QuickControlPayload.model_validate(await request.json())
            if payload.action == "unlock" and not store.get_privacy().remote_unlock_enabled:
                store.append_audit(
                    action="unlock",
                    outcome="blocked",
                    transport=transport,
                    e2e=e2e_used,
                    detail="Remote unlock disabled by privacy policy",
                )
                return _bad_request("Remote unlock disabled by Privacy Shield.", status_code=403)
            res = await asyncio.to_thread(quick_control, payload.action, home_dir=home_dir)
            if payload.action in {"lock", "unlock", "screenshot"}:
                store.append_audit(
                    action=payload.action,
                    outcome="allowed",
                    transport=transport,
                    e2e=e2e_used,
                    detail=str(res.get("path") or payload.action),
                )
            return _ok_json(res)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except (LaptopPathError, ValueError, RuntimeError) as exc:
            return _bad_request(str(exc), status_code=422)

    # ── Camera Peek (On-Demand, Privacy-Gated) ──

    async def api_camera_devices(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        if not store.get_privacy().camera_enabled:
            store.append_audit(
                action="camera_list",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="Camera disabled by privacy policy",
            )
            return _bad_request("Camera access disabled by Privacy Shield.", status_code=403)
        devices = await asyncio.to_thread(list_cameras)
        return _ok_json({"cameras": devices})

    async def api_camera_snapshot(request: Request) -> Response:
        transport, e2e_used = _transport_mode(request)
        priv = store.get_privacy()
        if not priv.camera_enabled:
            store.append_audit(
                action="camera_snapshot",
                outcome="blocked",
                transport=transport,
                e2e=e2e_used,
                detail="Camera disabled by privacy policy",
            )
            return _bad_request("Camera access disabled by Privacy Shield.", status_code=403)
        dev_param = request.query_params.get("device") or None
        try:
            jpeg_bytes, chosen_dev = await asyncio.to_thread(capture_snapshot, dev_param)
            store.append_audit(
                action="camera_snapshot",
                outcome="allowed",
                transport=transport,
                e2e=e2e_used,
                detail=f"{chosen_dev} ({len(jpeg_bytes)} bytes)",
            )
            return Response(
                content=jpeg_bytes,
                media_type="image/jpeg",
                headers={
                    "Cache-Control": "no-store",
                    "X-Camera-Device": chosen_dev,
                },
            )
        except CameraError as exc:
            store.append_audit(
                action="camera_snapshot",
                outcome="error",
                transport=transport,
                e2e=e2e_used,
                detail=str(exc),
            )
            return _bad_request(str(exc), status_code=503)

    # ── Privacy Shield, Live Verification & Access Audit ──

    async def api_privacy_status(request: Request) -> JSONResponse:
        relay_client: RelayTunnelClient | None = getattr(request.app.state, "relay_client", None)
        report = await asyncio.to_thread(
            run_privacy_self_check,
            store,
            home_dir=home_dir,
            relay_connected=bool(relay_client and relay_client.connected),
        )
        return _ok_json(report)

    async def api_privacy_policy_update(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        try:
            payload = PrivacyPolicyPayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid privacy policy payload: {exc}")
        changes = {k: v for k, v in payload.model_dump().items() if v is not None}
        policy = store.update_privacy(**changes)
        store.append_audit(
            action="privacy_policy_update",
            outcome="allowed",
            transport=transport,
            e2e=e2e_used,
            detail=", ".join(f"{k}={v}" for k, v in changes.items()) or "no-op",
        )
        relay_client: RelayTunnelClient | None = getattr(request.app.state, "relay_client", None)
        report = await asyncio.to_thread(
            run_privacy_self_check,
            store,
            home_dir=home_dir,
            relay_connected=bool(relay_client and relay_client.connected),
        )
        return _ok_json({"policy": policy.model_dump(), **report})

    async def api_privacy_audit(request: Request) -> JSONResponse:
        try:
            limit = int(request.query_params.get("limit") or "60")
        except ValueError:
            limit = 60
        return _ok_json({"audit": store.list_audit(limit=limit)})

    # ── Cross-Network Render Relay Tunnel ──

    async def api_relay_status(request: Request) -> JSONResponse:
        relay_client: RelayTunnelClient | None = getattr(request.app.state, "relay_client", None)
        if relay_client is None:
            cfg = store.get_relay()
            return _ok_json(
                {
                    "enabled": cfg.enabled,
                    "connected": False,
                    "relay_url": cfg.relay_url,
                    "device_id": cfg.device_id,
                    "remote_base_url": f"{cfg.relay_url.rstrip('/')}/d/{cfg.device_id}/" if cfg.relay_url else "",
                    "last_error": "",
                    "last_connected_at": "",
                }
            )
        return _ok_json(relay_client.status_dict())

    async def api_relay_config(request: Request) -> JSONResponse:
        transport, e2e_used = _transport_mode(request)
        try:
            payload = RelayConfigPayload.model_validate(await request.json())
            cfg = store.configure_relay(
                relay_url=payload.relay_url,
                enabled=payload.enabled,
                shared_secret=payload.shared_secret,
                rotate_device=payload.rotate_device,
            )
        except Exception as exc:
            return _bad_request(f"Invalid relay config: {exc}")

        relay_client: RelayTunnelClient | None = getattr(request.app.state, "relay_client", None)
        if relay_client is not None:
            relay_client.notify_config_changed()
            if (
                cfg.enabled
                and enable_relay_client
                and os.environ.get("STRAIN_DISABLE_RELAY_CLIENT") != "1"
            ):
                relay_client.start()

        store.append_audit(
            action="relay_config",
            outcome="allowed",
            transport=transport,
            e2e=e2e_used,
            detail=f"enabled={cfg.enabled}",
        )
        return _ok_json(
            {
                "enabled": cfg.enabled,
                "relay_url": cfg.relay_url,
                "device_id": cfg.device_id,
                "remote_base_url": f"{cfg.relay_url.rstrip('/')}/d/{cfg.device_id}/" if cfg.relay_url else "",
                "connected": bool(relay_client and relay_client.connected),
            }
        )

    # ── User Feedback (Keep / Change Notes) ──

    async def api_feedback_list(request: Request) -> JSONResponse:
        try:
            limit = int(request.query_params.get("limit") or "50")
        except ValueError:
            limit = 50
        return _ok_json({"entries": store.list_feedback(limit=limit)})

    async def api_feedback_create(request: Request) -> JSONResponse:
        try:
            payload = FeedbackCreatePayload.model_validate(await request.json())
            entry = store.append_feedback(
                category=payload.category,
                rating=payload.rating,
                keep_notes=payload.keep_notes,
                change_notes=payload.change_notes,
            )
            return _ok_json({"entry": entry}, status_code=201)
        except ValueError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(f"Invalid feedback payload: {exc}")

    async def api_feedback_delete(request: Request) -> JSONResponse:
        feedback_id = request.path_params["feedback_id"]
        if not store.delete_feedback(feedback_id):
            return _bad_request("Feedback entry not found.", status_code=404)
        return _ok_json({"deleted": feedback_id})

    # ── CIPHER Integration Bridge (Local Jarvis + Antigravity Verify Loop) ──

    def _cipher_proxy_resp(code: int, data: dict[str, Any]) -> JSONResponse:
        body = {"api_version": API_VERSION, "ok": code < 400 and data.get("ok", True), **data}
        if "detail" not in body and "error" in data and data["error"]:
            body["detail"] = data["error"]
        return JSONResponse(body, status_code=code)

    async def api_cipher_status(request: Request) -> JSONResponse:
        return _ok_json(await bridge.status())

    async def api_cipher_start(request: Request) -> JSONResponse:
        try:
            res = await asyncio.to_thread(bridge.start_local)
            return _ok_json(res)
        except FileNotFoundError as exc:
            return _bad_request(str(exc), status_code=404)
        except Exception as exc:
            return _bad_request(str(exc), status_code=500)

    async def api_cipher_stop(request: Request) -> JSONResponse:
        res = await asyncio.to_thread(bridge.stop_local)
        return _ok_json(res)

    async def api_cipher_chat(request: Request) -> JSONResponse:
        try:
            payload = CipherChatPayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid chat payload: {exc}")
        try:
            code, data = await bridge.chat(payload.message, model=payload.model, provider=payload.provider)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_stream(request: Request) -> Response:
        try:
            payload = CipherChatPayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid stream chat payload: {exc}")

        st = await bridge.status()
        if not st.get("online"):
            return _bad_request(st.get("error") or f"Local CIPHER is offline at {bridge.base_url}", status_code=503)

        async def _event_gen():
            try:
                async for chunk in bridge.stream_chat(payload.message, model=payload.model, provider=payload.provider):
                    yield chunk
            except CipherUnavailableError as exc:
                yield f"event: error\ndata: {json.dumps({'error': str(exc)})}\n\n"

        return StreamingResponse(
            _event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache"},
        )

    async def api_cipher_providers(request: Request) -> JSONResponse:
        try:
            if request.method == "POST":
                payload = CipherProviderConfigPayload.model_validate(await request.json())
                code, data = await bridge.set_provider_config(
                    preferred_provider=payload.preferred_provider,
                    privacy_mode=payload.privacy_mode,
                    cache_enabled=payload.cache_enabled,
                )
                return _cipher_proxy_resp(code, data)
            code, data = await bridge.providers()
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)
        except Exception as exc:
            return _bad_request(f"Invalid provider payload: {exc}")

    async def api_cipher_vault(request: Request) -> JSONResponse:
        try:
            if request.method == "DELETE":
                code, data = await bridge.vault_clear()
                return _cipher_proxy_resp(code, data)
            try:
                limit = int(request.query_params.get("limit") or "20")
            except ValueError:
                limit = 20
            code, data = await bridge.vault_status(limit=limit)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_reset(request: Request) -> JSONResponse:
        try:
            code, data = await bridge.reset_chat()
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_models(request: Request) -> JSONResponse:
        try:
            code, data = await bridge.llm_models()
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_models_config(request: Request) -> JSONResponse:
        try:
            payload = CipherModelConfigPayload.model_validate(await request.json())
        except Exception as exc:
            return _bad_request(f"Invalid model config payload: {exc}")
        try:
            code, data = await bridge.set_llm_config(chat_model=payload.chat_model, critic_model=payload.critic_model)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_traps(request: Request) -> JSONResponse:
        try:
            code, data = await bridge.list_traps()
            return _ok_json({"traps": data}) if code < 400 else _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_trap_run(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        try:
            code, data = await bridge.run_trap(name)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_trap_close(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        try:
            code, data = await bridge.close_trap(name)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_loops_list(request: Request) -> JSONResponse:
        try:
            code, data = await bridge.list_loops()
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_loops_start(request: Request) -> JSONResponse:
        try:
            payload = CipherLoopPayload.model_validate(await request.json())
            ws = await asyncio.to_thread(validate_workspace, payload.workspace, True, home_dir=home_dir)
        except WorkspaceGuardError as exc:
            return _bad_request(str(exc), status_code=422)
        except Exception as exc:
            return _bad_request(str(exc))

        fwd = payload.model_dump()
        fwd["workspace"] = ws.path
        try:
            code, data = await bridge.start_loop(fwd)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_loop_get(request: Request) -> JSONResponse:
        loop_id = request.path_params["loop_id"]
        try:
            code, data = await bridge.get_loop(loop_id)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    async def api_cipher_loop_cancel(request: Request) -> JSONResponse:
        loop_id = request.path_params["loop_id"]
        try:
            code, data = await bridge.cancel_loop(loop_id)
            return _cipher_proxy_resp(code, data)
        except CipherUnavailableError as exc:
            return _bad_request(str(exc), status_code=503)

    class SecurityAndAuthMiddleware(BaseHTTPMiddleware):
        _PUBLIC = {
            "/",
            "/index.html",
            "/manifest.webmanifest",
            "/sw.js",
            "/api/health",
            "/api/v1/health",
            "/api/v1/meta",
            "/api/v1/auth/status",
            "/api/v1/auth/login",
            "/api/v1/auth/logout",
            "/api/v1/tls/ca.crt",
            "/api/v1/e2e/rpc",
        }

        _RELAY_PLAINTEXT_ALLOWED = {
            "/",
            "/index.html",
            "/manifest.webmanifest",
            "/sw.js",
            "/api/health",
            "/api/v1/health",
            "/api/v1/meta",
            "/api/v1/auth/status",
            "/api/v1/auth/logout",
            "/api/v1/tls/ca.crt",
            "/api/v1/e2e/rpc",
        }

        async def dispatch(self, request: Request, call_next):
            path = request.url.path
            site = request.headers.get("sec-fetch-site")
            mode = request.headers.get("sec-fetch-mode")
            dest = request.headers.get("sec-fetch-dest")
            if site and site not in {"same-origin", "same-site", "none"}:
                if not (site == "cross-site" and mode == "navigate" and request.method == "GET" and dest not in {"object", "embed"}):
                    return _bad_request("Cross-site request blocked by Fetch Metadata policy.", status_code=403)

            from_relay = bool(request.scope.get("strain_from_relay"))
            e2e_ok = bool(request.scope.get("strain_e2e_verified"))
            if (
                from_relay
                and not e2e_ok
                and path.startswith("/api/")
                and path not in self._RELAY_PLAINTEXT_ALLOWED
                and store.get_privacy().require_e2e_for_relay
            ):
                return _bad_request(
                    "End-to-end encryption is required when accessing this workstation through the remote relay.",
                    status_code=403,
                )

            is_public = path in self._PUBLIC or path.startswith("/static/")
            if not is_public and path.startswith("/api/") and not _is_authenticated(request, store):
                resp: Response = _bad_request("Unauthorized", status_code=401)
            else:
                resp = await call_next(request)

            resp.headers.setdefault("Vary", "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site")

            resp.headers.setdefault("X-Content-Type-Options", "nosniff")
            resp.headers.setdefault("X-Frame-Options", "DENY")
            resp.headers.setdefault("Referrer-Policy", "no-referrer")
            resp.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
            resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
            resp.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
            resp.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; "
                "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; "
                "frame-ancestors 'none'; form-action 'self'; manifest-src 'self'; worker-src 'self'",
            )
            if tls_enabled and os.environ.get("STRAIN_ENABLE_HSTS") == "1":
                resp.headers.setdefault("Strict-Transport-Security", "max-age=300; includeSubDomains")
            if path.startswith("/api/"):
                resp.headers.setdefault("X-Strain-API-Version", API_VERSION)
                resp.headers.setdefault("Cache-Control", "no-store")
            elif path in {"/static/app.js", "/static/styles.css", "/sw.js", "/", "/index.html"}:
                resp.headers["Cache-Control"] = "no-store"
            return resp

    routes = [
        Route("/", index_page),
        Route("/index.html", lambda _: RedirectResponse(url="/")),
        Route("/manifest.webmanifest", manifest_page),
        Route("/sw.js", sw_page),
        Mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static"),
        Route("/api/health", api_health),
        Route("/api/v1/health", api_health),
        Route("/api/v1/meta", api_v1_meta),
        Route("/api/v1/tls/ca.crt", api_tls_ca),
        Route("/api/v1/auth/status", api_auth_status),
        Route("/api/v1/auth/login", api_auth_login, methods=["POST"]),
        Route("/api/v1/auth/logout", api_auth_logout, methods=["POST"]),
        Route("/api/v1/e2e/rpc", api_e2e_rpc, methods=["POST"]),
        Route("/api/v1/overview", api_overview),
        Route("/api/v1/projects", api_projects_list),
        Route("/api/v1/projects", api_projects_add, methods=["POST"]),
        Route("/api/v1/projects", api_projects_delete, methods=["DELETE"]),
        Route("/api/v1/inhibit/toggle", api_inhibit_toggle, methods=["POST"]),
        Route("/api/v1/tmux/sessions", api_tmux_list),
        Route("/api/v1/tmux/sessions", api_tmux_start, methods=["POST"]),
        Route("/api/v1/tmux/sessions/{name}/capture", api_tmux_capture),
        Route("/api/v1/tmux/sessions/{name}/keys", api_tmux_keys, methods=["POST"]),
        Route("/api/v1/tmux/sessions/{name}", api_tmux_kill, methods=["DELETE"]),
        WebSocketRoute("/ws/v1/tmux/{name}", ws_tmux_stream),
        Route("/api/v1/agy/run", api_agy_run, methods=["POST"]),
        Route("/api/v1/agy/jobs/{job_id}", api_agy_job),
        Route("/api/v1/git/status", api_git_status),
        Route("/api/v1/git/diff", api_git_diff),
        Route("/api/v1/git/revert", api_git_revert, methods=["POST"]),
        Route("/api/v1/mobile/pairing", api_mobile_pairing),
        Route("/api/v1/mobile/adb-reverse", api_mobile_adb_reverse, methods=["POST"]),
        Route("/api/v1/wireguard/status", api_wg_status),
        Route("/api/v1/wireguard/init", api_wg_init, methods=["POST"]),
        Route("/api/v1/wireguard/peers", api_wg_add_peer, methods=["POST"]),
        Route("/api/v1/wireguard/peers/{name}/config", api_wg_peer_config),
        Route("/api/v1/wireguard/peers/{name}", api_wg_delete_peer, methods=["DELETE"]),
        Route("/api/v1/provision/plan", api_provision_plan),
        Route("/api/v1/wol/targets", api_wol_targets),
        Route("/api/v1/wol/targets", api_wol_upsert, methods=["POST"]),
        Route("/api/v1/wol/targets/{name}", api_wol_delete, methods=["DELETE"]),
        Route("/api/v1/wol/send", api_wol_send, methods=["POST"]),
        Route("/api/v1/laptop/fs", api_laptop_fs),
        Route("/api/v1/laptop/file", api_laptop_file_get),
        Route("/api/v1/laptop/file", api_laptop_file_write, methods=["POST"]),
        Route("/api/v1/laptop/file/raw", api_laptop_file_raw),
        Route("/api/v1/laptop/upload", api_laptop_upload, methods=["POST"]),
        Route("/api/v1/laptop/screenshots", api_laptop_screenshots),
        Route("/api/v1/laptop/clipboard", api_laptop_clipboard_get),
        Route("/api/v1/laptop/clipboard", api_laptop_clipboard_set, methods=["POST"]),
        Route("/api/v1/laptop/mkdir", api_laptop_mkdir, methods=["POST"]),
        Route("/api/v1/camera/devices", api_camera_devices),
        Route("/api/v1/camera/snapshot", api_camera_snapshot),
        Route("/api/v1/privacy/status", api_privacy_status),
        Route("/api/v1/privacy/policy", api_privacy_policy_update, methods=["POST"]),
        Route("/api/v1/privacy/audit", api_privacy_audit),
        Route("/api/v1/relay/status", api_relay_status),
        Route("/api/v1/relay/config", api_relay_config, methods=["POST"]),
        Route("/api/v1/feedback", api_feedback_list),
        Route("/api/v1/feedback", api_feedback_create, methods=["POST"]),
        Route("/api/v1/feedback/{feedback_id}", api_feedback_delete, methods=["DELETE"]),
        Route("/api/v1/laptop/terminal", api_laptop_terminal, methods=["POST"]),
        Route("/api/v1/laptop/processes", api_laptop_processes),
        Route("/api/v1/laptop/telemetry", api_laptop_telemetry),
        Route("/api/v1/laptop/processes/kill", api_laptop_process_kill, methods=["POST"]),
        Route("/api/v1/laptop/services", api_laptop_services),
        Route("/api/v1/laptop/launch", api_laptop_launch, methods=["POST"]),
        Route("/api/v1/laptop/apps", api_laptop_apps),
        Route("/api/v1/laptop/windows/focus", api_laptop_window_focus, methods=["POST"]),
        Route("/api/v1/laptop/windows/close", api_laptop_window_close, methods=["POST"]),
        Route("/api/v1/laptop/quick", api_laptop_quick, methods=["POST"]),
        Route("/api/v1/cipher/status", api_cipher_status),
        Route("/api/v1/cipher/start", api_cipher_start, methods=["POST"]),
        Route("/api/v1/cipher/stop", api_cipher_stop, methods=["POST"]),
        Route("/api/v1/cipher/chat", api_cipher_chat, methods=["POST"]),
        Route("/api/v1/cipher/stream", api_cipher_stream, methods=["POST"]),
        Route("/api/v1/cipher/providers", api_cipher_providers, methods=["GET", "POST"]),
        Route("/api/v1/cipher/vault", api_cipher_vault, methods=["GET", "DELETE"]),
        Route("/api/v1/cipher/reset", api_cipher_reset, methods=["POST"]),
        Route("/api/v1/cipher/models", api_cipher_models),
        Route("/api/v1/cipher/models/config", api_cipher_models_config, methods=["POST"]),
        Route("/api/v1/cipher/traps", api_cipher_traps),
        Route("/api/v1/cipher/traps/{name}/run", api_cipher_trap_run, methods=["POST"]),
        Route("/api/v1/cipher/traps/{name}/close", api_cipher_trap_close, methods=["POST"]),
        Route("/api/v1/cipher/loops", api_cipher_loops_list),
        Route("/api/v1/cipher/loops", api_cipher_loops_start, methods=["POST"]),
        Route("/api/v1/cipher/loops/{loop_id}", api_cipher_loop_get),
        Route("/api/v1/cipher/loops/{loop_id}/cancel", api_cipher_loop_cancel, methods=["POST"]),
    ]

    app = Starlette(routes=routes, lifespan=lifespan)
    app.add_middleware(SecurityAndAuthMiddleware)
    app.state.store = store
    app.state.inhibit = InhibitHandle()
    app.state.agy_jobs = {}
    app.state.agy_tasks = set()
    app.state.cipher = bridge
    app.state.relay_client = RelayTunnelClient(app, store)
    return app
