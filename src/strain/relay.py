from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
from typing import Any
from urllib.parse import urlencode

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect
import websockets
from websockets.exceptions import ConnectionClosed

logger = logging.getLogger("strain.relay")

DEVICE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,64}$")
MAX_PROXY_BODY_BYTES = 25 * 1024 * 1024
DEFAULT_HTTP_TIMEOUT = 30.0
AGENT_HEARTBEAT_SECONDS = 20.0
MAX_PENDING_HTTP = 64

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)


def _sha256_hex(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _sanitize_header_pairs(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    clean: list[tuple[str, str]] = []
    for k, v in headers:
        lk = k.lower()
        if lk in _HOP_BY_HOP_HEADERS:
            continue
        clean.append((k, v))
    return clean


def _rewrite_subpath_payload(body: bytes, content_type: str, device_id: str) -> bytes:
    """Prefix root-relative web asset URLs so the PWA runs cleanly under /d/<device_id>/."""
    prefix = f"/d/{device_id}"
    lower_ct = content_type.lower()
    if "text/html" in lower_ct:
        text = body.decode("utf-8", errors="replace")
        text = text.replace('href="/manifest.webmanifest"', f'href="{prefix}/manifest.webmanifest"')
        text = text.replace('href="/static/', f'href="{prefix}/static/')
        text = text.replace('src="/static/', f'src="{prefix}/static/')
        return text.encode("utf-8")
    if "application/manifest+json" in lower_ct:
        text = body.decode("utf-8", errors="replace")
        text = text.replace('"id": "/"', f'"id": "{prefix}/"')
        text = text.replace('"start_url": "/"', f'"start_url": "{prefix}/"')
        text = text.replace('"scope": "/"', f'"scope": "{prefix}/"')
        text = text.replace('"src": "/static/', f'"src": "{prefix}/static/')
        return text.encode("utf-8")
    if "javascript" in lower_ct:
        text = body.decode("utf-8", errors="replace")
        text = text.replace("'/'", f"'{prefix}/'")
        text = text.replace("'/manifest.webmanifest'", f"'{prefix}/manifest.webmanifest'")
        text = text.replace("'/static/", f"'{prefix}/static/")
        text = text.replace("'/api/", f"'{prefix}/api/")
        text = text.replace("'/ws/", f"'{prefix}/ws/")
        return text.encode("utf-8")
    return body


@dataclass
class _AgentTunnel:
    device_id: str
    agent_hash: str
    ws: WebSocket
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pending_http: dict[str, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    ws_ready: dict[str, asyncio.Future[tuple[bool, str]]] = field(default_factory=dict)
    ws_queues: dict[str, asyncio.Queue[dict[str, Any]]] = field(default_factory=dict)
    closed: bool = False

    async def send_json(self, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":"))
        async with self.send_lock:
            await self.ws.send_text(raw)

    def fail_all(self, reason: str) -> None:
        self.closed = True
        for fut in list(self.pending_http.values()):
            if not fut.done():
                fut.set_exception(RuntimeError(reason))
        self.pending_http.clear()
        for fut in list(self.ws_ready.values()):
            if not fut.done():
                fut.set_result((False, reason))
        self.ws_ready.clear()
        for q in list(self.ws_queues.values()):
            q.put_nowait({"type": "ws_close", "code": 1011, "reason": reason})
        self.ws_queues.clear()


_RELAY_PORTAL_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>Strain Relay · Zero-Trust Gateway</title>
  <style>
    :root {
      color-scheme: dark;
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      background: #0a0f12;
      color: #e6eef2;
    }
    .card {
      width: min(440px, 100%);
      padding: 24px;
      border-radius: 16px;
      background: #121a20;
      border: 1px solid #263540;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }
    h1 { margin: 0 0 8px; font-size: 1.25rem; }
    p { margin: 0 0 16px; color: #9ab0bd; font-size: 0.92rem; line-height: 1.5; }
    label { display: block; font-size: 0.85rem; margin-bottom: 6px; color: #c4d3dc; }
    input {
      width: 100%;
      box-sizing: border-box;
      padding: 11px 12px;
      border-radius: 10px;
      border: 1px solid #304452;
      background: #0b1115;
      color: #f4f8fa;
      font-size: 0.95rem;
      margin-bottom: 12px;
    }
    button {
      width: 100%;
      padding: 11px 14px;
      border-radius: 10px;
      border: 0;
      background: #0f766e;
      color: #fff;
      font-weight: 600;
      font-size: 0.95rem;
      cursor: pointer;
    }
    button:hover { background: #115e59; }
    .err { color: #f87171; font-size: 0.85rem; margin-bottom: 12px; }
    .meta { margin-top: 14px; font-size: 0.8rem; color: #7e96a3; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Strain Zero-Trust Relay</h1>
    <p>This gateway forwards end-to-end encrypted traffic between your mobile browser and your workstation. Pairing tokens and payloads stay encrypted between your phone and PC.</p>
    __ERROR__
    <form method="get" action="/open">
      <label for="device_id">Workstation Device ID</label>
      <input id="device_id" name="device_id" type="text" required minlength="4" maxlength="64" pattern="[a-zA-Z0-9_-]+" placeholder="e.g. a1b2c3d4e5f6">
      <button type="submit">Open Workstation</button>
    </form>
    <p class="meta">Tip: scan the Remote Relay QR code from Strain on your workstation for one-tap encrypted access.</p>
  </main>
</body>
</html>
"""


def create_relay_app(shared_secret: str | None = None) -> Starlette:
    """Create the stateless zero-trust Render-compatible Strain relay application."""
    configured_secret = (
        shared_secret if shared_secret is not None else os.environ.get("STRAIN_RELAY_SECRET", "")
    ).strip()

    tunnels: dict[str, _AgentTunnel] = {}
    device_secret_hashes: dict[str, str] = {}

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "ok": True,
                "service": "strain-relay",
                "connected_devices": len(tunnels),
            }
        )

    async def portal(request: Request) -> HTMLResponse:
        err = request.query_params.get("error", "").strip()
        err_html = f'<p class="err">{html.escape(err)}</p>' if err else ""
        page = _RELAY_PORTAL_HTML.replace("__ERROR__", err_html)
        return HTMLResponse(
            page,
            headers={
                "Content-Security-Policy": (
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                    "frame-ancestors 'none'; base-uri 'self'"
                ),
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
            },
        )

    async def open_device(request: Request) -> Response:
        device_id = request.query_params.get("device_id", "").strip()
        if not DEVICE_ID_RE.match(device_id):
            return RedirectResponse(url="/?error=Invalid+device+ID+format", status_code=302)
        return RedirectResponse(url=f"/d/{device_id}/", status_code=302)

    async def ws_agent(ws: WebSocket) -> None:
        device_id = (ws.query_params.get("device_id") or "").strip()
        relay_secret = (
            ws.headers.get("x-strain-relay-secret")
            or ws.query_params.get("relay_secret")
            or ""
        ).strip()
        agent_secret = (
            ws.headers.get("x-strain-agent-secret")
            or ws.query_params.get("agent_secret")
            or ""
        ).strip()

        if not DEVICE_ID_RE.match(device_id) or len(agent_secret) < 16:
            await ws.close(code=4400, reason="Invalid device registration parameters")
            return
        if configured_secret and not hmac.compare_digest(relay_secret, configured_secret):
            await ws.close(code=4401, reason="Invalid relay shared secret")
            return

        agent_hash = _sha256_hex(agent_secret)
        existing_hash = device_secret_hashes.get(device_id)
        if existing_hash is not None and not hmac.compare_digest(existing_hash, agent_hash):
            await ws.close(code=4403, reason="Device ID owned by another agent secret")
            return
        device_secret_hashes[device_id] = agent_hash

        await ws.accept()
        previous = tunnels.get(device_id)
        tunnel = _AgentTunnel(device_id=device_id, agent_hash=agent_hash, ws=ws)
        tunnels[device_id] = tunnel

        if previous is not None and previous is not tunnel:
            previous.fail_all("Replaced by newer agent connection")
            try:
                await previous.ws.close(code=1012, reason="Superseded")
            except Exception:
                pass

        async def _heartbeat() -> None:
            try:
                while not tunnel.closed:
                    await asyncio.sleep(AGENT_HEARTBEAT_SECONDS)
                    if tunnel.closed:
                        break
                    await tunnel.send_json({"type": "ping"})
            except Exception:
                pass

        hb_task = asyncio.create_task(_heartbeat())
        try:
            while True:
                raw_text = await ws.receive_text()
                try:
                    msg = json.loads(raw_text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = msg.get("type")
                if mtype == "pong" or mtype == "ping":
                    continue
                if mtype == "http_res":
                    req_id = str(msg.get("id") or "")
                    fut = tunnel.pending_http.pop(req_id, None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
                elif mtype == "ws_ready":
                    stream_id = str(msg.get("stream_id") or "")
                    fut = tunnel.ws_ready.pop(stream_id, None)
                    if fut is not None and not fut.done():
                        fut.set_result((bool(msg.get("ok")), str(msg.get("error") or "")))
                elif mtype == "ws_frame":
                    stream_id = str(msg.get("stream_id") or "")
                    q = tunnel.ws_queues.get(stream_id)
                    if q is not None:
                        await q.put(msg)
                elif mtype == "ws_close":
                    stream_id = str(msg.get("stream_id") or "")
                    q = tunnel.ws_queues.get(stream_id)
                    if q is not None:
                        await q.put(msg)
        except WebSocketDisconnect:
            pass
        except Exception as exc:
            logger.debug("Agent tunnel error for %s: %s", device_id, exc)
        finally:
            hb_task.cancel()
            tunnel.fail_all("Agent tunnel disconnected")
            if tunnels.get(device_id) is tunnel:
                tunnels.pop(device_id, None)

    async def _forward_http(request: Request, device_id: str, sub_path: str) -> Response:
        if not DEVICE_ID_RE.match(device_id):
            return JSONResponse({"error": "Invalid device id"}, status_code=400)
        tunnel = tunnels.get(device_id)
        if tunnel is None or tunnel.closed:
            return HTMLResponse(
                "<!doctype html><title>Workstation Offline</title>"
                "<h1>Workstation Offline</h1>"
                "<p>This workstation is not currently connected to the relay. "
                "Start or restart the Strain daemon on your workstation.</p>",
                status_code=503,
                headers={"Retry-After": "5", "Cache-Control": "no-store"},
            )
        if len(tunnel.pending_http) >= MAX_PENDING_HTTP:
            return JSONResponse({"error": "Relay device busy"}, status_code=503)

        body = await request.body()
        if len(body) > MAX_PROXY_BODY_BYTES:
            return JSONResponse({"error": "Request entity too large"}, status_code=413)

        normalized_path = "/" + sub_path.lstrip("/") if sub_path else "/"
        req_id = secrets.token_hex(12)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        tunnel.pending_http[req_id] = fut

        forwarded_headers = _sanitize_header_pairs(list(request.headers.items()))
        proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
        forwarded_headers.append(("x-forwarded-proto", proto))

        try:
            await tunnel.send_json(
                {
                    "type": "http_req",
                    "id": req_id,
                    "method": request.method,
                    "path": normalized_path,
                    "query": request.url.query,
                    "scheme": proto,
                    "headers": [[k, v] for k, v in forwarded_headers],
                    "body_b64": base64.b64encode(body).decode("ascii") if body else "",
                }
            )
            res = await asyncio.wait_for(fut, timeout=DEFAULT_HTTP_TIMEOUT)
        except TimeoutError:
            tunnel.pending_http.pop(req_id, None)
            return JSONResponse({"error": "Gateway timeout waiting for workstation"}, status_code=504)
        except Exception:
            tunnel.pending_http.pop(req_id, None)
            return JSONResponse({"error": "Workstation disconnected during request"}, status_code=502)

        status = int(res.get("status") or 502)
        raw_body = base64.b64decode(res.get("body_b64") or "") if res.get("body_b64") else b""
        resp_headers = _sanitize_header_pairs(
            [(str(item[0]), str(item[1])) for item in (res.get("headers") or []) if len(item) == 2]
        )

        content_type = ""
        for k, v in resp_headers:
            if k.lower() == "content-type":
                content_type = v
                break
        if normalized_path in {"/", "/index.html", "/manifest.webmanifest", "/sw.js"}:
            raw_body = _rewrite_subpath_payload(raw_body, content_type, device_id)

        out = Response(content=raw_body, status_code=status)
        for k, v in resp_headers:
            if k.lower() == "content-type":
                out.headers["content-type"] = v
            elif k.lower() == "set-cookie":
                out.raw_headers.append((b"set-cookie", v.encode("latin-1")))
            else:
                out.headers[k] = v

        # Persist device cookie for browser service-worker / fallback asset navigation.
        is_https = proto.lower() == "https"
        out.set_cookie(
            key="strain_device",
            value=device_id,
            path="/",
            httponly=True,
            samesite="lax",
            secure=is_https,
        )
        return out

    async def proxy_device_root(request: Request) -> Response:
        device_id = request.path_params["device_id"]
        if not request.url.path.endswith("/"):
            return RedirectResponse(url=f"/d/{device_id}/", status_code=302)
        return await _forward_http(request, device_id, "/")

    async def proxy_device_sub(request: Request) -> Response:
        device_id = request.path_params["device_id"]
        sub_path = request.path_params.get("subpath", "")
        return await _forward_http(request, device_id, sub_path)

    async def proxy_cookie_fallback(request: Request) -> Response:
        device_id = (request.cookies.get("strain_device") or "").strip()
        if not DEVICE_ID_RE.match(device_id):
            return PlainTextResponse("Device context missing", status_code=404)
        return await _forward_http(request, device_id, request.url.path.lstrip("/"))

    async def _bridge_ws(ws: WebSocket, device_id: str, sub_path: str) -> None:
        if not DEVICE_ID_RE.match(device_id):
            await ws.close(code=4400, reason="Invalid device id")
            return
        tunnel = tunnels.get(device_id)
        if tunnel is None or tunnel.closed:
            await ws.close(code=4404, reason="Workstation offline")
            return

        stream_id = secrets.token_hex(12)
        loop = asyncio.get_running_loop()
        ready_fut: asyncio.Future[tuple[bool, str]] = loop.create_future()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        tunnel.ws_ready[stream_id] = ready_fut
        tunnel.ws_queues[stream_id] = queue

        normalized_path = "/" + sub_path.lstrip("/")
        proto = ws.headers.get("x-forwarded-proto") or ws.url.scheme or "https"
        forward_headers = [
            [k, v]
            for k, v in _sanitize_header_pairs(list(ws.headers.items()))
            if not k.lower().startswith("sec-websocket-")
        ]
        forward_headers.append(["x-forwarded-proto", proto])

        try:
            await tunnel.send_json(
                {
                    "type": "ws_open",
                    "stream_id": stream_id,
                    "path": normalized_path,
                    "query": ws.url.query,
                    "scheme": proto,
                    "headers": forward_headers,
                }
            )
            ok, err = await asyncio.wait_for(ready_fut, timeout=15.0)
        except Exception:
            tunnel.ws_ready.pop(stream_id, None)
            tunnel.ws_queues.pop(stream_id, None)
            await ws.close(code=1011, reason="Upstream WebSocket timeout")
            return

        if not ok:
            tunnel.ws_queues.pop(stream_id, None)
            await ws.close(code=4403, reason=err or "Rejected by workstation")
            return

        await ws.accept()

        async def _browser_to_agent() -> None:
            while True:
                event = await ws.receive()
                etype = event.get("type")
                if etype == "websocket.disconnect":
                    break
                if event.get("text") is not None:
                    await tunnel.send_json(
                        {
                            "type": "ws_frame",
                            "stream_id": stream_id,
                            "kind": "text",
                            "data": event["text"],
                        }
                    )
                elif event.get("bytes") is not None:
                    await tunnel.send_json(
                        {
                            "type": "ws_frame",
                            "stream_id": stream_id,
                            "kind": "bytes",
                            "data": base64.b64encode(event["bytes"]).decode("ascii"),
                        }
                    )

        async def _agent_to_browser() -> None:
            while True:
                msg = await queue.get()
                mtype = msg.get("type")
                if mtype == "ws_close":
                    code = int(msg.get("code") or 1000)
                    reason = str(msg.get("reason") or "")
                    await ws.close(code=code, reason=reason)
                    break
                if mtype == "ws_frame":
                    kind = msg.get("kind")
                    data = msg.get("data")
                    if kind == "bytes" and isinstance(data, str):
                        await ws.send_bytes(base64.b64decode(data))
                    elif isinstance(data, str):
                        await ws.send_text(data)

        t1 = asyncio.create_task(_browser_to_agent())
        t2 = asyncio.create_task(_agent_to_browser())
        try:
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            for d in done:
                exc = d.exception()
                if exc and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError)):
                    logger.debug("Relay WS stream %s ended: %s", stream_id, exc)
        finally:
            tunnel.ws_queues.pop(stream_id, None)
            if not tunnel.closed:
                try:
                    await tunnel.send_json({"type": "ws_close", "stream_id": stream_id})
                except Exception:
                    pass

    async def ws_device_sub(ws: WebSocket) -> None:
        device_id = ws.path_params["device_id"]
        sub_path = "ws/" + ws.path_params.get("subpath", "").lstrip("/")
        await _bridge_ws(ws, device_id, sub_path)

    async def ws_cookie_fallback(ws: WebSocket) -> None:
        device_id = (ws.cookies.get("strain_device") or "").strip()
        if not DEVICE_ID_RE.match(device_id):
            await ws.close(code=4400, reason="Device context missing")
            return
        await _bridge_ws(ws, device_id, "ws/" + ws.path_params.get("subpath", "").lstrip("/"))

    http_methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/", portal, methods=["GET"]),
        Route("/open", open_device, methods=["GET"]),
        WebSocketRoute("/relay/agent", ws_agent),
        WebSocketRoute("/d/{device_id}/ws/{subpath:path}", ws_device_sub),
        WebSocketRoute("/ws/{subpath:path}", ws_cookie_fallback),
        Route("/d/{device_id}", proxy_device_root, methods=http_methods),
        Route("/d/{device_id}/", proxy_device_root, methods=http_methods),
        Route("/d/{device_id}/{subpath:path}", proxy_device_sub, methods=http_methods),
        Route("/api/{subpath:path}", proxy_cookie_fallback, methods=http_methods),
        Route("/static/{subpath:path}", proxy_cookie_fallback, methods=["GET", "HEAD"]),
        Route("/manifest.webmanifest", proxy_cookie_fallback, methods=["GET"]),
        Route("/sw.js", proxy_cookie_fallback, methods=["GET"]),
    ]
    return Starlette(routes=routes)


async def asgi_dispatch_http(
    app: Starlette,
    *,
    method: str,
    path: str,
    query_string: str,
    scheme: str,
    headers: list[tuple[str, str]],
    body: bytes,
    extra_scope: dict[str, Any] | None = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """Dispatch an HTTP request in-process against a Starlette ASGI application."""
    encoded_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers]
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": scheme or "https",
        "path": path or "/",
        "raw_path": (path or "/").encode("latin-1"),
        "query_string": (query_string or "").encode("latin-1"),
        "root_path": "",
        "headers": encoded_headers,
        "client": ("127.0.0.1", 0),
        "server": ("strain.local", 8420),
        "app": app,
    }
    if extra_scope:
        scope.update(extra_scope)

    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: list[tuple[str, str]] = []
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status, resp_headers
        mtype = message.get("type")
        if mtype == "http.response.start":
            status = int(message.get("status") or 500)
            resp_headers = [
                (k.decode("latin-1"), v.decode("latin-1"))
                for k, v in (message.get("headers") or [])
            ]
        elif mtype == "http.response.body":
            chunk = message.get("body") or b""
            if chunk:
                chunks.append(chunk)

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


def build_agent_ws_url(relay_url: str, device_id: str) -> str:
    base = relay_url.strip().rstrip("/")
    if base.startswith("https://"):
        ws_base = "wss://" + base[len("https://") :]
    elif base.startswith("http://"):
        ws_base = "ws://" + base[len("http://") :]
    elif base.startswith(("ws://", "wss://")):
        ws_base = base
    else:
        ws_base = "wss://" + base
    query = urlencode({"device_id": device_id})
    return f"{ws_base}/relay/agent?{query}"


class RelayTunnelClient:
    """Maintains an outbound encrypted-ready tunnel from this workstation to the Render relay."""

    def __init__(self, app: Starlette, store: Any) -> None:
        self.app = app
        self.store = store
        self._stop_event = asyncio.Event()
        self._wake_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self.connected = False
        self.last_error = ""
        self.last_connected_at = ""
        self._ws: Any = None
        self._send_lock = asyncio.Lock()
        self._ws_streams: dict[str, tuple[asyncio.Queue[dict[str, Any]], asyncio.Task[None]]] = {}

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run_loop(), name="strain-relay-tunnel")

    def notify_config_changed(self) -> None:
        self._wake_event.set()
        ws = self._ws
        if ws is not None:
            asyncio.create_task(self._close_ws_quietly(ws))

    async def _close_ws_quietly(self, ws: Any) -> None:
        try:
            await ws.close()
        except Exception:
            pass

    async def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        ws = self._ws
        if ws is not None:
            await self._close_ws_quietly(ws)
        for stream_id, (q, task) in list(self._ws_streams.items()):
            q.put_nowait({"type": "websocket.disconnect", "code": 1001})
            task.cancel()
        self._ws_streams.clear()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except BaseException:
                pass
        self.connected = False

    def status_dict(self) -> dict[str, Any]:
        cfg = self.store.get_relay()
        return {
            "enabled": cfg.enabled,
            "connected": self.connected,
            "relay_url": cfg.relay_url,
            "device_id": cfg.device_id,
            "remote_base_url": f"{cfg.relay_url.rstrip('/')}/d/{cfg.device_id}/" if cfg.relay_url else "",
            "last_error": self.last_error,
            "last_connected_at": self.last_connected_at,
        }

    async def _send_json(self, payload: dict[str, Any]) -> None:
        ws = self._ws
        if ws is None:
            return
        raw = json.dumps(payload, separators=(",", ":"))
        async with self._send_lock:
            await ws.send(raw)

    async def _handle_http_req(self, msg: dict[str, Any]) -> None:
        req_id = str(msg.get("id") or "")
        if not req_id:
            return
        try:
            method = str(msg.get("method") or "GET")
            path = str(msg.get("path") or "/")
            query = str(msg.get("query") or "")
            scheme = str(msg.get("scheme") or "https")
            raw_headers = msg.get("headers") or []
            headers = [(str(item[0]), str(item[1])) for item in raw_headers if len(item) == 2]
            body_b64 = str(msg.get("body_b64") or "")
            body = base64.b64decode(body_b64) if body_b64 else b""
            status, resp_headers, resp_body = await asgi_dispatch_http(
                self.app,
                method=method,
                path=path,
                query_string=query,
                scheme=scheme,
                headers=headers,
                body=body,
                extra_scope={"strain_from_relay": True},
            )
            await self._send_json(
                {
                    "type": "http_res",
                    "id": req_id,
                    "status": status,
                    "headers": [[k, v] for k, v in resp_headers],
                    "body_b64": base64.b64encode(resp_body).decode("ascii") if resp_body else "",
                }
            )
        except Exception as exc:
            logger.debug("Relay HTTP dispatch error: %s", exc)
            try:
                await self._send_json(
                    {
                        "type": "http_res",
                        "id": req_id,
                        "status": 502,
                        "headers": [["content-type", "application/json"]],
                        "body_b64": base64.b64encode(
                            json.dumps({"error": f"Workstation dispatch error: {exc}"}).encode("utf-8")
                        ).decode("ascii"),
                    }
                )
            except Exception:
                pass

    async def _handle_ws_open(self, msg: dict[str, Any]) -> None:
        stream_id = str(msg.get("stream_id") or "")
        if not stream_id:
            return
        path = str(msg.get("path") or "/")
        query = str(msg.get("query") or "")
        scheme = "wss" if str(msg.get("scheme") or "https").lower() == "https" else "ws"
        raw_headers = msg.get("headers") or []
        encoded_headers = [
            (str(item[0]).lower().encode("latin-1"), str(item[1]).encode("latin-1"))
            for item in raw_headers
            if len(item) == 2
        ]
        in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)

        async def _run_local_ws() -> None:
            accepted = False
            scope: dict[str, Any] = {
                "type": "websocket",
                "asgi": {"version": "3.0", "spec_version": "2.3"},
                "http_version": "1.1",
                "scheme": scheme,
                "path": path,
                "raw_path": path.encode("latin-1"),
                "query_string": query.encode("latin-1"),
                "root_path": "",
                "headers": encoded_headers,
                "client": ("127.0.0.1", 0),
                "server": ("strain.local", 8420),
                "subprotocols": [],
                "app": self.app,
                "strain_from_relay": True,
            }
            connect_delivered = False

            async def receive() -> dict[str, Any]:
                nonlocal connect_delivered
                if not connect_delivered:
                    connect_delivered = True
                    return {"type": "websocket.connect"}
                return await in_q.get()

            async def send(message: dict[str, Any]) -> None:
                nonlocal accepted
                mtype = message.get("type")
                if mtype == "websocket.accept":
                    accepted = True
                    await self._send_json({"type": "ws_ready", "stream_id": stream_id, "ok": True})
                elif mtype == "websocket.send":
                    if message.get("text") is not None:
                        await self._send_json(
                            {
                                "type": "ws_frame",
                                "stream_id": stream_id,
                                "kind": "text",
                                "data": message["text"],
                            }
                        )
                    elif message.get("bytes") is not None:
                        await self._send_json(
                            {
                                "type": "ws_frame",
                                "stream_id": stream_id,
                                "kind": "bytes",
                                "data": base64.b64encode(message["bytes"]).decode("ascii"),
                            }
                        )
                elif mtype == "websocket.close":
                    if not accepted:
                        await self._send_json(
                            {
                                "type": "ws_ready",
                                "stream_id": stream_id,
                                "ok": False,
                                "error": str(message.get("reason") or "Closed before accept"),
                            }
                        )
                    else:
                        await self._send_json(
                            {
                                "type": "ws_close",
                                "stream_id": stream_id,
                                "code": int(message.get("code") or 1000),
                                "reason": str(message.get("reason") or ""),
                            }
                        )

            try:
                await self.app(scope, receive, send)
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                if not accepted:
                    try:
                        await self._send_json(
                            {
                                "type": "ws_ready",
                                "stream_id": stream_id,
                                "ok": False,
                                "error": str(exc),
                            }
                        )
                    except Exception:
                        pass
            finally:
                self._ws_streams.pop(stream_id, None)

        task = asyncio.create_task(_run_local_ws())
        self._ws_streams[stream_id] = (in_q, task)

    async def _run_loop(self) -> None:
        from strain.config import utc_now_iso

        backoff = 1.0
        while not self._stop_event.is_set():
            self._wake_event.clear()
            cfg = self.store.get_relay()
            if not cfg.enabled or not cfg.relay_url or not cfg.device_id or not cfg.agent_secret:
                self.connected = False
                try:
                    await asyncio.wait_for(self._wake_event.wait(), timeout=5.0)
                except TimeoutError:
                    pass
                continue

            ws_url = build_agent_ws_url(cfg.relay_url, cfg.device_id)
            headers = {
                "x-strain-agent-secret": cfg.agent_secret,
            }
            if cfg.shared_secret:
                headers["x-strain-relay-secret"] = cfg.shared_secret

            try:
                async with websockets.connect(
                    ws_url,
                    additional_headers=headers,
                    open_timeout=15,
                    ping_interval=20,
                    ping_timeout=20,
                    max_size=MAX_PROXY_BODY_BYTES,
                ) as ws:
                    self._ws = ws
                    self.connected = True
                    self.last_error = ""
                    self.last_connected_at = utc_now_iso()
                    backoff = 1.0
                    logger.info("Connected to Strain relay %s as %s", cfg.relay_url, cfg.device_id)

                    while not self._stop_event.is_set():
                        raw_text = await ws.recv()
                        if isinstance(raw_text, bytes):
                            raw_text = raw_text.decode("utf-8", errors="replace")
                        try:
                            msg = json.loads(raw_text)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(msg, dict):
                            continue
                        mtype = msg.get("type")
                        if mtype == "ping":
                            await self._send_json({"type": "pong"})
                        elif mtype == "http_req":
                            asyncio.create_task(self._handle_http_req(msg))
                        elif mtype == "ws_open":
                            await self._handle_ws_open(msg)
                        elif mtype == "ws_frame":
                            sid = str(msg.get("stream_id") or "")
                            entry = self._ws_streams.get(sid)
                            if entry is not None:
                                in_q, _ = entry
                                kind = msg.get("kind")
                                data = msg.get("data")
                                if kind == "bytes" and isinstance(data, str):
                                    await in_q.put(
                                        {"type": "websocket.receive", "bytes": base64.b64decode(data)}
                                    )
                                elif isinstance(data, str):
                                    await in_q.put({"type": "websocket.receive", "text": data})
                        elif mtype == "ws_close":
                            sid = str(msg.get("stream_id") or "")
                            entry = self._ws_streams.pop(sid, None)
                            if entry is not None:
                                in_q, task = entry
                                await in_q.put(
                                    {
                                        "type": "websocket.disconnect",
                                        "code": int(msg.get("code") or 1000),
                                    }
                                )
                                task.cancel()
            except asyncio.CancelledError:
                break
            except (ConnectionClosed, OSError, Exception) as exc:
                self.connected = False
                self.last_error = str(exc)
                logger.warning("Relay tunnel disconnected (%s); retrying in %.1fs", exc, backoff)
            finally:
                self._ws = None
                self.connected = False
                for sid, (in_q, task) in list(self._ws_streams.items()):
                    in_q.put_nowait({"type": "websocket.disconnect", "code": 1001})
                    task.cancel()
                self._ws_streams.clear()

            if self._stop_event.is_set():
                break
            try:
                await asyncio.wait_for(self._wake_event.wait(), timeout=backoff)
            except TimeoutError:
                pass
            backoff = min(backoff * 2.0, 30.0)


# Default ASGI entrypoint for `uvicorn strain.relay:render_app --host 0.0.0.0 --port $PORT`
render_app = create_relay_app()
app = render_app
