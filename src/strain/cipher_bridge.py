"""Loopback-only bridge & local supervisor connecting Strain with CIPHER."""

from __future__ import annotations

import ipaddress
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

DEFAULT_CIPHER_URL = "http://127.0.0.1:5000"


class CipherPrivacyError(ValueError):
    """Raised when a configured CIPHER URL is non-loopback."""


class CipherUnavailableError(RuntimeError):
    """Raised when local CIPHER cannot be reached."""


def validate_local_cipher_url(raw_url: str | None = None) -> str:
    """Enforce strictly local loopback communication between Strain and CIPHER."""
    url = (raw_url or os.environ.get("STRAIN_CIPHER_URL") or DEFAULT_CIPHER_URL).strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise CipherPrivacyError(f"Unsupported CIPHER URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise CipherPrivacyError("CIPHER URL host cannot be empty.")
    if host == "localhost":
        return url
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise CipherPrivacyError(
            f"Refusing remote CIPHER host {host!r}. Strain-to-CIPHER bridge is loopback-only."
        ) from exc
    if not ip.is_loopback:
        raise CipherPrivacyError(
            f"Refusing non-loopback CIPHER IP {host!r}. Strain-to-CIPHER bridge is loopback-only."
        )
    return url


def discover_cipher_dir(explicit: str | Path | None = None) -> Path | None:
    """Locate the local CIPHER project directory if present on this laptop."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_dir = os.environ.get("STRAIN_CIPHER_DIR")
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    # Sibling of Strain repo or ~/For Ide/CIPHER
    strain_root = Path(__file__).resolve().parents[2]
    candidates.append(strain_root.parent / "CIPHER")
    candidates.append(Path.home() / "For Ide" / "CIPHER")
    candidates.append(Path.home() / "CIPHER")

    for cand in candidates:
        res = cand.resolve()
        if (res / "server.py").is_file() and ((res / "cipher_loop.py").is_file() or (res / "cipher_llm.py").is_file()):
            return res
    return None


class CipherBridge:
    """Thread/async-friendly loopback client and local supervisor for CIPHER."""

    def __init__(
        self,
        base_url: str | None = None,
        cipher_dir: str | Path | None = None,
        log_dir: Path | None = None,
    ) -> None:
        self.base_url = validate_local_cipher_url(base_url)
        self.cipher_dir = discover_cipher_dir(cipher_dir)
        self.log_dir = log_dir
        self._proc: subprocess.Popen[Any] | None = None

    def _python_for_cipher(self, cdir: Path) -> str:
        venv_py = cdir / ".venv" / "bin" / "python"
        if venv_py.is_file():
            return str(venv_py)
        return sys.executable

    def _is_child_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _request_sync(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        timeout: float = 8.0,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self.base_url}{path}"
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.request(method, url, json=json_body)
            data = resp.json() if resp.content else {}
            if not isinstance(data, dict):
                data = {"data": data}
            return resp.status_code, data
        except httpx.HTTPError as exc:
            raise CipherUnavailableError(
                f"Local CIPHER is offline at {self.base_url}: {exc}"
            ) from exc

    async def _request_async(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        timeout: float = 8.0,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self.base_url}{path}"
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.request(method, url, json=json_body)
            data = resp.json() if resp.content else {}
            if not isinstance(data, dict):
                data = {"data": data}
            return resp.status_code, data
        except httpx.HTTPError as exc:
            raise CipherUnavailableError(
                f"Local CIPHER is offline at {self.base_url}: {exc}"
            ) from exc

    def status_sync(self) -> dict[str, Any]:
        cdir = self.cipher_dir or discover_cipher_dir()
        try:
            code, health = self._request_sync("GET", "/health", timeout=2.5)
            return {
                "online": code < 500 and health.get("status") == "ok",
                "endpoint": self.base_url,
                "cipher_dir": str(cdir) if cdir else None,
                "managed_by_strain": self._is_child_running(),
                "managed_pid": self._proc.pid if self._is_child_running() and self._proc else None,
                "health": health,
                "error": None,
            }
        except CipherUnavailableError as exc:
            return {
                "online": False,
                "endpoint": self.base_url,
                "cipher_dir": str(cdir) if cdir else None,
                "managed_by_strain": self._is_child_running(),
                "managed_pid": self._proc.pid if self._is_child_running() and self._proc else None,
                "health": None,
                "error": str(exc),
            }

    async def status(self) -> dict[str, Any]:
        cdir = self.cipher_dir or discover_cipher_dir()
        try:
            code, health = await self._request_async("GET", "/health", timeout=2.5)
            return {
                "online": code < 500 and health.get("status") == "ok",
                "endpoint": self.base_url,
                "cipher_dir": str(cdir) if cdir else None,
                "managed_by_strain": self._is_child_running(),
                "managed_pid": self._proc.pid if self._is_child_running() and self._proc else None,
                "health": health,
                "error": None,
            }
        except CipherUnavailableError as exc:
            return {
                "online": False,
                "endpoint": self.base_url,
                "cipher_dir": str(cdir) if cdir else None,
                "managed_by_strain": self._is_child_running(),
                "managed_pid": self._proc.pid if self._is_child_running() and self._proc else None,
                "health": None,
                "error": str(exc),
            }

    def start_local(self, wait_seconds: float = 8.0) -> dict[str, Any]:
        """Start CIPHER locally on loopback if not already running."""
        st = self.status_sync()
        if st["online"]:
            return {"started": False, "already_running": True, **st}

        cdir = self.cipher_dir or discover_cipher_dir()
        if not cdir:
            raise FileNotFoundError(
                "Could not locate CIPHER directory (`server.py` + `cipher_loop.py`). Set STRAIN_CIPHER_DIR."
            )

        from strain.laptop import desktop_env

        parsed = urlparse(self.base_url)
        host = parsed.hostname or "127.0.0.1"
        port = str(parsed.port or 5000)
        py = self._python_for_cipher(cdir)

        env = desktop_env()
        env["CIPHER_HOST"] = host
        env["CIPHER_PORT"] = port

        log_handle = subprocess.DEVNULL
        opened_file = None
        if self.log_dir is not None:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.log_dir / "cipher.log"
            opened_file = log_path.open("a", encoding="utf-8")
            log_handle = opened_file

        try:
            self._proc = subprocess.Popen(
                [py, str(cdir / "server.py"), "--host", host, "--port", port],
                cwd=str(cdir),
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        finally:
            if opened_file is not None:
                opened_file.close()

        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"CIPHER exited immediately with code {self._proc.returncode}.")
            cur = self.status_sync()
            if cur["online"]:
                return {"started": True, "already_running": False, **cur}
            time.sleep(0.25)

        return {"started": True, "already_running": False, **self.status_sync()}

    def stop_local(self) -> dict[str, Any]:
        """Stop a CIPHER process that Strain launched."""
        if not self._is_child_running() or self._proc is None:
            return {"stopped": False, "note": "No Strain-managed CIPHER child process is running."}
        pid = self._proc.pid
        self._proc.terminate()
        try:
            self._proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=2)
        self._proc = None
        return {"stopped": True, "pid": pid}

    async def chat(self, message: str, model: str | None = None) -> tuple[int, dict[str, Any]]:
        body: dict[str, Any] = {"message": message}
        if model:
            body["model"] = model
        return await self._request_async("POST", "/chat", json_body=body, timeout=120.0)

    async def reset_chat(self) -> tuple[int, dict[str, Any]]:
        return await self._request_async("POST", "/reset", timeout=5.0)

    async def llm_models(self) -> tuple[int, dict[str, Any]]:
        return await self._request_async("GET", "/api/v1/llm/models", timeout=5.0)

    async def set_llm_config(self, chat_model: str | None = None, critic_model: str | None = None) -> tuple[int, dict[str, Any]]:
        return await self._request_async(
            "POST",
            "/api/v1/llm/config",
            json_body={"chat_model": chat_model, "critic_model": critic_model},
            timeout=5.0,
        )

    async def list_traps(self) -> tuple[int, dict[str, Any]]:
        return await self._request_async("GET", "/traps", timeout=5.0)

    async def run_trap(self, name: str) -> tuple[int, dict[str, Any]]:
        return await self._request_async("POST", f"/traps/{quote(name, safe='')}/run", timeout=10.0)

    async def close_trap(self, name: str) -> tuple[int, dict[str, Any]]:
        return await self._request_async("POST", f"/traps/{quote(name, safe='')}/close", timeout=10.0)

    async def list_loops(self) -> tuple[int, dict[str, Any]]:
        return await self._request_async("GET", "/api/v1/loops", timeout=5.0)

    async def start_loop(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return await self._request_async("POST", "/api/v1/loops", json_body=payload, timeout=120.0 if payload.get("sync") else 15.0)

    async def get_loop(self, loop_id: str) -> tuple[int, dict[str, Any]]:
        return await self._request_async("GET", f"/api/v1/loops/{quote(loop_id, safe='')}", timeout=5.0)

    async def cancel_loop(self, loop_id: str) -> tuple[int, dict[str, Any]]:
        return await self._request_async("POST", f"/api/v1/loops/{quote(loop_id, safe='')}/cancel", timeout=5.0)
