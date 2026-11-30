"""Persistent XDG configuration, peer registry, and authentication state for Strain."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def default_state_dir() -> Path:
    """Resolve persistent XDG state directory (overrideable via `STRAIN_STATE_DIR`)."""
    override = os.environ.get("STRAIN_STATE_DIR")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "state"
    return base / "strain"


class WolTarget(BaseModel):
    """Saved Wake-on-LAN target host."""

    name: str
    mac: str
    broadcast: str = "255.255.255.255"
    port: int = 9


class WireGuardPeer(BaseModel):
    """Self-hosted WireGuard peer metadata (no third-party coordinator)."""

    name: str
    address: str
    public_key: str
    preshared_key: str
    client_private_key: str
    dns: str = ""
    allowed_ips: str = "10.66.0.0/24"
    persistent_keepalive: int = 25
    created_at: str = Field(default_factory=utc_now_iso)


class WireGuardServerState(BaseModel):
    """Self-hosted WireGuard server interface configuration."""

    interface: str = "wg0"
    address: str = "10.66.0.1/24"
    listen_port: int = 51820
    endpoint: str = ""
    private_key: str = ""
    public_key: str = ""
    peers: list[WireGuardPeer] = Field(default_factory=list)
    updated_at: str = Field(default_factory=utc_now_iso)


class AppConfig(BaseModel):
    """User configuration persisted locally in 0600 JSON."""

    projects: list[str] = Field(default_factory=list)
    active_project: str | None = None
    wol_targets: list[WolTarget] = Field(default_factory=list)
    wireguard: WireGuardServerState | None = None


def atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    """Atomically write text to `path`, creating parent directories and applying mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, payload: dict[str, Any], mode: int | None = 0o600) -> None:
    """Atomically serialize JSON to `path`."""
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    atomic_write_text(path, text, mode=mode)


def _read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


class StateStore:
    """Manages local Strain configuration, pairing bearer tokens, and certs/WG directories."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = state_dir or default_state_dir()
        self.config_path = self.state_dir / "config.json"
        self.auth_path = self.state_dir / "auth.json"
        self.certs_dir = self.state_dir / "certs"
        self.wg_dir = self.state_dir / "wireguard"

    def load_config(self) -> AppConfig:
        """Load persisted `AppConfig` or return defaults."""
        raw = _read_json(self.config_path)
        return AppConfig.model_validate(raw) if raw else AppConfig()

    def save_config(self, config: AppConfig) -> AppConfig:
        """Persist `AppConfig` atomically with `0600` permissions."""
        atomic_write_json(self.config_path, config.model_dump(), mode=0o600)
        return config

    def add_project(self, project_path: str, activate: bool = True) -> AppConfig:
        """Register a validated workspace path and optionally make it active."""
        resolved = str(Path(project_path).expanduser().resolve())
        cfg = self.load_config()
        if resolved not in cfg.projects:
            cfg.projects.append(resolved)
        if activate or cfg.active_project is None:
            cfg.active_project = resolved
        return self.save_config(cfg)

    def remove_project(self, project_path: str) -> AppConfig:
        """Remove a workspace path from the saved registry."""
        resolved = str(Path(project_path).expanduser().resolve())
        cfg = self.load_config()
        cfg.projects = [p for p in cfg.projects if p != resolved and p != project_path]
        if cfg.active_project in {resolved, project_path}:
            cfg.active_project = cfg.projects[0] if cfg.projects else None
        return self.save_config(cfg)

    def upsert_wol_target(self, target: WolTarget) -> AppConfig:
        """Create or update a named Wake-on-LAN target."""
        cfg = self.load_config()
        cfg.wol_targets = [t for t in cfg.wol_targets if t.name != target.name]
        cfg.wol_targets.append(target)
        return self.save_config(cfg)

    def delete_wol_target(self, name: str) -> AppConfig:
        """Delete a named Wake-on-LAN target if present."""
        cfg = self.load_config()
        cfg.wol_targets = [t for t in cfg.wol_targets if t.name != name]
        return self.save_config(cfg)

    def get_or_create_token(self) -> str:
        """Return active pairing bearer token, creating a `0600` auth file if needed."""
        env_token = os.environ.get("STRAIN_TOKEN")
        if env_token:
            return env_token
        raw = _read_json(self.auth_path)
        token = raw.get("token")
        if isinstance(token, str) and len(token) >= 24:
            return token
        return self.rotate_token()

    def rotate_token(self) -> str:
        """Generate and store a fresh high-entropy pairing token (`0600`)."""
        token = secrets.token_urlsafe(32)
        payload = {
            "token": token,
            "sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "created_at": utc_now_iso(),
        }
        atomic_write_json(self.auth_path, payload, mode=0o600)
        return token

    def verify_token(self, candidate: str | None) -> bool:
        """Verify candidate bearer token using constant-time comparison."""
        if not candidate:
            return False
        expected = self.get_or_create_token()
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))

    def session_cookie_value(self) -> str:
        """Derive a deterministic HMAC session cookie value from the active token."""
        token = self.get_or_create_token().encode("utf-8")
        return hmac.new(token, b"strain-mobile-session-v2", hashlib.sha256).hexdigest()

    def verify_session_cookie(self, candidate: str | None) -> bool:
        """Verify browser session cookie against derived HMAC digest."""
        if not candidate:
            return False
        expected = self.session_cookie_value()
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))
