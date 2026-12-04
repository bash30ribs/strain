"""Persistent XDG configuration, privacy policy, relay config, audit & feedback storage."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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


class PrivacyPolicy(BaseModel):
    """Granular user privacy controls enforced locally on every request."""

    camera_enabled: bool = True
    remote_unlock_enabled: bool = True
    files_read_enabled: bool = True
    files_write_enabled: bool = True
    clipboard_enabled: bool = True
    require_e2e_for_relay: bool = True
    camera_notify: bool = False


class RelayConfig(BaseModel):
    """Outbound Render / cross-network relay configuration."""

    enabled: bool = False
    relay_url: str = ""
    device_id: str = ""
    agent_secret: str = ""
    shared_secret: str = ""
    updated_at: str = Field(default_factory=utc_now_iso)


class AppConfig(BaseModel):
    """User configuration persisted locally in 0600 JSON."""

    projects: list[str] = Field(default_factory=list)
    active_project: str | None = None
    wol_targets: list[WolTarget] = Field(default_factory=list)
    wireguard: WireGuardServerState | None = None
    privacy: PrivacyPolicy = Field(default_factory=PrivacyPolicy)
    relay: RelayConfig = Field(default_factory=RelayConfig)


def normalize_relay_url(raw_url: str) -> str:
    """Validate and normalize a relay base URL (`https://...` or loopback `http://`)."""
    text = (raw_url or "").strip().rstrip("/")
    if not text:
        return ""
    parsed = urlparse(text)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise ValueError("Relay URL must start with https:// (or http:// for local testing).")
    if parsed.scheme == "http":
        host = (parsed.hostname or "").lower()
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Remote relays must use https:// to protect transport privacy.")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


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
    """Manages local Strain configuration, pairing tokens, certs/WG, privacy audit, and feedback."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = state_dir or default_state_dir()
        self.config_path = self.state_dir / "config.json"
        self.auth_path = self.state_dir / "auth.json"
        self.feedback_path = self.state_dir / "feedback.json"
        self.audit_path = self.state_dir / "audit.json"
        self.certs_dir = self.state_dir / "certs"
        self.wg_dir = self.state_dir / "wireguard"
        self._io_lock = threading.Lock()

    def load_config(self) -> AppConfig:
        """Load persisted `AppConfig` or return defaults."""
        raw = _read_json(self.config_path)
        return AppConfig.model_validate(raw) if raw else AppConfig()

    def save_config(self, config: AppConfig) -> AppConfig:
        """Persist `AppConfig` atomically with `0600` permissions."""
        with self._io_lock:
            atomic_write_json(self.config_path, config.model_dump(), mode=0o600)
        return config

    def get_privacy(self) -> PrivacyPolicy:
        """Return active privacy policy."""
        return self.load_config().privacy

    def update_privacy(self, **changes: Any) -> PrivacyPolicy:
        """Update privacy policy fields atomically."""
        cfg = self.load_config()
        valid_fields = set(PrivacyPolicy.model_fields.keys())
        updates = {k: bool(v) for k, v in changes.items() if k in valid_fields and v is not None}
        cfg.privacy = cfg.privacy.model_copy(update=updates)
        self.save_config(cfg)
        return cfg.privacy

    def get_relay(self) -> RelayConfig:
        """Return saved outbound relay settings."""
        return self.load_config().relay

    def configure_relay(
        self,
        *,
        relay_url: str,
        enabled: bool = True,
        shared_secret: str | None = None,
        rotate_device: bool = False,
    ) -> RelayConfig:
        """Persist outbound relay settings with unique device_id and agent_secret."""
        norm_url = normalize_relay_url(relay_url)
        if enabled and not norm_url:
            raise ValueError("Provide a valid Render/relay https:// URL when enabling relay.")
        cfg = self.load_config()
        cur = cfg.relay
        device_id = (
            secrets.token_hex(8)
            if (rotate_device or not cur.device_id)
            else cur.device_id
        )
        agent_secret = (
            secrets.token_urlsafe(32)
            if (rotate_device or not cur.agent_secret)
            else cur.agent_secret
        )
        cfg.relay = RelayConfig(
            enabled=enabled and bool(norm_url),
            relay_url=norm_url,
            device_id=device_id,
            agent_secret=agent_secret,
            shared_secret=cur.shared_secret if shared_secret is None else shared_secret.strip(),
            updated_at=utc_now_iso(),
        )
        self.save_config(cfg)
        return cfg.relay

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
        with self._io_lock:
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

    def append_feedback(
        self,
        *,
        category: str,
        rating: int,
        keep_notes: str,
        change_notes: str,
    ) -> dict[str, Any]:
        """Store user product feedback locally in `0600` JSON (zero third-party telemetry)."""
        item = {
            "id": uuid.uuid4().hex[:10],
            "created_at": utc_now_iso(),
            "category": category.strip() or "other",
            "rating": max(1, min(5, int(rating))),
            "keep_notes": keep_notes.strip()[:1000],
            "change_notes": change_notes.strip()[:1000],
        }
        with self._io_lock:
            cur = _read_json(self.feedback_path)
            items = cur.get("items") if isinstance(cur.get("items"), list) else []
            items.insert(0, item)
            atomic_write_json(self.feedback_path, {"items": items[:500]}, mode=0o600)
        return item

    def list_feedback(self, limit: int = 50) -> list[dict[str, Any]]:
        """List stored user feedback entries, newest first."""
        raw = _read_json(self.feedback_path)
        items = raw.get("items") if isinstance(raw.get("items"), list) else []
        return [it for it in items[: max(1, min(limit, 500))] if isinstance(it, dict)]

    def delete_feedback(self, feedback_id: str) -> bool:
        """Delete a stored feedback item by id."""
        with self._io_lock:
            cur = _read_json(self.feedback_path)
            items = cur.get("items") if isinstance(cur.get("items"), list) else []
            filtered = [it for it in items if isinstance(it, dict) and it.get("id") != feedback_id]
            if len(filtered) == len(items):
                return False
            atomic_write_json(self.feedback_path, {"items": filtered}, mode=0o600)
        return True

    def append_audit(
        self,
        *,
        action: str,
        outcome: str = "allowed",
        transport: str = "direct",
        e2e: bool = False,
        detail: str = "",
    ) -> dict[str, Any]:
        """Record sanitized security & privacy access event locally (`0600`)."""
        entry = {
            "id": uuid.uuid4().hex[:10],
            "ts": utc_now_iso(),
            "action": action[:64],
            "outcome": outcome[:24],
            "transport": transport[:24],
            "e2e": bool(e2e),
            "detail": detail[:160],
        }
        with self._io_lock:
            cur = _read_json(self.audit_path)
            items = cur.get("items") if isinstance(cur.get("items"), list) else []
            items.insert(0, entry)
            atomic_write_json(self.audit_path, {"items": items[:400]}, mode=0o600)
        return entry

    def list_audit(self, limit: int = 60) -> list[dict[str, Any]]:
        """List recent sanitized security/privacy audit events."""
        raw = _read_json(self.audit_path)
        items = raw.get("items") if isinstance(raw.get("items"), list) else []
        return [it for it in items[: max(1, min(limit, 400))] if isinstance(it, dict)]
