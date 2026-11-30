"""Safe full-host laptop access helpers for Strain remote operations."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from strain.sessions import start_tmux_session

MAX_EDIT_BYTES = 512_000
MAX_PREVIEW_BYTES = 200_000
_SAFE_APP_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")

_APP_ALIASES: dict[str, list[str]] = {
    "terminal": ["kitty", "alacritty", "wezterm", "foot", "gnome-terminal", "konsole", "xterm"],
    "browser": ["firefox", "chromium", "google-chrome", "brave", "vivaldi"],
    "files": ["thunar", "dolphin", "nautilus", "nemo", "pcmanfm"],
    "editor": ["code", "codium", "zed", "nvim", "kate", "gedit"],
    "antigravity": ["agy", "antigravity"],
}


class LaptopPathError(ValueError):
    """Raised when a requested path is invalid or escapes the allowed home root."""


class LaptopPermissionError(PermissionError):
    """Raised when an operation targets a protected secret or restricted process."""


def _home_root(home_dir: Path | None = None) -> Path:
    return (home_dir or Path.home()).expanduser().resolve()


def _is_relative_to(path: Path, base: Path) -> bool:
    return path == base or base in path.parents


def is_secret_path(target: Path, home_dir: Path | None = None) -> bool:
    """Return True if *target* holds credentials, private keys, or sensitive env secrets."""
    root = _home_root(home_dir)
    resolved = target.expanduser().resolve()
    name = resolved.name

    if name == ".env" or (name.startswith(".env.") and name not in {".env.example", ".env.sample", ".env.template"}):
        return True
    if name in {".netrc", ".git-credentials", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}:
        return True
    if name.startswith("id_") and name.endswith((".pem", ".key")):
        return True
    if name.endswith((".pem", ".key", ".p12", ".pfx", ".kdbx")) and ".local/state/strain" not in resolved.as_posix():
        return True

    protected_dirs = [
        root / ".ssh",
        root / ".gnupg",
        root / ".local" / "state" / "strain",
        root / ".aws",
        root / ".kube",
    ]
    for pdir in protected_dirs:
        pdir_res = pdir.resolve()
        if _is_relative_to(resolved, pdir_res):
            return True

    docker_cfg = (root / ".docker" / "config.json").resolve()
    if resolved == docker_cfg:
        return True

    return False


def resolve_home_path(raw_path: str | None = None, home_dir: Path | None = None) -> Path:
    """Resolve *raw_path* inside *home_dir*, blocking traversal and symlink escapes."""
    root = _home_root(home_dir)
    text = (raw_path or "").strip()
    if not text or text == "~":
        candidate = root
    else:
        expanded = Path(text).expanduser()
        candidate = expanded if expanded.is_absolute() else (root / expanded)
    resolved = candidate.resolve()
    if not _is_relative_to(resolved, root):
        raise LaptopPathError(f"Path '{resolved}' is outside allowed user root '{root}'.")
    return resolved


def _iso_mtime(stat_res: os.stat_result) -> str:
    return datetime.fromtimestamp(stat_res.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")


def list_directory(
    raw_path: str | None = None,
    *,
    home_dir: Path | None = None,
    include_hidden: bool = False,
    limit: int = 400,
) -> dict[str, Any]:
    """List directory contents inside the user's home directory."""
    root = _home_root(home_dir)
    target = resolve_home_path(raw_path, home_dir=root)
    if not target.exists():
        raise FileNotFoundError(f"Directory not found: {target}")
    if not target.is_dir():
        raise LaptopPathError(f"Not a directory: {target}")
    if is_secret_path(target, home_dir=root):
        raise LaptopPermissionError(f"Protected credential directory cannot be browsed remotely: {target}")

    breadcrumbs: list[dict[str, str]] = [{"name": "~", "path": str(root)}]
    if target != root:
        rel_parts = target.relative_to(root).parts
        acc = root
        for part in rel_parts:
            acc = acc / part
            breadcrumbs.append({"name": part, "path": str(acc)})

    entries: list[dict[str, Any]] = []
    try:
        children = list(target.iterdir())
    except PermissionError as exc:
        raise LaptopPermissionError(f"Permission denied listing {target}") from exc

    children.sort(key=lambda p: (not p.is_dir(), p.name.lower()))
    truncated = False
    for child in children:
        if not include_hidden and child.name.startswith("."):
            continue
        if len(entries) >= limit:
            truncated = True
            break
        is_link = child.is_symlink()
        try:
            st = child.lstat() if is_link else child.stat()
            size = int(st.st_size)
            mtime = _iso_mtime(st)
        except OSError:
            size = 0
            mtime = ""
        try:
            resolved_child = child.resolve()
            outside = not _is_relative_to(resolved_child, root)
        except OSError:
            outside = True
        blocked = outside or is_secret_path(child, home_dir=root)
        is_dir = False if outside else child.is_dir()
        entries.append(
            {
                "name": child.name,
                "path": str(child),
                "is_dir": is_dir,
                "is_symlink": is_link,
                "size": size,
                "modified_at": mtime,
                "blocked": blocked,
            }
        )

    parent = str(target.parent) if target != root else None
    return {
        "root": str(root),
        "path": str(target),
        "parent": parent,
        "breadcrumbs": breadcrumbs,
        "entries": entries,
        "truncated": truncated,
    }


def read_file_preview(
    raw_path: str,
    *,
    home_dir: Path | None = None,
    max_bytes: int = MAX_PREVIEW_BYTES,
) -> dict[str, Any]:
    """Read a non-secret UTF-8/text file preview safely within *home_dir*."""
    root = _home_root(home_dir)
    target = resolve_home_path(raw_path, home_dir=root)
    if not target.exists():
        raise FileNotFoundError(f"File not found: {target}")
    if target.is_dir():
        raise LaptopPathError(f"Cannot preview directory as file: {target}")
    if is_secret_path(target, home_dir=root):
        raise LaptopPermissionError(f"Refusing to expose protected secret file: {target.name}")

    st = target.stat()
    size = int(st.st_size)
    with target.open("rb") as handle:
        raw = handle.read(max_bytes + 1)

    truncated = len(raw) > max_bytes
    sample = raw[:max_bytes]
    if b"\x00" in sample:
        return {
            "path": str(target),
            "name": target.name,
            "size": size,
            "binary": True,
            "editable": False,
            "truncated": truncated,
            "content": "",
            "note": "Binary file preview disabled.",
        }

    text = sample.decode("utf-8", errors="replace")
    return {
        "path": str(target),
        "name": target.name,
        "size": size,
        "binary": False,
        "editable": not truncated and size <= MAX_EDIT_BYTES,
        "truncated": truncated,
        "content": text,
        "note": None,
    }


def write_text_file(
    raw_path: str,
    content: str,
    *,
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Atomically write UTF-8 text to a non-secret file inside *home_dir*."""
    root = _home_root(home_dir)
    text = (raw_path or "").strip()
    if not text:
        raise LaptopPathError("File path cannot be empty.")

    expanded = Path(text).expanduser()
    raw_candidate = expanded if expanded.is_absolute() else (root / expanded)
    parent_resolved = raw_candidate.parent.resolve()
    if not _is_relative_to(parent_resolved, root):
        raise LaptopPathError(f"Parent directory '{parent_resolved}' escapes home root '{root}'.")
    if not parent_resolved.is_dir():
        raise FileNotFoundError(f"Parent directory does not exist: {parent_resolved}")

    target = parent_resolved / raw_candidate.name
    if target.exists():
        resolved_target = target.resolve()
        if not _is_relative_to(resolved_target, root):
            raise LaptopPathError("Refusing to write through symlink outside home directory.")
        if resolved_target.is_dir():
            raise LaptopPathError(f"Target path is a directory: {target}")
        if resolved_target.stat().st_size > MAX_EDIT_BYTES:
            raise LaptopPathError(f"File exceeds remote inline edit limit ({MAX_EDIT_BYTES} bytes).")
        target = resolved_target

    if is_secret_path(target, home_dir=root) or ".git" in target.parts:
        raise LaptopPermissionError(f"Refusing to modify protected path: {target.name}")

    encoded = content.encode("utf-8")
    if len(encoded) > MAX_EDIT_BYTES:
        raise LaptopPathError(f"Payload exceeds {MAX_EDIT_BYTES} byte inline write limit.")

    existing_mode = target.stat().st_mode & 0o777 if target.exists() else 0o644
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(parent_resolved))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
        os.chmod(tmp_path, existing_mode)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return {
        "path": str(target),
        "size": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
    }


def create_directory(raw_path: str, *, home_dir: Path | None = None) -> dict[str, Any]:
    """Create a folder inside *home_dir* without escaping root or touching secret paths."""
    root = _home_root(home_dir)
    text = (raw_path or "").strip()
    if not text:
        raise LaptopPathError("Directory path cannot be empty.")
    expanded = Path(text).expanduser()
    candidate = expanded if expanded.is_absolute() else (root / expanded)
    parent = candidate.parent.resolve()
    if not _is_relative_to(parent, root):
        raise LaptopPathError("Parent directory escapes allowed home root.")
    target = parent / candidate.name
    if is_secret_path(target, home_dir=root):
        raise LaptopPermissionError(f"Protected path cannot be created: {target}")
    target.mkdir(parents=True, exist_ok=True)
    return {"path": str(target.resolve())}


def open_terminal_in_dir(
    raw_path: str | None,
    *,
    session_name: str = "laptop",
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Start or attach a persistent tmux shell in any safe folder inside *home_dir*."""
    target = resolve_home_path(raw_path, home_dir=home_dir)
    if not target.is_dir():
        raise LaptopPathError(f"Not a directory: {target}")
    if is_secret_path(target, home_dir=home_dir):
        raise LaptopPermissionError("Cannot launch shell directly inside protected credential directory.")
    started = start_tmux_session(session_name, str(target))
    return {"session": started.name, "path": str(target)}


def list_processes(limit: int = 35, search: str = "") -> list[dict[str, Any]]:
    """Return active workstation processes sorted by memory/CPU usage."""
    needle = search.strip().lower()
    current_user = os.environ.get("USER") or ""
    rows: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status", "cmdline"]):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        name = info.get("name") or ""
        cmd = " ".join((info.get("cmdline") or [])[:4])
        if needle and needle not in name.lower() and needle not in cmd.lower() and needle != str(info.get("pid")):
            continue
        pid = int(info["pid"])
        user = info.get("username") or ""
        rows.append(
            {
                "pid": pid,
                "name": name,
                "username": user,
                "cpu_percent": round(float(info.get("cpu_percent") or 0.0), 1),
                "memory_percent": round(float(info.get("memory_percent") or 0.0), 1),
                "status": info.get("status") or "",
                "command": cmd or name,
                "can_terminate": (
                    pid > 1
                    and pid != os.getpid()
                    and pid != os.getppid()
                    and (not current_user or user == current_user)
                ),
            }
        )
    rows.sort(key=lambda r: (r["memory_percent"], r["cpu_percent"]), reverse=True)
    return rows[: max(1, min(limit, 100))]


def terminate_process(pid: int) -> dict[str, Any]:
    """Send SIGTERM strictly to a non-critical process owned by the current user."""
    if pid <= 1:
        raise LaptopPermissionError("Refusing to terminate PID <= 1.")
    if pid in {os.getpid(), os.getppid()}:
        raise LaptopPermissionError("Refusing to terminate Strain server or its parent process.")

    current_user = os.environ.get("USER") or ""
    try:
        proc = psutil.Process(pid)
        proc_user = proc.username()
        proc_name = proc.name()
    except psutil.NoSuchProcess as exc:
        raise FileNotFoundError(f"Process {pid} does not exist.") from exc
    except psutil.AccessDenied as exc:
        raise LaptopPermissionError(f"Access denied inspecting PID {pid}.") from exc

    if current_user and proc_user != current_user:
        raise LaptopPermissionError(
            f"Refusing to terminate PID {pid} owned by '{proc_user}' (current user is '{current_user}')."
        )

    proc.terminate()
    return {"pid": pid, "name": proc_name, "signal": "SIGTERM"}


def list_user_services(limit: int = 40) -> dict[str, Any]:
    """Inspect user-level systemd units (best effort, zero root required)."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return {"available": False, "services": [], "error": "systemctl not found"}
    try:
        proc = subprocess.run(
            [systemctl, "--user", "list-units", "--type=service", "--all", "--no-pager", "--plain", "--output=json"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip().startswith("["):
            raw = json.loads(proc.stdout)
            services = [
                {
                    "unit": item.get("unit", ""),
                    "load": item.get("load", ""),
                    "active": item.get("active", ""),
                    "sub": item.get("sub", ""),
                    "description": item.get("description", ""),
                }
                for item in raw[:limit]
            ]
            return {"available": True, "services": services, "error": None}
        return {
            "available": proc.returncode == 0,
            "services": [],
            "error": proc.stderr.strip() or None,
        }
    except Exception as exc:
        return {"available": False, "services": [], "error": str(exc)}


def launch_app_or_url(
    target: str,
    *,
    home_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Safely launch an HTTP(S) URL or allowlisted desktop binary without shell=True."""
    raw = (target or "").strip()
    if not raw:
        raise LaptopPathError("Target app or URL cannot be empty.")

    lower = raw.lower()
    if lower.startswith(("http://", "https://")):
        opener = shutil.which("xdg-open")
        if not opener and not dry_run:
            raise FileNotFoundError("xdg-open is not installed on this host.")
        cmd = [opener or "xdg-open", raw]
        kind = "url"
    else:
        if not _SAFE_APP_RE.match(lower):
            raise LaptopPathError(
                "Unsafe application identifier; pass an alias (terminal, browser, files, editor, antigravity), "
                "binary name, or https:// URL."
            )
        candidates = _APP_ALIASES.get(lower, [raw])
        resolved_bin: str | None = None
        for cand in candidates:
            hit = shutil.which(cand)
            if hit:
                resolved_bin = hit
                break
        if not resolved_bin and not dry_run:
            raise FileNotFoundError(f"Application executable not found for '{raw}'.")
        cmd = [resolved_bin or candidates[0]]
        kind = "app"

    if dry_run or os.environ.get("STRAIN_DISABLE_LAUNCH") == "1":
        return {"launched": True, "dry_run": True, "kind": kind, "target": raw, "command": cmd}

    _ = home_dir
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {"launched": True, "dry_run": False, "kind": kind, "target": raw, "pid": proc.pid, "command": cmd}
