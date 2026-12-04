"""Safe full-host laptop access helpers for Strain remote operations."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from strain.sessions import start_tmux_session

MAX_EDIT_BYTES = 512_000
MAX_PREVIEW_BYTES = 200_000
_SAFE_APP_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_SAFE_HYPR_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{4,24}$")

_APP_ALIASES: dict[str, list[str]] = {
    "terminal": ["kitty", "alacritty", "wezterm", "foot", "gnome-terminal", "konsole", "xterm"],
    "browser": ["firefox", "brave", "google-chrome", "chromium", "vivaldi"],
    "chrome": ["google-chrome", "chromium", "brave", "firefox"],
    "firefox": ["firefox"],
    "files": ["thunar", "dolphin", "nautilus", "nemo", "pcmanfm"],
    "editor": ["code", "codium", "zed", "nvim", "kate", "gedit"],
    "vscode": ["code", "codium"],
    "antigravity": ["agy", "antigravity"],
}

_LOW_LEVEL_NAMES = {
    "systemd", "dbus-daemon", "dbus-broker", "pipewire", "wireplumber", "pipewire-pulse",
    "xdg-desktop-portal", "xdg-document-portal", "xdg-permission-store", "dconf-service",
    "gvfsd", "at-spi-bus-launcher", "ssh-agent", "gpg-agent", "polkitd", "sleep",
    "systemd-inhibit", "kworker", "init", "bash", "zsh", "fish", "sh", "uvicorn",
    "hyprland", "xwayland", "quickshell", "qs", "dockn", "pyrefly", "agy", "waybar",
    "ags", "mako", "dunst", "fcitx5", "wl-paste", "wl-copy", "python", "python3", "flask",
    "hypridle", "hyprlock", "swaylock", "ollama",
}

_PRETTY_CLASSES: dict[str, str] = {
    "brave-browser": "Brave Browser",
    "firefox": "Firefox",
    "google-chrome": "Google Chrome",
    "chromium": "Chromium",
    "antigravity-ide": "Antigravity IDE",
    "code": "VS Code",
    "code-oss": "VS Code",
    "kitty": "Kitty Terminal",
    "alacritty": "Alacritty Terminal",
    "foot": "Foot Terminal",
    "thunar": "Thunar Files",
    "org.gnome.nautilus": "Files",
    "dolphin": "Dolphin Files",
    "spotify": "Spotify",
    "discord": "Discord",
    "telegramdesktop": "Telegram",
    "org.telegram.desktop": "Telegram",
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


def _hypr_clients() -> list[dict[str, Any]]:
    """Return raw Hyprland Wayland windows when running under Hyprland."""
    hyprctl = shutil.which("hyprctl")
    if not hyprctl:
        return []
    try:
        proc = subprocess.run([hyprctl, "clients", "-j"], capture_output=True, text=True, timeout=2.5, check=False)
        if proc.returncode != 0:
            return []
        data = json.loads(proc.stdout or "[]")
        return [c for c in data if isinstance(c, dict)] if isinstance(data, list) else []
    except Exception:
        return []


def _protected_pids() -> set[int]:
    protected = {0, 1, os.getpid(), os.getppid()}
    return protected


def _friendly_app_name(app_class: str, title: str) -> str:
    cls_clean = app_class.strip()
    low = cls_clean.lower()
    if low in _PRETTY_CLASSES:
        return _PRETTY_CLASSES[low]
    if cls_clean:
        pretty = cls_clean.replace("-", " ").replace("_", " ").strip()
        return (pretty[:1].upper() + pretty[1:])[:36]
    return (title.strip() or "Window")[:36]


def list_open_windows() -> list[dict[str, Any]]:
    """List open GUI windows on the laptop (Hyprland Wayland)."""
    current_user = os.environ.get("USER") or ""
    prot = _protected_pids()
    clients = _hypr_clients()
    windows: list[dict[str, Any]] = []
    for c in clients:
        addr = str(c.get("address") or "")
        pid = int(c.get("pid") or 0)
        title = str(c.get("title") or "").strip()
        cls = str(c.get("class") or c.get("initialClass") or "").strip()
        init_title = str(c.get("initialTitle") or "").strip()
        ws = c.get("workspace") if isinstance(c.get("workspace"), dict) else {}
        ws_name = str(ws.get("name") or ws.get("id") or "")
        focus_rank = int(c.get("focusHistoryID") or 999)
        can_close = bool(addr or (pid > 1 and pid not in prot))
        if current_user and pid > 1:
            try:
                if psutil.Process(pid).username() != current_user:
                    can_close = bool(addr)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        windows.append(
            {
                "address": addr,
                "pid": pid,
                "app": _friendly_app_name(cls or init_title, title),
                "app_class": cls,
                "title": title or init_title or cls or "Window",
                "workspace": ws_name,
                "focused": focus_rank == 0,
                "focus_rank": focus_rank,
                "can_close": can_close,
            }
        )
    windows.sort(key=lambda w: w["focus_rank"])
    return windows


def list_running_apps(limit: int = 25) -> dict[str, Any]:
    """Return user-friendly open desktop windows plus grouped heavy user applications."""
    windows = list_open_windows()
    window_pids = {w["pid"] for w in windows if w.get("pid")}
    window_classes = {
        part
        for w in windows
        for part in str(w.get("app_class") or "").lower().split("-")
        if len(part) >= 3
    } | {str(w.get("app_class") or "").lower() for w in windows if w.get("app_class")}
    current_user = os.environ.get("USER") or ""
    prot = _protected_pids()

    grouped: dict[str, dict[str, Any]] = {}
    for proc in psutil.process_iter(["pid", "name", "username", "memory_percent", "cpu_percent"]):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        pid = int(info["pid"])
        user = info.get("username") or ""
        name = (info.get("name") or "").strip()
        low = name.lower()
        if pid in prot or pid in window_pids:
            continue
        if current_user and user != current_user:
            continue
        if not name or low in _LOW_LEVEL_NAMES or any(low.startswith(p) for p in ("xdg-", "gvfs", "systemd", "dbus")):
            continue
        if low in window_classes or any(wc and (wc in low or low in wc) for wc in window_classes if len(wc) >= 4):
            continue
        mem = float(info.get("memory_percent") or 0.0)
        cpu = float(info.get("cpu_percent") or 0.0)
        if mem < 0.2 and cpu < 0.5:
            continue
        bucket = grouped.setdefault(
            low,
            {"name": name, "pids": [], "primary_pid": pid, "memory_percent": 0.0, "cpu_percent": 0.0},
        )
        bucket["pids"].append(pid)
        bucket["memory_percent"] = round(bucket["memory_percent"] + mem, 1)
        bucket["cpu_percent"] = round(bucket["cpu_percent"] + cpu, 1)

    apps = sorted(grouped.values(), key=lambda g: (g["memory_percent"], g["cpu_percent"]), reverse=True)[:limit]
    return {"windows": windows, "background_apps": apps}


def focus_window(address: str) -> dict[str, Any]:
    """Bring an open desktop window to the foreground on Hyprland."""
    addr = (address or "").strip()
    if not _SAFE_HYPR_ADDR_RE.match(addr):
        raise LaptopPathError(f"Invalid Hyprland window address: {address!r}")
    hyprctl = shutil.which("hyprctl")
    if not hyprctl:
        raise FileNotFoundError("hyprctl is not available on this host.")
    proc = subprocess.run(
        [hyprctl, "dispatch", "focuswindow", f"address:{addr}"],
        capture_output=True,
        text=True,
        timeout=3.0,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "Failed to focus window.")
    return {"focused": True, "address": addr}


def _kill_process_tree(pid: int, *, force: bool = True) -> tuple[str, int, bool]:
    """Terminate *pid* and its user-owned descendants safely, escalating to SIGKILL if needed."""
    if pid <= 1 or pid in _protected_pids():
        raise LaptopPermissionError(f"Refusing to terminate protected PID {pid}.")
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

    targets: list[psutil.Process] = []
    prot = _protected_pids()
    try:
        for child in proc.children(recursive=True):
            if child.pid not in prot and (not current_user or child.username() == current_user):
                targets.append(child)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    targets.append(proc)

    for p in targets:
        try:
            p.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    _, alive = psutil.wait_procs(targets, timeout=1.2)
    killed_force = False
    if alive and force:
        killed_force = True
        for p in alive:
            try:
                p.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        _, alive = psutil.wait_procs(alive, timeout=0.6)

    try:
        still_up = any(p.pid == pid for p in alive) or proc.is_running()
        if still_up and proc.status() == psutil.STATUS_ZOMBIE:
            still_up = False
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        still_up = False
    return proc_name, len(targets), (not still_up)


def close_window_or_app(
    *,
    address: str | None = None,
    pid: int | None = None,
    app_name: str | None = None,
    force_kill: bool = True,
) -> dict[str, Any]:
    """Reliably close an open desktop window/app, falling back from Hyprland closewindow to SIGTERM/SIGKILL."""
    hyprctl = shutil.which("hyprctl")
    closed_addrs: list[str] = []
    target_pids: list[int] = []

    if address:
        addr = address.strip()
        if not _SAFE_HYPR_ADDR_RE.match(addr):
            raise LaptopPathError(f"Invalid Hyprland window address: {address!r}")
        for c in _hypr_clients():
            if str(c.get("address") or "").lower() == addr.lower() and c.get("pid"):
                target_pids.append(int(c["pid"]))
        if hyprctl:
            subprocess.run(
                [hyprctl, "dispatch", "closewindow", f"address:{addr}"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            closed_addrs.append(addr)

    if app_name:
        needle = app_name.strip().lower()
        for c in _hypr_clients():
            hay = " ".join(
                str(c.get(k) or "") for k in ("title", "initialTitle", "class", "initialClass")
            ).lower()
            addr = str(c.get("address") or "")
            if needle in hay and addr:
                if hyprctl:
                    subprocess.run(
                        [hyprctl, "dispatch", "closewindow", f"address:{addr}"],
                        capture_output=True,
                        text=True,
                        timeout=3.0,
                        check=False,
                    )
                    closed_addrs.append(addr)
                if c.get("pid"):
                    target_pids.append(int(c["pid"]))

    if pid is not None:
        target_pids.append(int(pid))
        if hyprctl and not address:
            subprocess.run(
                [hyprctl, "dispatch", "closewindow", f"pid:{int(pid)}"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )

    if closed_addrs:
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            remaining = {str(c.get("address") or "").lower() for c in _hypr_clients()}
            if all(a.lower() not in remaining for a in closed_addrs):
                return {"closed": True, "method": "window", "addresses": closed_addrs, "pid": pid}
            time.sleep(0.15)

    # Graceful window close timed out or headless/grouped process requested: terminate process tree cleanly
    unique_pids = []
    prot = _protected_pids()
    for p in target_pids:
        if p > 1 and p not in prot and p not in unique_pids:
            unique_pids.append(p)

    # Also match user processes by app_name if no PID came from windows
    if app_name and not unique_pids:
        needle = app_name.strip().lower()
        current_user = os.environ.get("USER") or ""
        for pr in psutil.process_iter(["pid", "name", "username"]):
            try:
                pinfo = pr.info
                pname = (pinfo.get("name") or "").lower()
                if (
                    (needle == pname or needle in pname)
                    and pinfo["pid"] not in prot
                    and (not current_user or pinfo.get("username") == current_user)
                ):
                    unique_pids.append(int(pinfo["pid"]))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

    killed_names: list[str] = []
    any_closed = bool(closed_addrs)
    for tpid in unique_pids:
        try:
            pname, _, closed_ok = _kill_process_tree(tpid, force=force_kill)
            killed_names.append(pname)
            any_closed = any_closed or closed_ok
        except FileNotFoundError:
            any_closed = True

    if closed_addrs:
        remaining = {str(c.get("address") or "").lower() for c in _hypr_clients()}
        if all(a.lower() not in remaining for a in closed_addrs):
            return {"closed": True, "method": "process_escalation", "addresses": closed_addrs, "killed": killed_names}

    if not any_closed and not unique_pids:
        raise FileNotFoundError("No matching open window or user process found to close.")

    return {"closed": any_closed, "method": "process", "addresses": closed_addrs, "killed": killed_names}


def terminate_process(pid: int, *, force: bool = True) -> dict[str, Any]:
    """Terminate a user-owned non-critical process & its children (with SIGKILL fallback if stuck)."""
    proc_name, count, closed = _kill_process_tree(pid, force=force)
    # Best effort cleanup of any Hyprland window tied to this PID
    hyprctl = shutil.which("hyprctl")
    if hyprctl:
        subprocess.run(
            [hyprctl, "dispatch", "closewindow", f"pid:{pid}"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
    return {
        "pid": pid,
        "name": proc_name,
        "processes_targeted": count,
        "closed": closed,
        "signal": "SIGTERM+SIGKILL" if closed else "SIGTERM",
    }


def _read_pipewire_volume() -> dict[str, Any]:
    wpctl = shutil.which("wpctl")
    if wpctl:
        proc = subprocess.run([wpctl, "get-volume", "@DEFAULT_AUDIO_SINK@"], capture_output=True, text=True, timeout=2.0, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            m = re.search(r"Volume:\s*([0-9.]+)", proc.stdout)
            vol = round(float(m.group(1)) * 100) if m else None
            muted = "[MUTED]" in proc.stdout
            return {"volume": vol, "muted": muted}
    return {"volume": None, "muted": None}


_LOCKER_BINARIES = ("hyprlock", "swaylock")


def _running_locker_procs() -> list[psutil.Process]:
    """Return active user-owned Wayland screen-locker processes."""
    try:
        uid = os.getuid()
    except AttributeError:
        uid = None
    found: list[psutil.Process] = []
    for proc in psutil.process_iter(["pid", "name", "uids"]):
        try:
            name = (proc.info.get("name") or "").strip().lower()
            if name not in _LOCKER_BINARIES:
                continue
            uids = proc.info.get("uids")
            if uid is not None and uids is not None and uids.real != uid:
                continue
            found.append(proc)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return found


def _run_loginctl_session_action(subcmd: str) -> bool:
    """Invoke `loginctl <subcmd>` against active user session(s) best-effort."""
    loginctl = shutil.which("loginctl")
    if not loginctl:
        return False
    subprocess.run([loginctl, subcmd], capture_output=True, timeout=2.0, check=False)
    try:
        ls = subprocess.run([loginctl, "list-sessions", "--no-legend"], capture_output=True, text=True, timeout=2.0, check=False)
        uid_str = str(os.getuid())
        for line in ls.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == uid_str and parts[0].isdigit():
                subprocess.run([loginctl, subcmd, parts[0]], capture_output=True, timeout=2.0, check=False)
    except Exception:
        pass
    return True


def _lock_workstation() -> dict[str, Any]:
    """Lock the active desktop session via Wayland locker or systemd-logind."""
    active = _running_locker_procs()
    if active:
        names = sorted({(p.info.get("name") or "locker").lower() for p in active})
        return {"action": "lock", "locked": True, "lockers": names, "reply": f"Workstation already locked ({', '.join(names)})."}
    for tool in _LOCKER_BINARIES:
        hit = shutil.which(tool)
        if hit:
            subprocess.Popen([hit], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return {"action": "lock", "locked": True, "lockers": [tool], "reply": f"Locked workstation ({tool})."}
    if _run_loginctl_session_action("lock-session"):
        return {"action": "lock", "locked": True, "lockers": ["loginctl"], "reply": "Screen lock requested."}
    raise FileNotFoundError("No Wayland/logind screen locker found.")


def _unlock_workstation() -> dict[str, Any]:
    """Unlock the active desktop session safely via locker SIGUSR1 and loginctl."""
    unlocked: list[str] = []
    for proc in _running_locker_procs():
        try:
            os.kill(proc.pid, signal.SIGUSR1)
            unlocked.append((proc.info.get("name") or "locker").lower())
        except (ProcessLookupError, PermissionError, OSError):
            continue

    logind_ok = _run_loginctl_session_action("unlock-session")
    hyprctl = shutil.which("hyprctl")
    if hyprctl:
        subprocess.run([hyprctl, "dispatch", "dpms", "on"], capture_output=True, timeout=1.5, check=False)

    if not unlocked and not logind_ok:
        raise FileNotFoundError("No Wayland/logind session unlock mechanism found.")

    unique_names = sorted(set(unlocked))
    reply = (
        f"Unlocked workstation ({', '.join(unique_names)})."
        if unique_names
        else "Session unlock requested."
    )
    return {"action": "unlock", "locked": False, "unlocked": unique_names, "reply": reply}


def quick_control(action: str, *, home_dir: Path | None = None) -> dict[str, Any]:
    """Execute instant safe one-tap mobile laptop controls (audio, lock/unlock, screenshot)."""
    act = (action or "").strip().lower()
    wpctl = shutil.which("wpctl")
    pactl = shutil.which("pactl")

    if act == "mute_toggle":
        if wpctl:
            subprocess.run([wpctl, "set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"], capture_output=True, timeout=2.0, check=False)
        elif pactl:
            subprocess.run([pactl, "set-sink-mute", "@DEFAULT_SINK@", "toggle"], capture_output=True, timeout=2.0, check=False)
        else:
            raise FileNotFoundError("Neither wpctl nor pactl is installed.")
        info = _read_pipewire_volume()
        return {"action": act, **info, "reply": "Muted" if info.get("muted") else f"Unmuted ({info.get('volume', '?')}%)"}

    if act in {"vol_up", "vol_down"}:
        step = "5%+" if act == "vol_up" else "5%-"
        if wpctl:
            cmd = [wpctl, "set-volume", "-l", "1.0", "@DEFAULT_AUDIO_SINK@", step]
            subprocess.run(cmd, capture_output=True, timeout=2.0, check=False)
        elif pactl:
            delta = "+5%" if act == "vol_up" else "-5%"
            subprocess.run([pactl, "set-sink-volume", "@DEFAULT_SINK@", delta], capture_output=True, timeout=2.0, check=False)
        else:
            raise FileNotFoundError("Neither wpctl nor pactl is installed.")
        info = _read_pipewire_volume()
        return {"action": act, **info, "reply": f"Volume {info.get('volume', '?')}%"}

    if act == "lock":
        return _lock_workstation()

    if act == "unlock":
        return _unlock_workstation()

    if act == "screenshot":
        grim = shutil.which("grim")
        if not grim:
            raise FileNotFoundError("`grim` is not installed for Wayland screenshots.")
        root = _home_root(home_dir)
        pics = root / "Pictures"
        out_dir = pics if pics.is_dir() else root
        out_file = out_dir / f"strain-shot-{int(time.time())}.png"
        proc = subprocess.run([grim, str(out_file)], capture_output=True, text=True, timeout=4.0, check=False)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "grim screenshot failed.")
        return {"action": act, "path": str(out_file), "reply": f"Saved screenshot to {out_file.name}"}

    if act == "volume_status":
        return {"action": act, **_read_pipewire_volume()}

    raise LaptopPathError(f"Unsupported quick control action: {action!r}")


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
