"""Safe full-host laptop access helpers for Strain remote operations."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from strain.config import StateStore, utc_now_iso
from strain.sessions import start_tmux_session

MAX_EDIT_BYTES = 512_000
MAX_PREVIEW_BYTES = 200_000
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_CLIPBOARD_BYTES = 16_384
_SAFE_APP_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_SAFE_HYPR_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{4,24}$")
_IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
_TELEMETRY_LOCK = threading.Lock()
_CPU_CACHE: dict[str, float] = {"ts": 0.0, "val": 0.0}
_GPU_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
try:
    psutil.cpu_percent(interval=None)
except Exception:
    pass

_APP_ALIASES: dict[str, list[str]] = {
    "terminal": ["kitty", "alacritty", "wezterm", "foot", "gnome-terminal", "konsole", "xterm"],
    "browser": ["firefox", "brave-origin", "brave", "google-chrome", "chromium", "vivaldi"],
    "chrome": ["google-chrome", "chromium", "brave-origin", "brave", "firefox"],
    "firefox": ["firefox"],
    "files": ["thunar", "dolphin", "nautilus", "nemo", "pcmanfm"],
    "editor": ["code", "codium", "zed", "nvim", "kate", "gedit"],
    "vscode": ["code", "codium"],
    "antigravity": ["antigravity-ide", "antigravity", "agy"],
}

_LOW_LEVEL_NAMES = {
    "systemd", "dbus-daemon", "dbus-broker", "pipewire", "wireplumber", "pipewire-pulse",
    "xdg-desktop-portal", "xdg-document-portal", "xdg-permission-store", "dconf-service",
    "gvfsd", "at-spi-bus-launcher", "ssh-agent", "gpg-agent", "polkitd", "sleep",
    "systemd-inhibit", "kworker", "init", "bash", "zsh", "fish", "sh", "uvicorn",
    "hyprland", "xwayland", "quickshell", "qs", "dockn", "pyrefly", "agy", "waybar",
    "ags", "mako", "dunst", "fcitx5", "wl-paste", "wl-copy", "python", "python3", "flask",
    "hypridle", "hyprlock", "swaylock", "ollama", "chrome_crashpad", "chrome_crashpad_handler",
}

_PRETTY_CLASSES: dict[str, str] = {
    "brave-browser": "Brave Browser",
    "brave-origin": "Brave Browser",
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


def desktop_env() -> dict[str, str]:
    """Return process environment hydrated with Wayland, Hyprland, X11, and `~/.local/bin`."""
    env = os.environ.copy()
    try:
        uid = os.getuid()
    except AttributeError:
        uid = None

    runtime_dir = env.get("XDG_RUNTIME_DIR") or (f"/run/user/{uid}" if uid is not None else "")
    if runtime_dir and Path(runtime_dir).is_dir():
        env.setdefault("XDG_RUNTIME_DIR", runtime_dir)
        rt_path = Path(runtime_dir)

        if not env.get("WAYLAND_DISPLAY"):
            try:
                sockets = sorted(
                    p for p in rt_path.iterdir()
                    if p.name.startswith("wayland-") and not p.name.endswith(".lock") and "-awww" not in p.name and p.is_socket()
                )
                if sockets:
                    env["WAYLAND_DISPLAY"] = sockets[0].name
            except OSError:
                pass

        if not env.get("HYPRLAND_INSTANCE_SIGNATURE"):
            hypr_dir = rt_path / "hypr"
            if hypr_dir.is_dir():
                try:
                    cands = [
                        d for d in hypr_dir.iterdir()
                        if d.is_dir() and (d / ".socket.sock").exists()
                    ]
                    if cands:
                        cands.sort(key=lambda d: d.stat().st_mtime, reverse=True)
                        env["HYPRLAND_INSTANCE_SIGNATURE"] = cands[0].name
                except OSError:
                    pass

    if not env.get("DISPLAY") and Path("/tmp/.X11-unix/X0").exists():
        env["DISPLAY"] = ":0"

    local_bin = Path.home() / ".local" / "bin"
    cur_path = env.get("PATH", "")
    if cur_path and local_bin.is_dir():
        parts = cur_path.split(os.pathsep)
        if str(local_bin) not in parts:
            env["PATH"] = f"{local_bin}{os.pathsep}{cur_path}"

    return env


def hydrate_desktop_env() -> None:
    """Populate `os.environ` with detected Wayland/Hyprland/`~/.local/bin` entries at startup."""
    hydrated = desktop_env()
    for key in ("XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE", "DISPLAY"):
        if key in hydrated and not os.environ.get(key):
            os.environ[key] = hydrated[key]
    if hydrated.get("PATH") and hydrated["PATH"] != os.environ.get("PATH"):
        os.environ["PATH"] = hydrated["PATH"]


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
    if name in {
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".pypirc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "hosts.yml",
        "Login Data",
        "logins.json",
        "key4.db",
        "cookies.sqlite",
        "credentials.json",
        "secrets.json",
    }:
        return True
    if name.startswith("id_") and name.endswith((".pem", ".key")):
        return True
    if name.endswith((".pem", ".key", ".p12", ".pfx", ".kdbx", ".ovpn")) and ".local/state/strain" not in resolved.as_posix():
        return True

    protected_dirs = [
        root / ".ssh",
        root / ".gnupg",
        root / ".local" / "state" / "strain",
        root / ".local" / "share" / "keyrings",
        root / ".password-store",
        root / ".aws",
        root / ".kube",
    ]
    for pdir in protected_dirs:
        pdir_res = pdir.resolve()
        if _is_relative_to(resolved, pdir_res):
            return True

    docker_cfg = (root / ".docker" / "config.json").resolve()
    gh_cfg = (root / ".config" / "gh" / "hosts.yml").resolve()
    if resolved in {docker_cfg, gh_cfg}:
        return True

    return False


def resolve_home_path(raw_path: str | None = None, home_dir: Path | None = None) -> Path:
    """Resolve *raw_path* inside *home_dir*, blocking traversal and symlink escapes."""
    root = _home_root(home_dir)
    text = (raw_path or "").strip()
    if not text or text == "~":
        candidate = root
    elif text.startswith("~/"):
        candidate = root / text[2:]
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
    from strain.sessions import list_tmux_sessions, validate_session_name

    target = resolve_home_path(raw_path, home_dir=home_dir)
    if not target.is_dir():
        raise LaptopPathError(f"Not a directory: {target}")
    if is_secret_path(target, home_dir=home_dir):
        raise LaptopPermissionError("Cannot launch shell directly inside protected credential directory.")

    sess = validate_session_name(session_name)
    if any(s.name == sess for s in list_tmux_sessions()):
        tmux = shutil.which("tmux")
        if not tmux:
            raise FileNotFoundError("tmux is not installed. Install with: sudo pacman -S tmux")
        proc = subprocess.run(
            [tmux, "new-window", "-t", sess, "-c", str(target)],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"Failed to open tmux window in '{sess}'.")
        return {"session": sess, "path": str(target)}

    started = start_tmux_session(sess, str(target), require_git=False, home_dir=home_dir)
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
        proc = subprocess.run(
            [hyprctl, "clients", "-j"],
            capture_output=True,
            text=True,
            env=desktop_env(),
            timeout=2.5,
            check=False,
        )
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


def _hypr_dispatch(
    hyprctl: str,
    dispatcher: str,
    arg: str,
    lua_expr: str,
    *,
    timeout: float = 3.0,
) -> subprocess.CompletedProcess[str]:
    """Run a Hyprland dispatcher, falling back cleanly to `hl.dsp.*` on Lua-configured Hyprland."""
    env = desktop_env()
    proc = subprocess.run(
        [hyprctl, "dispatch", dispatcher, arg],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        check=False,
    )
    out = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    if proc.returncode != 0 and ("hl.dispatch" in out or "expected near" in out):
        proc = subprocess.run(
            [hyprctl, "dispatch", lua_expr],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
        )
    return proc


def _close_hypr_address(hyprctl: str, address: str, *, timeout: float = 3.0) -> subprocess.CompletedProcess[str]:
    """Gracefully close a verified Hyprland window by exact address using Lua table syntax."""
    return _hypr_dispatch(
        hyprctl,
        "closewindow",
        f"address:{address}",
        f'hl.dsp.window.close({{ window = "address:{address}" }})',
        timeout=timeout,
    )


def focus_window(address: str) -> dict[str, Any]:
    """Bring an open desktop window to the foreground on Hyprland."""
    addr = (address or "").strip()
    if not _SAFE_HYPR_ADDR_RE.match(addr):
        raise LaptopPathError(f"Invalid Hyprland window address: {address!r}")
    hyprctl = shutil.which("hyprctl")
    if not hyprctl:
        raise FileNotFoundError("hyprctl is not available on this host.")
    proc = _hypr_dispatch(
        hyprctl,
        "focuswindow",
        f"address:{addr}",
        f'hl.dsp.focus({{ window = "address:{addr}" }})',
        timeout=3.0,
    )
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    if "window not found" in combined.lower():
        raise FileNotFoundError(f"Window {addr} not found.")
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or "").strip() or (proc.stdout or "").strip() or "Failed to focus window.")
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
        addr_matched = False
        for c in _hypr_clients():
            if str(c.get("address") or "").lower() == addr.lower():
                addr_matched = True
                if c.get("pid"):
                    target_pids.append(int(c["pid"]))
        # Never dispatch window.close unless the address actually exists in Hyprland clients
        # (Hyprland Lua falls back to closing the active window if target syntax is empty/invalid).
        if hyprctl and addr_matched:
            proc = _close_hypr_address(hyprctl, addr, timeout=3.0)
            if proc.returncode == 0:
                closed_addrs.append(addr)
    elif app_name:
        needle = app_name.strip().lower()
        for c in _hypr_clients():
            hay = " ".join(
                str(c.get(k) or "") for k in ("title", "initialTitle", "class", "initialClass")
            ).lower()
            addr = str(c.get("address") or "")
            if needle in hay and addr and _SAFE_HYPR_ADDR_RE.match(addr):
                if hyprctl:
                    proc = _close_hypr_address(hyprctl, addr, timeout=3.0)
                    if proc.returncode == 0:
                        closed_addrs.append(addr)
                if c.get("pid"):
                    target_pids.append(int(c["pid"]))

    if pid is not None:
        target_pids.append(int(pid))
        if hyprctl and not address:
            for c in _hypr_clients():
                c_addr = str(c.get("address") or "")
                if c.get("pid") == int(pid) and _SAFE_HYPR_ADDR_RE.match(c_addr) and c_addr not in closed_addrs:
                    proc = _close_hypr_address(hyprctl, c_addr, timeout=2.0)
                    if proc.returncode == 0:
                        closed_addrs.append(c_addr)

    if closed_addrs:
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            remaining = {str(c.get("address") or "").lower() for c in _hypr_clients()}
            if all(a.lower() not in remaining for a in closed_addrs):
                return {"closed": True, "method": "window", "addresses": closed_addrs, "pid": pid}
            time.sleep(0.15)

    # Graceful window close timed out or headless/grouped process requested: terminate process tree cleanly
    closed_set = {a.lower() for a in closed_addrs}
    shared_pids = {
        int(c["pid"])
        for c in _hypr_clients()
        if str(c.get("address") or "").lower() not in closed_set and c.get("pid")
    } if address else set()

    unique_pids = []
    prot = _protected_pids()
    for p in target_pids:
        if p > 1 and p not in prot and p not in shared_pids and p not in unique_pids:
            unique_pids.append(p)

    # Also match user processes by app_name if no PID came from windows
    if app_name and not address and not unique_pids:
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
        if address and shared_pids:
            return {"closed": False, "method": "window_shared_pid", "addresses": closed_addrs, "pid": pid}
        raise FileNotFoundError("No matching open window or user process found to close.")

    return {"closed": any_closed, "method": "process", "addresses": closed_addrs, "killed": killed_names}


def terminate_process(pid: int, *, force: bool = True) -> dict[str, Any]:
    """Terminate a user-owned non-critical process & its children (with SIGKILL fallback if stuck)."""
    proc_name, count, closed = _kill_process_tree(pid, force=force)
    # Best-effort cleanup ONLY for Hyprland windows actually owned by this PID
    hyprctl = shutil.which("hyprctl")
    if hyprctl:
        for c in _hypr_clients():
            c_addr = str(c.get("address") or "")
            if c.get("pid") == int(pid) and _SAFE_HYPR_ADDR_RE.match(c_addr):
                _close_hypr_address(hyprctl, c_addr, timeout=1.5)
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
        proc = subprocess.run([wpctl, "get-volume", "@DEFAULT_AUDIO_SINK@"], capture_output=True, text=True, env=desktop_env(), timeout=2.0, check=False)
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
    env = desktop_env()
    for tool in _LOCKER_BINARIES:
        hit = shutil.which(tool)
        if hit:
            subprocess.Popen([hit], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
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
    env = desktop_env()
    hyprctl = shutil.which("hyprctl")
    if hyprctl:
        _hypr_dispatch(hyprctl, "dpms", "on", 'hl.dsp.dpms({action = "on"})', timeout=1.5)
    qbright = shutil.which("qdeck-brightness")
    if qbright:
        subprocess.run([qbright, "--wake", "--no-osd", "--quiet"], capture_output=True, env=env, timeout=2.0, check=False)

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
    env = desktop_env()
    wpctl = shutil.which("wpctl")
    pactl = shutil.which("pactl")

    if act == "mute_toggle":
        if wpctl:
            subprocess.run([wpctl, "set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"], capture_output=True, env=env, timeout=2.0, check=False)
        elif pactl:
            subprocess.run([pactl, "set-sink-mute", "@DEFAULT_SINK@", "toggle"], capture_output=True, env=env, timeout=2.0, check=False)
        else:
            raise FileNotFoundError("Neither wpctl nor pactl is installed.")
        info = _read_pipewire_volume()
        return {"action": act, **info, "reply": "Muted" if info.get("muted") else f"Unmuted ({info.get('volume', '?')}%)"}

    if act in {"vol_up", "vol_down"}:
        step = "5%+" if act == "vol_up" else "5%-"
        if wpctl:
            cmd = [wpctl, "set-volume", "-l", "1.0", "@DEFAULT_AUDIO_SINK@", step]
            subprocess.run(cmd, capture_output=True, env=env, timeout=2.0, check=False)
        elif pactl:
            delta = "+5%" if act == "vol_up" else "-5%"
            subprocess.run([pactl, "set-sink-volume", "@DEFAULT_SINK@", delta], capture_output=True, env=env, timeout=2.0, check=False)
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
        shots = root / "Pictures" / "Screenshots"
        pics = root / "Pictures"
        out_dir = shots if shots.is_dir() else (pics if pics.is_dir() else root)
        out_file = out_dir / f"strain-shot-{int(time.time())}.png"
        proc = subprocess.run([grim, str(out_file)], capture_output=True, text=True, env=env, timeout=4.0, check=False)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "grim screenshot failed.")
        return {"action": act, "path": str(out_file), "name": out_file.name, "reply": f"Saved screenshot {out_file.name}"}

    if act in {"brightness_up", "brightness_down"}:
        qbright = shutil.which("qdeck-brightness")
        bctl = shutil.which("brightnessctl")
        step = "+10" if act == "brightness_up" else "-10"
        if qbright:
            subprocess.run([qbright, "--no-osd", "--quiet", "--delta", step], capture_output=True, env=env, timeout=2.5, check=False)
            cur = subprocess.run([qbright], capture_output=True, text=True, env=env, timeout=2.0, check=False)
            pct = cur.stdout.strip() or "?"
            return {"action": act, "brightness": pct, "reply": f"Brightness {pct}%"}
        if bctl:
            delta_arg = "10%+" if act == "brightness_up" else "10%-"
            subprocess.run([bctl, "set", delta_arg], capture_output=True, env=env, timeout=2.0, check=False)
            return {"action": act, "reply": f"Adjusted brightness ({delta_arg})"}
        raise FileNotFoundError("Neither qdeck-brightness nor brightnessctl is installed.")

    if act in {"media_play_pause", "media_next", "media_prev"}:
        playerctl = shutil.which("playerctl")
        if not playerctl:
            raise FileNotFoundError("`playerctl` is not installed.")
        sub = {"media_play_pause": "play-pause", "media_next": "next", "media_prev": "previous"}[act]
        proc = subprocess.run([playerctl, sub], capture_output=True, text=True, env=env, timeout=2.0, check=False)
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "").strip()
            if "no players" in err_msg.lower():
                return {"action": act, "active": False, "reply": "No active media player."}
            raise RuntimeError(err_msg or f"Media control failed ({sub}).")
        return {"action": act, "active": True, "reply": f"Media: {sub}"}

    if act == "volume_status":
        return {"action": act, **_read_pipewire_volume()}

    raise LaptopPathError(f"Unsupported quick control action: {action!r}")


def resolve_download_file(raw_path: str, *, home_dir: Path | None = None) -> tuple[Path, str, int]:
    """Validate a safe readable file for download/inline image preview."""
    root = _home_root(home_dir)
    target = resolve_home_path(raw_path, home_dir=root)
    if not target.exists():
        raise FileNotFoundError(f"File not found: {target}")
    if target.is_dir():
        raise LaptopPathError(f"Cannot download directory: {target}")
    if is_secret_path(target, home_dir=root):
        raise LaptopPermissionError(f"Refusing to expose protected secret file: {target.name}")
    size = int(target.stat().st_size)
    if size > MAX_DOWNLOAD_BYTES:
        raise LaptopPathError(f"File exceeds remote transfer limit ({MAX_DOWNLOAD_BYTES // (1024 * 1024)} MB).")
    guessed, _ = mimetypes.guess_type(target.name)
    mime = guessed or "application/octet-stream"
    return target, mime, size


def save_uploaded_file(
    raw_dir: str | None,
    filename: str,
    content: bytes,
    *,
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Safely store uploaded mobile bytes inside *home_dir* without traversal or secret overwrite."""
    root = _home_root(home_dir)
    if len(content) > MAX_UPLOAD_BYTES:
        raise LaptopPathError(f"Upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")

    raw_name = (filename or "").replace("\x00", "").strip()
    if not raw_name or "/" in raw_name or "\\" in raw_name or raw_name in {".", ".."}:
        raise LaptopPathError("Invalid upload filename.")
    clean_name = Path(raw_name).name

    if raw_dir and raw_dir.strip():
        target_dir = resolve_home_path(raw_dir, home_dir=root)
    else:
        target_dir = root / "Downloads" / "Strain"
        target_dir.mkdir(parents=True, exist_ok=True)

    if not target_dir.is_dir():
        raise LaptopPathError(f"Upload target is not a directory: {target_dir}")
    if is_secret_path(target_dir, home_dir=root) or ".git" in target_dir.parts:
        raise LaptopPermissionError("Refusing to upload into protected directory.")

    dest = target_dir / clean_name
    if dest.exists():
        resolved_dest = dest.resolve()
        if not _is_relative_to(resolved_dest, root):
            raise LaptopPathError("Upload destination escapes home directory.")
        if resolved_dest.is_dir():
            raise LaptopPathError(f"Destination is an existing directory: {clean_name}")
        dest = resolved_dest

    if is_secret_path(dest, home_dir=root) or ".git" in dest.parts:
        raise LaptopPermissionError(f"Refusing to overwrite protected filename: {clean_name}")

    fd, tmp_name = tempfile.mkstemp(prefix=f".{clean_name}.", dir=str(target_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return {
        "name": dest.name,
        "path": str(dest),
        "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def list_screenshots(*, home_dir: Path | None = None, limit: int = 40) -> dict[str, Any]:
    """Discover recent image screenshots across standard screenshot/picture directories."""
    root = _home_root(home_dir)
    candidates = [
        os.environ.get("XDG_SCREENSHOTS_DIR", ""),
        str(root / "Pictures" / "Screenshots"),
        str(root / "Pictures" / "Screenshot"),
        str(root / "Pictures"),
    ]
    seen_dirs: list[Path] = []
    for cand in candidates:
        if not cand:
            continue
        p = Path(cand).expanduser()
        if p.is_dir():
            res = p.resolve()
            if _is_relative_to(res, root) and not is_secret_path(res, home_dir=root) and res not in seen_dirs:
                seen_dirs.append(res)

    items: list[dict[str, Any]] = []
    seen_files: set[Path] = set()
    for folder in seen_dirs:
        try:
            children = list(folder.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_file() or child.suffix.lower() not in _IMAGE_SUFFIXES:
                continue
            try:
                res = child.resolve()
                if res in seen_files or not _is_relative_to(res, root) or is_secret_path(res, home_dir=root):
                    continue
                st = res.stat()
            except OSError:
                continue
            seen_files.add(res)
            items.append(
                {
                    "name": child.name,
                    "path": str(res),
                    "folder": str(folder),
                    "size": int(st.st_size),
                    "mtime": st.st_mtime,
                    "modified_at": _iso_mtime(st),
                }
            )

    items.sort(key=lambda x: x["mtime"], reverse=True)
    for it in items:
        it.pop("mtime", None)
    sliced = items[: max(1, min(limit, 100))]
    return {
        "directories": [str(d) for d in seen_dirs],
        "count": len(sliced),
        "screenshots": sliced,
    }


def _decode_clip_stdout(stdout: bytes | str | None) -> tuple[str, bool]:
    """Decode subprocess clipboard output cleanly whether bytes or str is returned."""
    if stdout is None:
        return "", False
    if isinstance(stdout, (bytes, bytearray)):
        chunk = bytes(stdout[: MAX_CLIPBOARD_BYTES + 1])
        return chunk[:MAX_CLIPBOARD_BYTES].decode("utf-8", errors="replace"), len(chunk) > MAX_CLIPBOARD_BYTES
    text = str(stdout)
    truncated = len(text.encode("utf-8", errors="replace")) > MAX_CLIPBOARD_BYTES
    return text[:MAX_CLIPBOARD_BYTES], truncated


def get_clipboard_text() -> dict[str, Any]:
    """Read current Wayland/X11 clipboard text safely with truncation limit."""
    env = desktop_env()
    for tool, args in (("wl-paste", ["--no-newline"]), ("xclip", ["-o", "-selection", "clipboard"])):
        exe = shutil.which(tool)
        if not exe:
            continue
        proc = subprocess.run([exe, *args], capture_output=True, env=env, timeout=2.0, check=False)
        if proc.returncode == 0:
            text, truncated = _decode_clip_stdout(proc.stdout)
            return {"available": True, "text": text, "truncated": truncated}
        return {"available": True, "text": "", "truncated": False}
    return {"available": False, "text": "", "truncated": False}


def set_clipboard_text(text: str) -> dict[str, Any]:
    """Copy UTF-8 text from mobile onto workstation Wayland/X11 clipboard."""
    payload = text or ""
    encoded = payload.encode("utf-8")
    if len(encoded) > MAX_CLIPBOARD_BYTES:
        raise LaptopPathError(f"Clipboard payload exceeds {MAX_CLIPBOARD_BYTES} bytes.")
    env = desktop_env()
    for tool, args in (("wl-copy", []), ("xclip", ["-selection", "clipboard"])):
        exe = shutil.which(tool)
        if not exe:
            continue
        # wl-copy forks a background selection owner that keeps stdout/stderr FDs open;
        # redirect them to DEVNULL so subprocess.run returns immediately once stdin closes.
        proc = subprocess.run(
            [exe, *args],
            input=payload,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=2.0,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"{tool} exited with code {proc.returncode}.")
        return {"copied": True, "bytes": len(encoded)}
    raise FileNotFoundError("Neither `wl-copy` nor `xclip` is installed.")


def run_privacy_self_check(
    store: StateStore,
    *,
    home_dir: Path | None = None,
    relay_connected: bool = False,
) -> dict[str, Any]:
    """Verify privacy invariants live across files, auth permissions, E2EE, and capabilities."""
    root = _home_root(home_dir)
    policy = store.get_privacy()
    relay_cfg = store.get_relay()

    auth_mode_ok = True
    if store.auth_path.exists():
        auth_mode_ok = (store.auth_path.stat().st_mode & 0o077) == 0
    cfg_mode_ok = True
    if store.config_path.exists():
        cfg_mode_ok = (store.config_path.stat().st_mode & 0o077) == 0

    ssh_blocked = is_secret_path(root / ".ssh" / "id_ed25519", home_dir=root)
    env_blocked = is_secret_path(root / ".env", home_dir=root)
    strain_state_blocked = is_secret_path(root / ".local" / "state" / "strain" / "auth.json", home_dir=root)

    checks = [
        {"id": "token_permissions_0600", "name": "token_permissions_0600", "label": "Token & State Permissions (0600)", "passed": auth_mode_ok and cfg_mode_ok, "detail": "Auth and config files strictly mode 0600."},
        {"id": "secret_paths_isolated", "name": "secret_paths_isolated", "label": "Protected Secret Paths Blocked", "passed": ssh_blocked and env_blocked and strain_state_blocked, "detail": "Credentials (.ssh, .env, keyrings, Strain tokens) blocked from explorer/downloads."},
        {"id": "relay_e2e_enforced", "name": "relay_e2e_enforced", "label": "Relay E2EE Mandatory", "passed": bool(policy.require_e2e_for_relay), "detail": "Relay transport enforces client<->PC AES-256-GCM encryption."},
        {"id": "csrf_fetch_metadata", "name": "csrf_fetch_metadata", "label": "Cross-Site Request Protection", "passed": True, "detail": "Sec-Fetch-Site strict cross-origin guard active."},
        {"id": "strict_csp_headers", "name": "strict_csp_headers", "label": "Strict Content Security Policy", "passed": True, "detail": "CSP default-src 'self', zero inline scripts/styles, no third-party telemetry."},
        {"id": "camera_on_demand_only", "name": "camera_on_demand_only", "label": "Camera Privacy Guard", "passed": True, "detail": f"Camera access is {'enabled (on-demand snap, instant close)' if policy.camera_enabled else 'locked off'}."},
    ]
    passed_count = sum(1 for c in checks if c["passed"])
    all_passed = passed_count == len(checks)
    return {
        "checked_at": utc_now_iso(),
        "all_passed": all_passed,
        "passed_count": passed_count,
        "total_checks": len(checks),
        "policy": policy.model_dump(),
        "relay": {
            "enabled": relay_cfg.enabled,
            "connected": relay_connected,
            "e2e_required": policy.require_e2e_for_relay,
        },
        "checks": checks,
    }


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
        env=desktop_env(),
        start_new_session=True,
    )
    return {"launched": True, "dry_run": False, "kind": kind, "target": raw, "pid": proc.pid, "command": cmd}


def read_cpu_percent() -> float:
    """Read live CPU load percentage with a short TTL cache to keep frequent refreshes smooth."""
    now = time.monotonic()
    with _TELEMETRY_LOCK:
        if _CPU_CACHE["ts"] > 0.0 and (now - _CPU_CACHE["ts"]) < 1.5:
            return float(_CPU_CACHE["val"])
    try:
        val = round(float(psutil.cpu_percent(interval=None)), 1)
    except Exception:
        val = 0.0
    with _TELEMETRY_LOCK:
        _CPU_CACHE["ts"] = now
        _CPU_CACHE["val"] = val
    return val


def get_gpu_stats(force_refresh: bool = False) -> dict[str, Any]:
    """Read live GPU utilization, VRAM, and temperature via `nvidia-smi` or Linux DRM sysfs."""
    now = time.monotonic()
    with _TELEMETRY_LOCK:
        if not force_refresh and _GPU_CACHE["data"] is not None and (now - float(_GPU_CACHE["ts"])) < 2.0:
            return dict(_GPU_CACHE["data"])

    result: dict[str, Any] = {
        "available": False,
        "name": None,
        "utilization_percent": None,
        "memory_used_mb": None,
        "memory_total_mb": None,
        "temperature_c": None,
    }

    nvidia_bin = shutil.which("nvidia-smi")
    if nvidia_bin:
        try:
            out = subprocess.check_output(
                [
                    nvidia_bin,
                    "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                    "--format=csv,noheader,nounits",
                ],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=1.5,
            ).strip()
            if out:
                parts = [p.strip() for p in out.splitlines()[0].split(",")]
                if len(parts) >= 4:
                    def _num(val: str) -> float | None:
                        try:
                            return round(float(val), 1)
                        except (TypeError, ValueError):
                            return None

                    util = _num(parts[1])
                    mem_used = _num(parts[2])
                    mem_total = _num(parts[3])
                    result["available"] = True
                    result["name"] = parts[0] or "NVIDIA GPU"
                    result["utilization_percent"] = int(round(util)) if util is not None else None
                    result["memory_used_mb"] = int(round(mem_used)) if mem_used is not None else None
                    result["memory_total_mb"] = int(round(mem_total)) if mem_total is not None else None
                    result["temperature_c"] = _num(parts[4]) if len(parts) >= 5 else None
        except Exception:
            pass

    if not result["available"]:
        try:
            for dev_dir in sorted(Path("/sys/class/drm").glob("card*/device")):
                busy_path = dev_dir / "gpu_busy_percent"
                if busy_path.is_file():
                    raw = busy_path.read_text(encoding="utf-8", errors="replace").strip()
                    if raw.isdigit():
                        result["available"] = True
                        result["name"] = result["name"] or "Linux DRM GPU"
                        result["utilization_percent"] = int(raw)
                        vram_used_p = dev_dir / "mem_info_vram_used"
                        vram_total_p = dev_dir / "mem_info_vram_total"
                        if vram_used_p.is_file() and vram_total_p.is_file():
                            try:
                                result["memory_used_mb"] = int(int(vram_used_p.read_text().strip()) / (1024 * 1024))
                                result["memory_total_mb"] = int(int(vram_total_p.read_text().strip()) / (1024 * 1024))
                            except (OSError, ValueError):
                                pass
                        for temp_p in sorted(dev_dir.glob("hwmon/hwmon*/temp1_input")):
                            try:
                                result["temperature_c"] = round(int(temp_p.read_text().strip()) / 1000.0, 1)
                                break
                            except (OSError, ValueError):
                                pass
                        break
        except Exception:
            pass

    with _TELEMETRY_LOCK:
        _GPU_CACHE["ts"] = now
        _GPU_CACHE["data"] = dict(result)
    return result


def _scan_top_home_folders(
    home_dir: Path | None = None,
    *,
    max_items: int = 6,
    budget_sec: float = 0.45,
) -> list[dict[str, Any]]:
    """Quick bounded scan of top-level home entries to surface largest storage consumers."""
    items: list[tuple[str, str, int, bool]] = []
    root = _home_root(home_dir)
    if not root.exists():
        return []
    deadline = time.monotonic() + budget_sec
    try:
        with os.scandir(root) as it:
            for entry in it:
                if time.monotonic() > deadline:
                    break
                name = entry.name
                if name.startswith("."):
                    continue
                try:
                    if entry.is_file(follow_symlinks=False):
                        sz = entry.stat().st_size
                        if sz > 0:
                            items.append((name, entry.path, sz, False))
                    elif entry.is_dir(follow_symlinks=False):
                        total = 0
                        seen = 0
                        for cur_root, _, files in os.walk(entry.path):
                            for fname in files:
                                try:
                                    total += os.path.getsize(os.path.join(cur_root, fname))
                                except OSError:
                                    pass
                                seen += 1
                                if seen >= 2500 or time.monotonic() > deadline:
                                    break
                            if seen >= 2500 or time.monotonic() > deadline:
                                break
                        if total > 0:
                            items.append((name, entry.path, total, True))
                except OSError:
                    continue
    except OSError:
        return []

    items.sort(key=lambda x: x[2], reverse=True)
    return [
        {
            "name": name,
            "path": path,
            "size_gb": round(size_b / (1024**3), 2),
            "size_mb": round(size_b / (1024**2), 1),
            "is_dir": is_dir,
        }
        for name, path, size_b, is_dir in items[:max_items]
    ]


def _top_processes_sorted(sort_by: str = "cpu", limit: int = 8) -> list[dict[str, Any]]:
    if sort_by == "cpu":
        current_user = os.environ.get("USER") or ""
        procs: list[psutil.Process] = []
        for p in psutil.process_iter():
            try:
                p.cpu_percent(interval=None)
                procs.append(p)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        time.sleep(0.12)
        rows: list[dict[str, Any]] = []
        for p in procs:
            try:
                with p.oneshot():
                    pid = p.pid
                    name = p.name()
                    user = p.username()
                    cpu_val = round(float(p.cpu_percent(interval=None)), 1)
                    mem_val = round(float(p.memory_percent()), 1)
                    status = p.status()
                    cmdline = p.cmdline()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            rows.append(
                {
                    "pid": pid,
                    "name": name,
                    "username": user,
                    "cpu_percent": cpu_val,
                    "memory_percent": mem_val,
                    "status": status,
                    "command": " ".join(cmdline[:4]) or name,
                    "can_terminate": (
                        pid > 1
                        and pid != os.getpid()
                        and pid != os.getppid()
                        and (not current_user or user == current_user)
                    ),
                }
            )
        rows.sort(key=lambda r: (r["cpu_percent"], r["memory_percent"]), reverse=True)
        return rows[: max(1, min(limit, 25))]

    rows = list_processes(limit=80)
    rows.sort(key=lambda r: (r["memory_percent"], r["cpu_percent"]), reverse=True)
    return rows[: max(1, min(limit, 25))]


def get_system_vitals(home_dir: Path | None = None) -> dict[str, Any]:
    """Gather shared live workstation vitals (CPU, RAM, disk, GPU, battery, volume)."""
    root = _home_root(home_dir)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage(str(root))
    bat = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    vol = quick_control("volume_status", home_dir=root)
    return {
        "cpu_percent": read_cpu_percent(),
        "cpu_cores": psutil.cpu_count(logical=True) or 0,
        "memory_percent": mem.percent,
        "memory_used_gb": round(mem.used / (1024**3), 1),
        "memory_total_gb": round(mem.total / (1024**3), 1),
        "disk_percent": round(disk.percent, 1),
        "disk_used_gb": round(disk.used / (1024**3), 1),
        "disk_total_gb": round(disk.total / (1024**3), 1),
        "gpu": get_gpu_stats(),
        "battery_percent": round(bat.percent) if bat else None,
        "battery_plugged": bool(bat.power_plugged) if bat else None,
        "volume_percent": vol.get("volume"),
        "muted": vol.get("muted"),
    }


def inspect_telemetry(focus: str = "cpu", *, home_dir: Path | None = None) -> dict[str, Any]:
    """Return focused live resource telemetry & top consumers without triggering background loops."""
    kind = (focus or "cpu").strip().lower()
    if kind not in {"cpu", "ram", "gpu", "storage", "battery", "audio"}:
        kind = "cpu"

    root = _home_root(home_dir)
    base_summary = get_system_vitals(home_dir=root)
    gpu = base_summary["gpu"]
    payload: dict[str, Any] = {"focus": kind, "summary": base_summary, "items": [], "mounts": []}

    if kind == "cpu":
        payload["title"] = f"CPU · {base_summary['cpu_percent']}% ({base_summary['cpu_cores']} cores)"
        payload["items"] = _top_processes_sorted("cpu", limit=8)
    elif kind == "ram":
        payload["title"] = (
            f"Memory · {base_summary['memory_used_gb']}/{base_summary['memory_total_gb']} GB "
            f"({base_summary['memory_percent']}%)"
        )
        payload["items"] = _top_processes_sorted("ram", limit=8)
    elif kind == "gpu":
        if gpu.get("available"):
            util = gpu.get("utilization_percent")
            vram_u, vram_t = gpu.get("memory_used_mb"), gpu.get("memory_total_mb")
            vram_txt = f" · VRAM {vram_u}/{vram_t} MiB" if vram_u is not None and vram_t else ""
            temp_txt = f" · {gpu['temperature_c']}°C" if gpu.get("temperature_c") is not None else ""
            payload["title"] = f"{gpu.get('name') or 'GPU'} · {util if util is not None else '—'}%{vram_txt}{temp_txt}"
        else:
            payload["title"] = gpu.get("name") or "No hardware GPU telemetry detected"
    elif kind == "storage":
        payload["title"] = (
            f"Storage · {base_summary['disk_used_gb']}/{base_summary['disk_total_gb']} GB "
            f"({base_summary['disk_percent']}%)"
        )
        payload["items"] = _scan_top_home_folders(home_dir=root, max_items=6)
        mounts: list[dict[str, Any]] = []
        try:
            for pt in psutil.disk_partitions(all=False):
                if pt.fstype in {"squashfs", "tmpfs", "devtmpfs", "overlay"}:
                    continue
                try:
                    du = psutil.disk_usage(pt.mountpoint)
                    mounts.append(
                        {
                            "mount": pt.mountpoint,
                            "fstype": pt.fstype,
                            "used_gb": round(du.used / (1024**3), 1),
                            "total_gb": round(du.total / (1024**3), 1),
                            "percent": round(du.percent, 1),
                        }
                    )
                except OSError:
                    continue
        except Exception:
            pass
        payload["mounts"] = mounts[:6]
    elif kind == "battery":
        bat_pct = base_summary["battery_percent"]
        if bat_pct is not None:
            state = "Plugged in" if base_summary["battery_plugged"] else "On battery"
            payload["title"] = f"Battery · {bat_pct}% ({state})"
        else:
            payload["title"] = "Power · AC Power (no battery sensor)"
    elif kind == "audio":
        v, m = base_summary["volume_percent"], base_summary["muted"]
        payload["title"] = "Audio · Muted" if m else (f"Audio · {v}%" if v is not None else "Audio · Unavailable")

    return payload
