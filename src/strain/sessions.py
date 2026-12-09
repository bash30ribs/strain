"""Guarded workspaces, tmux persistence, bwrap/agy execution, Git diffs, and USB ADB reverse."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from strain.probe import AdbDeviceInfo, CommandRunner, default_runner, probe_adb, probe_agy

_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
_SAFE_CONV_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{6,80}$")
_SPECIAL_KEYS = {
    "Enter",
    "C-c",
    "C-d",
    "C-z",
    "C-l",
    "Escape",
    "Up",
    "Down",
    "Left",
    "Right",
    "Tab",
    "BTab",
    "Space",
}
_FORBIDDEN_UNIX = {"/", "/etc", "/usr", "/var", "/boot", "/root", "/dev", "/proc", "/sys", "/tmp"}


class WorkspaceGuardError(ValueError):
    """Raised when a requested project path violates safety or Git isolation boundaries."""


class WorkspaceInfo(BaseModel):
    """Validated Git-backed project metadata."""

    path: str
    repo_root: str
    branch: str
    remotes: list[str] = Field(default_factory=list)
    dirty_count: int = 0


class TmuxSessionInfo(BaseModel):
    """Active tmux session metadata."""

    name: str
    windows: int = 1
    attached: int = 0
    current_command: str = ""
    current_path: str = ""
    created: str = ""


class LaunchSpec(BaseModel):
    """Resolved shell invocation metadata for launching an isolated session."""

    workspace: str
    repo_root: str
    session_name: str
    isolation: Literal["agy-sandbox", "bwrap", "host"]
    mode: str
    command: list[str]
    shell_preview: str
    inhibited: bool = False
    warnings: list[str] = Field(default_factory=list)


class GitFileChange(BaseModel):
    """Single modified or untracked path from `git status --porcelain`."""

    index_status: str
    worktree_status: str
    path: str


class GitStatusReport(BaseModel):
    """Repository change summary."""

    workspace: str
    repo_root: str
    branch: str
    clean: bool
    files: list[GitFileChange] = Field(default_factory=list)


class AdbReverseResult(BaseModel):
    """Outcome of setting up `adb reverse` over USB for mobile local-context access."""

    serial: str
    model: str
    port: int
    local_url: str


def validate_session_name(name: str) -> str:
    """Validate tmux session names strictly."""
    cleaned = name.strip()
    if not _SESSION_NAME_RE.fullmatch(cleaned):
        raise ValueError("Session name must be 1..48 chars matching [A-Za-z0-9_.-].")
    return cleaned


def validate_workspace(
    raw_path: str | Path,
    require_git: bool = True,
    runner: CommandRunner = default_runner,
    home_dir: Path | None = None,
) -> WorkspaceInfo:
    """Verify `raw_path` is a safe, non-root Git-tracked project folder."""
    home = (home_dir or Path.home()).resolve()
    resolved = Path(raw_path).expanduser().resolve()

    if str(resolved) in _FORBIDDEN_UNIX or resolved == home:
        raise WorkspaceGuardError(
            f"Refusing to run in protected directory {resolved}. Choose a dedicated project folder."
        )
    if not resolved.exists() or not resolved.is_dir():
        raise WorkspaceGuardError(f"Workspace directory does not exist: {resolved}")

    if not require_git:
        return WorkspaceInfo(path=str(resolved), repo_root=str(resolved), branch="(non-git)")

    root_res = runner(["git", "-C", str(resolved), "rev-parse", "--show-toplevel"], 4.0)
    if not root_res.found:
        raise WorkspaceGuardError("git is not installed on this host.")
    if not root_res.ok:
        raise WorkspaceGuardError(
            f"{resolved} is not inside a Git repository. Run `git -C {shlex.quote(str(resolved))} init` first."
        )

    repo_root = Path(root_res.stdout.strip()).resolve()
    if repo_root == home or str(repo_root) in _FORBIDDEN_UNIX:
        raise WorkspaceGuardError(
            f"Git root resolved to protected directory {repo_root} (for example `~/.git` exists). "
            f"Initialize a repo inside the project itself: `git -C {shlex.quote(str(resolved))} init`."
        )

    branch_res = runner(["git", "-C", str(resolved), "rev-parse", "--abbrev-ref", "HEAD"], 3.0)
    branch = branch_res.stdout.strip() if branch_res.ok and branch_res.stdout.strip() else "HEAD"
    remotes_res = runner(["git", "-C", str(resolved), "remote", "-v"], 3.0)
    remotes = (
        sorted({ln.split()[1] for ln in remotes_res.stdout.splitlines() if len(ln.split()) >= 2})
        if remotes_res.ok
        else []
    )
    status_res = runner(["git", "-C", str(resolved), "status", "--porcelain"], 4.0)
    dirty_count = (
        len([ln for ln in status_res.stdout.splitlines() if ln.strip()]) if status_res.ok else 0
    )
    return WorkspaceInfo(
        path=str(resolved),
        repo_root=str(repo_root),
        branch=branch,
        remotes=remotes,
        dirty_count=dirty_count,
    )


def wrap_in_bwrap(command: list[str], workspace: str | Path, home_dir: Path | None = None) -> list[str]:
    """Wrap command in Bubblewrap hiding `~/.ssh`, `~/.gnupg`, `~/.aws`, and `~/.local/state/strain`."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise FileNotFoundError("Bubblewrap (`bwrap`) is not installed. Install: sudo pacman -S bubblewrap")
    ws = str(Path(workspace).resolve())
    home = (home_dir or Path.home()).resolve()
    args = [
        bwrap,
        "--die-with-parent",
        "--unshare-pid",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--bind", ws, ws,
    ]
    for secret_rel in (".ssh", ".gnupg", ".aws", ".local/state/strain"):
        secret_dir = home / secret_rel
        if secret_dir.exists():
            args.extend(["--tmpfs", str(secret_dir)])
    args.extend(["--chdir", ws, "--", *command])
    return args


def build_agy_invocation(
    workspace: str | Path,
    session_name: str = "strain",
    mode: str = "accept-edits",
    isolation: Literal["agy-sandbox", "bwrap", "host"] = "agy-sandbox",
    prompt: str | None = None,
    inhibit_sleep: bool = False,
    runner: CommandRunner = default_runner,
    home_dir: Path | None = None,
) -> LaunchSpec:
    """Build validated launch command for `agy` or sandboxed workspace shell."""
    ws_info = validate_workspace(workspace, require_git=True, runner=runner, home_dir=home_dir)
    sess = validate_session_name(session_name)
    agy_info = probe_agy(runner)
    warnings: list[str] = []

    if isolation == "host" and not agy_info.installed:
        cmd = [os.environ.get("SHELL", "/bin/bash"), "-l"]
    elif not agy_info.installed or not agy_info.path:
        raise FileNotFoundError("Google Antigravity CLI (`agy`) is not installed.")
    else:
        chosen_mode = mode
        if agy_info.supported_modes and mode not in agy_info.supported_modes:
            chosen_mode = agy_info.supported_modes[0]
            warnings.append(f"Mode `{mode}` unavailable; using `{chosen_mode}`.")
        cmd = [agy_info.path, "--mode", chosen_mode]
        if isolation == "agy-sandbox":
            if agy_info.supports_sandbox:
                cmd.append("--sandbox")
            else:
                warnings.append("`agy --sandbox` unsupported; consider `bwrap` isolation.")
        if prompt and prompt.strip():
            cmd.extend(["-i", prompt.strip()])
        mode = chosen_mode

    if isolation == "bwrap":
        cmd = wrap_in_bwrap(cmd, ws_info.repo_root, home_dir=home_dir)

    inhibited = False
    if inhibit_sleep:
        inhibit_bin = shutil.which("systemd-inhibit")
        if inhibit_bin:
            cmd = [
                inhibit_bin,
                "--what=idle:sleep",
                "--mode=block",
                f"--why=Strain remote session {sess}",
                *cmd,
            ]
            inhibited = True
        else:
            warnings.append("`systemd-inhibit` unavailable; sleep inhibitor skipped.")

    return LaunchSpec(
        workspace=ws_info.path,
        repo_root=ws_info.repo_root,
        session_name=sess,
        isolation=isolation,
        mode=mode,
        command=cmd,
        shell_preview=shlex.join(cmd),
        inhibited=inhibited,
        warnings=warnings,
    )


def list_tmux_sessions(runner: CommandRunner = default_runner) -> list[TmuxSessionInfo]:
    """Return active tmux sessions, or empty list if none are running."""
    fmt = "#{session_name}\t#{session_windows}\t#{session_attached}\t#{pane_current_command}\t#{pane_current_path}\t#{session_created}"
    res = runner(["tmux", "list-sessions", "-F", fmt], 3.0)
    if not res.ok:
        return []
    sessions: list[TmuxSessionInfo] = []
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        sessions.append(
            TmuxSessionInfo(
                name=parts[0],
                windows=int(parts[1]) if parts[1].isdigit() else 1,
                attached=int(parts[2]) if parts[2].isdigit() else 0,
                current_command=parts[3],
                current_path=parts[4],
                created=parts[5],
            )
        )
    return sessions


def start_tmux_session(
    session_name: str,
    workspace: str | Path,
    command: list[str] | None = None,
    require_git: bool = True,
    runner: CommandRunner = default_runner,
    home_dir: Path | None = None,
) -> TmuxSessionInfo:
    """Launch a detached persistent tmux session inside a validated workspace."""
    if not shutil.which("tmux"):
        raise FileNotFoundError("tmux is not installed. Install with: sudo pacman -S tmux")
    sess = validate_session_name(session_name)
    ws_info = validate_workspace(workspace, require_git=require_git, runner=runner, home_dir=home_dir)
    if any(s.name == sess for s in list_tmux_sessions(runner=runner)):
        raise ValueError(f"tmux session '{sess}' already exists.")

    cmd = ["tmux", "new-session", "-d", "-s", sess, "-c", ws_info.repo_root]
    if command:
        cmd.append(shlex.join(command))
    if runner is default_runner:
        from strain.laptop import desktop_env

        resolved_tmux = shutil.which("tmux") or "tmux"
        proc = subprocess.run(
            [resolved_tmux, *cmd[1:]],
            capture_output=True,
            text=True,
            env=desktop_env(),
            timeout=5.0,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to create tmux session '{sess}': {proc.stderr.strip() or proc.stdout.strip()}")
    else:
        res = runner(cmd, 5.0)
        if not res.ok:
            raise RuntimeError(f"Failed to create tmux session '{sess}': {res.stderr.strip() or res.stdout.strip()}")
    for item in list_tmux_sessions(runner=runner):
        if item.name == sess:
            return item
    return TmuxSessionInfo(name=sess, current_path=ws_info.repo_root)


def discover_default_workspace(home_dir: Path | None = None) -> str | None:
    """Return a valid Git repository path inside `home_dir` as a fallback workspace for mobile."""
    candidates = [Path(__file__).resolve().parents[2]]
    for cand in candidates:
        try:
            info = validate_workspace(cand, require_git=True, home_dir=home_dir)
            return info.path
        except WorkspaceGuardError:
            continue
    return None


def clean_agy_conversations(
    conv_ids: list[str] | set[str],
    runner: CommandRunner = default_runner,
) -> int:
    """Delete ephemeral remote Antigravity conversation IDs so IDE never replays stale phone history."""
    cleaned = [cid.strip() for cid in conv_ids if isinstance(cid, str) and _SAFE_CONV_ID_RE.fullmatch(cid.strip())]
    if not cleaned:
        return 0
    agy_info = probe_agy(runner)
    if not agy_info.installed or not agy_info.path:
        return 0
    res = runner([agy_info.path, "conversations", "clean", "--yes", *cleaned], 8.0)
    return len(cleaned) if res.ok else 0


def capture_tmux_pane(session_name: str, lines: int = 250, runner: CommandRunner = default_runner) -> str:
    """Capture scrollback text from a live tmux pane."""
    sess = validate_session_name(session_name)
    clamped = max(20, min(lines, 2000))
    res = runner(["tmux", "capture-pane", "-p", "-J", "-t", sess, "-S", f"-{clamped}"], 3.0)
    if not res.ok:
        raise RuntimeError(res.stderr.strip() or f"tmux session '{sess}' not found.")
    return res.stdout


def send_tmux_keys(
    session_name: str,
    keys: str,
    literal: bool = True,
    press_enter: bool = True,
    runner: CommandRunner = default_runner,
) -> None:
    """Send literal text or allowlisted control key to a tmux session."""
    sess = validate_session_name(session_name)
    if not literal:
        if keys not in _SPECIAL_KEYS:
            raise ValueError(f"Key '{keys}' is not in allowlist: {sorted(_SPECIAL_KEYS)}")
        res = runner(["tmux", "send-keys", "-t", sess, keys], 3.0)
        if not res.ok:
            raise RuntimeError(res.stderr.strip() or f"Failed to send key '{keys}' to '{sess}'.")
        return

    res = runner(["tmux", "send-keys", "-t", sess, "-l", keys], 3.0)
    if not res.ok:
        raise RuntimeError(res.stderr.strip() or f"Failed to send text to '{sess}'.")
    if press_enter:
        enter_res = runner(["tmux", "send-keys", "-t", sess, "Enter"], 3.0)
        if not enter_res.ok:
            raise RuntimeError(enter_res.stderr.strip() or "Failed to send Enter.")


def kill_tmux_session(session_name: str, runner: CommandRunner = default_runner) -> bool:
    """Terminate a tmux session."""
    sess = validate_session_name(session_name)
    res = runner(["tmux", "kill-session", "-t", sess], 3.0)
    return res.ok


def get_git_status(
    workspace: str | Path,
    runner: CommandRunner = default_runner,
    home_dir: Path | None = None,
) -> GitStatusReport:
    """Inspect modified and untracked files in a validated Git repository."""
    ws = validate_workspace(workspace, require_git=True, runner=runner, home_dir=home_dir)
    res = runner(["git", "-C", ws.repo_root, "status", "--porcelain=v1"], 4.0)
    if not res.ok:
        raise RuntimeError(res.stderr.strip() or "git status failed.")
    files: list[GitFileChange] = []
    for line in res.stdout.splitlines():
        if len(line) < 4:
            continue
        idx_st, wt_st, rel_path = line[0], line[1], line[3:]
        if " -> " in rel_path:
            rel_path = rel_path.split(" -> ", 1)[1]
        files.append(GitFileChange(index_status=idx_st, worktree_status=wt_st, path=rel_path))
    return GitStatusReport(
        workspace=ws.path,
        repo_root=ws.repo_root,
        branch=ws.branch,
        clean=len(files) == 0,
        files=files,
    )


def get_git_diff(
    workspace: str | Path,
    rel_path: str | None = None,
    runner: CommandRunner = default_runner,
    home_dir: Path | None = None,
) -> dict[str, str | bool]:
    """Return unified git diff (and safe preview for untracked files)."""
    ws = validate_workspace(workspace, require_git=True, runner=runner, home_dir=home_dir)
    cmd = ["git", "-C", ws.repo_root, "diff", "--no-color"]
    if rel_path:
        clean_rel = _validate_repo_rel_path(ws.repo_root, rel_path)
        cmd.extend(["--", clean_rel])
    res = runner(cmd, 5.0)
    diff_text = res.stdout
    truncated = False
    if not diff_text and rel_path:
        candidate = (Path(ws.repo_root) / _validate_repo_rel_path(ws.repo_root, rel_path)).resolve()
        if candidate.is_file():
            raw = candidate.read_text(encoding="utf-8", errors="replace")[:16000]
            diff_text = f"--- /dev/null\n+++ b/{rel_path}\n" + "\n".join(f"+{ln}" for ln in raw.splitlines())
    if len(diff_text) > 100_000:
        diff_text = diff_text[:100_000] + "\n... [diff truncated at 100 KB] ..."
        truncated = True
    return {"repo_root": ws.repo_root, "branch": ws.branch, "diff": diff_text, "truncated": truncated}


def _validate_repo_rel_path(repo_root: str, raw_rel: str) -> str:
    rel = raw_rel.strip()
    if not rel or rel.startswith("/"):
        raise WorkspaceGuardError(f"Path must be relative to repo root: {raw_rel!r}")
    root = Path(repo_root).resolve()
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise WorkspaceGuardError(f"Path escapes repository root: {raw_rel!r}") from exc
    return rel


def revert_git_paths(
    workspace: str | Path,
    paths: list[str],
    runner: CommandRunner = default_runner,
    home_dir: Path | None = None,
) -> list[str]:
    """Revert tracked modifications or remove untracked files safely inside a repo."""
    ws = validate_workspace(workspace, require_git=True, runner=runner, home_dir=home_dir)
    if not paths:
        raise ValueError("Provide at least one relative file path to revert.")
    reverted: list[str] = []
    for raw_rel in paths:
        rel = _validate_repo_rel_path(ws.repo_root, raw_rel)
        tracked = runner(["git", "-C", ws.repo_root, "ls-files", "--error-unmatch", "--", rel], 3.0)
        if tracked.ok:
            res = runner(["git", "-C", ws.repo_root, "checkout", "HEAD", "--", rel], 4.0)
            if not res.ok:
                raise RuntimeError(res.stderr.strip() or f"Failed to revert {rel}")
        else:
            clean_res = runner(["git", "-C", ws.repo_root, "clean", "-fd", "--", rel], 4.0)
            if not clean_res.ok:
                raise RuntimeError(clean_res.stderr.strip() or f"Failed to clean untracked path {rel}")
        reverted.append(rel)
    return reverted


class InhibitHandle:
    """Manages an optional `systemd-inhibit` background lock to keep workstation awake."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen[bytes] | None = None

    @property
    def active(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self.active and self._proc else None

    def start(self, why: str = "Strain active mobile control session") -> int:
        if self.active and self._proc:
            return self._proc.pid
        inhibit_bin = shutil.which("systemd-inhibit")
        if not inhibit_bin:
            raise FileNotFoundError("`systemd-inhibit` binary not found.")
        self._proc = subprocess.Popen(
            [inhibit_bin, "--what=idle:sleep", "--mode=block", f"--why={why}", "sleep", "infinity"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return self._proc.pid

    def stop(self) -> bool:
        if not self._proc:
            return False
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        return True


def list_adb_devices(runner: CommandRunner = default_runner) -> list[AdbDeviceInfo]:
    """List attached ADB devices."""
    return probe_adb(runner).devices


def setup_adb_reverse(
    port: int = 8420,
    serial: str | None = None,
    use_tls: bool = False,
    token: str | None = None,
    runner: CommandRunner = default_runner,
) -> AdbReverseResult:
    """Configure `adb reverse tcp:<port> tcp:<port>` so a USB-connected phone hits 127.0.0.1:<port>."""
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range (1..65535): {port}")
    adb_info = probe_adb(runner)
    if not adb_info.installed:
        raise FileNotFoundError("`adb` is not installed (Arch package: android-tools).")
    online = [d for d in adb_info.devices if d.state == "device"]
    if not online:
        raise RuntimeError(
            "No authorized ADB device found. Plug phone in via USB, enable USB Debugging, and accept RSA prompt."
        )
    target = online[0]
    if serial:
        matched = [d for d in online if d.serial == serial]
        if not matched:
            raise RuntimeError(f"Authorized ADB device '{serial}' not found.")
        target = matched[0]

    res = runner(["adb", "-s", target.serial, "reverse", f"tcp:{port}", f"tcp:{port}"], 5.0)
    if not res.ok:
        raise RuntimeError(f"adb reverse failed: {res.stderr.strip() or res.stdout.strip()}")

    scheme = "https" if use_tls else "http"
    url = f"{scheme}://127.0.0.1:{port}/"
    if token:
        url = f"{url}#pair={token}"
    return AdbReverseResult(serial=target.serial, model=target.model, port=port, local_url=url)
