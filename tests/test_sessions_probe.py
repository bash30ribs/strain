from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from strain.probe import CmdResult, probe_host
from strain.sessions import (
    WorkspaceGuardError,
    get_git_diff,
    get_git_status,
    revert_git_paths,
    setup_adb_reverse,
    validate_session_name,
    validate_workspace,
    wrap_in_bwrap,
)


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "dev@example.local"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Dev"], check=True)
    (path / "app.py").write_text("print('v1')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)


def test_workspace_guard_blocks_home_and_home_git_root(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    with pytest.raises(WorkspaceGuardError):
        validate_workspace("/", home_dir=fake_home)
    with pytest.raises(WorkspaceGuardError):
        validate_workspace(fake_home, home_dir=fake_home)

    # Simulate `~/.git` existing while a subfolder has no `.git` of its own
    subprocess.run(["git", "init", "-q", str(fake_home)], check=True)
    nested = fake_home / "Projects" / "uninitialized"
    nested.mkdir(parents=True)
    with pytest.raises(WorkspaceGuardError, match="protected directory"):
        validate_workspace(nested, home_dir=fake_home)

    # Dedicated Git repo inside fake_home must pass
    real_proj = fake_home / "Projects" / "my-app"
    _init_git_repo(real_proj)
    info = validate_workspace(real_proj, home_dir=fake_home)
    assert info.repo_root == str(real_proj.resolve())


def test_git_status_diff_and_safe_revert(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    repo = fake_home / "repo"
    _init_git_repo(repo)

    (repo / "app.py").write_text("print('v2')\n", encoding="utf-8")
    (repo / "extra.txt").write_text("untracked\n", encoding="utf-8")

    st = get_git_status(repo, home_dir=fake_home)
    assert st.clean is False
    assert {f.path for f in st.files} == {"app.py", "extra.txt"}

    diff = get_git_diff(repo, "app.py", home_dir=fake_home)
    assert "-print('v1')" in str(diff["diff"])
    assert "+print('v2')" in str(diff["diff"])

    untracked_diff = get_git_diff(repo, "extra.txt", home_dir=fake_home)
    assert "+untracked" in str(untracked_diff["diff"])

    with pytest.raises(WorkspaceGuardError):
        revert_git_paths(repo, ["../outside"], home_dir=fake_home)

    reverted = revert_git_paths(repo, ["app.py", "extra.txt"], home_dir=fake_home)
    assert reverted == ["app.py", "extra.txt"]
    assert (repo / "app.py").read_text(encoding="utf-8") == "print('v1')\n"
    assert not (repo / "extra.txt").exists()


def test_session_name_and_bwrap_secret_hiding(tmp_path: Path) -> None:
    assert validate_session_name("strain_1.dev") == "strain_1.dev"
    with pytest.raises(ValueError):
        validate_session_name("bad;rm -rf /")

    fake_home = tmp_path / "home"
    for d in (".ssh", ".gnupg", ".local/state/strain"):
        (fake_home / d).mkdir(parents=True)
    ws = fake_home / "app"
    ws.mkdir()

    cmd = wrap_in_bwrap(["bash"], ws, home_dir=fake_home)
    assert "--unshare-pid" in cmd
    assert str(fake_home / ".ssh") in cmd
    assert str(fake_home / ".local/state/strain") in cmd


def test_adb_reverse_and_probe_with_mocked_runner(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd, timeout=5.0):
        calls.append(list(cmd))
        exe = Path(cmd[0]).name
        if exe == "adb" and cmd[1] == "devices":
            return CmdResult(0, "List of devices attached\nABC123\tdevice usb:1-1 model:Pixel_8\n", "", True)
        if exe == "adb" and cmd[1] == "reverse":
            return CmdResult(0, "", "", True)
        if exe == "systemctl":
            return CmdResult(0, "active\n", "", True)
        return CmdResult(0, "", "", True)

    res = setup_adb_reverse(port=8420, use_tls=False, token="tok123", runner=fake_runner)
    assert res.serial == "ABC123"
    assert res.model == "Pixel 8"
    assert res.local_url == "http://127.0.0.1:8420/#pair=tok123"

    # Probe with synthetic sys_root & home_dir
    sys_root = tmp_path / "sysroot"
    (sys_root / "etc").mkdir(parents=True)
    (sys_root / "etc" / "os-release").write_text('ID=arch\nPRETTY_NAME="Arch Linux"\n', encoding="utf-8")
    (sys_root / "etc" / "nftables.d").mkdir(parents=True)
    (sys_root / "etc" / "nftables.d" / "10-strain-private.conf").write_text("# ok\n", encoding="utf-8")
    (sys_root / "etc" / "systemd" / "logind.conf.d").mkdir(parents=True)
    (sys_root / "etc" / "systemd" / "logind.conf.d" / "10-nosleep.conf").write_text(
        "[Login]\nHandleLidSwitch=ignore\nIdleAction=ignore\n", encoding="utf-8"
    )
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA user@phone\n", encoding="utf-8")

    report = probe_host(runner=fake_runner, sys_root=sys_root, home_dir=home)
    assert report.os_id == "arch"
    assert report.network.private_rules_detected is True
    assert report.power.logind_nosleep_configured is True
    assert report.ssh.authorized_keys_count == 1
    assert report.adb.devices[0].serial == "ABC123"
