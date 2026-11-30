from __future__ import annotations

import subprocess
from pathlib import Path

from typer.testing import CliRunner

from strain.cli import app

runner = CliRunner()


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "dev@example.local"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Dev"], check=True)
    (path / "README").write_text("ok\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "README"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)


def test_cli_version_status_and_tokens(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("STRAIN_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("STRAIN_TOKEN", raising=False)

    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0
    assert "api v1" in res.stdout

    st = runner.invoke(app, ["status", "--json"])
    assert st.exit_code == 0
    assert '"hostname"' in st.stdout

    doc = runner.invoke(app, ["doctor"])
    assert doc.exit_code == 0
    assert "USB ADB Direct" in doc.stdout

    t1 = runner.invoke(app, ["token"])
    t2 = runner.invoke(app, ["token", "--rotate"])
    assert t1.exit_code == 0 and t2.exit_code == 0
    assert t1.stdout != t2.stdout


def test_cli_wireguard_tls_provision_and_serve_guard(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("STRAIN_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("STRAIN_TOKEN", raising=False)

    assert runner.invoke(app, ["wg", "init", "--endpoint", "home.local"]).exit_code == 0
    peer = runner.invoke(app, ["wg", "add-peer", "pixel", "--no-qr"])
    assert peer.exit_code == 0
    assert "10.66.0.2/32" in peer.stdout

    lst = runner.invoke(app, ["wg", "list"])
    assert lst.exit_code == 0
    assert "pixel" in lst.stdout

    srv_conf = runner.invoke(app, ["wg", "show-server"])
    assert srv_conf.exit_code == 0
    assert "[Interface]" in srv_conf.stdout

    tls = runner.invoke(app, ["tls", "init"])
    assert tls.exit_code == 0
    assert "CA SHA-256" in tls.stdout

    out_dir = tmp_path / "out"
    exp = runner.invoke(app, ["provision", "export", str(out_dir)])
    assert exp.exit_code == 0
    assert (out_dir / "arch-setup.sh").exists()
    assert (out_dir / "etc" / "wireguard" / "wg0.conf").exists()

    blocked = runner.invoke(app, ["serve", "--bind", "0.0.0.0"])
    assert blocked.exit_code == 1
    assert "--allow-lan" in blocked.stdout

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    assert runner.invoke(app, ["project", "add", str(repo)]).exit_code == 0
    assert str(repo.resolve()) in runner.invoke(app, ["project", "list"]).stdout
    assert runner.invoke(app, ["project", "remove", str(repo)]).exit_code == 0

    assert runner.invoke(app, ["wol", "add", "desk", "aa:bb:cc:dd:ee:ff"]).exit_code == 0
    assert "aa:bb:cc:dd:ee:ff" in runner.invoke(app, ["wol", "list"]).stdout
    assert runner.invoke(app, ["wg", "remove-peer", "pixel"]).exit_code == 0
