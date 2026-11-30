from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

from strain.config import StateStore
from strain.crypto_net import add_wireguard_peer, init_wireguard
from strain.provision import ProvisionOptions, build_artifacts, diff_artifact, export_bundle


def test_export_bundle_contains_zero_tailscale_and_valid_bash(tmp_path: Path) -> None:
    store = StateStore(state_dir=tmp_path / "state")
    init_wireguard(store, endpoint="203.0.113.5", listen_port=51820)
    peer = add_wireguard_peer(store, "phone")

    out = tmp_path / "bundle"
    written = export_bundle(out, opts=ProvisionOptions(wol_interface="enp67s0"), store=store)
    assert any(p.name == "arch-setup.sh" for p in written)

    wg_conf = out / "etc" / "wireguard" / "wg0.conf"
    assert wg_conf.exists()
    assert stat.S_IMODE(wg_conf.stat().st_mode) == 0o600
    assert peer.public_key in wg_conf.read_text(encoding="utf-8")

    setup_sh = out / "arch-setup.sh"
    assert stat.S_IMODE(setup_sh.stat().st_mode) == 0o755

    # Verify zero third-party cloud / Tailscale dependencies anywhere in generated bundle
    for path in written:
        text = path.read_text(encoding="utf-8").lower()
        assert "tailscale" not in text

    subprocess.run(["bash", "-n", str(setup_sh)], check=True)
    dry = subprocess.run(
        ["bash", str(setup_sh)],
        env={**os.environ, "DRY_RUN": "1"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert "wireguard-tools" in dry.stdout
    assert "10-strain-private.conf" in dry.stdout


def test_diff_artifact_against_synthetic_sysroot(tmp_path: Path) -> None:
    art = next(a for a in build_artifacts() if a.id == "logind-nosleep")
    sys_root = tmp_path / "root"
    assert diff_artifact(art, sys_root=sys_root).status == "missing"

    target = sys_root / art.target_path.lstrip("/")
    target.parent.mkdir(parents=True)
    target.write_text(art.content, encoding="utf-8")
    assert diff_artifact(art, sys_root=sys_root).status == "in_sync"

    target.write_text("[Login]\nHandleLidSwitch=suspend\n", encoding="utf-8")
    diff = diff_artifact(art, sys_root=sys_root)
    assert diff.status == "modified"
    assert "-HandleLidSwitch=suspend" in diff.diff
