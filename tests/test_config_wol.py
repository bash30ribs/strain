from __future__ import annotations

import stat
from pathlib import Path

import pytest

from strain.config import StateStore, WolTarget, default_state_dir
from strain.wol import build_magic_packet, normalize_mac, send_magic_packet


def test_state_store_permissions_and_tokens(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRAIN_TOKEN", raising=False)
    monkeypatch.setenv("STRAIN_STATE_DIR", str(tmp_path / "state"))
    assert default_state_dir() == tmp_path / "state"

    store = StateStore()
    tok1 = store.get_or_create_token()
    assert len(tok1) >= 32
    assert store.verify_token(tok1) is True
    assert store.verify_token("wrong") is False
    assert store.verify_token(None) is False
    assert (stat.S_IMODE(store.auth_path.stat().st_mode)) == 0o600

    cookie1 = store.session_cookie_value()
    assert store.verify_session_cookie(cookie1) is True

    tok2 = store.rotate_token()
    assert tok2 != tok1
    assert store.verify_token(tok1) is False
    assert store.verify_token(tok2) is True
    assert store.verify_session_cookie(cookie1) is False


def test_state_store_projects_and_wol(tmp_path: Path) -> None:
    store = StateStore(state_dir=tmp_path)
    repo_a = tmp_path / "repo-a"
    repo_b = tmp_path / "repo-b"
    repo_a.mkdir()
    repo_b.mkdir()

    cfg = store.add_project(str(repo_a), activate=True)
    assert cfg.active_project == str(repo_a.resolve())
    cfg = store.add_project(str(repo_b), activate=False)
    assert cfg.active_project == str(repo_a.resolve())
    assert len(cfg.projects) == 2

    cfg = store.remove_project(str(repo_a))
    assert cfg.active_project == str(repo_b.resolve())
    assert (stat.S_IMODE(store.config_path.stat().st_mode)) == 0o600

    cfg = store.upsert_wol_target(WolTarget(name="desk", mac="aa:bb:cc:dd:ee:ff"))
    assert len(cfg.wol_targets) == 1
    cfg = store.delete_wol_target("desk")
    assert cfg.wol_targets == []


def test_wol_magic_packet_and_mock_socket() -> None:
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac("aabb.ccdd.eeff") == "aa:bb:cc:dd:ee:ff"
    pkt = build_magic_packet("aa:bb:cc:dd:ee:ff")
    assert len(pkt) == 102
    assert pkt[:6] == b"\xff" * 6
    assert pkt[6:] == bytes.fromhex("aabbccddeeff") * 16

    with pytest.raises(ValueError):
        normalize_mac("invalid")

    sent_calls: list[tuple[bytes, tuple[str, int]]] = []

    class FakeSock:
        def setsockopt(self, *args) -> None:
            pass

        def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
            sent_calls.append((data, addr))
            return len(data)

        def close(self) -> None:
            pass

    res = send_magic_packet("aa:bb:cc:dd:ee:ff", broadcast="192.168.1.255", port=9, sock_factory=lambda *_: FakeSock())
    assert res.sent is True
    assert res.packet_bytes == 102
    assert sent_calls[0][1] == ("192.168.1.255", 9)

    with pytest.raises(ValueError):
        send_magic_packet("aa:bb:cc:dd:ee:ff", port=70000)
