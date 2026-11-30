from __future__ import annotations

import base64
import stat
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from strain.config import StateStore
from strain.crypto_net import (
    add_wireguard_peer,
    ensure_tls_certs,
    generate_wg_keypair,
    generate_wg_preshared_key,
    init_wireguard,
    normalize_endpoint,
    remove_wireguard_peer,
    render_qr_svg,
    render_qr_utf8,
    render_wireguard_peer_conf,
    render_wireguard_server_conf,
)


def test_wireguard_curve25519_keypair_and_psk() -> None:
    priv_b64, pub_b64 = generate_wg_keypair()
    priv_raw = base64.b64decode(priv_b64)
    pub_raw = base64.b64decode(pub_b64)
    assert len(priv_raw) == 32
    assert len(pub_raw) == 32

    derived = x25519.X25519PrivateKey.from_private_bytes(priv_raw).public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    assert derived == pub_raw
    assert len(base64.b64decode(generate_wg_preshared_key())) == 32


def test_wireguard_lifecycle_and_configs(tmp_path: Path) -> None:
    store = StateStore(state_dir=tmp_path)
    state = init_wireguard(store, endpoint="home.example.org", listen_port=51820, address="10.66.0.1/24")
    assert state.endpoint == "home.example.org:51820"
    assert stat.S_IMODE((store.wg_dir / "wg0.conf").stat().st_mode) == 0o600

    p1 = add_wireguard_peer(store, "phone-1")
    p2 = add_wireguard_peer(store, "tablet-2", dns="10.66.0.1")
    assert p1.address == "10.66.0.2/32"
    assert p2.address == "10.66.0.3/32"
    assert p1.allowed_ips == "10.66.0.0/24"

    with pytest.raises(ValueError):
        add_wireguard_peer(store, "phone-1")
    with pytest.raises(ValueError):
        add_wireguard_peer(store, "../bad")

    updated = store.load_config().wireguard
    assert updated is not None
    srv_conf = render_wireguard_server_conf(updated)
    assert p1.public_key in srv_conf
    assert p2.preshared_key in srv_conf

    peer_conf = render_wireguard_peer_conf(updated, p1)
    assert "Endpoint = home.example.org:51820" in peer_conf
    assert "PersistentKeepalive = 25" in peer_conf
    assert "AllowedIPs = 10.66.0.0/24" in peer_conf

    assert remove_wireguard_peer(store, "phone-1") is True
    assert remove_wireguard_peer(store, "phone-1") is False
    assert not (store.wg_dir / "phone-1.conf").exists()


def test_normalize_endpoint() -> None:
    assert normalize_endpoint("203.0.113.5", 51820) == "203.0.113.5:51820"
    assert normalize_endpoint("203.0.113.5:51821", 51820) == "203.0.113.5:51821"
    assert normalize_endpoint("[2001:db8::1]", 51820) == "[2001:db8::1]:51820"
    with pytest.raises(ValueError):
        normalize_endpoint("host:99999", 51820)


def test_tls_ca_and_san_regeneration(tmp_path: Path) -> None:
    store = StateStore(state_dir=tmp_path)
    info1 = ensure_tls_certs(store, san_ips=["192.168.1.106"])
    assert info1.regenerated is True
    assert "192.168.1.106" in info1.san_ips
    assert "127.0.0.1" in info1.san_ips
    assert stat.S_IMODE(Path(info1.server_key_path).stat().st_mode) == 0o600

    # Calling with same SANs should reuse existing certificate
    info2 = ensure_tls_certs(store, san_ips=["192.168.1.106"])
    assert info2.regenerated is False
    assert info2.server_sha256 == info1.server_sha256

    # Adding WireGuard IP must regenerate leaf cert while preserving local CA
    info3 = ensure_tls_certs(store, san_ips=["192.168.1.106", "10.66.0.1"])
    assert info3.regenerated is True
    assert info3.ca_sha256 == info1.ca_sha256
    assert "10.66.0.1" in info3.san_ips

    cert = x509.load_pem_x509_certificate(Path(info3.server_cert_path).read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert {"127.0.0.1", "192.168.1.106", "10.66.0.1"}.issubset(ips)


def test_qr_render_svg_and_utf8() -> None:
    svg = render_qr_svg("https://127.0.0.1:8420/#pair=abc")
    assert "<svg" in svg and "</svg>" in svg
    utf8 = render_qr_utf8("https://127.0.0.1:8420/#pair=abc")
    assert len(utf8.splitlines()) > 10
