"""Self-hosted WireGuard key/config management, local TLS CA/certs, and QR generation."""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import os
import re
import secrets
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import BaseModel

from strain.config import (
    StateStore,
    WireGuardPeer,
    WireGuardServerState,
    atomic_write_text,
    utc_now_iso,
)

_PEER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,15}$")


class TlsCertInfo(BaseModel):
    """Metadata and fingerprints for locally generated Strain TLS certificates."""

    ca_cert_path: str
    server_cert_path: str
    server_key_path: str
    ca_sha256: str
    server_sha256: str
    san_ips: list[str]
    san_hosts: list[str]
    regenerated: bool = False


def generate_wg_keypair() -> tuple[str, str]:
    """Generate a standard Curve25519 WireGuard (private_b64, public_b64) keypair."""
    priv = x25519.X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


def generate_wg_preshared_key() -> str:
    """Generate a 256-bit base64 WireGuard preshared key."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def validate_peer_name(name: str) -> str:
    """Validate WireGuard peer identifier."""
    cleaned = name.strip()
    if not _PEER_NAME_RE.fullmatch(cleaned):
        raise ValueError("Peer name must be 1..32 chars matching [A-Za-z0-9_-] (e.g. 'pixel-phone').")
    return cleaned


def normalize_endpoint(endpoint: str, listen_port: int) -> str:
    """Normalize endpoint string to `host:port` if a host was provided."""
    raw = endpoint.strip()
    if not raw:
        return ""
    if raw.startswith("["):
        if "]:" in raw:
            return raw
        return f"{raw}:{listen_port}"
    if raw.count(":") == 1:
        host, port_str = raw.split(":", 1)
        if not host.strip():
            raise ValueError("Endpoint host cannot be empty.")
        port_val = int(port_str)
        if not (1 <= port_val <= 65535):
            raise ValueError(f"Endpoint port out of range: {port_val}")
        return f"{host.strip()}:{port_val}"
    if raw.count(":") > 1:
        return f"[{raw}]:{listen_port}"
    return f"{raw}:{listen_port}"


def render_wireguard_server_conf(state: WireGuardServerState) -> str:
    """Render `/etc/wireguard/<iface>.conf` for the workstation."""
    lines = [
        "# Generated locally by Strain (100% self-hosted WireGuard — no third-party servers)",
        "[Interface]",
        f"Address = {state.address}",
        f"ListenPort = {state.listen_port}",
        f"PrivateKey = {state.private_key}",
        "",
    ]
    for peer in state.peers:
        lines.extend(
            [
                f"# Peer: {peer.name} (added {peer.created_at})",
                "[Peer]",
                f"PublicKey = {peer.public_key}",
                f"PresharedKey = {peer.preshared_key}",
                f"AllowedIPs = {peer.address}",
                "",
            ]
        )
    return "\n".join(lines)


def render_wireguard_peer_conf(state: WireGuardServerState, peer: WireGuardPeer) -> str:
    """Render mobile WireGuard client configuration for QR scanning or `.conf` import."""
    endpoint = state.endpoint or f"<YOUR_PUBLIC_IP_OR_DDNS>:{state.listen_port}"
    lines = [
        f"# Strain Mobile Peer: {peer.name}",
        "[Interface]",
        f"PrivateKey = {peer.client_private_key}",
        f"Address = {peer.address}",
    ]
    if peer.dns.strip():
        lines.append(f"DNS = {peer.dns.strip()}")
    lines.extend(
        [
            "",
            "[Peer]",
            f"PublicKey = {state.public_key}",
            f"PresharedKey = {peer.preshared_key}",
            f"AllowedIPs = {peer.allowed_ips}",
            f"Endpoint = {endpoint}",
            f"PersistentKeepalive = {peer.persistent_keepalive}",
            "",
        ]
    )
    return "\n".join(lines)


def _sync_wg_files(store: StateStore, state: WireGuardServerState) -> None:
    store.wg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(store.wg_dir, 0o700)
    atomic_write_text(
        store.wg_dir / f"{state.interface}.conf",
        render_wireguard_server_conf(state),
        mode=0o600,
    )
    for peer in state.peers:
        atomic_write_text(
            store.wg_dir / f"{peer.name}.conf",
            render_wireguard_peer_conf(state, peer),
            mode=0o600,
        )


def init_wireguard(
    store: StateStore,
    endpoint: str = "",
    listen_port: int = 51820,
    address: str = "10.66.0.1/24",
    interface: str = "wg0",
    rotate: bool = False,
) -> WireGuardServerState:
    """Initialize or update local WireGuard server keys and subnet configuration."""
    if not (1 <= listen_port <= 65535):
        raise ValueError(f"WireGuard listen_port out of range (1..65535): {listen_port}")
    iface = interface.strip()
    if not _IFACE_NAME_RE.fullmatch(iface):
        raise ValueError(f"Invalid WireGuard interface name: {interface!r}")
    ipaddress.ip_interface(address)
    norm_endpoint = normalize_endpoint(endpoint, listen_port) if endpoint.strip() else ""

    cfg = store.load_config()
    existing = cfg.wireguard
    if existing and existing.private_key and existing.public_key and not rotate:
        state = existing.model_copy(
            update={
                "interface": iface,
                "address": address,
                "listen_port": listen_port,
                "endpoint": norm_endpoint or existing.endpoint,
                "updated_at": utc_now_iso(),
            }
        )
    else:
        priv, pub = generate_wg_keypair()
        state = WireGuardServerState(
            interface=iface,
            address=address,
            listen_port=listen_port,
            endpoint=norm_endpoint,
            private_key=priv,
            public_key=pub,
            peers=existing.peers if (existing and not rotate) else [],
            updated_at=utc_now_iso(),
        )
    cfg.wireguard = state
    store.save_config(cfg)
    _sync_wg_files(store, state)
    return state


def _next_peer_ip(server_address: str, peers: Sequence[WireGuardPeer]) -> str:
    iface = ipaddress.ip_interface(server_address)
    network = iface.network
    used = {iface.ip}
    for peer in peers:
        try:
            used.add(ipaddress.ip_interface(peer.address).ip)
        except ValueError:
            continue
    for host in network.hosts():
        if host not in used:
            prefix = 32 if isinstance(host, ipaddress.IPv4Address) else 128
            return f"{host}/{prefix}"
    raise RuntimeError(f"No free IP addresses left in WireGuard subnet {network}.")


def add_wireguard_peer(
    store: StateStore,
    name: str,
    dns: str = "",
    allowed_ips: str | None = None,
    persistent_keepalive: int = 25,
) -> WireGuardPeer:
    """Create a new WireGuard peer with unique tunnel IP, Curve25519 keys, and PSK."""
    peer_name = validate_peer_name(name)
    cfg = store.load_config()
    state = cfg.wireguard
    if not state or not state.private_key:
        state = init_wireguard(store)
        cfg = store.load_config()
        assert cfg.wireguard is not None
        state = cfg.wireguard

    if any(p.name == peer_name for p in state.peers):
        raise ValueError(f"WireGuard peer '{peer_name}' already exists.")

    server_net = str(ipaddress.ip_interface(state.address).network)
    peer_ip = _next_peer_ip(state.address, state.peers)
    priv, pub = generate_wg_keypair()
    psk = generate_wg_preshared_key()
    peer = WireGuardPeer(
        name=peer_name,
        address=peer_ip,
        public_key=pub,
        preshared_key=psk,
        client_private_key=priv,
        dns=dns.strip(),
        allowed_ips=(allowed_ips or server_net).strip(),
        persistent_keepalive=persistent_keepalive,
    )
    state.peers.append(peer)
    state.updated_at = utc_now_iso()
    cfg.wireguard = state
    store.save_config(cfg)
    _sync_wg_files(store, state)
    return peer


def remove_wireguard_peer(store: StateStore, name: str) -> bool:
    """Remove a WireGuard peer by name and regenerate configs."""
    cfg = store.load_config()
    state = cfg.wireguard
    if not state:
        return False
    before = len(state.peers)
    state.peers = [p for p in state.peers if p.name != name]
    if len(state.peers) == before:
        return False
    state.updated_at = utc_now_iso()
    cfg.wireguard = state
    store.save_config(cfg)
    (store.wg_dir / f"{name}.conf").unlink(missing_ok=True)
    _sync_wg_files(store, state)
    return True


def _format_sha256_fp(cert: x509.Certificate) -> str:
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def _extract_cert_sans(cert: x509.Certificate) -> tuple[set[str], set[str]]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return set(), set()
    ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    dns = {str(d) for d in san.get_values_for_type(x509.DNSName)}
    return ips, dns


def ensure_tls_certs(
    store: StateStore,
    san_ips: Sequence[str] = (),
    san_hosts: Sequence[str] = (),
    force: bool = False,
) -> TlsCertInfo:
    """Ensure local ECDSA Root CA and SAN-aware TLS server certificate exist."""
    store.certs_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(store.certs_dir, 0o700)

    ca_cert_path = store.certs_dir / "strain-ca.crt"
    ca_key_path = store.certs_dir / "strain-ca.key"
    srv_cert_path = store.certs_dir / "server.crt"
    srv_key_path = store.certs_dir / "server.key"

    now = dt.datetime.now(dt.timezone.utc)
    hostname = socket.gethostname() or "strain-host"

    want_ips_list: list[str] = []
    for raw_ip in ["127.0.0.1", "::1", *san_ips]:
        cleaned = raw_ip.strip()
        if not cleaned:
            continue
        ipaddress.ip_address(cleaned)
        if cleaned not in want_ips_list:
            want_ips_list.append(cleaned)

    want_hosts_list: list[str] = []
    for raw_host in ["localhost", hostname, f"{hostname}.local", *san_hosts]:
        cleaned = raw_host.strip()
        if cleaned and cleaned not in want_hosts_list:
            want_hosts_list.append(cleaned)

    ca_cert: x509.Certificate | None = None
    ca_key: ec.EllipticCurvePrivateKey | None = None
    if not force and ca_cert_path.exists() and ca_key_path.exists():
        try:
            ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
            loaded_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
            if isinstance(loaded_key, ec.EllipticCurvePrivateKey) and ca_cert.not_valid_after_utc > now:
                ca_key = loaded_key
            else:
                ca_cert = None
        except Exception:
            ca_cert = None
            ca_key = None

    regenerated = False
    if ca_cert is None or ca_key is None:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Strain Self-Hosted Workstation"),
                x509.NameAttribute(NameOID.COMMON_NAME, f"Strain Local CA ({hostname})"),
            ]
        )
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        atomic_write_text(
            ca_key_path,
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode("ascii"),
            mode=0o600,
        )
        atomic_write_text(
            ca_cert_path,
            ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            mode=0o644,
        )
        regenerated = True

    srv_cert: x509.Certificate | None = None
    if not regenerated and not force and srv_cert_path.exists() and srv_key_path.exists():
        try:
            existing_srv = x509.load_pem_x509_certificate(srv_cert_path.read_bytes())
            existing_ips, existing_hosts = _extract_cert_sans(existing_srv)
            if (
                existing_srv.not_valid_after_utc > now + dt.timedelta(days=7)
                and set(want_ips_list).issubset(existing_ips)
                and set(want_hosts_list).issubset(existing_hosts)
            ):
                srv_cert = existing_srv
        except Exception:
            srv_cert = None

    if srv_cert is None:
        srv_key = ec.generate_private_key(ec.SECP256R1())
        srv_name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Strain Self-Hosted Workstation"),
                x509.NameAttribute(NameOID.COMMON_NAME, want_hosts_list[0]),
            ]
        )
        san_entries: list[x509.GeneralName] = [x509.DNSName(h) for h in want_hosts_list] + [
            x509.IPAddress(ipaddress.ip_address(ip)) for ip in want_ips_list
        ]
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_name)
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=397))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        atomic_write_text(
            srv_key_path,
            srv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode("ascii"),
            mode=0o600,
        )
        atomic_write_text(
            srv_cert_path,
            srv_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            mode=0o644,
        )
        regenerated = True

    return TlsCertInfo(
        ca_cert_path=str(ca_cert_path),
        server_cert_path=str(srv_cert_path),
        server_key_path=str(srv_key_path),
        ca_sha256=_format_sha256_fp(ca_cert),
        server_sha256=_format_sha256_fp(srv_cert),
        san_ips=want_ips_list,
        san_hosts=want_hosts_list,
        regenerated=regenerated,
    )


def render_qr_svg(payload: str) -> str:
    """Render an SVG QR code locally via `qrencode` (no external network calls)."""
    qrencode = shutil.which("qrencode")
    if not qrencode:
        raise FileNotFoundError("`qrencode` binary not found. Install with: sudo pacman -S qrencode")
    proc = subprocess.run(
        [qrencode, "-t", "SVG", "-m", "2", "-o", "-", payload],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if proc.returncode != 0 or "<svg" not in proc.stdout:
        raise RuntimeError(f"qrencode SVG failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def render_qr_utf8(payload: str) -> str:
    """Render a terminal-friendly UTF-8 block QR code locally via `qrencode`."""
    qrencode = shutil.which("qrencode")
    if not qrencode:
        raise FileNotFoundError("`qrencode` binary not found. Install with: sudo pacman -S qrencode")
    proc = subprocess.run(
        [qrencode, "-t", "UTF8", "-m", "1", "-o", "-", payload],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"qrencode UTF8 failed: {proc.stderr.strip()}")
    return proc.stdout
