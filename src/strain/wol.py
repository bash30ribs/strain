"""Wake-on-LAN magic packet construction, validation, and UDP transmission."""

from __future__ import annotations

import re
import socket
from typing import Any, Callable

from pydantic import BaseModel

_MAC_HEX_RE = re.compile(r"^[0-9a-fA-F]{12}$")


class WolSendResult(BaseModel):
    """Structured result from transmitting a Wake-on-LAN magic packet."""

    mac: str
    broadcast: str
    port: int
    packet_bytes: int
    sent: bool


def normalize_mac(mac: str) -> str:
    """Validate and normalize a MAC address to lowercase colon-separated hex."""
    compact = re.sub(r"[:\-\.]", "", mac.strip())
    if not _MAC_HEX_RE.fullmatch(compact):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return ":".join(compact.lower()[i : i + 2] for i in range(0, 12, 2))


def build_magic_packet(mac: str) -> bytes:
    """Build the standard 102-byte IEEE 802.3 Wake-on-LAN magic packet."""
    normalized = normalize_mac(mac)
    mac_bytes = bytes.fromhex(normalized.replace(":", ""))
    return b"\xff" * 6 + mac_bytes * 16


def send_magic_packet(
    mac: str,
    broadcast: str = "255.255.255.255",
    port: int = 9,
    sock_factory: Callable[..., Any] = socket.socket,
) -> WolSendResult:
    """Validate arguments and broadcast a Wake-on-LAN magic packet over UDP."""
    if not (1 <= port <= 65535):
        raise ValueError(f"UDP port out of range (1..65535): {port}")
    normalized = normalize_mac(mac)
    packet = build_magic_packet(normalized)
    sock = sock_factory(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sent_len = sock.sendto(packet, (broadcast, port))
    finally:
        sock.close()
    return WolSendResult(
        mac=normalized,
        broadcast=broadcast,
        port=port,
        packet_bytes=sent_len if isinstance(sent_len, int) else len(packet),
        sent=True,
    )
