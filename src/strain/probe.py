"""Read-only host, WireGuard, LAN, SSH, ADB, firewall, and Antigravity diagnostics."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence

import psutil
from pydantic import BaseModel, Field

_FLAG_RE = re.compile(r"(?:^|\s)(--[a-zA-Z0-9][a-zA-Z0-9-]*)")
_MODE_CHOICES_RE = re.compile(r"--mode\b[^\n]*\(([^)]+)\)")


@dataclass(frozen=True)
class CmdResult:
    """Captured output from running a non-interactive read-only command."""

    returncode: int
    stdout: str
    stderr: str
    found: bool = True

    @property
    def ok(self) -> bool:
        return self.found and self.returncode == 0


CommandRunner = Callable[[Sequence[str], float], CmdResult]


def default_runner(cmd: Sequence[str], timeout: float = 5.0) -> CmdResult:
    """Execute a command safely without a shell."""
    if not cmd:
        return CmdResult(127, "", "Empty command", found=False)
    resolved = shutil.which(cmd[0]) if not Path(cmd[0]).is_absolute() else cmd[0]
    if not resolved or not Path(resolved).exists():
        return CmdResult(127, "", f"Binary not found: {cmd[0]}", found=False)
    try:
        proc = subprocess.run(
            [resolved, *cmd[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CmdResult(proc.returncode, proc.stdout, proc.stderr, found=True)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CmdResult(1, "", str(exc), found=True)


class AgyInfo(BaseModel):
    """Detected local Google Antigravity CLI (`agy`) capabilities."""

    installed: bool = False
    path: str | None = None
    version: str | None = None
    supported_flags: list[str] = Field(default_factory=list)
    supported_modes: list[str] = Field(default_factory=list)
    supports_sandbox: bool = False


class WireGuardRuntimeInfo(BaseModel):
    """Local self-hosted WireGuard kernel/CLI runtime status."""

    tools_installed: bool = False
    interfaces: list[str] = Field(default_factory=list)
    wg_ips: list[str] = Field(default_factory=list)
    service_enabled: str = "unknown"
    service_active: str = "unknown"
    active_peers: int = 0
    listen_port: int | None = None


class SshInfo(BaseModel):
    """OpenSSH daemon status and key-auth configuration."""

    installed: bool = False
    service_enabled: str = "unknown"
    service_active: str = "unknown"
    config_test: str = "not_checked"
    password_auth_disabled: bool | None = None
    permit_root_disabled: bool | None = None
    authorized_keys_count: int = 0
    notes: list[str] = Field(default_factory=list)


class ListeningSocket(BaseModel):
    """Active TCP/UDP listening socket."""

    proto: str
    address: str
    port: int
    scope: str
    pid: int | None = None


class WiredNicInfo(BaseModel):
    """Wired Ethernet interface and Wake-on-LAN details."""

    name: str
    mac: str
    operstate: str = "unknown"
    supports_wol: str | None = None
    wol_mode: str | None = None
    wol_armed: bool | None = None
    note: str | None = None


class NetworkPerimeterInfo(BaseModel):
    """LAN interfaces, nftables firewall state, and exposed sockets."""

    lan_ips: list[str] = Field(default_factory=list)
    nft_installed: bool = False
    firewall_active: bool = False
    private_rules_detected: bool = False
    listening_sockets: list[ListeningSocket] = Field(default_factory=list)
    wildcard_exposed_ports: list[ListeningSocket] = Field(default_factory=list)
    wired_nics: list[WiredNicInfo] = Field(default_factory=list)


class AdbDeviceInfo(BaseModel):
    """Connected Android device metadata from `adb devices -l`."""

    serial: str
    state: str
    model: str = ""


class AdbInfo(BaseModel):
    """Android USB debugging bridge status."""

    installed: bool = False
    devices: list[AdbDeviceInfo] = Field(default_factory=list)


class PowerBootInfo(BaseModel):
    """Sleep inhibition and logind power configuration."""

    logind_nosleep_configured: bool = False
    active_inhibitors: list[str] = Field(default_factory=list)


class ToolAvailability(BaseModel):
    """Local workstation binary readiness."""

    tmux: bool = False
    bwrap: bool = False
    qrencode: bool = False
    wg: bool = False
    adb: bool = False
    git: bool = False
    ethtool: bool = False
    systemd_inhibit: bool = False


class HostReport(BaseModel):
    """Complete read-only workstation diagnostics snapshot (zero third-party calls)."""

    os_id: str = "unknown"
    os_name: str = "unknown"
    kernel: str = ""
    hostname: str = ""
    username: str = ""
    agy: AgyInfo
    wireguard: WireGuardRuntimeInfo
    ssh: SshInfo
    network: NetworkPerimeterInfo
    adb: AdbInfo
    power: PowerBootInfo
    tools: ToolAvailability


def _read_text_safe(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _systemctl_state(runner: CommandRunner, verb: str, unit: str) -> str:
    res = runner(["systemctl", verb, unit], 3.0)
    if not res.found:
        return "no_systemctl"
    lines = (res.stdout or res.stderr).strip().splitlines()
    return lines[0].strip() if lines else f"exit:{res.returncode}"


def _parse_os_release(sys_root: Path) -> tuple[str, str]:
    text = _read_text_safe(sys_root / "etc" / "os-release")
    if not text:
        return platform.system().lower(), platform.platform()
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        k, v = line.split("=", 1)
        fields[k.strip()] = v.strip().strip('"').strip("'")
    return fields.get("ID", "linux"), fields.get("PRETTY_NAME", fields.get("NAME", "Linux"))


def probe_agy(runner: CommandRunner) -> AgyInfo:
    """Inspect installed `agy` CLI capabilities."""
    agy_path = shutil.which("agy")
    if not agy_path:
        return AgyInfo(installed=False)
    ver_res = runner([agy_path, "--version"], 4.0)
    version = ver_res.stdout.strip().splitlines()[0] if ver_res.ok and ver_res.stdout.strip() else None
    help_res = runner([agy_path, "--help"], 4.0)
    help_text = f"{help_res.stdout}\n{help_res.stderr}"
    flags = sorted(set(_FLAG_RE.findall(help_text)))
    mode_match = _MODE_CHOICES_RE.search(help_text)
    modes = [m.strip() for m in mode_match.group(1).split(",") if m.strip()] if mode_match else []
    return AgyInfo(
        installed=True,
        path=agy_path,
        version=version,
        supported_flags=flags,
        supported_modes=modes,
        supports_sandbox="--sandbox" in flags,
    )


_VIRTUAL_IFACE_PREFIXES = ("docker", "veth", "br-", "virbr", "tun", "tap", "podman")


def _collect_ipv4_by_iface() -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception:
        return result
    for ifname, entries in addrs.items():
        if ifname == "lo":
            continue
        if ifname in stats and not stats[ifname].isup:
            continue
        ips: list[str] = []
        for addr in entries:
            if addr.family == socket.AF_INET and addr.address and not addr.address.startswith("127."):
                ips.append(addr.address)
        if ips:
            result[ifname] = ips
    return result


def probe_wireguard(runner: CommandRunner, sys_root: Path) -> WireGuardRuntimeInfo:
    """Inspect local WireGuard (`wg0`) interface and tools."""
    wg_bin = shutil.which("wg")
    net_dir = sys_root / "sys" / "class" / "net"
    wg_ifaces = (
        sorted(p.name for p in net_dir.iterdir() if p.name.startswith("wg"))
        if net_dir.is_dir()
        else []
    )
    iface_addrs = _collect_ipv4_by_iface()
    wg_ips = [ip for ifname in wg_ifaces for ip in iface_addrs.get(ifname, [])]
    unit_name = f"wg-quick@{wg_ifaces[0] if wg_ifaces else 'wg0'}"
    info = WireGuardRuntimeInfo(
        tools_installed=wg_bin is not None,
        interfaces=wg_ifaces,
        wg_ips=wg_ips,
        service_enabled=_systemctl_state(runner, "is-enabled", unit_name),
        service_active=_systemctl_state(runner, "is-active", unit_name),
    )
    if wg_bin and wg_ifaces:
        show_res = runner([wg_bin, "show", wg_ifaces[0], "dump"], 3.0)
        if show_res.ok and show_res.stdout.strip():
            lines = [ln for ln in show_res.stdout.splitlines() if ln.strip()]
            if lines:
                parts = lines[0].split("\t")
                if len(parts) >= 3 and parts[2].isdigit():
                    info.listen_port = int(parts[2])
                info.active_peers = max(0, len(lines) - 1)
    return info


def _parse_ssh_directives(lines: Iterable[str]) -> tuple[bool | None, bool | None]:
    password_disabled: bool | None = None
    root_disabled: bool | None = None
    for raw_line in lines:
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip().lower()
        if key == "passwordauthentication" and password_disabled is None:
            password_disabled = val == "no"
        elif key == "permitrootlogin" and root_disabled is None:
            root_disabled = val == "no"
    return password_disabled, root_disabled


def probe_ssh(runner: CommandRunner, sys_root: Path, home_dir: Path) -> SshInfo:
    """Inspect OpenSSH server status and authorized_keys count."""
    installed = shutil.which("sshd") is not None
    auth_keys_file = home_dir / ".ssh" / "authorized_keys"
    auth_count = 0
    if auth_keys_file.is_file():
        text = _read_text_safe(auth_keys_file) or ""
        auth_count = sum(1 for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))

    info = SshInfo(
        installed=installed,
        service_enabled=_systemctl_state(runner, "is-enabled", "sshd"),
        service_active=_systemctl_state(runner, "is-active", "sshd"),
        authorized_keys_count=auth_count,
    )
    if not installed:
        return info

    dropin_dir = sys_root / "etc" / "ssh" / "sshd_config.d"
    dropins = sorted(dropin_dir.glob("*.conf")) if dropin_dir.is_dir() else []
    combined: list[str] = []
    for path in [*dropins, sys_root / "etc" / "ssh" / "sshd_config"]:
        text = _read_text_safe(path)
        if text:
            combined.extend(text.splitlines())

    pwd_off, root_off = _parse_ssh_directives(combined)
    info.password_auth_disabled = pwd_off
    info.permit_root_disabled = root_off

    test_res = runner(["sshd", "-t"], 3.0)
    if test_res.ok:
        info.config_test = "valid"
    else:
        err = (test_res.stderr or test_res.stdout).lower()
        if "permission denied" in err or "hostkey" in err or "host key" in err:
            info.config_test = "requires_root_hostkeys"
            info.notes.append("Run `sudo sshd -t` to validate root-owned SSH host keys.")
        else:
            info.config_test = "error"
    return info


def _classify_scope(addr: str) -> str:
    cleaned = addr.split("%", 1)[0].strip()
    if cleaned in {"0.0.0.0", "::", "*"}:
        return "wildcard"
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return "other"
    if ip.is_loopback:
        return "loopback"
    return "lan"


def _collect_wired_nics(runner: CommandRunner, sys_root: Path) -> list[WiredNicInfo]:
    net_dir = sys_root / "sys" / "class" / "net"
    if not net_dir.is_dir():
        return []
    nics: list[WiredNicInfo] = []
    for iface_dir in sorted(net_dir.iterdir()):
        if iface_dir.name == "lo" or (iface_dir / "wireless").exists():
            continue
        if (_read_text_safe(iface_dir / "type") or "").strip() != "1":
            continue
        mac = (_read_text_safe(iface_dir / "address") or "").strip()
        if not mac or mac == "00:00:00:00:00:00":
            continue
        operstate = (_read_text_safe(iface_dir / "operstate") or "unknown").strip()
        supports_wol: str | None = None
        wol_mode: str | None = None
        wol_armed: bool | None = None
        note: str | None = None
        ethtool_res = runner(["ethtool", iface_dir.name], 3.0)
        if not ethtool_res.found:
            note = "ethtool not installed"
        else:
            combined = f"{ethtool_res.stdout}\n{ethtool_res.stderr}"
            for line in combined.splitlines():
                stripped = line.strip()
                if stripped.startswith("Supports Wake-on:"):
                    supports_wol = stripped.split(":", 1)[1].strip()
                elif stripped.startswith("Wake-on:"):
                    wol_mode = stripped.split(":", 1)[1].strip()
            if wol_mode is not None:
                wol_armed = "g" in wol_mode
            elif "operation not permitted" in combined.lower() or ethtool_res.returncode != 0:
                note = "Run `sudo ethtool` to read WoL registers"
        nics.append(
            WiredNicInfo(
                name=iface_dir.name,
                mac=mac,
                operstate=operstate,
                supports_wol=supports_wol,
                wol_mode=wol_mode,
                wol_armed=wol_armed,
                note=note,
            )
        )
    return nics


def probe_network(runner: CommandRunner, sys_root: Path) -> NetworkPerimeterInfo:
    """Inspect LAN IPs, listening sockets, nftables status, and wired NICs."""
    iface_ips = _collect_ipv4_by_iface()
    lan_ips = sorted(
        ip
        for ifname, ips in iface_ips.items()
        if not ifname.startswith("wg") and not ifname.startswith(_VIRTUAL_IFACE_PREFIXES)
        for ip in ips
    )

    nft_installed = shutil.which("nft") is not None
    nft_active = _systemctl_state(runner, "is-active", "nftables") == "active"
    rules_file = sys_root / "etc" / "nftables.d" / "10-strain-private.conf"
    private_rules = rules_file.exists()

    sockets_list: list[ListeningSocket] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        conns = []
    for conn in conns:
        is_tcp_listen = conn.type == socket.SOCK_STREAM and conn.status == psutil.CONN_LISTEN
        is_udp_bound = conn.type == socket.SOCK_DGRAM and bool(conn.laddr) and not conn.raddr
        if not (is_tcp_listen or is_udp_bound) or not conn.laddr:
            continue
        proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
        addr = conn.laddr.ip
        port = conn.laddr.port
        key = (proto, addr, port)
        if key in seen:
            continue
        seen.add(key)
        sockets_list.append(
            ListeningSocket(
                proto=proto,
                address=addr,
                port=port,
                scope=_classify_scope(addr),
                pid=conn.pid,
            )
        )
    sockets_list.sort(key=lambda s: (s.port, s.proto, s.address))
    exposed = [s for s in sockets_list if s.scope in {"wildcard", "lan"}]

    return NetworkPerimeterInfo(
        lan_ips=lan_ips,
        nft_installed=nft_installed,
        firewall_active=nft_active,
        private_rules_detected=private_rules,
        listening_sockets=sockets_list,
        wildcard_exposed_ports=exposed,
        wired_nics=_collect_wired_nics(runner, sys_root),
    )


def probe_adb(runner: CommandRunner) -> AdbInfo:
    """Inspect connected USB/Wi-Fi Android devices without auto-spawning crashed adb daemons on idle polls."""
    adb_bin = shutil.which("adb")
    if not adb_bin:
        return AdbInfo(installed=False)
    if runner is default_runner:
        try:
            with socket.create_connection(("127.0.0.1", 5037), timeout=0.05):
                pass
        except OSError:
            return AdbInfo(installed=True, devices=[])
    res = runner([adb_bin, "devices", "-l"], 3.0)
    devices: list[AdbDeviceInfo] = []
    if res.ok:
        for line in res.stdout.splitlines()[1:]:
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            model = ""
            for token in parts[2:]:
                if token.startswith("model:"):
                    model = token.split(":", 1)[1].replace("_", " ")
                    break
            devices.append(AdbDeviceInfo(serial=serial, state=state, model=model))
    return AdbInfo(installed=True, devices=devices)


def probe_power(runner: CommandRunner, sys_root: Path) -> PowerBootInfo:
    """Inspect logind no-sleep configuration and active inhibitors."""
    logind_dir = sys_root / "etc" / "systemd" / "logind.conf.d"
    nosleep = False
    if logind_dir.is_dir():
        for conf in sorted(logind_dir.glob("*.conf")):
            text = _read_text_safe(conf) or ""
            if "HandleLidSwitch=ignore" in text and "IdleAction=ignore" in text:
                nosleep = True
                break
    inhib_res = runner(["systemd-inhibit", "--list", "--no-legend"], 3.0)
    inhibitors = [ln.strip() for ln in inhib_res.stdout.splitlines() if ln.strip()] if inhib_res.ok else []
    return PowerBootInfo(logind_nosleep_configured=nosleep, active_inhibitors=inhibitors)


def probe_host(
    runner: CommandRunner = default_runner,
    sys_root: Path | None = None,
    home_dir: Path | None = None,
) -> HostReport:
    """Collect a full read-only diagnostics snapshot of the workstation."""
    root = sys_root or Path("/")
    home = home_dir or Path.home()
    os_id, os_name = _parse_os_release(root)
    return HostReport(
        os_id=os_id,
        os_name=os_name,
        kernel=platform.release(),
        hostname=socket.gethostname(),
        username=os.environ.get("USER") or os.environ.get("USERNAME") or "unknown",
        agy=probe_agy(runner),
        wireguard=probe_wireguard(runner, root),
        ssh=probe_ssh(runner, root, home),
        network=probe_network(runner, root),
        adb=probe_adb(runner),
        power=probe_power(runner, root),
        tools=ToolAvailability(
            tmux=shutil.which("tmux") is not None,
            bwrap=shutil.which("bwrap") is not None,
            qrencode=shutil.which("qrencode") is not None,
            wg=shutil.which("wg") is not None,
            adb=shutil.which("adb") is not None,
            git=shutil.which("git") is not None,
            ethtool=shutil.which("ethtool") is not None,
            systemd_inhibit=shutil.which("systemd-inhibit") is not None,
        ),
    )
