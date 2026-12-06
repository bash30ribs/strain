"""Typer + Rich CLI for Strain privacy-first workstation & mobile PWA control."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Literal, Optional

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from strain import API_VERSION, WS_PROTOCOL, __version__
from strain.cipher_bridge import CipherBridge, discover_cipher_dir
from strain.config import StateStore, WolTarget
from strain.crypto_net import (
    add_wireguard_peer,
    ensure_tls_certs,
    init_wireguard,
    remove_wireguard_peer,
    render_qr_utf8,
    render_wireguard_peer_conf,
    render_wireguard_server_conf,
)
from strain.laptop import (
    hydrate_desktop_env,
    launch_app_or_url,
    list_directory,
    list_processes,
    read_file_preview,
    run_privacy_self_check,
    terminate_process,
)
from strain.probe import probe_host
from strain.provision import ProvisionOptions, build_artifacts, diff_artifact, export_bundle
from strain.relay import create_relay_app
from strain.server import create_app, resolve_bind_host
from strain.sessions import (
    WorkspaceGuardError,
    build_agy_invocation,
    capture_tmux_pane,
    kill_tmux_session,
    list_tmux_sessions,
    send_tmux_keys,
    setup_adb_reverse,
    start_tmux_session,
    validate_workspace,
)
from strain.wol import normalize_mac, send_magic_packet

app = typer.Typer(
    name="strain",
    help="Privacy-first, self-hosted workstation & mobile PWA control center (zero third-party cloud).",
    no_args_is_help=True,
)
mobile_app = typer.Typer(help="Mobile PWA pairing QR codes and USB ADB reverse setup.")
wg_app = typer.Typer(help="Self-hosted WireGuard keypair, peer, and QR config management.")
tls_app = typer.Typer(help="Manage local self-signed ECDSA TLS certificates.")
tmux_app = typer.Typer(help="Manage persistent tmux sessions for mobile control.")
project_app = typer.Typer(help="Manage Git-tracked project directories.")
provision_app = typer.Typer(help="Inspect, diff, and export Arch Linux self-hosted setup files.")
wol_app = typer.Typer(help="Inspect wired NIC Wake-on-LAN status and send magic packets.")
laptop_app = typer.Typer(help="Browse files, manage processes, and launch laptop apps safely.")
cipher_app = typer.Typer(help="Control local CIPHER Jarvis engine and Antigravity verify loops.")
service_app = typer.Typer(help="Manage persistent user-level systemd service for Strain + CIPHER.")
relay_app = typer.Typer(help="Configure outbound encrypted tunnel to a Render/self-hosted relay.")
privacy_app = typer.Typer(help="Inspect Privacy Shield policy toggles, audit log, and run privacy checks.")
feedback_app = typer.Typer(help="Manage local user feedback notes (what to keep / what to change).")

app.add_typer(mobile_app, name="mobile")
app.add_typer(wg_app, name="wg")
app.add_typer(tls_app, name="tls")
app.add_typer(tmux_app, name="tmux")
app.add_typer(project_app, name="project")
app.add_typer(provision_app, name="provision")
app.add_typer(wol_app, name="wol")
app.add_typer(laptop_app, name="laptop")
app.add_typer(cipher_app, name="cipher")
app.add_typer(service_app, name="service")
app.add_typer(relay_app, name="relay")
app.add_typer(privacy_app, name="privacy")
app.add_typer(feedback_app, name="feedback")

console = Console()


@app.command()
def version() -> None:
    """Print Strain server & mobile API versions."""
    typer.echo(f"strain {__version__} (api v{API_VERSION}, ws {WS_PROTOCOL})")


@app.command()
def status(
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable HostReport JSON."),
) -> None:
    """Inspect host OS, LAN IPs, WireGuard, OpenSSH, nftables, ADB, and Antigravity CLI."""
    report = probe_host()
    if json_output:
        typer.echo(report.model_dump_json(indent=2))
        return

    table = Table(title=f"Strain Self-Hosted Diagnostics · {report.hostname} ({report.os_name})")
    table.add_column("Subsystem", style="bold")
    table.add_column("State")
    table.add_column("Details")

    wg = report.wireguard
    table.add_row(
        "WireGuard (Self-Hosted)",
        wg.service_active if wg.tools_installed else "tools missing",
        f"ifaces={', '.join(wg.interfaces) or '-'}, IPs={', '.join(wg.wg_ips) or '-'}, peers={wg.active_peers}",
    )
    table.add_row(
        "Local Wi-Fi / LAN",
        f"{len(report.network.lan_ips)} addr" if report.network.lan_ips else "none",
        f"IPs={', '.join(report.network.lan_ips) or '-'}, nftables={'active' if report.network.firewall_active else 'inactive'}",
    )
    table.add_row(
        "OpenSSH",
        report.ssh.service_active if report.ssh.installed else "missing",
        f"auth_keys={report.ssh.authorized_keys_count}, pwd_off={report.ssh.password_auth_disabled}, test={report.ssh.config_test}",
    )
    table.add_row(
        "USB Mobile (ADB)",
        f"{len(report.adb.devices)} device(s)" if report.adb.installed else "adb missing",
        ", ".join(f"{d.serial}({d.state})" for d in report.adb.devices) or "none attached",
    )
    table.add_row(
        "Antigravity (`agy`)",
        report.agy.version or ("installed" if report.agy.installed else "missing"),
        f"sandbox={report.agy.supports_sandbox}, modes={report.agy.supported_modes}",
    )
    sessions = list_tmux_sessions()
    table.add_row(
        "tmux & Tools",
        f"{len(sessions)} session(s)",
        f"tmux={report.tools.tmux}, qrencode={report.tools.qrencode}, bwrap={report.tools.bwrap}",
    )
    console.print(table)


@app.command()
def doctor() -> None:
    """Check self-hosted mobile integration readiness (USB ADB, Wi-Fi TLS PWA, Cellular WireGuard)."""
    store = StateStore()
    cfg = store.load_config()
    report = probe_host()
    ca_exists = (store.certs_dir / "strain-ca.crt").is_file()
    wg_cfg = cfg.wireguard

    table = Table(title="Strain Mobile Integration Readiness (Zero Third-Party Cloud)")
    table.add_column("Transport Path", style="bold")
    table.add_column("Status")
    table.add_column("Next Step / Notes")

    adb_online = [d for d in report.adb.devices if d.state == "device"]
    table.add_row(
        "1. USB ADB Direct",
        "[green]READY[/green]" if adb_online else ("[yellow]WAITING[/yellow]" if report.adb.installed else "[red]MISSING[/red]"),
        f"Attached: {adb_online[0].serial} -> run `strain mobile adb`"
        if adb_online
        else "Plug phone via USB with USB Debugging ON and run `strain mobile adb`",
    )

    lan_ip = report.network.lan_ips[0] if report.network.lan_ips else None
    table.add_row(
        "2. Same Wi-Fi HTTPS PWA",
        "[green]READY[/green]" if (lan_ip and ca_exists) else ("[yellow]SETUP[/yellow]" if lan_ip else "[red]NO LAN[/red]"),
        f"IP={lan_ip}, TLS CA={'present' if ca_exists else 'missing (`strain tls init`)'}"
        if lan_ip
        else "Connect workstation to Wi-Fi or Ethernet",
    )

    wg_ready = bool(
        report.wireguard.tools_installed
        and wg_cfg
        and wg_cfg.endpoint
        and wg_cfg.peers
        and report.wireguard.wg_ips
    )
    wg_notes = []
    if not report.wireguard.tools_installed:
        wg_notes.append("install `wireguard-tools`")
    if not wg_cfg or not wg_cfg.endpoint:
        wg_notes.append("run `strain wg init --endpoint <public-ip-or-ddns>`")
    if not wg_cfg or not wg_cfg.peers:
        wg_notes.append("run `strain wg add-peer phone`")
    if not report.wireguard.wg_ips:
        wg_notes.append("install & start `wg0` (`strain provision export ./out`)")
    table.add_row(
        "3. Cellular ↔ Wi-Fi WireGuard",
        "[green]READY[/green]" if wg_ready else "[yellow]ACTION NEEDED[/yellow]",
        ", ".join(wg_notes) if wg_notes else f"wg0 up at {report.wireguard.wg_ips[0]} (UDP {wg_cfg.listen_port if wg_cfg else 51820})",
    )
    console.print(table)


@app.command()
def token(rotate: bool = typer.Option(False, "--rotate", help="Rotate and invalidate previous token.")) -> None:
    """Display or rotate the local pairing bearer token."""
    store = StateStore()
    tok = store.rotate_token() if rotate else store.get_or_create_token()
    label = "Rotated pairing token" if rotate else "Pairing token"
    console.print(f"[bold]{label}:[/bold] {tok}")


@app.command()
def serve(
    bind: str = typer.Option("127.0.0.1", "--bind", help="`127.0.0.1`, `lan`, `wg`, explicit IP, or `0.0.0.0` with --allow-lan."),
    port: int = typer.Option(8420, "--port", help="HTTP/HTTPS + WebSocket port."),
    allow_lan: bool = typer.Option(False, "--allow-lan", help="Allow wildcard 0.0.0.0/:: bind."),
    tls: bool = typer.Option(False, "--tls", help="Enable HTTPS/WSS using local self-signed ECDSA certs."),
    qr: bool = typer.Option(False, "--qr", help="Print scannable mobile pairing QR code at startup."),
    with_cipher: bool = typer.Option(False, "--with-cipher", help="Also ensure local CIPHER server is running on loopback."),
    relay: Optional[str] = typer.Option(None, "--relay", help="Connect outbound encrypted tunnel to this relay URL (e.g. https://strain-relay.onrender.com)."),
) -> None:
    """Start Strain Mobile PWA & v1 API control server."""
    hydrate_desktop_env()
    store = StateStore()
    if relay:
        store.configure_relay(relay_url=relay, enabled=True)
    try:
        host = resolve_bind_host(bind, allow_lan=allow_lan, store=store)
    except RuntimeError as exc:
        console.print(f"[red]Blocked:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    report = probe_host()
    cfg = store.load_config()
    tok = store.get_or_create_token()

    ssl_kwargs: dict[str, str] = {}
    cert_note = ""
    scheme = "http"
    if tls:
        san_ips = list(report.network.lan_ips) + list(report.wireguard.wg_ips)
        if host not in {"0.0.0.0", "::", "127.0.0.1", "::1"}:
            san_ips.append(host)
        if cfg.wireguard and cfg.wireguard.address:
            san_ips.append(cfg.wireguard.address.split("/", 1)[0])
        cert_info = ensure_tls_certs(store, san_ips=san_ips)
        ssl_kwargs = {
            "ssl_certfile": cert_info.server_cert_path,
            "ssl_keyfile": cert_info.server_key_path,
        }
        scheme = "https"
        cert_note = f"\nCA SHA-256: [dim]{cert_info.ca_sha256}[/dim]"

    display_hosts = (
        [*report.wireguard.wg_ips, *report.network.lan_ips, "127.0.0.1"]
        if host in {"0.0.0.0", "::"}
        else [host]
    )
    primary_host = display_hosts[0] if display_hosts else host
    pair_url = f"{scheme}://{primary_host}:{port}/#pair={tok}"

    relay_cfg = store.get_relay()
    relay_note = ""
    if relay_cfg.enabled and relay_cfg.relay_url:
        remote_pair = f"{relay_cfg.relay_url.rstrip('/')}/d/{relay_cfg.device_id}/#pair={tok}"
        relay_note = f"\nRemote Relay QR URL: [cyan]{remote_pair}[/cyan]"

    console.print(
        Panel.fit(
            f"Strain Mobile PWA v{__version__} (API v{API_VERSION} · {WS_PROTOCOL})\n"
            + "\n".join(f"URL: [bold cyan]{scheme}://{h}:{port}/[/bold cyan]" for h in display_hosts)
            + f"\nPairing Token: [bold green]{tok}[/bold green]"
            + f"\nOne-Tap / QR URL: [dim]{pair_url}[/dim]"
            + relay_note
            + cert_note,
            title="Strain Self-Hosted Control Center",
        )
    )
    if qr:
        try:
            console.print(render_qr_utf8(pair_url))
        except Exception as exc:
            console.print(f"[yellow]QR skipped:[/yellow] {exc}")

    bridge = CipherBridge(log_dir=store.state_dir)
    if with_cipher:
        try:
            cst = bridge.start_local()
            state_label = "already running" if cst.get("already_running") else "started"
            console.print(f"[green]CIPHER local bridge {state_label}[/green] at [cyan]{bridge.base_url}[/cyan]")
        except Exception as exc:
            console.print(f"[yellow]CIPHER startup skipped:[/yellow] {exc}")

    uvicorn.run(
        create_app(state_store=store, tls_enabled=tls, listen_port=port, cipher_bridge=bridge),
        host=host,
        port=port,
        log_level="info",
        **ssl_kwargs,
    )


@mobile_app.command("pair")
def mobile_pair(
    host: Optional[str] = typer.Option(None, "--host", help="Explicit IP/host override (default: WG or LAN IP)."),
    port: int = typer.Option(8420, "--port", help="Server port."),
    tls: bool = typer.Option(False, "--tls", help="Use https:// URL."),
) -> None:
    """Print mobile PWA pairing URL and terminal QR code."""
    store = StateStore()
    tok = store.get_or_create_token()
    report = probe_host()
    chosen_host = host or (
        report.wireguard.wg_ips[0]
        if report.wireguard.wg_ips
        else (report.network.lan_ips[0] if report.network.lan_ips else "127.0.0.1")
    )
    scheme = "https" if tls else "http"
    url = f"{scheme}://{chosen_host}:{port}/#pair={tok}"
    console.print(f"[bold]Pairing URL:[/bold] {url}")
    console.print(f"[bold]Token:[/bold] {tok}")
    try:
        console.print(render_qr_utf8(url))
    except Exception as exc:
        console.print(f"[yellow]QR unavailable:[/yellow] {exc}")


@mobile_app.command("adb")
def mobile_adb(
    port: int = typer.Option(8420, "--port", help="Port forwarded over USB ADB."),
    serial: Optional[str] = typer.Option(None, "--serial", help="Target ADB device serial."),
    tls: bool = typer.Option(False, "--tls", help="Use https:// URL."),
) -> None:
    """Tunnel Strain over USB ADB (`adb reverse`) and show phone pairing URL + QR."""
    store = StateStore()
    tok = store.get_or_create_token()
    try:
        res = setup_adb_reverse(port=port, serial=serial, use_tls=tls, token=tok)
    except Exception as exc:
        console.print(f"[red]ADB error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel.fit(
            f"ADB Device: [bold]{res.serial}[/bold] ({res.model or 'Android'})\n"
            f"Open on phone browser: [bold cyan]{res.local_url}[/bold cyan]",
            title="USB ADB Mobile Tunnel Active",
        )
    )
    try:
        console.print(render_qr_utf8(res.local_url))
    except Exception:
        pass


@wg_app.command("init")
def wg_init(
    endpoint: str = typer.Option("", "--endpoint", "-e", help="Public IP or DDNS hostname (and optional :port) for cellular access."),
    port: int = typer.Option(51820, "--port", help="WireGuard UDP listen port."),
    address: str = typer.Option("10.66.0.1/24", "--address", help="Server tunnel IP/CIDR."),
    interface: str = typer.Option("wg0", "--interface", help="WireGuard interface name."),
    rotate: bool = typer.Option(False, "--rotate", help="Regenerate server keypair."),
) -> None:
    """Initialize self-hosted WireGuard server keypair and subnet."""
    store = StateStore()
    try:
        state = init_wireguard(
            store,
            endpoint=endpoint,
            listen_port=port,
            address=address,
            interface=interface,
            rotate=rotate,
        )
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel.fit(
            f"Interface: [bold]{state.interface}[/bold] ({state.address})\n"
            f"ListenPort: UDP [bold]{state.listen_port}[/bold]\n"
            f"Endpoint: [cyan]{state.endpoint or '(set later with --endpoint)'}[/cyan]\n"
            f"PublicKey: [green]{state.public_key}[/green]\n"
            f"Server config saved to: [dim]{store.wg_dir / (state.interface + '.conf')}[/dim]",
            title="Self-Hosted WireGuard Initialized",
        )
    )


@wg_app.command("add-peer")
def wg_add_peer(
    name: str = typer.Argument(..., help="Mobile device name (e.g. phone)."),
    dns: str = typer.Option("", "--dns", help="Optional DNS server for mobile peer."),
    allowed_ips: Optional[str] = typer.Option(None, "--allowed-ips", help="Override AllowedIPs (defaults to tunnel subnet)."),
    qr: bool = typer.Option(True, "--qr/--no-qr", help="Render scannable QR code for the mobile WireGuard app."),
) -> None:
    """Add a mobile WireGuard peer and print its QR code."""
    store = StateStore()
    try:
        peer = add_wireguard_peer(store, name=name, dns=dns, allowed_ips=allowed_ips)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    state = store.load_config().wireguard
    assert state is not None
    conf = render_wireguard_peer_conf(state, peer)
    console.print(f"Added peer [bold]{peer.name}[/bold] -> [cyan]{peer.address}[/cyan]")
    console.print(f"Saved mobile config: [dim]{store.wg_dir / (peer.name + '.conf')}[/dim]")
    if qr:
        try:
            console.print(render_qr_utf8(conf))
        except Exception as exc:
            console.print(f"[yellow]QR skipped:[/yellow] {exc}")


@wg_app.command("list")
def wg_list() -> None:
    """List configured self-hosted WireGuard peers."""
    state = StateStore().load_config().wireguard
    if not state:
        console.print("WireGuard not initialized. Run `strain wg init --endpoint <public-ip-or-ddns>`.")
        return
    table = Table(title=f"WireGuard {state.interface} ({state.address}) · Endpoint: {state.endpoint or '-'}")
    table.add_column("Peer", style="bold")
    table.add_column("Tunnel IP")
    table.add_column("AllowedIPs")
    table.add_column("PublicKey")
    for p in state.peers:
        table.add_row(p.name, p.address, p.allowed_ips, p.public_key)
    console.print(table)


@wg_app.command("qr")
def wg_qr(name: str = typer.Argument(..., help="Peer name.")) -> None:
    """Display mobile WireGuard config and QR code for a peer."""
    state = StateStore().load_config().wireguard
    if not state:
        console.print("[red]WireGuard is not initialized.[/red]")
        raise typer.Exit(code=1)
    peer = next((p for p in state.peers if p.name == name), None)
    if not peer:
        console.print(f"[red]Unknown peer:[/red] {name}")
        raise typer.Exit(code=1)
    conf = render_wireguard_peer_conf(state, peer)
    typer.echo(conf)
    try:
        console.print(render_qr_utf8(conf))
    except Exception as exc:
        console.print(f"[yellow]QR unavailable:[/yellow] {exc}")


@wg_app.command("show-server")
def wg_show_server() -> None:
    """Print generated WireGuard server config (`wg0.conf`)."""
    state = StateStore().load_config().wireguard
    if not state:
        console.print("[red]WireGuard is not initialized.[/red]")
        raise typer.Exit(code=1)
    typer.echo(render_wireguard_server_conf(state))


@wg_app.command("remove-peer")
def wg_remove_peer(name: str = typer.Argument(..., help="Peer name to remove.")) -> None:
    """Remove a WireGuard peer."""
    if not remove_wireguard_peer(StateStore(), name):
        console.print(f"[red]Unknown peer:[/red] {name}")
        raise typer.Exit(code=1)
    console.print(f"Removed WireGuard peer [bold]{name}[/bold].")


@tls_app.command("init")
def tls_init(force: bool = typer.Option(False, "--force", help="Force regenerate Root CA & server cert.")) -> None:
    """Generate local self-signed ECDSA CA and server TLS certificate."""
    store = StateStore()
    report = probe_host()
    cfg = store.load_config()
    san_ips = list(report.network.lan_ips) + list(report.wireguard.wg_ips)
    if cfg.wireguard and cfg.wireguard.address:
        san_ips.append(cfg.wireguard.address.split("/", 1)[0])
    info = ensure_tls_certs(store, san_ips=san_ips, force=force)
    console.print(
        Panel.fit(
            f"CA Cert: [cyan]{info.ca_cert_path}[/cyan]\n"
            f"CA SHA-256: [green]{info.ca_sha256}[/green]\n"
            f"Server Cert: [cyan]{info.server_cert_path}[/cyan]\n"
            f"SAN IPs: {', '.join(info.san_ips)}\n"
            f"SAN Hosts: {', '.join(info.san_hosts)}",
            title="Local Strain TLS Certificates",
        )
    )


@app.command()
def launch(
    workspace: str = typer.Option(..., "--workspace", "-w", help="Git-tracked project directory."),
    session: str = typer.Option("strain", "--session", "-s", help="tmux session name."),
    mode: str = typer.Option("accept-edits", "--mode", "-m", help="Agent execution mode."),
    isolation: Literal["agy-sandbox", "bwrap", "host"] = typer.Option("agy-sandbox", "--isolation"),
    prompt: Optional[str] = typer.Option(None, "--prompt", "-p", help="Optional initial prompt."),
    inhibit: bool = typer.Option(False, "--inhibit", help="Wrap with systemd-inhibit."),
) -> None:
    """Launch isolated workspace session inside persistent tmux."""
    store = StateStore()
    try:
        spec = build_agy_invocation(
            workspace,
            session_name=session,
            mode=mode,
            isolation=isolation,
            prompt=prompt,
            inhibit_sleep=inhibit,
        )
        for warning in spec.warnings:
            console.print(f"[yellow]Warning:[/yellow] {warning}")
        started = start_tmux_session(spec.session_name, spec.workspace, command=spec.command)
        store.add_project(spec.workspace, activate=True)
        console.print(f"Started session [bold]{started.name}[/bold] in [cyan]{spec.repo_root}[/cyan].")
    except (WorkspaceGuardError, FileNotFoundError, RuntimeError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@tmux_app.command("list")
def tmux_list() -> None:
    """List active tmux sessions."""
    sessions = list_tmux_sessions()
    if not sessions:
        console.print("No active tmux sessions.")
        return
    table = Table(title="Active tmux Sessions")
    table.add_column("Name", style="bold")
    table.add_column("Attached")
    table.add_column("Command")
    table.add_column("Path")
    for s in sessions:
        table.add_row(s.name, str(s.attached), s.current_command, s.current_path)
    console.print(table)


@tmux_app.command("capture")
def tmux_capture(
    session: str = typer.Argument(...),
    lines: int = typer.Option(200, "--lines", "-n"),
) -> None:
    """Capture scrollback text from a tmux session."""
    try:
        typer.echo(capture_tmux_pane(session, lines=lines))
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@tmux_app.command("send")
def tmux_send(
    session: str = typer.Argument(...),
    keys: str = typer.Argument(...),
    raw_key: bool = typer.Option(False, "--raw-key"),
    no_enter: bool = typer.Option(False, "--no-enter"),
) -> None:
    """Send keys to a tmux session."""
    try:
        send_tmux_keys(session, keys, literal=not raw_key, press_enter=not no_enter)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@tmux_app.command("kill")
def tmux_kill(session: str = typer.Argument(...)) -> None:
    """Terminate a tmux session."""
    if not kill_tmux_session(session):
        console.print(f"[red]Session not found:[/red] {session}")
        raise typer.Exit(code=1)
    console.print(f"Killed tmux session [bold]{session}[/bold].")


@project_app.command("list")
def project_list() -> None:
    """List saved Git project workspaces."""
    cfg = StateStore().load_config()
    if not cfg.projects:
        console.print("No registered projects. Run `strain project add <git-repo>`.")
        return
    for p in cfg.projects:
        marker = "*" if p == cfg.active_project else " "
        console.print(f"{marker} {p}")


@project_app.command("add")
def project_add(
    path: str = typer.Argument(...),
    activate: bool = typer.Option(True, "--activate/--no-activate"),
) -> None:
    """Register a Git-tracked project workspace."""
    try:
        ws = validate_workspace(path, require_git=True)
        StateStore().add_project(ws.path, activate=activate)
        console.print(f"Registered [green]{ws.path}[/green] (branch `{ws.branch}`).")
    except WorkspaceGuardError as exc:
        console.print(f"[red]Rejected:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@project_app.command("remove")
def project_remove(path: str = typer.Argument(...)) -> None:
    """Remove a saved workspace."""
    StateStore().remove_project(path)
    console.print(f"Removed {path}.")


@provision_app.command("list")
def provision_list() -> None:
    """List self-hosted Arch provisioning files."""
    store = StateStore()
    table = Table(title="Self-Hosted Arch Provisioning Artifacts")
    table.add_column("ID", style="bold")
    table.add_column("Stage")
    table.add_column("Target Path")
    for art in build_artifacts(store=store):
        table.add_row(art.id, art.stage, art.target_path)
    console.print(table)


@provision_app.command("diff")
def provision_diff() -> None:
    """Compare recommended Arch configs against disk."""
    for art in build_artifacts(store=StateStore()):
        if not Path(art.target_path).is_absolute():
            continue
        res = diff_artifact(art)
        console.print(f"[bold]{art.id}[/bold] ({art.target_path}): {res.status}")
        if res.diff:
            typer.echo(res.diff)


@provision_app.command("export")
def provision_export(
    output_dir: Path = typer.Argument(..., help="Directory where setup bundle files are written."),
    wol_iface: str = typer.Option("enp67s0", "--wol-iface"),
    control_port: int = typer.Option(8420, "--port"),
    allow_lan: bool = typer.Option(True, "--allow-lan/--wg-only"),
) -> None:
    """Export self-hosted Arch WireGuard, nftables, SSH, and setup script bundle."""
    store = StateStore()
    user = os.environ.get("USER") or "ribs"
    opts = ProvisionOptions(
        wol_interface=wol_iface,
        control_port=control_port,
        allow_lan=allow_lan,
        ssh_user=user,
    )
    for path in export_bundle(output_dir, opts=opts, store=store):
        console.print(f"Wrote {path}")


@wol_app.command("list")
def wol_list() -> None:
    """List wired NICs and saved Wake-on-LAN targets."""
    store = StateStore()
    report = probe_host()
    cfg = store.load_config()
    table = Table(title="Wired Interfaces & Saved WoL Targets")
    table.add_column("Source")
    table.add_column("Name")
    table.add_column("MAC")
    table.add_column("Details")
    for nic in report.network.wired_nics:
        table.add_row("detected", nic.name, nic.mac, f"state={nic.operstate}, wol={nic.wol_mode or nic.note or '?'}")
    for tgt in cfg.wol_targets:
        table.add_row("saved", tgt.name, tgt.mac, f"{tgt.broadcast}:{tgt.port}")
    console.print(table)


@wol_app.command("add")
def wol_add(
    name: str = typer.Argument(...),
    mac: str = typer.Argument(...),
    broadcast: str = typer.Option("255.255.255.255", "--broadcast"),
    port: int = typer.Option(9, "--port"),
) -> None:
    """Save a Wake-on-LAN target alias."""
    try:
        norm = normalize_mac(mac)
        StateStore().upsert_wol_target(WolTarget(name=name, mac=norm, broadcast=broadcast, port=port))
        console.print(f"Saved WoL target [bold]{name}[/bold] ({norm}).")
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@wol_app.command("send")
def wol_send(
    target: str = typer.Argument(...),
    broadcast: str = typer.Option("255.255.255.255", "--broadcast"),
    port: int = typer.Option(9, "--port"),
) -> None:
    """Broadcast a Wake-on-LAN magic packet."""
    cfg = StateStore().load_config()
    saved = {t.name: t for t in cfg.wol_targets}
    if target in saved:
        mac, broadcast, port = saved[target].mac, saved[target].broadcast, saved[target].port
    else:
        mac = target
    try:
        res = send_magic_packet(mac, broadcast=broadcast, port=port)
        console.print(f"Sent {res.packet_bytes}-byte magic packet to [bold]{res.mac}[/bold] via {res.broadcast}:{res.port}.")
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@laptop_app.command("ls")
def laptop_ls(
    path: str = typer.Argument("~", help="Directory inside your home directory."),
    hidden: bool = typer.Option(False, "--hidden", help="Show dotfiles (credentials stay blocked)."),
) -> None:
    """List files in a laptop folder safely."""
    try:
        res = list_directory(path, include_hidden=hidden)
        table = Table(title=res["path"])
        table.add_column("Type")
        table.add_column("Name", style="bold")
        table.add_column("Size", justify="right")
        table.add_column("Notes")
        for entry in res["entries"]:
            kind = "DIR" if entry["is_dir"] else "FILE"
            note = "[red]blocked secret[/red]" if entry["blocked"] else ""
            table.add_row(kind, entry["name"], str(entry["size"]), note)
        console.print(table)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@laptop_app.command("read")
def laptop_read(path: str = typer.Argument(..., help="File path inside your home directory.")) -> None:
    """Print a safe preview of a non-secret laptop file."""
    try:
        res = read_file_preview(path)
        if res["binary"]:
            console.print(f"[yellow]{res['note']}[/yellow] ({res['size']} bytes)")
            return
        typer.echo(res["content"])
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@laptop_app.command("ps")
def laptop_ps(
    search: str = typer.Option("", "--search", "-s", help="Filter by process name/command."),
    limit: int = typer.Option(25, "--limit", "-n"),
) -> None:
    """List running processes sorted by memory/CPU."""
    rows = list_processes(limit=limit, search=search)
    table = Table(title="Running Processes")
    table.add_column("PID", justify="right")
    table.add_column("Name", style="bold")
    table.add_column("Mem%", justify="right")
    table.add_column("CPU%", justify="right")
    table.add_column("Command")
    for row in rows:
        table.add_row(
            str(row["pid"]),
            row["name"],
            f"{row['memory_percent']:.1f}",
            f"{row['cpu_percent']:.1f}",
            row["command"][:64],
        )
    console.print(table)


@laptop_app.command("kill")
def laptop_kill(pid: int = typer.Argument(..., help="User PID to terminate safely (SIGTERM).")) -> None:
    """Terminate a user-owned non-critical process cleanly."""
    try:
        res = terminate_process(pid)
        console.print(f"Sent {res['signal']} to [bold]{res['name']}[/bold] (PID {res['pid']}).")
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@laptop_app.command("launch")
def laptop_launch(
    target: str = typer.Argument(..., help="Alias (`terminal`, `browser`, `files`, `editor`, `antigravity`), binary, or https:// URL."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Resolve command without spawning."),
) -> None:
    """Launch an allowed laptop app or HTTPS URL."""
    try:
        res = launch_app_or_url(target, dry_run=dry_run)
        console.print(f"Launch `{res['target']}` -> {' '.join(res['command'])}")
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@cipher_app.command("status")
def cipher_status() -> None:
    """Inspect local CIPHER bridge status."""
    bridge = CipherBridge()
    st = bridge.status_sync()
    cdir = st.get("cipher_dir") or str(discover_cipher_dir() or "-")
    state_str = "[green]ONLINE[/green]" if st["online"] else "[yellow]OFFLINE[/yellow]"
    console.print(f"CIPHER: {state_str} · Endpoint: [cyan]{st['endpoint']}[/cyan] · Dir: [dim]{cdir}[/dim]")


@cipher_app.command("start")
def cipher_start() -> None:
    """Start local CIPHER server on loopback (`127.0.0.1:5000`)."""
    bridge = CipherBridge(log_dir=StateStore().state_dir)
    try:
        res = bridge.start_local()
        console.print(f"CIPHER active at [cyan]{bridge.base_url}[/cyan] (already_running={res.get('already_running')}).")
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@cipher_app.command("ask")
def cipher_ask(
    prompt: str = typer.Argument(..., help="Command or local LLM question for CIPHER."),
    model: Optional[str] = typer.Option(None, "--model", "-m"),
) -> None:
    """Send a command or local-LLM prompt to local CIPHER."""
    import asyncio

    async def _run():
        bridge = CipherBridge()
        return await bridge.chat(prompt, model=model)

    try:
        code, data = asyncio.run(_run())
        if code >= 400:
            console.print(f"[red]CIPHER error ({code}):[/red] {data}")
            raise typer.Exit(code=1)
        console.print(data.get("reply") or data)
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


@cipher_app.command("loop")
def cipher_loop(
    workspace: str = typer.Option(..., "--workspace", "-w", help="Git repo path to build/verify."),
    goal: str = typer.Option(..., "--goal", "-g", help="Build objective for Antigravity."),
    script: str = typer.Option("", "--script", "-s", help="User acceptance script / expected outcome."),
    verify: list[str] = typer.Option([], "--verify", "-v", help="Explicit verification command (repeatable)."),
    max_iters: int = typer.Option(3, "--max-iters"),
    sync: bool = typer.Option(False, "--sync", help="Block until loop completes."),
) -> None:
    """Trigger CIPHER <-> Antigravity autonomous build-verify loop via Strain."""
    import asyncio

    async def _run():
        ws = validate_workspace(workspace, require_git=True)
        bridge = CipherBridge()
        return await bridge.start_loop(
            {
                "workspace": ws.path,
                "goal": goal,
                "user_script": script,
                "verify_commands": verify,
                "max_iterations": max_iters,
                "sync": sync,
            }
        )

    try:
        code, data = asyncio.run(_run())
        if code >= 400:
            console.print(f"[red]Rejected ({code}):[/red] {data}")
            raise typer.Exit(code=1)
        loop_obj = data.get("loop", {})
        console.print(
            f"Loop [bold]{loop_obj.get('id')}[/bold] · Status: [cyan]{loop_obj.get('status')}[/cyan]\n"
            f"{loop_obj.get('final_summary') or ''}"
        )
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


def _service_unit_path() -> Path:
    return Path.home() / ".config" / "systemd" / "user" / "strain.service"


def _render_user_service_unit(port: int = 8420, tls: bool = False, with_cipher: bool = True) -> str:
    work_dir = Path(__file__).resolve().parents[2]
    venv_py = work_dir / ".venv" / "bin" / "python"
    py = str(venv_py) if venv_py.exists() else os.path.abspath(sys.executable)
    flags = f"serve --bind 0.0.0.0 --allow-lan --port {port}"
    if tls:
        flags += " --tls"
    if with_cipher:
        flags += " --with-cipher"
    return (
        "[Unit]\n"
        "Description=Strain Sovereign Mobile Workstation Control + CIPHER\n"
        "After=network-online.target graphical-session.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={work_dir}\n"
        'Environment="PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin"\n'
        "PassEnvironment=WAYLAND_DISPLAY HYPRLAND_INSTANCE_SIGNATURE DISPLAY XDG_CURRENT_DESKTOP\n"
        f'ExecStart="{py}" -m strain {flags}\n'
        "Restart=on-failure\n"
        "RestartSec=2\n"
        "KillMode=control-group\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


@service_app.command("install")
def service_install(
    port: int = typer.Option(8420, "--port", help="HTTP/HTTPS + WebSocket listen port."),
    tls: bool = typer.Option(False, "--tls/--no-tls", help="Use HTTPS (Note: plain HTTP pairs fastest in phone QR scanners over trusted Wi-Fi)."),
    with_cipher: bool = typer.Option(True, "--with-cipher/--no-cipher", help="Also manage local CIPHER bridge."),
    start_now: bool = typer.Option(True, "--start/--no-start", help="Enable and start service immediately."),
) -> None:
    """Install a persistent user-level systemd service so Strain survives session/terminal exits."""
    unit_path = _service_unit_path()
    unit_path.parent.mkdir(parents=True, exist_ok=True)
    unit_path.write_text(_render_user_service_unit(port=port, tls=tls, with_cipher=with_cipher), encoding="utf-8")
    console.print(f"Wrote user service unit: [cyan]{unit_path}[/cyan]")
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    if start_now:
        subprocess.run(["systemctl", "--user", "reset-failed", "strain.service"], check=False)
        subprocess.run(["systemctl", "--user", "enable", "--now", "strain.service"], check=True)
        subprocess.run(["systemctl", "--user", "restart", "strain.service"], check=True)
        console.print("[green]strain.service enabled and running in background.[/green]")


@service_app.command("status")
def service_status() -> None:
    """Check user-level strain.service status."""
    res = subprocess.run(["systemctl", "--user", "status", "strain.service", "--no-pager"], check=False)
    raise typer.Exit(code=res.returncode)


@service_app.command("restart")
def service_restart() -> None:
    """Restart user-level strain.service."""
    subprocess.run(["systemctl", "--user", "restart", "strain.service"], check=True)
    console.print("[green]Restarted strain.service.[/green]")


@service_app.command("stop")
def service_stop() -> None:
    """Stop user-level strain.service."""
    subprocess.run(["systemctl", "--user", "stop", "strain.service"], check=True)
    console.print("Stopped strain.service.")


@app.command("relay-server")
def relay_server_cmd(
    host: str = typer.Option("0.0.0.0", "--host", help="Bind host for the zero-trust relay server."),
    port: Optional[int] = typer.Option(None, "--port", help="Listen port (defaults to $PORT or 8080)."),
    secret: Optional[str] = typer.Option(None, "--secret", help="Optional shared agent registration secret."),
) -> None:
    """Run the zero-trust HTTP + WebSocket relay server (Render.com / Docker entrypoint)."""
    actual_port = port if port is not None else int(os.environ.get("PORT", "8080"))
    relay_secret = secret if secret is not None else os.environ.get("STRAIN_RELAY_SECRET", "")
    console.print(
        f"Starting Strain Zero-Trust Relay on [cyan]{host}:{actual_port}[/cyan] "
        f"(shared_secret={'configured' if relay_secret else 'open-by-device-secret'})"
    )
    uvicorn.run(create_relay_app(shared_secret=relay_secret), host=host, port=actual_port, log_level="info")


@relay_app.command("connect")
def relay_connect(
    url: str = typer.Argument(..., help="Public https:// URL of your Render or self-hosted Strain relay."),
    secret: Optional[str] = typer.Option(None, "--secret", help="Relay shared secret matching STRAIN_RELAY_SECRET."),
    rotate_device: bool = typer.Option(False, "--rotate-device", help="Rotate random device ID and agent secret."),
) -> None:
    """Configure this workstation to connect to a Render or self-hosted relay for cross-cellular access."""
    store = StateStore()
    try:
        cfg = store.configure_relay(
            relay_url=url,
            enabled=True,
            shared_secret=secret,
            rotate_device=rotate_device,
        )
    except ValueError as exc:
        console.print(f"[red]Invalid relay URL:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    tok = store.get_or_create_token()
    remote_url = f"{cfg.relay_url.rstrip('/')}/d/{cfg.device_id}/#pair={tok}"
    console.print(f"[green]Relay configured:[/green] {cfg.relay_url}")
    console.print(f"Device ID: [bold]{cfg.device_id}[/bold]")
    console.print(f"Remote E2EE URL: [cyan]{remote_url}[/cyan]")
    console.print("Restart `strain service restart` (or `strain serve`) if running in background.")


@relay_app.command("status")
def relay_status_cmd() -> None:
    """Show configured Render/remote relay settings."""
    store = StateStore()
    cfg = store.get_relay()
    console.print(
        f"Enabled: [bold]{cfg.enabled}[/bold] · URL: [cyan]{cfg.relay_url or '-'}[/cyan] · "
        f"Device ID: [bold]{cfg.device_id}[/bold]"
    )


@relay_app.command("pair")
def relay_pair_cmd(qr: bool = typer.Option(True, "--qr/--no-qr", help="Display QR code in terminal.")) -> None:
    """Print one-tap E2EE URL and QR code for cross-network relay access."""
    store = StateStore()
    cfg = store.get_relay()
    if not cfg.relay_url:
        console.print("[red]No relay URL configured.[/red] Run `strain relay connect https://<app>.onrender.com`.")
        raise typer.Exit(code=1)
    tok = store.get_or_create_token()
    remote_url = f"{cfg.relay_url.rstrip('/')}/d/{cfg.device_id}/#pair={tok}"
    console.print(f"Remote E2EE URL: [cyan]{remote_url}[/cyan]")
    if qr:
        try:
            console.print(render_qr_utf8(remote_url))
        except Exception as exc:
            console.print(f"[yellow]QR skipped:[/yellow] {exc}")


@relay_app.command("disable")
def relay_disable_cmd() -> None:
    """Disable outbound remote relay connection."""
    store = StateStore()
    cfg = store.get_relay()
    store.configure_relay(relay_url=cfg.relay_url, enabled=False)
    console.print("Outbound relay tunnel disabled.")


@privacy_app.command("status")
def privacy_status_cmd() -> None:
    """Display Privacy Shield policy toggles."""
    policy = StateStore().get_privacy()
    table = Table(title="Strain Privacy Shield Policy")
    table.add_column("Setting", style="bold")
    table.add_column("State")
    for key, val in policy.model_dump().items():
        badge = "[green]ON[/green]" if val else "[yellow]OFF[/yellow]"
        table.add_row(key, badge)
    console.print(table)


@privacy_app.command("check")
def privacy_check_cmd(
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable check report JSON."),
) -> None:
    """Run live privacy, secret-path, file-mode, and E2EE checks."""
    store = StateStore()
    report = run_privacy_self_check(store)
    if json_output:
        typer.echo(__import__("json").dumps(report, indent=2))
        if not report["all_passed"]:
            raise typer.Exit(code=1)
        return

    table = Table(title="Strain Privacy & Security Verification")
    table.add_column("Check", style="bold")
    table.add_column("Result")
    table.add_column("Detail")
    for chk in report["checks"]:
        badge = "[green]PASS[/green]" if chk["passed"] else "[red]FAIL[/red]"
        table.add_row(chk["id"], badge, chk["detail"])
    console.print(table)
    if not report["all_passed"]:
        raise typer.Exit(code=1)


@privacy_app.command("set")
def privacy_set_cmd(
    camera: Optional[bool] = typer.Option(None, "--camera/--no-camera", help="Allow on-demand camera peek."),
    unlock: Optional[bool] = typer.Option(None, "--unlock/--no-unlock", help="Allow remote screen unlock."),
    files_read: Optional[bool] = typer.Option(None, "--files-read/--no-files-read", help="Allow browsing/downloading files & screenshots."),
    files_write: Optional[bool] = typer.Option(None, "--files-write/--no-files-write", help="Allow uploading/editing files."),
    clipboard: Optional[bool] = typer.Option(None, "--clipboard/--no-clipboard", help="Allow bidirectional clipboard sync."),
    e2e_relay: Optional[bool] = typer.Option(None, "--e2e-relay/--no-e2e-relay", help="Require AES-GCM E2EE over remote relay."),
) -> None:
    """Update Privacy Shield policy toggles."""
    changes = {}
    if camera is not None:
        changes["camera_enabled"] = camera
    if unlock is not None:
        changes["remote_unlock_enabled"] = unlock
    if files_read is not None:
        changes["files_read_enabled"] = files_read
    if files_write is not None:
        changes["files_write_enabled"] = files_write
    if clipboard is not None:
        changes["clipboard_enabled"] = clipboard
    if e2e_relay is not None:
        changes["require_e2e_for_relay"] = e2e_relay
    updated = StateStore().update_privacy(**changes)
    console.print(f"[green]Updated privacy policy:[/green] {updated.model_dump()}")


@feedback_app.command("list")
def feedback_list_cmd(limit: int = typer.Option(20, "--limit")) -> None:
    """List saved user feedback entries."""
    entries = StateStore().list_feedback(limit=limit)
    if not entries:
        console.print("No feedback entries recorded yet.")
        return
    table = Table(title="Strain User Feedback Notes")
    table.add_column("ID", style="dim")
    table.add_column("Rating")
    table.add_column("Category")
    table.add_column("Keep")
    table.add_column("Change")
    for item in entries:
        table.add_row(
            item["id"][:8],
            f"{item['rating']}/5",
            item["category"],
            (item.get("keep_notes") or "")[:40],
            (item.get("change_notes") or "")[:40],
        )
    console.print(table)


@feedback_app.command("add")
def feedback_add_cmd(
    keep: str = typer.Option("", "--keep", help="What works well / should be kept."),
    change: str = typer.Option("", "--change", help="What should be changed or fixed."),
    category: str = typer.Option("feature", "--category", help="Category: ui, relay, privacy, files, camera, feature."),
    rating: int = typer.Option(5, "--rating", min=1, max=5),
) -> None:
    """Record a new user feedback item."""
    try:
        entry = StateStore().append_feedback(
            category=category,
            rating=rating,
            keep_notes=keep,
            change_notes=change,
        )
        console.print(f"Saved feedback entry [bold]{entry['id']}[/bold].")
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc


def main() -> None:
    """Package CLI entrypoint."""
    app()
