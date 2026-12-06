# Strain + CIPHER Operator & Product Guide

Version: **Strain v2.0.0** (API `v1`, WebSocket `strain-ws-v1`) · **CIPHER v3.0** (On-Device Ollama & Antigravity Verify Loop)

---

## 1. Product Overview

Modern engineers and operators need access to their workstation while away from their desk. Strain offers direct USB, local-network, and WireGuard paths that do not require a relay, plus an optional relay path for networks where direct access is impractical.

Together, **Strain** and **CIPHER** provide a mobile-first Linux workstation control plane and optional local AI workflow. They can be deployed **independently or integrated**:

- **Strain (Mobile Workstation Control Plane)**: Turns a phone browser into an installable PWA control center over USB (`adb reverse`), local Wi-Fi (self-signed ECDSA TLS + QR pairing), or cellular data (WireGuard). Provides remote access to the laptop's filesystem, processes, user services, GUI/URL launcher, live `tmux` shells, Git diff/revert, Wake-on-LAN, and the CIPHER bridge.
- **CIPHER (On-Device Jarvis & Autonomous Build-Verify Engine)**: Replaces cloud LLMs with strictly loopback **Ollama** (`127.0.0.1:11434`) inference for conversational help, deterministic Wayland/Hyprland/PipeWire/macOS/Windows OS automation, and an autonomous **Antigravity ↔ CIPHER** build-run-verify-feedback loop.

### Privacy & Security Architecture

| Layer | Protection |
|---|---|
| **Network** | The direct USB, local Wi-Fi, and WireGuard paths do not require a relay. CIPHER rejects non-loopback Ollama hosts (`CIPHER_OLLAMA_URL`); Strain rejects non-loopback CIPHER hosts (`STRAIN_CIPHER_URL`). The optional Render relay is hosted on third-party infrastructure chosen by the operator. Relay mode uses browser-to-PC **HKDF-SHA256 + AES-256-GCM** for supported RPC and `tmux` WebSocket flows; the relay can still observe connection metadata and affect availability. E2EE does not protect a compromised endpoint. |
| **Privacy Shield & Audit** | Per-feature kill switches (`camera_enabled`, `remote_unlock_enabled`, `files_read_enabled`, `files_write_enabled`, `clipboard_enabled`, `require_e2e_for_relay`) plus live verification (`strain privacy check`) and a `0600` local access audit log (`/api/v1/privacy/audit`) that records allowed/blocked sensitive calls without logging pairing tokens or file contents. |
| **Authentication** | Cryptographic pairing tokens stored with `0600` permissions; HMAC-signed `HttpOnly`, `SameSite=Strict` cookies (`__Host-strain_session` under HTTPS); per-IP brute-force rate limiting; Fetch Metadata (`Sec-Fetch-Site`) blocking cross-site requests. |
| **Filesystem Guardrails** | `/api/v1/laptop/*` stays strictly scoped to your home directory (`resolve_home_path`), blocks symlink escapes, flags and refuses access to `.env`, `~/.ssh/`, `~/.gnupg/`, `~/.local/state/strain/`, `~/.aws/`, `~/.kube/`, `.git/` writes, and private key extensions (`.pem`, `.key`, `.p12`, `.pfx`, `.kdbx`). |
| **Workspace Guardrails** | Both Strain (`validate_workspace`) and CIPHER (`validate_project_workspace`) verify an explicit `.git` repository boundary (`git rev-parse --show-toplevel`) and reject `~` or `/` so agent automation never touches your home root accidentally. |
| **Process & Launch Safety** | `launch_app_or_url` executes allowlisted aliases (`terminal`, `browser`, `files`, `editor`, `antigravity`), single-token binaries, or `http(s)://` URLs via `xdg-open` without `shell=True`. `terminate_process` rejects PID `<= 1`, Strain's own PID, its parent PID, and processes owned by other users. |

---

## 2. Running Modes: Standalone vs. Integrated

### Mode A: Strain Standalone (No CIPHER Needed)
Use Strain solely to manage your laptop from mobile:
```bash
cd "/home/ribs/For Ide/Strain"
.venv/bin/strain serve --bind lan --port 8420 --tls --qr
```
- All tabs except CIPHER (`Host & Launch`, `tmux & Agent`, `Laptop & Files`, `Git Diff`, `Mobile & VPN`, `Hardening & WoL`) work standalone.
- If CIPHER is offline, `/api/v1/cipher/status` reports `online: false` cleanly and Strain stays fully operational.

### Mode B: CIPHER Standalone (Desktop UI, CLI, or Local API)
Use CIPHER directly on your laptop without Strain:
```bash
cd "/home/ribs/For Ide/CIPHER"
.venv/bin/python server.py --host 127.0.0.1 --port 5000
```
- Web UI: `http://127.0.0.1:5000/app` (Jarvis chat, live telemetry, Traps, and the **Verify Loop** tab)
- Landing page: `http://127.0.0.1:5000/`
- CLI: `.venv/bin/python cipher_cli.py ask "..."`, `llm`, `loop ...`

### Mode C: Integrated Environment (`Strain + CIPHER + Antigravity + Ollama`)
Operate everything remotely from your phone — even on cellular data across town or on vacation:
```bash
# Prerequisites on laptop:
ollama serve          # loopback 127.0.0.1:11434 (e.g. llama3.2:3b, mistral:latest, deepseek-r1:32b)

# Start Strain + auto-managed local CIPHER:
cd "/home/ribs/For Ide/Strain"
.venv/bin/strain serve --bind lan --port 8420 --tls --qr --with-cipher
```
Wait-free alternative using two terminals:
1. Terminal 1: `cd "/home/ribs/For Ide/CIPHER" && .venv/bin/python server.py`
2. Terminal 2: `cd "/home/ribs/For Ide/Strain" && .venv/bin/strain serve --bind wg --port 8420 --tls --qr` (or click **Start CIPHER** anytime inside Strain's **Jarvis & Loop** tab!).

---

## 3. Vacation / Cellular Setup Checklist

When leaving your laptop at home/office so you can control everything from cellular 4G/5G on your phone:

1. **Ensure a dedicated `.git` inside every project you want automated**
   - Important: if a parent folder (such as `/home/ribs`) has a `.git`, any project folder without its own `.git` is blocked by workspace guardrails.
   - Fix per project: `git -C ~/Projects/my-app init && git -C ~/Projects/my-app add . && git -C ~/Projects/my-app commit -m "init"`.
2. **Initialize local TLS & WireGuard**
   ```bash
   cd "/home/ribs/For Ide/Strain"
   .venv/bin/strain tls init
   .venv/bin/strain wg init --endpoint your-home.ddns.net --port 51820
   .venv/bin/strain wg add-peer phone
   ```
   Scan the printed QR code using the open-source **WireGuard** Android/iOS app.
3. **Export & review Arch Linux firewall / systemd bundle**
   ```bash
   .venv/bin/strain provision export ./arch-bundle --wol-iface enp67s0 --port 8420
   ```
   Review every generated file (`wg0.conf`, `10-strain.conf` nftables rules opening only WireGuard UDP + SSH/Control inside `wg0` or LAN, `20-strain-hardening.conf` for `sshd`, `strain-serve.service`, `wol@.service`, and `arch-setup.sh`), then apply with sudo on your Arch workstation and run `strain doctor`.
4. **Configure Router Port Forward & Prevent Sleep**
   - Forward UDP port `51820` on your home router to your laptop's LAN IP.
   - Use **Awake: On** (`systemd-inhibit`) in the Strain header (or `strain launch --inhibit`) so your laptop does not suspend mid-build, and optionally save your Ethernet MAC under **Hardening & WoL** for Wake-on-LAN.
5. **Pair Phone Once**
   - While WireGuard is active on cellular (or USB/Wi-Fi locally), scan the Strain pairing QR (`https://10.66.0.1:8420/#pair=<TOKEN>`).
   - Install as an app (`Add to Home Screen`) for native full-screen navigation.

---

## 4. Complete Mobile PWA Workflow Guide

Once unlocked in the PWA, use the four streamlined mobile tabs:

1. **Home**:
   - Live laptop vitals (`CPU Load`, `Memory`, `Battery`, `Audio` progress bars) and the top **Awake: On/Off** switch.
   - **Open Apps & Windows**: Lists active Hyprland desktop windows and background user apps with one-tap **Focus** and **Close** actions (`hyprctl closewindow` + process tree `SIGTERM`/`SIGKILL` verification).
   - **Quick Controls**: One-tap `Mute / Unmute`, `Vol -`, `Vol +`, `Bright -`, `Bright +`, `Play / Pause`, `Next Track`, `Screenshot`, `Snap & View`, `Camera Peek`, `Lock PC`, `Unlock PC`, app shortcuts (`Terminal`, `Browser`, `Antigravity`), custom app/URL launcher, and **Clipboard Continuity** (`Copy from PC` / `Send to PC`).
   - **Quick Ask Jarvis**: Instant command bar + quick prompt chips wired to local CIPHER.
2. **Files**:
   - Switch between **Browse** and the **Screenshots Gallery** (`~/Pictures/Screenshots`). Upload files directly from mobile to the current folder, preview images inline via encrypted blob URLs, or download files byte-for-byte over direct or E2EE Relay.
   - Quick folder shortcuts (`Home`, `For Ide`, `Projects`, `Downloads`, `Documents`), accessible `<nav>` slash breadcrumbs, `Up`, `Refresh`, `Shell Here`, `Hidden` toggle, and folder creator.
   - Open non-secret UTF-8 files in the **File Preview & Atomic Editor** modal to inspect or save changes.
3. **Jarvis & AI**:
   - Start/Stop local **CIPHER**, switch local Ollama chat/critic models (`llama3.2:3b`, `mistral:latest`, `deepseek-r1:32b`), chat with Jarvis, and run/close Traps.
   - Launch and monitor **Antigravity ↔ CIPHER Verify Loops** (optional test command & loopback HTTP launch probe).
   - Expand **Developer Console** for Git workspace registration, persistent `tmux` WebSocket streaming (`strain-ws-v1`), `agy -p`, and `git diff` + selective revert.
4. **System**:
   - Switch `Auto`, `Remote Relay`, `Wi-Fi`, and `Cellular WG` QR pairing codes, configure **Cross-Network Relay (Render)**, manage **Privacy Shield & Live Audit**, submit/review **User Feedback (Keep / Change)**, enable USB ADB reverse, configure self-hosted WireGuard peers, inspect/end background processes & systemd user services, view host diagnostics, and send Wake-on-LAN packets.

---

## 5. CLI Quick Reference (`strain`)

```bash
strain status | doctor | version | token [--rotate]
strain service install [--port 8420] [--no-tls|--tls] [--with-cipher] | status | restart | stop
strain serve [--bind 127.0.0.1|lan|wg|0.0.0.0] [--port 8420] [--allow-lan] [--tls] [--qr] [--with-cipher] [--relay URL]
strain relay connect <url> [--secret SECRET] [--rotate-device] | status | pair | disable
strain relay-server [--host 0.0.0.0] [--port 8080] [--secret SECRET]
strain privacy status | check [--json] | set [--camera|--no-camera] [--unlock|--no-unlock] [--files-read|--no-files-read] [--files-write|--no-files-write] [--clipboard|--no-clipboard] [--e2e-relay|--no-e2e-relay]
strain feedback list | add --keep "..." --change "..." [--category FEATURE] [--rating 5]
strain mobile pair [--host ...] [--tls] | adb [--port 8420] [--serial ...] [--tls]
strain wg init --endpoint <host> | add-peer <name> | list | qr <name> | show-server | remove-peer <name>
strain tls init [--force]
strain project list | add <git-repo> | remove <git-repo>
strain tmux list | capture <session> | send <session> <keys> | kill <session>
strain launch --workspace <git-repo> [--session strain] [--isolation agy-sandbox|bwrap|host] [--inhibit]
strain laptop ls [path] [--hidden] | read <file> | ps [--search q] | kill <pid> | launch <target> [--dry-run]
strain cipher status | start | ask "<prompt>" | loop -w <repo> -g "<goal>" [-s "<script>"] [-v "<cmd>"] [--sync]
strain provision list | diff | export <dir>
strain wol list | add <name> <mac> | send <target-or-mac>
```

---

## 6. Troubleshooting

- **`Refusing unprotected directory` when adding a project or running a loop**: Your directory doesn't have its own `.git` folder (or resolves to a parent `.git` at `~`). Run `git -C <project> init && git -C <project> commit --allow-empty -m "init"`.
- **Self-signed HTTPS certificate prompt on mobile browser**: Visit `/api/v1/tls/ca.crt` once (available from the **Mobile & VPN** tab or public link before login) and trust the local Strain Root CA on Android/iOS, or use **USB ADB Direct** (`127.0.0.1:8420`).
- **CIPHER shows `OFFLINE`**: Start local Ollama (`ollama serve`), then click **Start CIPHER** in the **Jarvis & Loop** tab or run `strain serve --with-cipher`. Verify `CIPHER` directory is detected via `strain cipher status` (override with `STRAIN_CIPHER_DIR` if moved).
- **WireGuard peer connects on cellular but PWA doesn't load**: Ensure `strain serve --bind wg` (or `--bind 0.0.0.0 --allow-lan`) is running, `10.66.0.1:8420/tcp` is allowed by nftables on `wg0`, and router UDP `51820` forwards to the laptop.
