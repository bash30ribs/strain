# Strain + CIPHER Operator & Product Guide

Version: **Strain v2.0.0** (API `v1`, WebSocket `strain-ws-v1`) · **CIPHER v3.0** (On-Device Ollama & Antigravity Verify Loop)

---

## 1. Product Overview

Modern engineers and operators frequently need full control over their workstation while traveling or away from their desk — without entrusting source code, SSH keys, or prompts to third-party cloud relays, proprietary mesh VPNs, or external LLM providers.

Together, **Strain** and **CIPHER** deliver a complete, self-hosted workstation platform that can be deployed **either independently or integrated**:

- **Strain (Remote Sovereign Control Plane)**: Turns any phone browser into an installable PWA control center over USB (`adb reverse`), local Wi-Fi (self-signed ECDSA TLS + QR pairing), or cellular data (self-hosted WireGuard split tunnel). Provides remote access to the laptop's filesystem, processes, user services, GUI/URL launcher, live `tmux` shells, Git diff/revert, Wake-on-LAN, and the CIPHER bridge.
- **CIPHER (On-Device Jarvis & Autonomous Build-Verify Engine)**: Replaces cloud LLMs with strictly loopback **Ollama** (`127.0.0.1:11434`) inference for conversational help, deterministic Wayland/Hyprland/PipeWire/macOS/Windows OS automation, and an autonomous **Antigravity ↔ CIPHER** build-run-verify-feedback loop.

### Privacy & Security Architecture

| Layer | Protection |
|---|---|
| **Network** | Zero Tailscale, zero third-party relays, zero external CDNs/fonts, zero analytics. CIPHER rejects non-loopback Ollama hosts (`CIPHER_OLLAMA_URL`); Strain rejects non-loopback CIPHER hosts (`STRAIN_CIPHER_URL`). |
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

Once unlocked in the PWA, use the seven navigation tabs:

1. **Host & Launch**: Live CPU/RAM, OS/kernel, WireGuard, LAN, firewall/SSH, ADB, and `agy` diagnostics; register Git repos; start persistent `tmux` sessions running `agy --sandbox`, `bwrap`, or an interactive shell; toggle **Awake: On/Off**.
2. **tmux & Agent**: Live WebSocket (`strain-ws-v1`) terminal stream, special keybar (`Enter`, `Ctrl-C`, `Esc`, `Up/Down`), literal input bar, and one-shot headless `agy -p` runner.
3. **Laptop & Files**:
   - Browse folders inside `~` via breadcrumbs (`Open`, `Up`, `Refresh`, `Show dotfiles`, `New Folder`).
   - Open non-secret UTF-8 files in the **File Preview & Atomic Editor** modal, edit code/configs remotely, and click **Save Changes**.
   - Click **Open Shell Here** to jump straight into a `tmux` session inside the current directory.
   - Launch allowed apps (`terminal`, `files`, `browser`, `antigravity`) or URLs cleanly, inspect top processes (`RAM%`/`CPU%`), end runaway user processes safely with confirmation, and check systemd user units.
4. **Jarvis & Loop**:
   - Check/Start/Stop local **CIPHER**.
   - Select on-device Ollama models for **Local Chat LLM** (`llama3.2:3b`, etc.) and **Local Critic LLM** (`mistral:latest`, `llama3.2:3b`, `deepseek-r1:32b`).
   - Send natural-language commands (`volume 40`, `battery status`, `screenshot`, or `answer this: ...`) and trigger/close **Traps**.
   - Launch the **Antigravity ↔ CIPHER Verify Loop**: provide repo path, build goal, user acceptance script, optional test command (auto-detects `pytest` / `unittest` / `npm test` if omitted), and optional loopback HTTP launch probe (`start_cmd` + `http://127.0.0.1:...` + expected substring).
5. **Git Diff**: Inspect changed files and unified diffs generated by `agy` or remote edits, and selectively revert unintended files back to `HEAD`.
6. **Mobile & VPN**: Switch between `Auto`, `LAN`, and `WireGuard` pairing QR codes, enable `adb reverse`, initialize WireGuard, and add/view/delete WireGuard peer QR configs.
7. **Hardening & WoL**: Inspect live diffs against exported Arch hardening files and save/send Wake-on-LAN magic packets.

---

## 5. CLI Quick Reference (`strain`)

```bash
strain status | doctor | version | token [--rotate]
strain serve [--bind 127.0.0.1|lan|wg|0.0.0.0] [--port 8420] [--allow-lan] [--tls] [--qr] [--with-cipher]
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
