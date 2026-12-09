# Strain — Sovereign Mobile Workstation & Remote Engineering Console

**Strain** (`v2.0.0`, API `v1`) turns your Linux laptop into a private, mobile-ready workstation you own end-to-end. Operate files, processes, interactive `tmux` sessions, Git diffs, and the **CIPHER + Antigravity** autonomous engineering pipeline from your phone over USB, Wi-Fi, or cellular data — with **zero third-party cloud relays, zero Tailscale, and zero external telemetry**.

---

## Commercial Positioning & Core Capabilities

| Capability | Details |
|---|---|
| **Four Connection Paths** | **USB ADB Direct** (`strain mobile adb`), **Same-Wi-Fi HTTPS PWA** (`strain serve --bind lan --tls --qr`), **Cellular ↔ Home Wi-Fi WireGuard** (`strain wg init`), and **Zero-Trust Render Relay (`E2EE`)** (`strain relay connect https://<app>.onrender.com`) for cross-cellular / cross-Wi-Fi control without router port forwarding |
| **Zero-Trust End-to-End Encryption** | When connected over the Render Relay (`https://<app>.onrender.com/d/<device_id>/#pair=<TOKEN>`), payloads, pairing tokens, commands, files, camera snapshots, and interactive `tmux` WebSockets are encrypted in the browser using WebCrypto **HKDF-SHA256 + AES-256-GCM** (`/api/v1/e2e/rpc` + E2EE WebSocket frames). The relay forwards opaque ciphertexts only. |
| **Continuity, Camera & Privacy Shield** | Phone ↔ PC file upload & binary/image download, Screenshots Gallery, bidirectional clipboard sync, brightness/media controls, on-demand Privacy-Guarded Camera Peek (`strain/camera.py`), live Privacy Self-Check (`strain privacy check`), sanitized `0600` access audit log, and built-in User Feedback (`strain feedback`) |
| **Installable Mobile PWA** | Offline-capable Web App (`/`, `/manifest.webmanifest`, `/sw.js`), strict `Content-Security-Policy` (`style-src 'self'`, `script-src 'self'`), Fetch Metadata protection, HMAC pairing cookies |
| **Full Safe Host Access (`/api/v1/laptop/*`)** | Scoped home directory explorer (`strain laptop ls`), inline preview & atomic text editor, folder creation, live **CPU, RAM, GPU/VRAM & Storage** telemetry (`nvidia-smi` + Linux DRM sysfs), inline **Top Consumers Inspector** (`/api/v1/laptop/telemetry`), `psutil` process manager with PID/ownership guards, user systemd unit viewer, shell launcher (`terminal`, `browser`, `files`, `antigravity`), and `xdg-open` URL launcher without `shell=True` |
| **Guarded Agent & Git Control** | Dedicated Git repository validation (never exposes `~` or `/`), persistent `tmux` WebSocket streaming (`strain-ws-v1`), headless `agy -p --sandbox`, `git diff` review & selective revert, `systemd-inhibit`, and Wake-on-LAN (`strain wol`) |
| **Integrated CIPHER Jarvis Bridge (`/api/v1/cipher/*`)** | Optional loopback-only bridge (`127.0.0.1:5000`) to **CIPHER**: run OS Jarvis commands, switch **AI Providers & Privacy Mode** (`auto`, `ollama`, `openai`, `anthropic`, `claude_cli`; `hybrid` vs `local_only`), inspect/clear the **Fernet-Encrypted Vault**, stream responses via **SSE** (`/api/v1/cipher/stream`), switch local Ollama models, trigger Traps, and run **Antigravity ↔ CIPHER Verify Loops** from mobile |
| **Standalone Guarantee** | Runs cleanly with zero dependency on CIPHER if you only want mobile workstation control |

---

## Quick Start

```bash
cd "/home/ribs/For Ide/Strain"

# 1. Inspect local readiness (OS, Wi-Fi IP, ADB, WireGuard, Antigravity)
.venv/bin/strain status
.venv/bin/strain doctor

# 2. Generate local ECDSA P-256 CA + SAN TLS certs and print mobile pairing QR
.venv/bin/strain tls init
.venv/bin/strain serve --bind lan --port 8420 --tls --qr
```

To start **Strain** AND auto-boot the **CIPHER** local Jarvis + Verify Engine together:

```bash
.venv/bin/strain serve --bind lan --port 8420 --tls --qr --with-cipher
```

---

## Mobile Access Modes

### 1. USB Cable (Android `adb reverse`)
Best when plugged in directly or on restricted hotel/airport Wi-Fi:
```bash
.venv/bin/strain serve --bind 127.0.0.1 --port 8420
.venv/bin/strain mobile adb --port 8420
```
Open the printed `http://127.0.0.1:8420/#pair=<TOKEN>` URL on the phone (browser treats `127.0.0.1` as a secure context automatically).

### 2. Same Wi-Fi / LAN (HTTPS + QR)
```bash
.venv/bin/strain serve --bind lan --port 8420 --tls --qr
```
Optionally install `/api/v1/tls/ca.crt` once on your phone so HTTPS + PWA install (`Add to Home Screen`) work without certificate warnings.

### 3. Vacation / Cellular Data ↔ Home Wi-Fi (Self-Hosted WireGuard)
No third-party VPN provider needed — you control the Curve25519 keys, split-tunnel `10.66.0.0/24` subnet, and Arch firewall rules:
```bash
.venv/bin/strain wg init --endpoint <YOUR_PUBLIC_IP_OR_DDNS>
.venv/bin/strain wg add-peer phone          # prints scannable WireGuard app QR
.venv/bin/strain provision export ./out       # Arch Linux wg0.conf, nftables, sshd, systemd units
DRY_RUN=1 ./out/arch-setup.sh
```
Once `wg0` is up on Arch Linux (`systemctl enable --now wg-quick@wg0`), run:
```bash
.venv/bin/strain serve --bind wg --port 8420 --tls --qr --with-cipher
```
Toggle the WireGuard tunnel on your phone while on 4G/5G and open the PWA over `https://10.66.0.1:8420/`.

### 4. Cross-Cellular / Any-Wi-Fi Access via Render Relay (Zero-Trust E2EE)
When your workstation sits behind carrier CGNAT or a strict firewall and you need seamless Phone ↔ PC access from any cellular network or outside Wi-Fi (including Lock/Unlock, Files, Screenshots Gallery, and Camera Peek):

1. **Deploy the Relay** to Render.com (included [`render.yaml`](./render.yaml) & [`Dockerfile`](./Dockerfile), entrypoint `uvicorn strain.relay:render_app --host 0.0.0.0 --port $PORT`, health check `/healthz`):
   - Set an optional `STRAIN_RELAY_SECRET` environment variable (auto-generated by `render.yaml`) if you want private relay access.
2. **Connect your Workstation**:
   ```bash
   .venv/bin/strain relay connect https://<your-relay>.onrender.com --secret <YOUR_STRAIN_RELAY_SECRET>
   .venv/bin/strain relay pair          # prints Remote E2EE URL & scannable QR code
   .venv/bin/strain service restart     # if running via systemd background service
   ```
3. **Verify Privacy Controls & Audit anytime**:
   ```bash
   .venv/bin/strain privacy check       # confirms 0600 key modes, secret-path locks & E2EE-over-relay enforcement
   .venv/bin/strain privacy set --no-camera   # instant kill-switch for any sensitive capability
   ```

---

## Live Telemetry Inspector & CIPHER AI Options

- **6 Interactive Home Vitals (`Home` Tab):** View live **CPU Load**, **Memory**, **GPU** (utilization, VRAM MiB, temperature via `nvidia-smi` or Linux DRM sysfs), **Storage** (disk usage + mounted partitions), **Battery**, and **Audio**. Tapping any card opens the inline **Telemetry Inspector** right on the Home screen showing top CPU/RAM processes (with one-tap **End**), largest `$HOME` folders (with one-tap **Open Folder**), and **Ask Jarvis** shortcuts.
- **Multi-Provider AI Switcher & Privacy Guard (`Jarvis & AI` Tab):** Configure CIPHER's active provider (`auto`, `ollama`, `openai`, `anthropic`, `claude_cli`), toggle **Privacy Mode** (`hybrid` with secret redaction vs `local_only`), and control **Prompt Cache** via `/api/v1/cipher/providers`.
- **Encrypted Vault & SSE Token Streaming:** Inspect redacted interaction counts or clear logs via `/api/v1/cipher/vault`, and stream assistant replies token-by-token over `/api/v1/cipher/stream` (automatically falling back cleanly to `/api/v1/cipher/chat` on E2EE relay sessions or older CIPHER builds).

---

## Verification

```bash
cd "/home/ribs/For Ide/Strain"
.venv/bin/python -m pytest -v
.venv/bin/strain privacy check
```

See [USER_GUIDE.md](./USER_GUIDE.md) for full commercial overview, vacation remote workflow, API reference, security boundaries, and troubleshooting, and [CHANGELOG.md](./CHANGELOG.md) for the chronological work log.


Created with the purpose of making the life of engineer easy and make the world easy to live on