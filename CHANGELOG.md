# Strain Work & Release Log (`CHANGELOG.md`)

Chronological engineering log for **Strain** (`bash30ribs/strain`). Timestamps note local time (`IST`, UTC+05:30) and UTC where cross-repo commits occurred across midnight.

---

## 2026-12-08 (UTC) / 2026-12-09 Early Session (`IST`) — Telemetry Inspector, CIPHER Multi-Provider Switcher, Vault & SSE Streaming

### Upstream `bash30ribs/cipher` Extraction (`73e65cb`) → Strain (`a0e4629`, `028ddce`)
- **Live GPU, Primed CPU & Storage Telemetry (`src/strain/laptop.py`, `src/strain/server.py`)**
  - Added `read_cpu_percent()` with startup baseline priming and a 1.5s TTL cache plus live two-pass per-process CPU sampling in `_top_processes_sorted()`.
  - Added `get_gpu_stats()` supporting NVIDIA (`nvidia-smi` for GPU name, utilization %, VRAM used/total MiB, temperature °C) with Linux DRM sysfs fallback (`/sys/class/drm/card*/device/gpu_busy_percent`, VRAM counters, `hwmon` temperature).
  - Added bounded `_scan_top_home_folders()` and `inspect_telemetry(focus)` exposed via authenticated `GET /api/v1/laptop/telemetry?focus=cpu|ram|gpu|storage|battery|audio`, plus `gpu`, `cpu_cores`, `disk_used_gb`, and `disk_total_gb` in `/api/v1/overview`.
- **Interactive 6-Card Home Vitals & Inline Inspector (`src/strain/web/index.html`, `styles.css`, `app.js`)**
  - Expanded Home `.vitals-grid` from 4 to 6 interactive cards: **CPU Load**, **Memory**, **GPU**, **Storage**, **Battery**, and **Audio**.
  - Added `#home-vitals-inspector` right on Home to inspect top CPU/RAM processes (with guarded one-tap **End**), largest `$HOME` folders (with **Open Folder** into Files) + mounted partitions, GPU/VRAM/temp metrics, and **Ask Jarvis** shortcuts without navigating away.
- **CIPHER AI Provider Switcher, Privacy Mode, Encrypted Vault & SSE Streaming (`src/strain/cipher_bridge.py`, `src/strain/server.py`, UI)**
  - Added loopback-only bridge methods and auth-gated routes:
    - `GET/POST /api/v1/cipher/providers`: switch `preferred_provider` (`auto`, `ollama`, `openai`, `anthropic`, `claude_cli`), `privacy_mode` (`hybrid` vs `local_only`), and `cache_enabled`.
    - `GET/DELETE /api/v1/cipher/vault`: inspect Fernet-encrypted redacted vault stats/recent items or clear vault history.
    - `POST /api/v1/cipher/stream`: SSE `text/event-stream` (`meta`, `token`, `error`, `done`) token streaming with automatic fallback to `POST /chat` in E2EE relay mode or when connected to an older local CIPHER build.
  - Hardened `CipherBridge._request_sync` and `_request_async` to handle non-JSON (HTML `404`/`405`) responses cleanly from older CIPHER builds.
- **Documentation & Verification**
  - Updated `README.md` (`028ddce`) and added tests in `tests/test_laptop_and_cipher_bridge.py` (`test_gpu_storage_telemetry_and_inspector_api`, `test_cipher_providers_vault_and_streaming_routes`).
  - Verified `node --check src/strain/web/app.js src/strain/web/sw.js`, `.venv/bin/python -m pytest -q` (36 passed), live `strain.service` telemetry/API probes, and headless Brave mobile viewport (`412x915`, zero JS console errors).

### Cross-Network Access Audit (`2026-12-08` Evening)
- Audited host prerequisites for unattended outside-network access: `strain.service` running locally on `LAN` (`wlan0`) with Render Relay (`enabled: False`) and WireGuard (`wireguard-tools` not installed). Confirmed no unattended deploy credentials (`RENDER_API_KEY`, `~/.render`, tunnel CLIs, or passwordless `sudo`) are stored on the host; deployment path remains `render.yaml` (`strain relay connect ... --service`).

---

## 2026-12-06 (`IST`) — Mobile PWA Reliability, Desktop Control & Service Fixes

- **`ac1b482` — Mobile Tabbar Layout, Non-Blocking Toasts & Files Error Visibility**
  - Pinned `.tabbar` (`position: sticky; top: 0`) reliably below `.topbar`, made toasts non-blocking (`pointer-events: none` / auto-dismiss), and surfaced file-browser load errors directly in the UI.
- **`a8a1f1a` — Wayland/Hyprland Environment Hydration & Antigravity Window Close Hardening**
  - Hydrated `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY`, `HYPRLAND_INSTANCE_SIGNATURE`, `DISPLAY`, and `~/.local/bin` inside `desktop_env()` / `hydrate_desktop_env()` for background `strain.service` sessions.
  - Fixed Antigravity multi-window shared-PID close glitch, clipboard `wl-copy` handling, non-Git `Shell Here` tmux fallback, and background-loop hygiene.

---

## 2026-11-30 → 2026-12-05 (`IST`) — Initial `v2.0` → `v2.3.0` Foundation

- **`7a44260`, `a0e6fbd` (`v2.3.0`)**: Cross-network Zero-Trust E2EE Render Relay (`HKDF-SHA256` + `AES-256-GCM`), Privacy Shield & audit log, Camera Peek, Screenshots Gallery, bidirectional clipboard sync, file upload/download, and Hyprland Lua dispatcher fallback.
- **`cb0686f`, `1d73198`, `e668b37`**: Unlock PC handler, network-first service worker (`sw.js`), 4-tab mobile PWA (`Home`, `Files`, `Jarvis & AI`, `System`), verified app/window close, and fast ADB reverse setup.
- **`1931240`, `8a651ac` (`v2.0.0`)**: Sovereign mobile PWA, user `systemd` service (`strain.service`), scoped home file explorer & editor, guarded `tmux`/`agy` agent workflows, WireGuard provisioning, Wake-on-LAN, and initial loopback CIPHER bridge.
