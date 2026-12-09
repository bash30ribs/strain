# Strain Reference Guide

Compact operator reference for **Strain** (`v2.0.0`, API `v1`, WebSocket `strain-ws-v1`).

## Security & Workspace Rules
- **Loopback Bridges:** Strain refuses non-loopback CIPHER URLs (`STRAIN_CIPHER_URL`); Render relay mode enforces browser-to-PC **HKDF-SHA256 + AES-256-GCM** (`/api/v1/e2e/rpc` + E2EE WebSockets) when `require_e2e_for_relay` is on.
- **Home & Secret Scoping:** `/api/v1/laptop/*` stays inside `~`, blocks symlink escapes, and rejects `.env`, `~/.ssh/`, `~/.gnupg/`, `~/.local/state/strain/`, `~/.aws/`, `~/.kube/`, `.git/` writes, and private key files.
- **Git Guardrails:** Agent/tmux/diff automation checks `git rev-parse --show-toplevel` and rejects `~` or `/`. If `~` has `.git`, initialize `.git` inside each project directory.
- **IDE Handoff Cleanup:** Opening Strain from desktop/IDE after mobile activity automatically clears phone-originated ephemeral job/conversation/CIPHER memory (`POST /api/v1/session/clear-mobile-memory`).

## CLI Quick Reference (`strain`)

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

## Troubleshooting
- **`Refusing protected directory`**: Initialize a dedicated `.git` inside the project (`git -C <dir> init && git -C <dir> commit --allow-empty -m "init"`).
- **Antigravity authentication required on mobile**: Sign in once interactively with `agy` on the laptop (`strain` will automatically reuse desktop credentials and clean up mobile conversation IDs afterward).
- **Self-signed TLS warning on phone**: Install `/api/v1/tls/ca.crt` once, or connect via USB `adb reverse` (`127.0.0.1:8420`).
- **CIPHER `OFFLINE`**: Start local Ollama or click **Start CIPHER** in **Jarvis & AI** (`STRAIN_CIPHER_DIR` overrides auto-discovery).
