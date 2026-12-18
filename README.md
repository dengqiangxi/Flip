<div align="center">
  <img src="public/flip-logo.png" alt="Flip logo" width="96" height="96" />
  <h1>Flip</h1>
  <p><strong>Local-first, zero-telemetry, MCP-native SSH &amp; terminal workbench built with Rust and Tauri 2.</strong></p>

  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/platform-macOS%2013%2B%20(arm64)-000000.svg" alt="Platform: macOS 13+ (arm64)" />
    <img src="https://img.shields.io/badge/core-Rust%202024%20%2B%20Tauri%202-orange.svg" alt="Rust + Tauri 2" />
    <img src="https://img.shields.io/badge/MCP-33%20Tools%20%7C%206%20Resources%20%7C%205%20Prompts-10b981.svg" alt="MCP Native" />
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
  </p>
</div>

---

**Flip** combines a pure-Rust SSH/SFTP/PTY engine with a lightweight Tauri 2 + WebGL `xterm.js 6.0` interface (~8.7 MB macOS `.dmg`). Everything runs locally with zero cloud accounts and zero telemetry—while exposing a hardened, human-in-the-loop **Model Context Protocol (MCP)** server so AI agents (Claude Desktop, Cursor, Codex, VS Code, Antigravity) can inspect hosts, open live split-screen terminals, and patch remote configs under your real-time visual approval.

> **Platform status**: Currently a **macOS 13+ (Apple Silicon)** preview. The Rust core is structured for cross-platform expansion; Linux and Windows ports are on the [Roadmap](#roadmap).

<p align="center">
  <img src="docs/assets/demo.gif" alt="flip demo: MCP 2x2 cluster split, interactive approval modal, outlier highlight, and batch broadcast with PROD guard" width="960" />
  <br />
  <sub><em>Live demo: MCP <code>open_group_split</code> (4-node cluster) → interactive approval modal → parallel reload with outlier highlight → docked Batch Command Bar with PROD guard.</em></sub>
</p>

---

## Highlights

### 1. MCP-Native, Human-in-the-Loop Cluster Operations
Unlike headless `ssh-mcp` wrappers that run blind without credentials management or visual oversight, **flip** makes AI operations observable, scoped, and interruptible:
- **33 MCP Tools, 6 Resources, 5 Built-in Ops Prompts** over official `rmcp` (`stdio` proxy or loopback-only HTTP):
  - Single-host & session control: `connect_host`, `open_local_terminal`, `run_command`, `send_input`, `read_terminal_output`, `get_host_stats`, `sftp_list/read/write/patch_file`, `start/stop_port_forward`, `search_command_history`, `read_session_log`.
  - Cluster orchestration: `open_group_split` (filtered & paginated multi-pane split tabs), `broadcast_command` (parallel / canary / serial rollout with output-fingerprint outlier detection), `get_group_stats`, and `broadcast_sftp_patch` (cluster-wide pre-validated patching with unified diff approval, `.bak` backups, and optional post-verify rollback).
- **Defense-in-depth guardrails**:
  - Disabled by default (**Settings → MCP**).
  - Process-ancestor client identification + SHA-256 fingerprint + interactive client authorization card.
  - Least-privilege scopes (defaults to read-only `hosts:read`, `sessions:read`), interactive approval policies (`strict` / `smart` / `auto`) with hard blocks on shell metacharacters, destructive patterns, and raw `send_input`.
  - Loopback-only control plane (`127.0.0.1` + atomic `0600` `control.json` + constant-time Bearer token + `Host`/`Origin` DNS-rebinding checks).
  - Credentials never leave the core; every tool call is logged to a local redacted audit table.
- **Live takeover**: Sessions started by MCP appear as normal split panes with an `MCP` badge—you can watch output live, type directly, or close them anytime.

### 2. Rust Protocol Core & High-Throughput Terminal
- **Modern SSH (`russh`)**: Password, public key (Ed25519 / ECDSA / RSA / legacy PKCS#1 / PKCS#8 / SEC1 / PuTTY PPK), keyboard-interactive (OTP/2FA), OpenSSH user certificates, `ssh-agent` (`IdentitiesOnly` + optional Agent Forwarding), 1Password & Secretive (Touch ID) agent auto-discovery, FIDO2 `sk-*` prompts, and **post-quantum key exchange (`mlkem768x25519-sha256`)** out of the box.
- **Layered `known_hosts` verification**: Built on `ssh-key` with `@revoked` hard-deny, `@cert-authority`, hashed hostnames, and logical destination host verification across jump chains.
- **Jump-Host Chains, Proxies & `ProxyCommand`**: Up to 8 hops with cycle detection, per-hop auth/attribution, cascading teardown, SOCKS4 / SOCKS5 / HTTP CONNECT pre-tunnels, and OpenSSH `ProxyCommand` (`%h` / `%p` / `%r` expansion for AWS SSM, Cloudflare Access, Teleport, etc.).
- **Lossless Backpressure**: Binary Tauri 2 `ipc::Channel` streaming with ack-driven flow control and WebGL-accelerated `xterm.js 6.0` (automatic DOM fallback); UI reloads re-attach to live core sessions without dropping SSH connections.
- **Shell Integration & Command Blocks**: OSC 133 / 7 / 1337 (+ OSC 4545 compatibility) for local & remote bash/zsh/fish/sh/tcsh. Remote sessions probe via `exec` first and inject **0 bytes** on bastion menus or restricted hosts. Tracks exit code, duration, cwd, and secret-filtered SQLite FTS5 command history.

### 3. Production Operations UX
- **Broadcast Input & Batch Command Bar**: Multi-pane broadcast input and a docked batch command compose bar targeting the active split, all SSH sessions, all tabs, or custom selections—with automatic **PROD** environment detection and confirmation guards.
- **SFTP (Dual-Pane + Inline Drawer)**: Concurrent transfers, recursive folder upload/download/delete with symlink-escape guards, built-in lightweight text editor with conflict detection, external-editor auto-sync watcher, Finder drag-and-drop, and `MaxSessions=1` independent-connection fallback.
- **Port Forwarding**: Local, Remote, and built-in Dynamic SOCKS5 server (RFC 1928 CONNECT, loopback default, optional auth) with visual topology and auto-start on connect.
- **Beyond SSH**: Local Docker & Kubernetes Pod discovery and one-click `exec`, **Tailscale peer auto-discovery** (`tailscale status --json`), **pure-Rust `trzsz` in-terminal file transfer** (upload/download/directories over SSH, jump chains, Docker, or tmux), Mosh UDP roaming sessions, POSIX Serial console, and opt-in zero-agent remote host telemetry (CPU / Load / Memory / Disk).
- **Encrypted Split-Screen Recording & Offline Replay**: Default-OFF, encrypted `FLIPCAST1` recordings (XChaCha20-Poly1305 + HKDF-derived sidecar seek index), whole-tab split-screen synchronized recording & multi-pane playback theater, `asciicast v3` (`.cast`) export, and zero-dependency offline HTML export.
- **Precision Appearance System**: 4 composable UI styles (`Obsidian`, `Quartz`, `Tactile Braun`, `Zen Void`) paired with built-in dark/light themes, custom JSON theme import/export, and bilingual UI (`zh-CN` / `en`).

### 4. Local-First Vault, Migration & Portability
- **Two-Tier KEK/DEK Vault**: Single OS Keychain KEK (`flip/localKey`, with Argon2id passphrase fallback) wrapping a 32-byte DEK; field-level XChaCha20-Poly1305 encryption with `v1|<table>|<row_id>|<column>` AAD.
- **Portable `.flip` Bundles**: Dry-run diff preview, conflict strategies (`merge` / `replace` / `skip`), transactional SQLite import with UUIDv7 remapping, optional passphrase-encrypted `secrets.enc` + HMAC-verified manifest, and sanitized plaintext JSON export.
- **iCloud Drive E2EE Sync**: Atomic push / pull / bidirectional merge using encrypted `.flip` bundles (zero plaintext secrets on disk).
- **Importers**: `~/.ssh/config` (`Include`, wildcards, `ProxyJump`, `IdentitiesOnly`, `LocalForward`), PuTTY `.reg`, Termius CSV, and `~/.ssh/known_hosts`.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Desktop UI (Tauri 2 WebView · React 19 · TypeScript · xterm.js 6.0) │
│  Terminals (WebGL/DOM) · Split Layouts · SFTP · Batch Bar · MCP UI   │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ Tauri IPC Commands + Raw Binary Channel
┌───────────────────────────────┴──────────────────────────────────────┐
│  flip-core (Single-Process Rust Engine · Tokio)                      │
│  ├─ SessionManager & SessionBuffer (ack backpressure, atomic attach) │
│  ├─ SSH (russh + PQC + Jump Chains + Proxy) & SFTP (russh-sftp)      │
│  ├─ Local PTY (portable-pty) · Mosh · Serial · Docker/K8s Discovery  │
│  ├─ PortForwardManager (local / remote / built-in SOCKS5 server)     │
│  ├─ ShellIntegration (OSC 133/7/1337/4545) & FTS5 Command History    │
│  ├─ Recorder / Split-Group Player (FLIPCAST1 / asciicast v3 / HTML)  │
│  ├─ Vault (Keychain KEK + SQLite DEK + XChaCha20-Poly1305 AAD)       │
│  ├─ Config Bundles (.flip) · iCloud E2EE Sync · Ed25519 Updater      │
│  └─ MCP Control Server (127.0.0.1 + 0600 control.json + Audit)       │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ stdio / loopback HTTP (`flip mcp serve`)
┌───────────────────────────────┴──────────────────────────────────────┐
│  External AI Clients (Claude Desktop · Cursor · Codex · VS Code ...) │
└──────────────────────────────────────────────────────────────────────┘
```

The same single `flip` binary dispatches CLI subcommands (`doctor`, `config`, `mcp`, `cli`, `update`) **before** initializing Tauri/AppKit—so CLI and MCP invocations run headlessly without flashing a Dock icon.

---

## Quick Start

### Build & Run from Source (macOS)

Prerequisites: **macOS 13+**, **Rust stable (edition 2024, `rustc 1.85+`)**, **Node.js 20+**, and Xcode Command Line Tools.

```bash
git clone https://github.com/dengqiangxi/flip.git
cd flip
npm install

# Run tests
npm run build
cargo test --workspace

# Optional: create a fixed local signing certificate once so macOS Keychain ACL
# does not re-prompt across local rebuilds
npm run signing:setup

# Package signed Flip.app & .dmg into dist-release/ (add -- --install-cli to link /usr/local/bin/flip)
npm run package:macos
# Or build & install directly to /Applications/Flip.app:
npm run package:install
```

### Connect an AI Agent via MCP

1. Install the `flip` CLI symlink (from **Settings → App & Updates**, or via terminal):
   ```bash
   /Applications/Flip.app/Contents/MacOS/Flip cli install --user
   ```
2. Open **Flip** and enable **Settings → MCP → Enable MCP Server**.
3. Generate a zero-secret client configuration snippet:
   ```bash
   flip mcp config --client claude       # Claude Desktop
   flip mcp config --client cursor       # Cursor
   flip mcp config --client codex        # Codex
   flip mcp config --client vscode       # VS Code
   flip mcp config --client antigravity  # Antigravity
   ```
4. Paste the generated snippet into your MCP client and restart it. On first connection, flip displays an interactive authorization card where you choose allowed scopes.

---

## CLI Reference

```bash
# Diagnostics (storage permissions, vault status, CLI symlink, signing)
flip doctor [--json]

# CLI PATH symlink management
flip cli status [--json]
flip cli install [--user] [--target-exe <PATH>]
flip cli uninstall [--user]

# Configuration & encrypted backup bundles (.flip)
flip config path
flip config show
flip config export -o backup.flip [--with-secrets] [--include-history] [--include-logs]
flip config export -o sanitized.json --plaintext
flip config import backup.flip [--dry-run] [--strategy merge|replace|skip]
flip config validate backup.flip
flip config export-hosts -o hosts.json --format json|csv
flip config export-themes -o themes.json

# MCP Server bridge & client config generator
flip mcp serve --stdio
flip mcp serve --http 127.0.0.1:48321
flip mcp config --client claude|cursor|codex|vscode|antigravity [--json]
flip mcp status [--json]

# Signed release updates (Ed25519 + SHA-256; opt-in, zero telemetry)
flip update check [--endpoint <URL>] [--pubkey <KEY>] [--json]
flip update download [-o <DIR>]
flip update keygen --out-secret release.key --out-public release.pub
flip update verify --manifest latest.json --pubkey release.pub
```

---

## Default Keyboard Shortcuts

All bindings are customizable with conflict detection in **Settings → Shortcuts**:

| Action | macOS Default |
| :--- | :--- |
| Command Palette | `⌘K` |
| AI Terminal Assistant (BYO-Key) | `⌘I` |
| New Tab / New Window | `⌘T` / `⌘⇧N` |
| Close Pane / Tab | `⌘W` |
| Split Right (Vertical) | `⌘D` |
| Split Down (Horizontal) | `⌘⇧D` |
| Terminal Search | `⌘F` |
| Command History Search (FTS5) | `⌘R` |
| Previous / Next Tab | `⌘⇧[` / `⌘⇧]` |
| Toggle Sidebar | `⌘B` |
| Settings | `⌘,` |

---

## Roadmap

- [x] **In-terminal file transfer (`trzsz`)**, **OpenSSH `ProxyCommand`**, **Tailscale peer discovery**, and **Vitest frontend test suite**
- [x] **Multi-window & zero-disconnect Tab detach** (`⌘⇧N` independent windows, drag tabs outside the window or right-click to tear off live SSH sessions at the cursor)
- [x] **Built-in BYO-Key AI assistant (`⌘I`)** (OpenAI / Anthropic / local Ollama / Custom, Vault-encrypted keys, danger checks, and per-call human-approved External MCP tool execution)
- [ ] **Linux & Windows support** (Secret Service / Windows Credential Manager keychain backends, cross-platform file locks & serial ports, multi-OS release builds)
- [ ] **Cross-platform E2EE sync backends** (Git private repo / WebDAV / S3-compatible storage alongside iCloud Drive)
- [ ] **Native FIDO2/SK direct hardware signing**, **GSSAPI/Kerberos**, and `tmux -CC` integration

---

## Security & Contributing

- Please read [SECURITY.md](./SECURITY.md) for our security architecture invariants and private vulnerability disclosure process.
- Contributions are very welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) for local setup, testing commands, and priority areas.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
