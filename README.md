<div align="center">
  <img src="public/flip-logo.png" alt="Flip logo" width="88" height="88" />
  <h1>Flip</h1>
  <p><strong>The production-safe SSH, cluster operations, and human-in-the-loop AI Ops workbench.</strong></p>
  <p><sub>Local-first · Zero telemetry · Pure-Rust engine + Tauri 2 · macOS, Linux &amp; Windows</sub></p>

  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MITNC--1.0-blue.svg" alt="License: MITNC-1.0" /></a>
    <img src="https://img.shields.io/badge/platform-macOS%20%C2%B7%20Linux%20%C2%B7%20Windows-0f172a.svg" alt="Platform: macOS, Linux, Windows" />
    <img src="https://img.shields.io/badge/core-Rust%202024%20%2B%20Tauri%202-orange.svg" alt="Rust + Tauri 2" />
    <img src="https://img.shields.io/badge/MCP-39%20Tools%20%7C%207%20Resources%20%7C%205%20Prompts-10b981.svg" alt="MCP Native" />
  </p>

  <p>
    <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
    &nbsp;&nbsp;|&nbsp;&nbsp;
    <a href="#why-flip">Why Flip</a> · <a href="#highlights">Deep Dive</a> · <a href="#quick-start">Quick Start</a> · <a href="#connect-an-ai-agent-via-mcp">Connect AI</a> · <a href="./SECURITY.md">Security</a>
  </p>
</div>

---

Most SSH clients assume one human typing into one server at a time. **Flip** is built for engineers operating multi-environment infrastructure—and connecting AI agents (**Claude Code, Codex, Cursor, VS Code, Antigravity**) to real hosts **without handing them blind shell access**.

Everything runs locally on a single-process pure-Rust engine with native OS keychain isolation, zero cloud accounts, and zero telemetry (~9.8 MB macOS `.dmg`, plus Linux `.AppImage`/`.deb`, Windows `.msi`/`.exe`, and standalone offline `flip-cli`).

<p align="center">
  <img src="docs/assets/demo.gif" alt="Flip demo: MCP 2x2 cluster split, interactive approval modal, outlier highlight, and batch broadcast with PROD guard" width="960" />
  <br />
  <sub><em>Live demo: MCP <code>open_group_split</code> (4-node cluster) → visual approval modal → parallel reload with outlier highlight → docked Batch Command Bar with PROD guard.</em></sub>
</p>

## Why Flip

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>AI Ops With Real Guardrails</h3>
      One-click MCP auto-config, live handshake self-test, and reusable policy presets (<code>Read-Only Auditor</code>, <code>Dev &amp; Staging</code>, <code>Strict PROD</code>) for Claude, Cursor, Codex, VS Code &amp; Antigravity. Watch AI sessions live in split panes, approve mutations via a non-invasive Hybrid queue, audit redacted Diffs, and roll back changes in one click. Built-in AI (<code>⌘I</code>) adds a controlled read-only tool loop behind a mandatory outbound confirmation gate.
    </td>
    <td width="50%" valign="top">
      <h3>Production Safety &amp; Atomic SFTP</h3>
      Formal <code>dev / staging / prod</code> environment inheritance with Rust-enforced <strong>Guarded</strong> and <strong>Strict Read-Only</strong> modes plus Private Mode sessions. Every SFTP upload, edit, and patch stages atomically (<code>0600</code> + <code>posix-rename</code>) with UID/GID preservation, hidden <code>.flip-bak.*</code> backups, 5-point conflict checks, sliding-window downloads, and dual SHA-256 large-file resume.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>Cluster Ops, Baseline Drift &amp; Multi-Host Logs</h3>
      Run health checks and Parallel / Canary / Serial rollouts across up to <strong>100 hosts</strong>, inspect output through <strong>18 structured Command Lenses</strong>, capture <strong>Baseline Snapshots &amp; Drift Diffs</strong>, compare outliers with side-by-side LCS Diff, tail cross-host SSH &amp; Kubernetes Pod logs together, and apply multi-hunk batch config patches with persistent rollback.
    </td>
    <td width="50%" valign="top">
      <h3>Cloud-Native, <code>tmux -CC</code> &amp; Local-First Sync</h3>
      Zero-credential CLI discovery for <strong>AWS SSM, GCP IAP, Hetzner, Alibaba Cloud ECS, Tencent Cloud CVM</strong>, Tailscale &amp; Kubernetes (<code>exec</code> + managed <code>kubectl port-forward</code>), native <strong><code>tmux -CC</code></strong> tab/split mapping, session port discovery with read-only DB tunnel checks, multi-backend E2EE sync (<strong>iCloud / Git / WebDAV / S3</strong>), read-only <strong>Git Team Catalog</strong>, and native OS keychains on macOS, Linux &amp; Windows.
    </td>
  </tr>
</table>

| When you need to... | How Flip handles it |
| :--- | :--- |
| **Let AI agents touch real servers** | Visual split-pane takeover, per-host/group Deny-Wins policies, PROD gates, redacted Diff audit & one-click human rollback—never blind headless `ssh-mcp`. |
| **Edit or roll out production configs** | Inherited environment locks (`Guarded` / `Strict Read-Only`), multi-variant Diff preview, atomic replacement, post-write `verifyCommand` & persisted rollback + `.flip-bak.*` recovery. |
| **Triage 10–100 servers & K8s Pods** | Dual-channel `exec`/PTY rollouts, output consensus & Baseline Drift Diff, cross-host + Pod live logs, session port discovery & read-only DB tunnel checks. |
| **Sync hosts across devices & teams** | Local-first E2EE `.flip` bundles over iCloud / Folder / Git / WebDAV / S3 + zero-secret Git Team Catalog—no proprietary cloud account required. |

> **Platform & CLI**: **macOS (Apple Silicon & Intel)** is the primary battle-tested platform; **Linux** (`.AppImage`/`.deb`, Secret Service keychain) and **Windows** (`.msi`/`.exe`, Win32 Credential Manager) desktop parity and multi-platform release pipelines are built in alongside standalone offline `flip-cli` ([cross-platform & offline CLI/MCP notes](docs/portable.md)).

---

## Feature Walkthrough

### Cluster Workbench — Health Check, Structured Lenses, Baseline Drift & Cross-Host Logs

<p align="center">
  <img src="docs/assets/cluster-workbench.gif" alt="Flip Cluster Workbench: Health Check, PROD confirmation guard, Disk Usage Lens, Anomaly LCS Diff, Baseline Drift, and Cross-Host Logs" width="900" />
  <br />
  <sub><em>Health check flags <code>prod-web-03</code> (162.5% load / 92% <code>/var/log</code>) → PROD batch confirmation → structured <code>df -Pk</code> Lens → side-by-side LCS Diff &amp; Baseline Drift → chronologically merged, secret-redacted cross-host logs.</em></sub>
</p>

### AI Ops Center & MCP Control Plane — Auto-Config, Policy Presets, Redacted Diff Audit & Human Rollback

<p align="center">
  <img src="docs/assets/ai-ops-governance.gif" alt="Flip AI Ops Center & MCP Governance: One-Click Auto-Config, Handshake Self-Test, Policy Presets, PROD Approval Modal, Redacted Diff Audit, and Human Takeover Rollback" width="900" />
  <br />
  <sub><em>One-click MCP client auto-config (unified diff + <code>.flip-bak.*</code>) &amp; 4ms loopback handshake self-test → Security Policy Presets → PROD write approval modal &amp; non-invasive queue drawer → run-scoped Redacted Diff Audit → one-click Human Takeover Rollback.</em></sub>
</p>

### Hosts Workbench — Zero-Credential Cloud Discovery, E2EE Sync & Git Team Catalog

<p align="center">
  <img src="docs/assets/hosts-cloud-sync.gif" alt="Flip Hosts Workbench: Guarded & Strict Read-Only hosts, AWS SSM & Alibaba Cloud CLI discovery, Multi-Transport S3/Git E2EE Sync, and Read-Only Git Team Catalog" width="900" />
  <br />
  <sub><em>Streamlined Hosts Workbench with <code>PROD</code> / <code>GUARDED</code> / <code>STRICT RO</code> badges → zero-credential AWS SSM &amp; Alibaba Cloud ECS discovery (with one-click macOS Homebrew CLI install) → multi-transport E2EE sync (iCloud / Git / WebDAV / S3) &amp; read-only Git Team Catalog.</em></sub>
</p>

---

## Highlights

### 1. MCP-Native AI Ops Center & Human-in-the-Loop Cluster Operations
Unlike headless `ssh-mcp` wrappers that run blind without credential isolation or visual oversight, **Flip** makes AI operations observable, policy-bound, and interruptible:
- **37 core MCP Tools and 2 optional configuration tools, 7 Resources, 5 Built-in Ops Prompts** over official `rmcp` (`stdio` proxy or loopback-only HTTP):
  - Single-host, knowledge & session control: `connect_host`, `open_local_terminal`, `run_command`, `send_input`, `read_terminal_output`, `wait_for_session` (event-driven read-only wait for `prompt` / `idle` / `exit` / `status_change` without holding execution concurrency permits or injecting characters), `get_host_stats`, `get_host_knowledge` (plus `flip://knowledge/{hostId}` resource gated by dedicated `knowledge:read` scope), `sftp_list/read/write/patch_file`, `start/stop_port_forward`, `search_command_history`, `read_session_log`.
  - Cluster orchestration: `open_group_split` (filtered & paginated multi-pane split tabs), `broadcast_command` (parallel / canary / serial rollout, selectable `execMode` defaulting to `interactive_pty` for shell-state compatibility plus `exec_only` and `auto`, head-preserving truncation, structured lens parsing, 4-layer result integrity `allComplete` / `allIdentical` / `consensus` / `truncatedHosts` / `unknownOutcomeHosts`, and a 600s total RPC budget), `get_group_stats` (multi-mount disk telemetry, unclamped `loadRatioPct`, opt-in `sampleTrueCpu`, and opt-in `onDemandConnect` gated by `sessions:write` + PROD policy/approval), and `broadcast_sftp_patch` (unified pre-validated patching with multi-variant diff approval, hidden `.flip-bak.*` backups, 5-point conflict checks, `verifyCommand` failure vs timeout separation, conflict-safe `rollbackId`, and `pendingVerifyIds`).
- **Fine-Grained Per-Host/Group Authorization & Defense-in-Depth**:
  - Disabled by default (**Settings → MCP**).
  - Process-ancestor client identification + SHA-256 fingerprint + interactive client authorization card with initial target-scope and PROD policy selection.
  - Least-privilege scopes (default read-only `hosts:read`, `sessions:read`; `knowledge:read` opt-in) plus per-client **target scope rules** (`All` vs `Allowlist`, Deny-Wins groups/hosts, local-session toggle, narrowing-only overrides, corrupted-policy fail-closed `MCP_POLICY_CORRUPTED`, and restricted-client bundle import/export blocking) and **PROD policies** (`deny` / `readonly` / `approval`) enforced across every MCP tool, resource, history query, session log, SFTP reuse, and explicit `sessionIds` target—with per-target post-approval TOCTOU, mid-run cluster drift, and connection-identity re-checks.
- **AI Ops Center, Non-Invasive Approval Queue & Human Takeover Rollback**:
  - Dedicated **AI Ops Center** view + top-bar pending approval pill & non-invasive **Approval Drawer** supporting **Hybrid** (recommended default: queue non-PROD silently, surface PROD/first-auth), **Non-Invasive**, and **Always Modal** presentation modes—with decoupled approval-queue (16) and execution (4) semaphores, monotonic `queueSeq`/`snapshotVersion` sync, server-authoritative `expiresAtMs` deadlines, and `mcp_approval_resolved` dismissal.
  - Unified **Activity Timeline** covering MCP calls, built-in AI requests, and human takeover rollbacks with truthful `executionOutcome` tracking, allowlist-filtered audit summaries (raw file contents and patch bodies excluded from SQLite), run-scoped in-memory redacted **Diff Audit** (never persisted to disk, private sessions excluded), and **Human Takeover MCP Rollback** + `PendingVerifyRecord` re-verification preserving original client provenance and SHA-256 conflict guards.
  - Loopback-only control plane (`127.0.0.1` + atomic `0600` `control.json` + constant-time Bearer token + `Host`/`Origin` DNS-rebinding checks); credentials never leave the Rust core.
- **Live takeover**: Sessions started by MCP appear as normal split panes with an `MCP` badge—you can watch output live, type directly, or close them anytime.

### 2. Cluster Operations Workbench (Health Check, Dual-Channel Batch & Safe Rollout)
Built on the same Rust cluster engine shared by GUI and MCP, Flip lets a single operator safely inspect, run commands on, and patch dozens of servers from a dedicated **Cluster** sidebar workbench (with direct handoff from the terminal Batch Command Bar and preserved tab state across navigation):
- **Instant Cluster Health Check**:
  - Runs a hardcoded, zero-write POSIX telemetry probe over independent SSH `exec` channels (permitted even on `StrictReadonly` hosts without injecting into interactive terminals); reuses active non-private SSH handles or dials on demand without opening terminal tabs.
  - Reports unclamped `Load/Core` (>100% preserved to distinguish overloaded nodes), 1m/5m/15m load averages, memory usage, **all real mounted filesystems** (filtering pseudo-filesystems), `Healthy` / `Warn` / `Danger` threshold alerts, and opt-in Linux `/proc/stat` ~200ms true CPU sampling.
- **Dual-Channel Batch Execution & Built-in Structured Lenses**:
  - **Three channels**: `ExecOnly` (independent SSH `exec`, zero terminal noise), `Auto` (exec-first with strict idle, non-private, non-alt-screen Shell-Integration PTY fallback only on explicit pre-send rejection—preserving zero-byte bastion safety and never auto-retrying unknown outcomes), and `InteractivePty` (marker-wrapped PTY preserving shell cwd/env and local terminals).
  - **Controlled rollouts**: `Parallel`, `Canary`, and `Serial` strategies with Fail-Fast, window-isolated real-time progress streaming, immediate cancellation (`CancelledBeforeStart` vs `CancelledOutcomeUnknown`), and per-host mid-run connection-identity & protection re-checks.
  - **Display-only structured lenses & Three Views**: 11 built-in machine-readable-first presets (`df -Pk`, `docker ps`, `kubectl get pods`, `systemctl list-units`, `ss -tlnp`, `free -m`, `ps aux`, `journalctl -o json`, `lsof -i -P -n`, `helm list -A -o json`, `uptime`), 17 built-in ops lenses (including `journalctl`, `lsof`, `git status`, `git log`, `git diff`, `terraform`/`tofu plan`, `helm list`, `ping`/`dig`), plus up to 32 user-defined linear-time declarative custom lenses and 8 one-click ops templates (Nginx, Redis, MySQL Processlist, JVM `jps`/`jstat`, Supervisor, Crontab, Systemd Timers)—strictly display-only, never bypassing safety guards, and incomplete/truncated hosts never pollute structured tables. Inspect results across **Terminal View**, **Aggregated View** (searchable/sortable table + pre-redaction output consensus groups distinguishing `Identical`, `MajorityWithOutliers`, `Split`, `Incomplete`), and **Anomaly View** (failures/outliers/splits + interactive side-by-side LCS Line Diff between any two hosts), with formula-injection-safe CSV export, JSON copy, and bounded window-isolated in-memory history (20 runs / 16 MiB, private tasks excluded).
- **Unified Batch Config Patch & Dual-Lifecycle Rollback**:
  - **Precheck → Rollout**: Short-TTL single-use `PreparedPatch` (5 min) previews multi-variant diffs across up to 24 hosts and reserves upfront rollback memory capacity before any remote byte is written.
  - **Conflict-Safe Rollback & Unknown-Outcome Verification**: Atomic `0600 + O_EXCL` staging + `posix-rename` rollout with post-write SHA-256 verification and `verifyCommand` (separating non-zero exit from timeout/unknown). Committed writes store run-scoped `RollbackRecord` snapshots (8h / 96 MiB cap) for one-click rollback protected by pre-rollback SHA-256 external-edit conflict checks (`ROLLBACK_ABORTED_CONFLICT`), while lightweight `PendingVerifyRecord` entries let you re-verify `SFTP_REPLACE_OUTCOME_UNKNOWN` safely without blind retries.
- **Opt-In GUI-Only TOFU Host Key Option**: Optional (default ON in GUI Cluster Workbench, strictly ignored for MCP) Trust-On-First-Use for brand-new unseen SSH host keys persisted to `known_hosts`; changed keys (`FingerprintChanged`) and `@revoked` entries remain strictly blocked.

### 3. Production Safety, Privacy & Environment Governance
- **Formal Environment Inheritance & Dual Protection Modes**:
  - Hosts and nested groups carry explicit environments (`dev` / `staging` / `unknown` / `prod`) with ancestor inheritance and one-click migration confirmation for legacy hosts.
  - Two distinct Rust-enforced protection modes: **Guarded** (blocks automated batch, Snippet, and MCP writes while allowing interactive typing) and **Strict Read-Only** (blocks all terminal input and remote writes), with subject-scoped, time-limited temporary unlocks.
  - Persistent PROD visual framing and bundle/sync governance-downgrade protection.
- **Atomic, Tamper-Safe SFTP & Large-File Resume**:
  - All uploads, downloads, editor saves, and MCP file writes stream into `0600` + `O_EXCL` staging files and replace via `posix-rename@openssh.com`—cancelling mid-transfer preserves the original file with zero temp residue.
  - Preserves file permissions & UID/GID ownership (blocking silent ownership loss on PROD), enforces 5-point SHA-256/mtime concurrency checks, rotates hidden remote backups (`.flip-bak.*`, default ON for PROD & Unknown), strictly forbids non-atomic fallback on PROD/Unknown/MCP/batch writes, and surfaces `SFTP_REPLACE_OUTCOME_UNKNOWN` on rename disconnects instead of blind retries.
  - **Resumable Large-File Transfers (`≥ 1 MiB`)**: Interactive GUI uploads & downloads persist SQLite resume checkpoints using 7-point dual 64 KiB head/tail SHA-256 + symlink anti-tamper validation, 512 KiB server-ACK flush barriers, explicit-Cancel immediate cleanup, and automatic 7-day TTL local & remote GC (disabled for private sessions and MCP writes).
- **Unified Redaction, Mandatory AI Outbound Gate & Fault Context Handoff**:
  - Central Rust redaction engine filters secrets across terminal history, batch command history, Snippet variables, structured ops knowledge, and external MCP tool outputs (redacted *before* 128 KiB truncation).
  - Built-in BYO-Key AI assistant (`⌘I`) enforces a **backend-mandatory outbound preview & single-use confirmation gate** bound to provider, endpoint, model, canonical payload SHA-256, and request fingerprint across every send path (including post-tool regeneration); unconfirmed direct sends are rejected by Rust core.
  - **Structured Host & Group Ops Knowledge**: Attach role summaries, guardrails, services, log paths, and runbooks to groups or hosts with multi-level inheritance, automatic secret blocking on save, `.flip` bundle remapping, and opt-in MCP access (`knowledge:read`).
  - **4-Entry Authoritative Fault Context Handoff**: One-click **AI Diagnose** or **Copy Redacted Context (Markdown)** from **Terminal Selections (`⌥⌘L` & right-click menu)**, Command Blocks, Command Lens Cards, and Cluster Workbench tasks—built in Rust with automatic redaction, case-insensitive `<untrusted_terminal_output>`/`<untrusted_terminal_selection>` boundary tag escaping before truncation, window isolation, and automatic host ops-knowledge injection.
  - **Private Mode** sessions disable auto/split recording, skip command/batch history, parameter memory, resume checkpoints, runtime diffs, and workspace restore, forbid mixing private and non-private targets in the same batch dispatch, and can auto-close when hiding to tray.

### 4. Resilient Connection Recovery & Daily Terminal UX
- **Native macOS Sleep/Wake & 3-Stage Unified Recovery**:
  - Listens to macOS `NSWorkspaceWillSleepNotification` / `NSWorkspaceDidWakeNotification`, actively probes zombie SSH/SFTP/Port-Forward connections, debounces wake/network bursts, and orchestrates per-host serial 3-stage recovery (`SSH → in-place SFTP reconnect & cwd restore → PF health probe & resume`) without triggering auth-prompt storms.
  - Aggregated top **Recovery Status Bar** shows live progress, exposes one-click manual-auth takeover for interactive hosts, and auto-dismisses once cleanly recovered.
- **Unified `⌘K` Search, Cross-Session Live Block Search (`⇧⌘F`) & Instant Pane Switching**:
  - Single keyboard-first `⌘K` entry point with prefix filters: `/` active panes (cross-tab & split-pane jump with auto-unzoom), `@` hosts (favorites, address, tags, notes, owner, purpose), `!` debounced SQLite FTS5 command history (safely inserted without trailing newline; `⇧↵` copies), **`?` live cross-session command & output search** (private sessions excluded), `#` Snippets & Workspace Presets, and `>` commands & themes.
  - Dedicated **`⇧⌘F` Cross-Session Block Search** modal searches commands, redacted captured outputs, and structured Lens rows across all active tabs, split panes, Parked Panes, and Picture-in-Picture overlays—with Failed-only, Lens-anomaly, Lens-kind, and explicit opt-in current-window Private filters, honest `outputEvicted` labels, and one-click jump that automatically restores parked panes and opens the target card.
- **Single-Pane Command Lenses, Rich Cards (Diff / Safe Markdown / Offline Mermaid) & Ops Template Library**:
  - Captures exact byte-accurate output between `OSC 133;C` and `OSC 133;D` in Rust (`CoreOscTracker`), automatically stripping ANSI/OSC escapes and zsh `PROMPT_SP` markers, skipping alternate-screen TUIs (`vim`/`top`/`less`), boundary-redacting secrets before 256 KiB head truncation, and enforcing a 4 MiB per-session FIFO cap.
  - Completed `exit 0` commands matching 17 built-in ops lenses (`df`, `docker ps`, `kubectl get`, `systemctl list-units`, `ss`, `free`, `ps`, `journalctl`, `lsof`, `git status`, `git log`, `git diff`, `terraform`/`tofu plan`, `helm list`, `ping`/`dig`, auto JSON/NDJSON) or linear-time declarative custom lens rules (**Settings → Command Lenses**, including 8 one-click ops templates and a live sample tester) surface a dismissible floating **Command Lens Card** pill.
  - **Rich Output Rendering (Zero-XSS, Zero-Telemetry)**: `CommandLensCard`, AI Ops Center Diff Audit, and the built-in AI Assistant support a pure React **Unified / Split Diff viewer**, a **Safe Markdown renderer** (blocking raw HTML, unsafe link protocols, and external image fetches), and lazy-loaded **offline Mermaid diagrams** rendered with `securityLevel: 'strict'` plus secondary SVG allowlist sanitization.
- **Resilient Remote `tmux` Session Management (Zero-Daemon Server Survival)**:
  - **Zero-PTY-Pollution Discovery**: Inspects remote `tmux` sessions, windows, panes, and connected clients via an independent SSH `exec` channel (reusing active non-private SSH handles or explicit on-demand probing), tolerates `tmux 1.8`–`3.5+`, redacts secrets in pane titles/commands, and marks `>256 KiB` truncated snapshots as `incomplete` (blocking destructive actions).
  - **Safe Attach, Read-Only Observer (`-r -E`), Detach & Identity-Verified Reconnect**: Opens attached tabs via `request_pty` + `channel.exec` with per-request SSH reply verification (zero bastion blind injection), skips Shell Integration & startup snippets, enforces Rust-level anti-injection guards across batch/broadcast/snippet/MCP/cluster PTY paths, verifies remote liveness on the same SSH handle right before disconnecting (`DetachedAlive` vs `SessionEnded` vs `Unknown`), and verifies full SSH connection + `tmux` server/session identity (`server_pid`, `server_start_time`, `$id`, `session_created`) across disconnects, sleep/wake, and workspace restart confirmation (disabling unattended auto-reattach on legacy `tmux < 2.1`).
  - **Host & Group Preferences**: Supports inheritable per-host/group `tmux` preferences (`Off` / `Prompt` / `AttachOrCreate`, socket `-L`, validated binary path), inline `TmuxDrawer`, Host View modal, tab badges, and `⌘K` shortcuts while strictly confining `StrictReadonly` hosts to read-only discovery only.
- **Parked Panes, Picture-in-Picture & OSC Status/Notifications**:
  - **Parked Panes (`⌃⇧↓`)**: Stash active panes out of your split tree without closing the underlying SSH/PTY session (lossless 2 MiB scrollback preserved), automatically sorted by `Needs You > Failed > Done > Working > Idle` and wait time.
  - **Picture-in-Picture (`⌃⌘P`)**: Float any active or parked terminal as a draggable, resizable, collapsible interactive overlay pinned above Cluster Workbench, AI Ops Center, SFTP, and Hosts views while preserving `Guarded`/`StrictReadonly` protections.
  - **Peek Next Waiting (`⇧⌘U`)**: Single shortcut jumping straight to the oldest pending MCP approval, interactive auth prompt, or longest-waiting parked/background pane.
  - **Standard OSC 9 / 99 / 777 & OSC 7501**: Parses terminal notifications and program states (`working`/`waiting`/`done`/`failed`/`idle`) in Rust with secret redaction, 2s per-session rate limiting, private-session body masking, and a Settings toggle.
  - Non-zero exit codes surface an inline floating action bar (`AI Explain Error` routed through the redaction gate with bounded 16 KiB output, `Copy Error`, and secret-checked `Save as Snippet`).
  - Command Block drawer supports All / Structured / Failed filtering, keyword search, exact-OSC output previews, one-click Lens cards, and a 2-block LCS unified Diff viewer.
- **Inline Ghost Text, `Tab` Path Completion & `⌘+Click` Smart Links**:
  - **Non-Intrusive Inline Ghost Text (`→` / `⌥→`)**: Fish/`zsh-autosuggestions`-style faded inline history & mid-token CLI suggestions rendered cleanly after the cursor—strictly isolated per host/local/session (`exit 0` same-`cwd` ranked first) with zero popup obstruction and zero hijacking of `Enter`, `↑↓`, `Tab`, or `Esc`. Press `→` at end-of-line to accept the full suggestion or `⌥→` to accept one word/path segment at a time (configurable in **Settings → Terminal**: Ghost / Manual / Off).
  - **Opt-in `Tab` Path Completion & `Ctrl+Space` Command Menu**: By default `Tab` goes straight to the shell for instant native completion. Enable **Settings → Terminal → Tab remote path popup** to have `Tab` open the inline path completion popup for both local shells and remote SSH sessions (reusing each session's auxiliary SFTP channel with zero extra SSH channels), falling back cleanly to native shell completion; `Ctrl+Space` opens the on-demand command/flag/history menu. Both popups share unified **`Enter` to accept** (never executing mid-line) and `Esc` to dismiss.
  - **`⌘+Click` Smart Links & Ephemeral Loopback Forwarding**: Wrapped-line, CJK/Emoji-accurate URL, loopback URL, file path (`:line:col`, Unicode, Retina `@2x`), and OSC 8 link detection with floating `⌘+Hover` pills and contextual action popovers (read-only text preview, SFTP locate/edit/download with private-mode confirmation, idle-guarded safe `cd`, and executable-blocked local open). Clicking a remote `localhost` / `127.0.0.1` / `0.0.0.0` / `[::1]` URL in SSH output starts a one-click session-scoped ephemeral loopback tunnel and opens the rewritten local URL in your browser without interrupting the terminal.
  - **Built-in Image & PDF Preview (`⌘+Click`, up to 50 MiB)**: Clicking any local or remote SSH image (`PNG`, `JPEG`, `GIF`, `WebP`, `SVG`, `BMP`, `ICO`, `TIFF`, `AVIF`, `HEIC`/`HEIF`) or `PDF` document (≤ 50 MiB) opens a built-in lightbox directly—served zero-copy via a window-isolated, RAM-only `flip-preview://` protocol with HTTP `Range` support, magic-byte header validation, strict SVG CSP sandboxing, origin-isolated native macOS PDFKit rendering, zoom/pan/rotate/checkerboard/SVG-source controls, and automatic memory release on close.
  - **Context-Aware macOS Terminal Keymap, Command Block Jump & `⌥+Click` Cursor**: Natural macOS line editing in normal-screen shells (`⌥←`/`⌥→` word jump, `⌥⌦` delete word right, `⌘←`/`⌘→` line start/end, `⌘⌫`/`⌘⌦` kill to line start/end) without leaking raw CSI letters (`A`/`B`/`C`/`D`) into zsh/bash, while preserving standard `⌃+Arrow` and auto-bypassing inside alternate-screen TUIs (`vim`/`less`/`htop`/`tmux`). Press `⌘↑`/`⌘↓` or `⌥↑`/`⌥↓` to jump cleanly between OSC 133 Command Blocks with a transient highlight flash, or `⌥+Click` anywhere on a single/wrapped command line (including CJK wide chars, clamped safely inside OSC 133 prompt bounds) to reposition the cursor without disrupting `⌥+Drag` column selection.
  - **GPU Micro-Animations & Connection Polish**: Presence-animated popovers, drawers, and modals honoring `prefers-reduced-motion`, buffered early SSH auth prompts and connection logs, and suppressed remote shell bootstrap echo.
- **Host Asset Management & Deduplicated Imports**:
  - Favorites pinning, structured metadata (`notes`, `owner`, `purpose`), batch tag & governance editing, `~/.ssh/config` duplicate preview (`skip` / `merge` / `overwrite` preserving governance & non-SSH-config fields), and conflict precheck in both Dual-Pane SFTP and Inline SFTP Drawer.
- **Multi-Window, Reload-Safe Split Layouts & Optional Menu-Bar Keep-Alive**:
  - Drag tabs outside windows (`⌘⇧N`) with zero SSH disconnect; window-isolated monotonic layout snapshots restore full split-pane trees across WebView reloads without losing live sessions.
  - Optional **Menu-Bar Tray Keep-Alive** (**Settings → Terminal**, OFF by default): closing the main window hides it to the macOS menu bar while keeping SSH sessions and tunnels running, displaying live session/tunnel/approval counts and favorite-host quick-connect, while automatically closing active private terminal & SFTP sessions on hide.

### 5. Rust Protocol Core & High-Throughput Terminal
- **Modern SSH (`russh`)**: Password, public key (Ed25519 / ECDSA / RSA / legacy PKCS#1 / PKCS#8 / SEC1 / PuTTY PPK), keyboard-interactive (OTP/2FA), OpenSSH user certificates, `ssh-agent` (`IdentitiesOnly` + optional Agent Forwarding), 1Password & Secretive (Touch ID) agent auto-discovery, FIDO2 `sk-*` prompts, and **post-quantum key exchange (`mlkem768x25519-sha256`)** out of the box.
- **Layered `known_hosts` Verification**: Built on `ssh-key` with `@revoked` hard-deny, `@cert-authority`, hashed hostnames, and logical destination host verification across up to 8-hop jump chains, SOCKS4/SOCKS5/HTTP CONNECT proxies, and OpenSSH `ProxyCommand` (`%h` / `%p` / `%r`).
- **Lossless Backpressure, Binary-Safe PTY & Shell Integration**: Binary Tauri 2 `ipc::Channel` streaming with ack-driven flow control, UTF-8 boundary-safe & panic-isolated OSC/ANSI sanitization (immune to raw binary terminal dumps such as `cat image.png`), WebGL `xterm.js 6.0` (automatic DOM fallback), and OSC 133 / 7 / 1337 / 4545 shell integration (remote `exec` probe with **0-byte** fallback on bastion menus).
- **Beyond SSH**: Local Docker & Kubernetes Pod discovery and one-click `exec`, **Tailscale peer auto-discovery**, **pure-Rust `trzsz` in-terminal file transfer**, Local/Remote/Dynamic SOCKS5 port forwarding, Mosh UDP roaming, POSIX Serial console, and opt-in zero-agent remote host telemetry.
- **Encrypted Split-Screen Recording & Offline Replay**: Default-OFF, encrypted `FLIPCAST1` recordings (XChaCha20-Poly1305 + HKDF seek sidecar), synchronized multi-pane playback theater, `asciicast v3` (`.cast`), and standalone offline HTML export.
- **Precision Appearance System**: 4 composable UI styles (`Obsidian`, `Quartz`, `Tactile Braun`, `Zen Void`), built-in dark/light themes, custom JSON theme import/export, and bilingual UI (`zh-CN` / `en`).

### 6. Local-First Vault, Migration & Portability
- **Two-Tier KEK/DEK Vault**: Single OS Keychain KEK (`flip/localKey`, with Argon2id passphrase fallback) wrapping a 32-byte DEK; field-level XChaCha20-Poly1305 encryption with `v1|<table>|<row_id>|<column>` AAD.
- **Portable `.flip` Bundles & iCloud Drive E2EE Sync**: Dry-run diff preview, conflict strategies (`merge` / `replace` / `skip`) with governance-downgrade protection, transactional SQLite import with UUIDv7 remapping, passphrase-encrypted `secrets.enc` + HMAC-verified manifest, and atomic iCloud Drive E2EE sync.
- **Importers**: `~/.ssh/config` (with duplicate detection & governance preservation), PuTTY `.reg`, Termius CSV, and `~/.ssh/known_hosts`.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│  Desktop UI (Tauri 2 WebView · React 19 · TypeScript · xterm.js 6.0) │
│  Terminals · Cluster · AI Ops · ⌘K/⇧⌘F · Media Preview · SFTP · Tray │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ Tauri IPC + Raw Binary Channel + flip-preview://
┌───────────────────────────────┴──────────────────────────────────────┐
│  flip-core (Single-Process Rust Engine · Tokio)                      │
│  ├─ SessionManager & Buffer (ack backpressure, aux SFTP & media)     │
│  ├─ ClusterEngine (Exec/PTY Runner, 17 Lenses + Templates, Rollback) │
│  ├─ RemoteTmuxManager (zero-pollution discovery, PTY+exec, identity) │
│  ├─ RecoveryOrchestrator (macOS wake, zombie probe, 3-stage serial)  │
│  ├─ SSH (russh + PQC + Jump Chains + Proxy) & Atomic/Resumable SFTP  │
│  ├─ Environment Governance, Protection Modes & Redaction Engine      │
│  ├─ Local PTY (portable-pty) · Mosh · Serial · Docker/K8s Discovery  │
│  ├─ PortForwardManager (local / remote / ephemeral / SOCKS5 server)  │
│  ├─ ShellIntegration (OSC 133/7/1337/4545) & FTS5 / Live Search      │
│  ├─ Recorder / Split-Group Player (FLIPCAST1 / asciicast v3 / HTML)  │
│  ├─ Vault (Keychain KEK + SQLite DEK + XChaCha20-Poly1305 AAD)       │
│  ├─ Config Bundles (.flip) · iCloud E2EE Sync · Ed25519 Updater      │
│  └─ MCP Control Plane (127.0.0.1 + Policy + Ops Knowledge + Audit)   │
└───────────────────────────────▲──────────────────────────────────────┘
                                │ stdio / loopback HTTP (`flip mcp serve`)
┌───────────────────────────────┴──────────────────────────────────────┐
│  External AI Clients (Codex · Cursor · VS Code · Antigravity · ...)  │
└──────────────────────────────────────────────────────────────────────┘
```

The same single `flip` binary dispatches CLI subcommands (`doctor`, `config`, `mcp`, `cli`, `update`) **before** initializing Tauri/AppKit—so CLI and MCP invocations run headlessly without flashing a Dock icon.

---

## Quick Start

### Build & Run from Source (macOS)

Prerequisites: **macOS 13+**, **Rust stable (edition 2024, `rustc 1.85+`)**, **Node.js 22.24.0**, and Xcode Command Line Tools.

```bash
git clone https://github.com/dengqiangxi/Flip.git
cd Flip
npm install

# Run frontend & full Rust workspace tests
npm run typecheck
npm run test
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

1. Open **Flip** and enable **Settings → MCP → Enable MCP Server**.
2. Use **Auto-Configure Client** in **Settings → MCP** to detect **Claude Desktop, Cursor, Codex, VS Code, or Antigravity**, preview the unified diff, atomically merge only Flip's entry (with `.flip-bak.*` backup), and run the live `/v1/health` handshake self-test—or generate a snippet manually via CLI:
   ```bash
   flip cli install --user
   flip mcp config --client codex        # Codex
   flip mcp config --client cursor       # Cursor
   flip mcp config --client vscode       # VS Code
   flip mcp config --client antigravity  # Antigravity
   flip mcp config --client claude       # Claude Desktop
   ```
3. Restart your MCP client. On first connection, Flip displays an interactive authorization card with reusable policy presets (**Read-Only Auditor**, **Dev & Staging Operator**, **Strict PROD Operator**) and per-host/group scope controls.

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
flip mcp config --client codex|cursor|vscode|antigravity|claude [--json]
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
| Unified Command Palette (`/` `@` `!` `?` `#` `>`) | `⌘K` |
| Cross-Session Live Block Search (incl. Parked / PiP) | `⇧⌘F` |
| AI Terminal Assistant (BYO-Key, Redaction Gate) | `⌘I` |
| Handoff Selection / Last Block to AI | `⌥⌘L` |
| Park Active Pane (Keep Running) | `⌃⇧↓` |
| Toggle Picture-in-Picture Floating Terminal | `⌃⌘P` |
| Peek Next Waiting (Approvals / Auth / Panes) | `⇧⌘U` |
| Open Link / Preview Image & PDF (≤ 50 MiB) / Forward Loopback | `⌘+Click` |
| Jump Previous / Next Command Block (OSC 133) | `⌘↑` / `⌘↓` or `⌥↑` / `⌥↓` |
| Word Jump / Line Start & End / Kill to Start | `⌥←` `⌥→` / `⌘←` `⌘→` / `⌘⌫` |
| Reposition Cursor on Active Command Line | `⌥+Click` |
| Accept Inline Ghost Suggestion / Next Word | `→` / `⌥→` |
| Inline Path Completion (opt-in) / Command Menu | `Tab` / `⌃Space` |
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

- [x] **v0.1 Foundation**: Pure-Rust SSH/SFTP/PTY core, PQC, jump chains, `ProxyCommand`, `trzsz`, Tailscale discovery, multi-window zero-disconnect detach, encrypted split-screen recording, BYO-Key AI assistant, and 33-tool MCP server
- [x] **v0.2 Safety, Governance & Privacy**: Atomic SFTP (`0600+EXCLUDE` + `posix-rename` + 5-point integrity checks + hidden backups), formal environment inheritance & dual protection modes, full-entry MCP PROD policy, unified redaction & AI outbound confirmation gate, private session lifecycle, and multi-window reload split recovery
- [x] **v0.3 Daily UX, Recovery & Resumable SFTP**: macOS sleep/wake observer & 3-stage unified recovery orchestrator, unified `⌘K` search & pane switching, failed command floating action bar & LCS block diff, host favorites/assets/SSH import dedup, and dual SHA-256 large-file SFTP resume with 7-day TTL GC
- [x] **v0.4 Cluster Operations Workbench**: Unified Rust cluster engine, dual-channel SSH `exec` / PTY batch runner (parallel / canary / serial / fail-fast), on-demand multi-mount cluster health check & optional true CPU sampling, 8 built-in machine-readable presets & display-only structured lenses, Terminal / Aggregated / Anomaly + LCS Diff three-view UI with formula-safe CSV export, unified batch config patch with dual-lifecycle rollback & `PendingVerifyRecord`, and synchronized MCP approval deadlines
- [x] **v0.4.x Single-Pane Command Lenses**: Exact OSC-bounded single-pane command output capture (256 KiB boundary-redacted / 4 MiB FIFO / alt-screen skip), structured Command Lens inspection cards with Raw toggle & formula-safe CSV export, and `⌘K` Cluster Workbench navigation
- [x] **v0.5 AI Ops Center & Menu-Bar Keep-Alive**: Fine-grained per-host/group MCP authorization (Deny-Wins, narrowing-only, per-target TOCTOU & mid-run drift checks), AI Ops Center with non-invasive Hybrid approval queue, unified timeline, run-scoped redacted Diff audit & Human Takeover MCP Rollback, group-inherited Host Ops Knowledge (`knowledge:read`), backend-enforced mandatory AI outbound confirmation gate & 3-entry authoritative fault context handoff, and optional menu-bar tray keep-alive with private session cleanup
- [x] **v0.5.1 Parked Panes, PiP, Wave-2 Ops Lenses & Event-Driven MCP Wait**: Standard OSC 9/99/777 notifications & OSC 7501 program status (redacted, rate-limited, private-masked), attention-sorted Parked Panes (`⌃⇧↓`), draggable interactive Picture-in-Picture overlay (`⌃⌘P`), `⇧⌘U` Peek Next Waiting, 7 Wave-2 built-in ops Command Lenses + 3 cluster presets + linear-time ReDoS-safe declarative custom lenses with live tester, `⌥⌘L` terminal selection fault context handoff, and event-driven MCP `wait_for_session` (35 Tools)
- [x] **v0.5.2 Rich Output Cards, Cross-Session Live Block Search & Ops Lens Templates**: Pure-React Unified/Split Diff viewer (`git diff` Lens #17), XSS-safe Markdown & offline strict Mermaid renderer, cross-session live command block search (`⌘K ?` / `⇧⌘F`) across tabs/splits/Parked Panes/PiP, and 8 built-in ops custom lens templates with live preview
- [x] **v0.6.0 Remote `tmux` Session Management**: Zero-daemon remote `tmux` discovery, creation, safe `request_pty + exec` attach, read-only observer (`-r -E`), graceful detach with pre-disconnect liveness verification, dual-layer SSH + `tmux` server/session identity-verified reconnect, workspace confirmation restore, inheritable host config, and unified anti-injection & privacy guards
- [x] **v0.6.1 Terminal UX Polish, Inline Ghost Text, Smart Links & Built-in Media Preview**: Non-intrusive inline Ghost Text suggestions (`→` / `⌥→`, host/local/session-isolated `exit 0` same-`cwd` ranking, Ghost/Manual/Off modes), dedicated `Tab` path completion popup (Local + SSH aux-SFTP reuse) & `Ctrl+Space` command menu with unified `Enter` acceptance, context-aware macOS terminal keymap (`⌥←/→`, `⌘←/→/⌫`, `⌘/⌥+↑/↓` OSC 133 Command Block jump, `⌥+Click` prompt-safe cursor positioning, alternate-screen TUI auto-bypass), `⌘+Click` wrapped/OSC 8 link actions, one-click SSH ephemeral loopback port forwarding, built-in ≤ 50 MiB Image & PDF lightbox preview over zero-copy window-isolated `flip-preview://`, GPU micro-animations, early SSH auth-prompt/log buffering, and binary PTY output crash hardening
- [x] **v0.7.0 Scale, SFTP Engine & Cross-Host Observability**: Virtualized large SFTP directories & lazy CodeMirror 6 conflict-diff editor, 16-in-flight sliding-window SFTP downloads, persistent rollback index & remote `.flip-bak.*` recovery, multi-hunk patch UI, 100-host batches, standalone offline `flip-cli` / MCP (`inspect_output`), session port discovery & read-only DB tunnel checks, and Cross-Host Logs tab
- [x] **v0.8.0 (on `main`) AI Baselines, Multi-Transport Sync, Cloud/K8s & Native `tmux -CC`**: One-click MCP client auto-configuration, handshake self-test & policy presets; built-in AI strictly read-only tool-calling loop; DEK-encrypted Cluster Baseline Snapshots & structured Drift Diff across all 18 lenses; multi-transport E2EE sync (Folder/iCloud, Git, WebDAV, S3/R2/MinIO) & read-only Git Team Catalog; Windows Credential Manager & Linux Secret Service parity with multi-platform release pipelines; Kubernetes `kubectl port-forward` & redacted Pod live logs; zero-credential Cloud CLI discovery/import (AWS SSM, GCP IAP, Hetzner, Alibaba Cloud ECS, Tencent Cloud CVM, plus macOS Homebrew one-click install); native `tmux -CC` control mode tab/split mapping; and unified responsive workbench UI
- [ ] **Next**: Native FIDO2/SK direct signing, GSSAPI/Kerberos, and expanded real-hardware Linux / Windows validation

---

## Security & Contributing

- Please read [SECURITY.md](./SECURITY.md) for our security architecture invariants and private vulnerability disclosure process.
- Contributions are very welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) for local setup, testing commands, and priority areas.

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`).
