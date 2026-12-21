# Security Policy

Security is a foundational design principle of **Flip**—an SSH workbench and MCP-enabled terminal handles live credentials, private keys, and production remote execution.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.6.x` (`main`) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or discussions.**

Instead, please report them privately via either of the following channels:

1. **GitHub Security Advisories** *(preferred)*: Use the **Security → Advisories → Report a vulnerability** button on the repository page.
2. **Email**: Send a detailed report to `dengqx@outlook.com` with the subject prefix `[SECURITY][Flip]`.

Please include as much of the following as possible:

- Vulnerability type and affected component (e.g., Vault/crypto, SSH/SFTP, MCP server/control plane, environment governance, redaction/privacy, shell integration, bundle import/export, UI/IPC).
- Step-by-step reproduction instructions or a minimal proof of concept.
- Potential impact and affected OS / version.
- Any suggested remediation if known.

### Response Timeline

- **Acknowledgment**: Within 72 hours.
- **Triage & Assessment**: Within 7 days.
- **Remediation & Disclosure**: Coordinated with the reporter once a fix is verified.

## Security Architecture & Invariants

Flip enforces the following security boundaries by default:

### 1. Local Vault & Credential Protection
- **Two-tier KEK / DEK encryption**: A single 32-byte KEK is stored in the OS Keychain (`flip/localKey` on macOS, with Argon2id passphrase fallback when unavailable) and wraps a 32-byte DEK stored in SQLite (`vault_meta`).
- **Authenticated per-field encryption**: Passwords, proxy passwords, embedded private keys, passphrases, named secrets, and per-session recording keys are encrypted with **XChaCha20-Poly1305** using row/column-bound AAD (`v1|<table>|<row_id>|<column>`) to prevent cross-row/cross-column ciphertext transplantation.
- **Memory & filesystem hygiene**: Sensitive buffers are zeroized on drop (`zeroize`); data directory permissions are `0700` and sensitive files (SQLite DB, `control.json`, recordings, exported bundles, exported private keys, SFTP staging/backup files) use `0600`.
- **Zero plaintext telemetry**: No analytics, crash uploaders, or cloud accounts.

### 2. SSH, Terminal & Safe Atomic SFTP Boundaries
- **Strict host-key verification**: Layered `known_hosts` verification using `ssh-key` (`@revoked` always hard-denies, `app` overrides `system`, imported entries remain unverified candidates until explicitly confirmed). Jump-host chains always verify the logical destination host/alias rather than `127.0.0.1:<port>`. The GUI Cluster Workbench provides an opt-in GUI-only TOFU toggle strictly restricted to brand-new unseen host keys (`AuthPromptKind::Fingerprint` with `replace_existing=false`); changed keys (`FingerprintChanged`), `@revoked` entries, and all MCP on-demand connections remain strictly blocked.
- **Post-quantum key exchange**: Modern `russh` stack supporting `mlkem768x25519-sha256` alongside standard algorithms.
- **Safe defaults**: SSH Agent Forwarding is OFF per host by default; OSC 52 clipboard is OFF by default and strictly write-only (clipboard read queries `?` are blocked); remote shell integration probes via `exec` first and injects **0 bytes** on bastion menus or `exec`-restricted targets. Cluster `Auto` mode only falls back to PTY on explicit pre-send `exec` rejection when the existing non-private session is verified idle at a Shell-Integration prompt and not in alternate screen—and never auto-retries unknown execution outcomes.
- **Atomic SFTP writes, dual-lifecycle batch patch & anti-tamper resume**:
  - Staging temp files are created with `0600` + `O_EXCL` and atomically swapped via `posix-rename@openssh.com`; cancelling leaves original targets untouched with zero temp residue.
  - Symlinks are never silently written through, and local downloads sanitize paths to block `..` traversal.
  - Non-atomic fallback is strictly forbidden for `prod`, `unknown`, MCP, and batch transfers; disconnects during rename surface `SFTP_REPLACE_OUTCOME_UNKNOWN` and record a lightweight `PendingVerifyRecord` rather than blindly retrying or rolling back.
  - 5-point SHA-256/mtime concurrency checks protect editor saves, `sftp_write_file`, `sftp_patch_file`, and cluster batch patches. Cluster patching separates short-TTL single-use `PreparedPatch` precheck tokens (5 min, with upfront rollback memory capacity reservation) from run-scoped `RollbackRecord` snapshots (8h / 96 MiB cap), enforces pre-rollback SHA-256 external-edit conflict checks (`ROLLBACK_ABORTED_CONFLICT`), and distinguishes `verifyCommand` non-zero exit from timeout/unknown outcomes.
  - Large-file resume (`≥ 1 MiB`, interactive GUI only) validates dual 64 KiB head/tail SHA-256 fingerprints, size, mtime, host identity, and symlink safety before `AsyncSeek`, uses 512 KiB server-ACK flush barriers on upload, excludes private sessions and MCP writes, and garbage-collects expired checkpoints after 7 days.

### 3. Formal Environment Governance & Protection Modes
- **Explicit environment inheritance**: Hosts and groups carry explicit `dev` / `staging` / `unknown` / `prod` attributes evaluated in the Rust core rather than fragile frontend string heuristics; `unknown` defaults to conservative approval and backup safeguards.
- **Dual protection modes, cluster target freezing & remote `tmux` safety**: `guarded` blocks automated/batch/Snippet/MCP writes while permitting manual terminal input; `strict_readonly` blocks all terminal input and remote writes (permitting only hardcoded zero-write POSIX health probes and fixed read-only remote `tmux` discovery snapshots over independent `exec` channels; all `tmux attach` including `-r` and all remote `tmux` mutations are denied on `strict_readonly` hosts). Temporary session unlocks are subject-scoped and time-bounded (human unlocks never expand external MCP permissions or separate GUI cluster tasks). Cluster tasks and `tmux` reconnections freeze host connection identities (host, port, credentials, jump/proxy chain) plus `tmux` server/session identity (`server_pid`, `server_start_time`, `$id`, `session_created`) and re-verify before dispatching or reattaching (disabling unattended auto-reattach on legacy `tmux < 2.1`). Remote `tmux` inputs enforce both POSIX single-quote escaping and `tmux`-layer syntax validation (blocking `.`, `:`, `#` format expansion, unvalidated binary paths, and initial shell commands); `tmux`-attached tabs block Shell Integration injection, startup snippets, implicit MCP/cluster PTY reuse, and automated inputs, while read-only observer (`-r -E`) tabs independently block all terminal input in Rust.
- **Governance downgrade protection**: `.flip` bundle imports and iCloud E2EE sync protect existing local governance and protection rules from silent downgrades.

### 4. MCP Control Plane Guardrails
- **Disabled by default**: MCP Server must be explicitly enabled in **Settings → MCP**.
- **Loopback-only control plane**: `flip mcp serve --stdio` proxies to a local `127.0.0.1` ephemeral port authenticated by an atomic `0600` `control.json` per-launch random token with constant-time Bearer comparison; non-loopback `--http` binds are rejected, and strict `Host` / `Origin` authority checks block DNS rebinding.
- **Client authorization, fine-grained host/group policies & full-entry PROD guardrails**: Unknown clients are identified via process ancestor chain + SHA-256 fingerprint and require explicit user approval in the UI (supporting initial target-scope and PROD policy selection). Default scopes are read-only (`hosts:read`, `sessions:read`), while structured host ops knowledge requires the dedicated opt-in `knowledge:read` scope. Per-client policies support `All` vs `Allowlist` target modes, Deny-Wins host/group exclusions, local-session toggle, narrowing-only target overrides, fail-closed rejection on corrupted policy JSON (`MCP_POLICY_CORRUPTED`), restricted-client export/import blocking, and `prod_access` (`deny` / `readonly` / `approval`) enforced uniformly across all 35 tools (including read-only event-driven `wait_for_session`), 7 resources, history/log queries (using recorded historical environment snapshots), SFTP handle reuse, explicit `sessionIds`, and opt-in `get_group_stats` `onDemandConnect` (default `false`, requires `sessions:write` + explicit approval when policy demands), with per-target post-approval TOCTOU, mid-run cluster drift, and connection-identity re-checks.
- **Synchronized approvals, allowlist audit & human takeover rollback**: Write/execution actions require interactive UI approval backed by decoupled queue/execution semaphores, server-authoritative `queueSeq`/`snapshotVersion`/`expiresAtMs` deadlines, and `mcp_approval_resolved` invalidation events (configurable `hybrid` / `non_invasive` / `modal` presentation with hard guards for shell metacharacters, destructive commands, `Approve` overrides, and `send_input`). Display-only structured lenses (both built-in and linear-time ReDoS-safe declarative custom rules capped at 32 rules / 64 KiB with 256 KiB regex NFA/DFA limits) never bypass safety checks. Audit parameters use per-tool allowlist summaries (excluding raw file contents and patch bodies from SQLite), while redacted diffs live solely in bounded run-scoped memory (`RuntimeDiffStore`, refusing private sessions). Human GUI takeover of MCP-originated rollbacks preserves original client provenance and enforces human re-authorization plus remote SHA-256 conflict verification. Credentials (passwords, private keys, passphrases, named secrets) are never returned in any MCP tool, resource, or audit log.

### 5. Unified Redaction, Private Sessions & Built-in AI Outbound Gate
- **Unified Rust redaction & safe exports**: Command history, batch history, Snippet parameters, single-pane exact OSC command captures (boundary-redacted *before* 256 KiB head truncation, skipping alternate-screen TUIs and bounded to 4 MiB FIFO per session), cluster outputs (boundary-redacted *before* truncation, while consensus fingerprints compare raw pre-redaction output to avoid false equality), external MCP tool responses (redacted *before* 128 KiB truncation), and AI outbound contexts share the central Rust secret redaction engine. Cluster and single-pane CSV exports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, tab, CR).
- **Private session & window isolation**: Private sessions (including SFTP sessions and remote `tmux` attachments inherited from a private terminal) skip auto/split recording, command/batch history, cluster task history, runtime diff capture, Snippet parameter memory, SFTP resume checkpoints, and workspace persistence; private sessions and their `tmux` bindings are hidden from external MCP session listings/resources (`list_sessions` / `flip://sessions`), private SSH/SFTP handles are never implicitly reused by cluster tasks or unrelated `tmux` probes, private and non-private targets cannot be mixed in batch dispatches, and enabling optional menu-bar tray keep-alive (`keep_alive_in_tray`, default `false`) defaults `close_private_on_hide` to `true` so active private terminal & SFTP sessions are automatically terminated on hide. Cross-session live command block search (`⌘K ?` and `⇧⌘F`) operates strictly on already-redacted in-memory caches, excludes private sessions by default (`⌘K ?` always excludes private), and enforces same-window ownership checks when private opt-in is explicitly enabled in `⇧⌘F`. OSC 9/99/777 notifications and OSC 7501 status messages are redacted in Rust, rate-limited (1 per 2s per session), and stripped/masked for private sessions. Cluster progress events, snapshots, fault context handoffs, and CSV exports are strictly scoped to the owning window.
- **XSS-safe, zero-telemetry rich terminal & AI rendering**: Terminal/AI Unified & Split Diff views and Markdown previews render strictly via controlled React text nodes without `dangerouslySetInnerHTML`, escaping all raw HTML, allowlisting only `http(s)://` URLs (copied safely rather than navigated in-WebView), and blocking external `<img>` loads. Offline Mermaid diagrams load lazily from bundled local assets with `securityLevel: 'strict'` and pass through an allowlist SVG sanitizer that strips `<script>`, `<foreignObject>`, `on*` event attributes, external `@import`/`url(...)`, and non-fragment `href`/`xlink:href` references.
- **Strictly opt-in AI, backend-enforced outbound gate & injection-hardened fault handoff**: Zero outbound AI traffic until explicitly enabled in **Settings → AI Assistant** (`⌘I`). Every built-in AI request is enforced in Rust core to require a single-use outbound preview confirmation token bound to provider, endpoint, model, canonical payload SHA-256, and request fingerprint (`AI_OUTBOUND_CONFIRMATION_REQUIRED` on missing, mismatched, or tampered submissions across all paths). Authoritative fault handoff bundles redact secrets and escape case-insensitive `<untrusted_terminal_output>` boundary tags *before* head+tail truncation so closing delimiters cannot be broken. Structured ops knowledge scans and blocks plaintext secrets on save (`OPS_KNOWLEDGE_SECRET_BLOCKED`). Provider API keys are encrypted in the Vault; remote endpoints require `https://` (plaintext `http://` restricted to strict loopback for local Ollama) with HTTP redirects disabled. Generated commands are scanned for destructive patterns and inserted without trailing newlines.

### 6. Encrypted Bundles & Signed Updates
- `.flip` secret exports require passphrase encryption (Argon2id + HKDF-SHA256 domain separation for `secrets.enc` XChaCha20-Poly1305 and `manifest.json` HMAC-SHA256) and reject tampered or path-traversing archives atomically.
- Update verification uses Ed25519 manifest signatures and SHA-256 artifact digests; automatic update checks are OFF by default.
