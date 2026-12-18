# Security Policy

Security is a foundational design principle of **flip**—an SSH workbench and MCP-enabled terminal handles live credentials, private keys, and production remote execution.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or discussions.**

Instead, please report them privately via either of the following channels:

1. **GitHub Security Advisories** *(preferred)*: Use the **Security → Advisories → Report a vulnerability** button on the repository page.
2. **Email**: Send a detailed report to `dengqx@outlook.com` with the subject prefix `[SECURITY][flip]`.

Please include as much of the following as possible:

- Vulnerability type and affected component (e.g., Vault/crypto, SSH/SFTP, MCP server/control plane, shell integration, bundle import/export, UI/IPC).
- Step-by-step reproduction instructions or a minimal proof of concept.
- Potential impact and affected OS / version.
- Any suggested remediation if known.

### Response Timeline

- **Acknowledgment**: Within 72 hours.
- **Triage & Assessment**: Within 7 days.
- **Remediation & Disclosure**: Coordinated with the reporter once a fix is verified.

## Security Architecture & Invariants

flip enforces the following security boundaries by default:

### 1. Local Vault & Credential Protection
- **Two-tier KEK / DEK encryption**: A single 32-byte KEK is stored in the OS Keychain (`flip/localKey` on macOS, with Argon2id passphrase fallback when unavailable) and wraps a 32-byte DEK stored in SQLite (`vault_meta`).
- **Authenticated per-field encryption**: Passwords, proxy passwords, embedded private keys, passphrases, named secrets, and per-session recording keys are encrypted with **XChaCha20-Poly1305** using row/column-bound AAD (`v1|<table>|<row_id>|<column>`) to prevent cross-row/cross-column ciphertext transplantation.
- **Memory & filesystem hygiene**: Sensitive buffers are zeroized on drop (`zeroize`); data directory permissions are `0700` and sensitive files (SQLite DB, `control.json`, recordings, exported bundles, exported private keys) use `0600`.
- **Zero plaintext telemetry**: No analytics, crash uploaders, or cloud accounts.

### 2. SSH & Terminal Boundaries
- **Strict host-key verification**: Layered `known_hosts` verification using `ssh-key` (`@revoked` always hard-denies, `app` overrides `system`, imported entries remain unverified candidates until explicitly confirmed). Jump-host chains always verify the logical destination host/alias rather than `127.0.0.1:<port>`.
- **Post-quantum key exchange**: Modern `russh` stack supporting `mlkem768x25519-sha256` alongside standard algorithms.
- **Safe defaults**: SSH Agent Forwarding is OFF per host by default; OSC 52 clipboard is OFF by default and strictly write-only (clipboard read queries `?` are blocked); remote shell integration probes via `exec` first and injects **0 bytes** on bastion menus or `exec`-restricted targets.
- **SFTP path traversal & symlink guards**: Local downloads sanitize paths and reject `..` traversal; recursive deletion guards against following symlinks to wipe targets.

### 3. MCP Control Plane Guardrails
- **Disabled by default**: MCP Server must be explicitly enabled in **Settings → MCP**.
- **Loopback-only control plane**: `flip mcp serve --stdio` proxies to a local `127.0.0.1` ephemeral port authenticated by an atomic `0600` `control.json` per-launch random token with constant-time Bearer comparison; non-loopback `--http` binds are rejected, and strict `Host` / `Origin` authority checks block DNS rebinding.
- **Client authorization & least-privilege scopes**: Unknown clients are identified via process ancestor chain + SHA-256 fingerprint and require explicit user approval in the UI. Default scopes are read-only (`hosts:read`, `sessions:read`).
- **Execution guardrails**: Write/execution actions require interactive UI approval (configurable policy with hard guards for shell metacharacters, destructive commands, and `send_input`). Credentials (passwords, private keys, passphrases, named secrets) are never returned in any MCP tool, resource, or audit log.

### 4. Encrypted Bundles & Signed Updates
- `.flip` secret exports require passphrase encryption (Argon2id + HKDF-SHA256 domain separation for `secrets.enc` XChaCha20-Poly1305 and `manifest.json` HMAC-SHA256) and reject tampered or path-traversing archives atomically.
- Update verification uses Ed25519 manifest signatures and SHA-256 artifact digests; automatic update checks are OFF by default.

### 5. Built-in BYO-Key AI Assistant & External MCP Tool Bridge
- **Strictly opt-in (OFF by default)**: Zero outbound AI traffic until explicitly enabled in **Settings → AI Assistant** and submitted by the user (`⌘I`). Terminal history is never uploaded automatically—only minimal session metadata or user-selected excerpts are sent.
- **Credential & transport isolation**: Provider API keys are encrypted in the local Vault (`secrets` table) and never written to settings JSON or passed via CLI arguments. Remote endpoints must use `https://` (plaintext `http://` is restricted to strict loopback for local Ollama), and HTTP redirects are not followed to prevent credential leakage.
- **No auto-execution & prompt-injection defense**: Generated commands are independently scanned for destructive patterns and inserted without trailing newlines (multi-line commands route through paste confirmation). External MCP tool calls are allowlisted against enabled servers, require explicit per-call user approval, cap responses at 128 KiB, and isolate outputs as untrusted data.
