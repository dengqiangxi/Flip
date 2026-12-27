# Contributing to flip

Thank you for your interest in contributing to **flip**!

## Repository Layout

```text
flip/
├── crates/flip-core/     # Pure Rust core engine (SSH, SFTP, PTY, Cluster, Port Forward, Vault, SQLite, Recording, Bundles, MCP, CLI)
│   ├── src/
│   └── tests/            # Integration test suites (SSH, SFTP/PF/Shell, Jump/Recording, Bundles, MCP, Cluster)
├── src-tauri/            # Tauri 2 desktop shell, native menus, optional menu-bar tray, macOS AppKit bridge, IPC commands
├── src/                  # React 19 + TypeScript + xterm.js 6.0 UI
├── public/               # Static assets & zero-flash boot theme hydration script
└── scripts/              # Local code signing & macOS release packaging scripts
```

## Prerequisites

- **OS**: macOS 13+ (Apple Silicon primary target; Linux & Windows ports are welcome—see Roadmap below)
- **Rust**: Stable toolchain supporting **Rust edition 2024** (`rustc 1.85+`, tested on `1.100+`)
- **Node.js**: `v22.24.0` (CI) or a compatible version listed in `package.json` and `npm`
- **macOS**: Xcode Command Line Tools (`xcode-select --install`)

## Local Development

```bash
# 1. Install frontend dependencies
npm install

# 2. Typecheck & build frontend bundle
npm run build

# 3. Run the desktop app in development mode (Vite + Cargo)
# Terminal A:
npm run dev
# Terminal B:
cargo run -p flip

# Or build and run the optimized release binary:
cargo build --release -p flip
```

### Local Signed macOS Packaging

Because macOS Keychain ACLs bind to the app's signing identity, creating a fixed local self-signed certificate once avoids repeated Keychain prompts across rebuilds:

```bash
npm run signing:setup
npm run package:macos        # Builds dist-release/Flip.app and .dmg
npm run package:install      # Builds and installs to /Applications/Flip.app
```

Both commands use `xcrun strip` before signing, including with `--skip-cargo`. Measure `dist-release/Flip.app/Contents/MacOS/Flip` for the shipped size. The intermediate `target/release/flip` can still contain local symbols.

If `rust-objcopy` cannot load `@rpath/libLLVM.dylib` during a standalone Cargo build on Apple silicon, run Cargo through rustup or install the matching library with `rustup component add llvm-tools`.

## Running Tests & Checks

Before opening a pull request, please verify:

```bash
# Frontend TypeScript check, Vitest unit tests & Vite production bundle
npm run typecheck
npm run test
npm run build

# Full Rust workspace unit + integration tests (175 tests)
cargo test --workspace
```

> Note: `ssh_integration` and `m3/m4_integration` spawn real local `sshd` / PTY processes on macOS/Unix environments.

## Guidelines

- **Keep protocol logic in `crates/flip-core`**: The UI layer (`src/`) should remain thin—never hold SSH sockets, plaintext private keys, or credentials in frontend state.
- **Respect security invariants**: Review [SECURITY.md](./SECURITY.md) before changing anything in Vault/crypto, `known_hosts`, SFTP path handling, OSC handling, or MCP approval/scope logic.
- **No silent data loss & no telemetry**: Terminal backpressure must remain ack-driven and lossless while attached; never add analytics or background network calls.
- **Focused PRs**: Keep changes tightly scoped, include tests for core behavior, and use Conventional Commits (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`).

## High-Impact Areas Looking for Help

1. **Cross-platform support (Linux & Windows)**:
   - OS Keychain backends (`secret-service` / Windows Credential Manager) in `crates/flip-core/src/keychain.rs`.
   - Cross-platform advisory locking (`crates/flip-core/src/paths.rs`) and serial console enumeration (`crates/flip-core/src/serial.rs`).
2. **Cross-platform E2EE sync backends**: Git / WebDAV / S3-compatible sync reusing `.flip` encrypted bundles.
3. **Frontend test coverage**: Vitest unit tests for workspace split-tree layout, shortcuts, and PROD broadcast guards.
4. **Module decomposition**: Splitting large files (`src/App.tsx`, `src/components/HostsView.tsx`, `src/components/SettingsModal.tsx`) cleanly without behavior regressions.
5. **Power-user protocols**: Controlled MCP `tmux_*` governance (`v0.6.2+`), `tmux -CC` native pane mapping (`v0.7.0`), Zmodem in-terminal transfer, native FIDO2/SK direct signing, and GSSAPI/Kerberos.

## License

By contributing, you agree that your contributions will be licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`LicenseRef-MITNC-1.0`).
