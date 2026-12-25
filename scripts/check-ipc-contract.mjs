#!/usr/bin/env node
/**
 * IPC Contract SSOT Drift Gate (Plan 5)
 *
 * Verifies two invariants across Rust (`src-tauri` + `flip-core` + `flip-primitives`) and TypeScript (`src/`):
 * 1. Command parity:
 *    - Every `#[tauri::command]` defined under `src-tauri/src/commands*` is registered in `generate_handler![]`.
 *    - Every `invoke(...)` command name in `src/lib/ipc.ts` is registered in `generate_handler![]`.
 * 2. Core DTO field parity:
 *    - For key `#[serde(rename_all = "camelCase")]` Rust IPC structs, every serialized field
 *      exists in the matching TypeScript interface in `src/types.ts`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function walkFiles(dir, extFilter) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, extFilter));
    } else if (extFilter(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function snakeToCamel(s) {
  return s.replace(/_([a-z0-9])/g, (_, ch) => ch.toUpperCase());
}

// ---------------------------------------------------------------------------
// 1. Parse Tauri command registrations in src-tauri/src/main.rs
// ---------------------------------------------------------------------------
const mainRsPath = path.join(ROOT, 'src-tauri/src/main.rs');
const mainRs = fs.read_text ? fs.read_text(mainRsPath) : fs.readFileSync(mainRsPath, 'utf8');

const handlerMatch = mainRs.match(/tauri::generate_handler!\[([\s\S]*?)\]/);
if (!handlerMatch) {
  console.error('[check-ipc] FATAL: could not locate tauri::generate_handler![] in src-tauri/src/main.rs');
  process.exit(1);
}

const registeredCommands = new Set();
for (const rawLine of handlerMatch[1].split('\n')) {
  const line = rawLine.replace(/\/\/.*$/, '').trim();
  if (!line) continue;
  for (const part of line.split(',')) {
    const token = part.trim();
    if (!token) continue;
    const name = token.split('::').pop().trim();
    if (/^[a-z_][a-z0-9_]*$/.test(name)) {
      registeredCommands.add(name);
    }
  }
}

// ---------------------------------------------------------------------------
// 2. Parse #[tauri::command] definitions in src-tauri/src/commands(.rs | /**/*.rs)
// ---------------------------------------------------------------------------
const commandFiles = [];
const singleCommandsRs = path.join(ROOT, 'src-tauri/src/commands.rs');
if (fs.existsSync(singleCommandsRs)) {
  commandFiles.push(singleCommandsRs);
}
commandFiles.push(...walkFiles(path.join(ROOT, 'src-tauri/src/commands'), (n) => n.endsWith('.rs')));

const definedCommands = new Set();
const cmdDefRegex = /#\[tauri::command(?:\([^)]*\))?\][\s\S]*?pub\s+(?:async\s+)?fn\s+([a-z_][a-z0-9_]*)/g;
for (const file of commandFiles) {
  const content = fs.readFileSync(file, 'utf8');
  let m;
  while ((m = cmdDefRegex.exec(content)) !== null) {
    definedCommands.add(m[1]);
  }
}

// ---------------------------------------------------------------------------
// 3. Parse invoke(...) command names in src/lib/ipc.ts
// ---------------------------------------------------------------------------
const ipcTsPath = path.join(ROOT, 'src/lib/ipc.ts');
const ipcTs = fs.readFileSync(ipcTsPath, 'utf8');
const invokedCommands = new Set();
const invokeRegex = /\binvoke(?:<[^>]*>)?\s*\(\s*['"]([a-z_][a-z0-9_]*)['"]/g;
let im;
while ((im = invokeRegex.exec(ipcTs)) !== null) {
  invokedCommands.add(im[1]);
}

const errors = [];

for (const cmd of definedCommands) {
  if (!registeredCommands.has(cmd)) {
    errors.push(`Defined #[tauri::command] '${cmd}' is NOT registered in tauri::generate_handler![]`);
  }
}
for (const cmd of registeredCommands) {
  if (!definedCommands.has(cmd)) {
    errors.push(`Registered handler '${cmd}' in main.rs has no matching #[tauri::command] definition`);
  }
}
for (const cmd of invokedCommands) {
  if (!registeredCommands.has(cmd)) {
    errors.push(`Frontend src/lib/ipc.ts invokes unknown Tauri command '${cmd}'`);
  }
}

// ---------------------------------------------------------------------------
// 4. Rust DTO <-> TypeScript Interface field parity checks
// ---------------------------------------------------------------------------
const rustSources = [
  ...walkFiles(path.join(ROOT, 'crates/flip-primitives/src'), (n) => n.endsWith('.rs')),
  ...walkFiles(path.join(ROOT, 'crates/flip-core/src'), (n) => n.endsWith('.rs')),
  ...commandFiles,
];
const rustCorpus = rustSources.map((f) => ({
  file: path.relative(ROOT, f),
  text: fs.readFileSync(f, 'utf8'),
}));

function extractRustStructFields(structName) {
  const re = new RegExp(
    `((?:#\\[[^\\]]*\\]\\s*)*)pub\\s+struct\\s+${structName}\\s*\\{([\\s\\S]*?)\\n\\}`,
    'm',
  );
  for (const src of rustCorpus) {
    const m = src.text.match(re);
    if (!m) continue;
    const attrs = m[1] || '';
    const isCamel = /rename_all\s*=\s*"camelCase"/.test(attrs);
    const body = m[2];
    const fields = [];
    const lines = body.split('\n');
    let skipNext = false;
    let renameNext = null;
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('//')) continue;
      if (line.startsWith('#[')) {
        if (/serde\([^)]*\bskip\b/.test(line) && !/skip_serializing_if/.test(line)) {
          skipNext = true;
        }
        const rm = line.match(/rename\s*=\s*"([^"]+)"/);
        if (rm) renameNext = rm[1];
        continue;
      }
      const fm = line.match(/^pub(?:\([^)]*\))?\s+([a-z_][a-z0-9_]*)\s*:/);
      if (fm) {
        if (!skipNext) {
          const rustName = fm[1];
          const wireName = renameNext || (isCamel ? snakeToCamel(rustName) : rustName);
          fields.push(wireName);
        }
        skipNext = false;
        renameNext = null;
      }
    }
    return { file: src.file, fields };
  }
  return null;
}

const typesTs = fs.readFileSync(path.join(ROOT, 'src/types.ts'), 'utf8');

function extractTsInterfaceFields(interfaceName) {
  const re = new RegExp(
    `export\\s+interface\\s+${interfaceName}(?:\\s+extends\\s+[^{]+)?\\s*\\{([\\s\\S]*?)\\n\\}`,
    'm',
  );
  const m = typesTs.match(re);
  if (!m) return null;
  const fields = new Set();
  for (const rawLine of m[1].split('\n')) {
    const line = rawLine.replace(/\/\/.*$/, '').trim();
    if (!line || line.startsWith('/*') || line.startsWith('*')) continue;
    const fm = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\??\s*:/);
    if (fm) fields.add(fm[1]);
  }
  return fields;
}

/**
 * Curated core IPC DTO pairs verified on every CI run.
 * Optional `ignoreRustFields` skips test-only Rust fields not intended for GUI callers.
 */
const DTO_PAIRS = [
  { rust: 'RemoteHostStats', ts: 'RemoteHostStats' },
  { rust: 'MountDiskStat', ts: 'MountDiskStat' },
  { rust: 'HopIdentity', ts: 'HopIdentity' },
  { rust: 'ConnectionIdentitySnapshot', ts: 'ConnectionIdentitySnapshot' },
  { rust: 'PendingVerifyRecord', ts: 'PendingVerifyRecord' },
  {
    rust: 'SshConnectRequest',
    ts: 'SshConnectRequest',
    ignoreRustFields: ['systemKnownHostsOverride', 'agentSockOverride'],
  },
  { rust: 'FlipErrorPayload', ts: 'FlipErrorPayload' },
  { rust: 'CommandBlock', ts: 'CommandBlock' },
  { rust: 'CustomLensRule', ts: 'CustomLensRule' },
  { rust: 'TmuxHostConfig', ts: 'TmuxHostConfig' },
  { rust: 'TmuxAttachConfig', ts: 'TmuxAttachConfig' },
  { rust: 'TmuxSessionBinding', ts: 'TmuxSessionBinding' },
  { rust: 'AiProviderProfile', ts: 'AiProviderProfile' },
  { rust: 'AiConnectionTestResult', ts: 'AiConnectionTestResult' },
  { rust: 'UpdateDownloadProgress', ts: 'UpdateDownloadProgress' },
  { rust: 'UpdateInstallResult', ts: 'UpdateInstallResult' },
  { rust: 'RollbackHostSummary', ts: 'RollbackHostSummary' },
  { rust: 'RollbackBatchSummary', ts: 'RollbackBatchSummary' },
  { rust: 'RemoteBackupFileInfo', ts: 'RemoteBackupFileInfo' },
  { rust: 'RemoteBackupRestoreRequest', ts: 'RemoteBackupRestoreRequest' },
  { rust: 'RemoteBackupRestoreResult', ts: 'RemoteBackupRestoreResult' },
];

for (const pair of DTO_PAIRS) {
  const r = extractRustStructFields(pair.rust);
  if (!r) {
    errors.push(`Rust struct '${pair.rust}' not found in workspace sources`);
    continue;
  }
  const tsFields = extractTsInterfaceFields(pair.ts);
  if (!tsFields) {
    errors.push(`TypeScript interface '${pair.ts}' not found in src/types.ts`);
    continue;
  }
  const ignored = new Set(pair.ignoreRustFields || []);
  for (const field of r.fields) {
    if (ignored.has(field)) continue;
    if (!tsFields.has(field)) {
      errors.push(
        `DTO drift: Rust ${pair.rust}.${field} (${r.file}) missing on TS interface ${pair.ts} (src/types.ts)`,
      );
    }
  }
}

if (errors.length > 0) {
  console.error(`[check-ipc] FAILED with ${errors.length} contract mismatch(es):`);
  for (const e of errors) {
    console.error(`  - ${e}`);
  }
  process.exit(1);
}

console.log(
  `[check-ipc] OK — ${registeredCommands.size} Tauri commands verified (${invokedCommands.size} invoked in ipc.ts), ${DTO_PAIRS.length} core DTO pairs in sync.`,
);
