#!/usr/bin/env node
/**
 * IPC Contract SSOT & Architecture Drift Gate (Plan 5)
 *
 * Verifies five invariants across Rust (`src-tauri` + `flip-core` + `flip-primitives`) and TypeScript (`src/`):
 * 1. Command parity:
 *    - Every `#[tauri::command]` defined under `src-tauri/src/commands*` is registered in `generate_handler![]`.
 *    - Every `invoke(...)` command name in `src/lib/ipc.ts` is registered in `generate_handler![]`.
 * 2. Event parity:
 *    - Every `listen('event_name', ...)` in `src/lib/ipc.ts` is emitted by Rust under `src-tauri/src/`.
 * 3. Command argument key parity:
 *    - For `invoke('cmd', { k1, k2 })` calls in `src/lib/ipc.ts`, every top-level key matches a
 *      serialized parameter of the Rust `#[tauri::command]` function (camelCase <-> snake_case).
 * 4. Core DTO field parity:
 *    - For core `#[serde(rename_all = "camelCase")]` Rust IPC structs, every serialized field
 *      exists in the matching TypeScript interface in `src/types.ts`.
 * 5. Layering DAG invariant:
 *    - `crates/flip-core/src/store/` must NOT import `bundle|cluster|tmux|updater|shell_integration`.
 *    - `crates/flip-core/src/ssh/` must NOT import `cluster|tmux`.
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
const mainRs = fs.readFileSync(mainRsPath, 'utf8');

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
// 2. Parse #[tauri::command] definitions + parameter names in src-tauri/src/commands*
// ---------------------------------------------------------------------------
const commandFiles = [];
const singleCommandsRs = path.join(ROOT, 'src-tauri/src/commands.rs');
if (fs.existsSync(singleCommandsRs)) {
  commandFiles.push(singleCommandsRs);
}
commandFiles.push(...walkFiles(path.join(ROOT, 'src-tauri/src/commands'), (n) => n.endsWith('.rs')));

const definedCommands = new Set();
/** @type {Map<string, Set<string>>} */
const commandParamKeys = new Map();

const cmdDefRegex =
  /#\[tauri::command(?:\(([^)]*)\))?\][\s\S]*?pub\s+(?:async\s+)?fn\s+([a-z_][a-z0-9_]*)\s*\(([\s\S]*?)\)\s*(?:->|\{)/g;

for (const file of commandFiles) {
  const content = fs.readFileSync(file, 'utf8');
  let m;
  while ((m = cmdDefRegex.exec(content)) !== null) {
    const attrArgs = m[1] || '';
    const fnName = m[2];
    const paramsBlock = m[3] || '';
    const keepSnake = /rename_all\s*=\s*"snake_case"/.test(attrArgs);
    definedCommands.add(fnName);

    const paramSet = new Set();
    // Split top-level comma-separated Rust parameters (respecting nested `<...>`, `(...)`)
    let depth = 0;
    let cur = '';
    const rawParams = [];
    for (const ch of paramsBlock) {
      if (ch === '<' || ch === '(' || ch === '[') depth++;
      else if (ch === '>' || ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
      if (ch === ',' && depth === 0) {
        rawParams.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) rawParams.push(cur);

    for (const rp of rawParams) {
      const cleaned = rp
        .replace(/\/\/[^\n]*/g, '')
        .replace(/#\[[^\]]*\]/g, '')
        .trim();
      if (!cleaned) continue;
      const pm = cleaned.match(/^(?:mut\s+)?([a-z_][a-z0-9_]*)\s*:\s*([\s\S]+)$/);
      if (!pm) continue;
      const pName = pm[1];
      const pType = pm[2].trim();
      // Skip Tauri injected framework extractors
      if (
        /\b(State|AppHandle|Window|WebviewWindow|Runtime|tauri::ipc::Channel)\b/.test(pType)
      ) {
        continue;
      }
      const wireName = keepSnake ? pName : snakeToCamel(pName);
      paramSet.add(wireName);
    }
    commandParamKeys.set(fnName, paramSet);
  }
}

// ---------------------------------------------------------------------------
// 3. Parse invoke(...) command names, argument keys, and listen(...) event names in src/lib/ipc.ts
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

// 3b. Check top-level object literal keys in invoke('cmd', { ... })
const invokeArgsRegex = /\binvoke(?:<[\s\S]*?>)?\s*\(\s*['"]([a-z_][a-z0-9_]*)['"]\s*,\s*\{/g;
let checkedArgCalls = 0;
let am;
while ((am = invokeArgsRegex.exec(ipcTs)) !== null) {
  const cmdName = am[1];
  const expected = commandParamKeys.get(cmdName);
  if (!expected) continue;
  // Walk balanced braces starting at '{'
  let idx = invokeArgsRegex.lastIndex;
  let depth = 1;
  let objBody = '';
  while (idx < ipcTs.length && depth > 0) {
    const ch = ipcTs[idx++];
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) break;
    }
    objBody += ch;
  }
  // Extract top-level keys (depth === 0 within objBody)
  let d = 0;
  let inStr = null;
  let seg = '';
  const entries = [];
  for (let i = 0; i < objBody.length; i++) {
    const ch = objBody[i];
    if (inStr) {
      if (ch === '\\') {
        seg += ch + (objBody[++i] || '');
        continue;
      }
      if (ch === inStr) inStr = null;
      seg += ch;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      inStr = ch;
      seg += ch;
      continue;
    }
    if (ch === '{' || ch === '(' || ch === '[') d++;
    else if (ch === '}' || ch === ')' || ch === ']') d = Math.max(0, d - 1);
    if (ch === ',' && d === 0) {
      entries.push(seg);
      seg = '';
    } else {
      seg += ch;
    }
  }
  if (seg.trim()) entries.push(seg);

  checkedArgCalls++;
  for (const entry of entries) {
    const trimmed = entry.replace(/\/\/[^\n]*/g, '').trim();
    if (!trimmed || trimmed.startsWith('...')) continue;
    const km = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s*:|$)/);
    if (!km) continue;
    const key = km[1];
    if (!expected.has(key)) {
      errors.push(
        `IPC arg drift: invoke('${cmdName}', { ${key} }) does not match any Rust parameter (${[...expected].join(', ')})`,
      );
    }
  }
}

// 3c. Event parity: every listen('event', ...) in src/lib/ipc.ts must be emitted by src-tauri/src/
const tauriFiles = walkFiles(path.join(ROOT, 'src-tauri/src'), (n) => n.endsWith('.rs'));
const tauriText = tauriFiles.map((f) => fs.readFileSync(f, 'utf8')).join('\n');
const listenedEvents = new Set();
const listenRegex = /\blisten(?:<[^>]*>)?\s*\(\s*['"]([a-z0-9_:-]+)['"]/g;
let lm;
while ((lm = listenRegex.exec(ipcTs)) !== null) {
  listenedEvents.add(lm[1]);
}
for (const ev of listenedEvents) {
  if (!tauriText.includes(`"${ev}"`)) {
    errors.push(`IPC event drift: src/lib/ipc.ts listens to '${ev}' which is not emitted anywhere in src-tauri/src/`);
  }
}

// ---------------------------------------------------------------------------
// 4. Rust DTO <-> TypeScript Interface field parity checks
// ---------------------------------------------------------------------------
const rustSources = [
  ...walkFiles(path.join(ROOT, 'crates/flip-primitives/src'), (n) => n.endsWith('.rs')),
  ...walkFiles(path.join(ROOT, 'crates/flip-core/src'), (n) => n.endsWith('.rs')),
  ...walkFiles(path.join(ROOT, 'src-tauri/src/platform'), (n) => n.endsWith('.rs')),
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
  { rust: 'SshConfigData', ts: 'SshConfigData' },
  { rust: 'MergedHostConfig', ts: 'MergedHostConfig' },
  { rust: 'FlipErrorPayload', ts: 'FlipErrorPayload' },
  { rust: 'CommandBlock', ts: 'CommandBlock' },
  { rust: 'CustomLensRule', ts: 'CustomLensRule' },
  { rust: 'TmuxHostConfig', ts: 'TmuxHostConfig' },
  { rust: 'TmuxAttachConfig', ts: 'TmuxAttachConfig' },
  { rust: 'TmuxSessionBinding', ts: 'TmuxSessionBinding' },
  { rust: 'TmuxSessionIdentity', ts: 'TmuxSessionIdentity' },
  { rust: 'TmuxCapabilities', ts: 'TmuxCapabilities' },
  { rust: 'AiSettings', ts: 'AiSettings' },
  { rust: 'AiStatus', ts: 'AiStatus' },
  { rust: 'AiProviderProfile', ts: 'AiProviderProfile' },
  { rust: 'AiConnectionTestResult', ts: 'AiConnectionTestResult' },
  { rust: 'UpdateSettings', ts: 'UpdateSettings' },
  { rust: 'UpdateCheckResult', ts: 'UpdateCheckResult' },
  { rust: 'UpdateDownloadResult', ts: 'UpdateDownloadResult' },
  { rust: 'UpdateDownloadProgress', ts: 'UpdateDownloadProgress' },
  { rust: 'UpdateInstallResult', ts: 'UpdateInstallResult' },
  { rust: 'SftpSessionInfo', ts: 'SftpSessionInfo' },
  { rust: 'SftpEntry', ts: 'SftpEntry' },
  { rust: 'SftpTransferProgress', ts: 'SftpTransferProgress' },
  { rust: 'AppSettings', ts: 'AppSettings' },
  { rust: 'McpSettings', ts: 'McpSettings' },
  { rust: 'IcloudSyncSettings', ts: 'IcloudSyncSettings' },
  { rust: 'HighlightSettings', ts: 'HighlightSettings' },
  { rust: 'RollbackHostSummary', ts: 'RollbackHostSummary' },
  { rust: 'RollbackBatchSummary', ts: 'RollbackBatchSummary' },
  { rust: 'RemoteBackupFileInfo', ts: 'RemoteBackupFileInfo' },
  { rust: 'RemoteBackupRestoreRequest', ts: 'RemoteBackupRestoreRequest' },
  { rust: 'RemoteBackupRestoreResult', ts: 'RemoteBackupRestoreResult' },
  { rust: 'BiometricStatus', ts: 'BiometricStatus' },
  { rust: 'SftpBookmark', ts: 'SftpBookmark' },
  { rust: 'TerminalSettings', ts: 'TerminalSettings' },
  { rust: 'SftpSettings', ts: 'SftpSettings' },
  { rust: 'McpClientInstallStatus', ts: 'McpClientInstallStatus' },
  { rust: 'McpClientConfigPreview', ts: 'McpClientConfigPreview' },
  { rust: 'McpClientConfigApplyResult', ts: 'McpClientConfigApplyResult' },
  { rust: 'McpHandshakeReport', ts: 'McpHandshakeReport' },
  { rust: 'ClusterBaselineMeta', ts: 'ClusterBaselineMeta' },
  { rust: 'ClusterBaselineRecord', ts: 'ClusterBaselineRecord' },
  { rust: 'ClusterBaselineSaveInput', ts: 'ClusterBaselineSaveInput' },
  { rust: 'GitSyncConfig', ts: 'GitSyncConfig' },
  { rust: 'WebDavSyncConfig', ts: 'WebDavSyncConfig' },
  { rust: 'S3SyncConfig', ts: 'S3SyncConfig' },
  { rust: 'IcloudSyncStatus', ts: 'IcloudSyncStatus' },
  { rust: 'IcloudSyncReport', ts: 'IcloudSyncReport' },
  { rust: 'SyncTransportTestResult', ts: 'SyncTransportTestResult' },
  { rust: 'TeamCatalogSourceRecord', ts: 'TeamCatalogSourceRecord' },
  { rust: 'TeamCatalogSourceInput', ts: 'TeamCatalogSourceInput' },
  { rust: 'TeamCatalogSyncPreview', ts: 'TeamCatalogSyncPreview' },
  { rust: 'TeamCatalogSyncResult', ts: 'TeamCatalogSyncResult' },
  { rust: 'TeamCatalogExportResult', ts: 'TeamCatalogExportResult' },
  { rust: 'KubeContextInfo', ts: 'KubeContextInfo' },
  { rust: 'KubeContextsResult', ts: 'KubeContextsResult' },
  { rust: 'ContainerTarget', ts: 'ContainerTarget' },
  { rust: 'ContainerDiscoveryResult', ts: 'ContainerDiscoveryResult' },
  { rust: 'KubePortForwardStartRequest', ts: 'KubePortForwardStartRequest' },
  { rust: 'KubePortForwardInfo', ts: 'KubePortForwardInfo' },
  { rust: 'KubePodLogRequest', ts: 'KubePodLogRequest' },
  { rust: 'KubeLogChunkEvent', ts: 'KubeLogChunkEvent' },
  { rust: 'KubePodLogSnapshot', ts: 'KubePodLogSnapshot' },
  { rust: 'CloudProxyTemplate', ts: 'CloudProxyTemplate' },
  { rust: 'CloudDiscoverRequest', ts: 'CloudDiscoverRequest' },
  { rust: 'CloudInstanceItem', ts: 'CloudInstanceItem' },
  { rust: 'CloudDiscoveryResult', ts: 'CloudDiscoveryResult' },
  { rust: 'CloudImportRequest', ts: 'CloudImportRequest' },
  { rust: 'CloudImportResult', ts: 'CloudImportResult' },
  { rust: 'TmuxCcAttachRequest', ts: 'TmuxCcAttachRequest' },
  { rust: 'TmuxCcWindowState', ts: 'TmuxCcWindowState' },
  { rust: 'TmuxCcSessionState', ts: 'TmuxCcSessionState' },
  { rust: 'TmuxCcEvent', ts: 'TmuxCcEvent' },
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

// ---------------------------------------------------------------------------
// 5. Architecture layering DAG check inside flip-core
// ---------------------------------------------------------------------------
const storeFiles = walkFiles(path.join(ROOT, 'crates/flip-core/src/store'), (n) => n.endsWith('.rs'));
for (const file of storeFiles) {
  const txt = fs.readFileSync(file, 'utf8');
  if (/\bcrate::(bundle|cluster|tmux|updater|shell_integration)\b/.test(txt)) {
    errors.push(
      `Layering violation: ${path.relative(ROOT, file)} must not depend on higher-level flip-core modules`,
    );
  }
}
const sshFiles = walkFiles(path.join(ROOT, 'crates/flip-core/src/ssh'), (n) => n.endsWith('.rs'));
for (const file of sshFiles) {
  const txt = fs.readFileSync(file, 'utf8');
  if (/\bcrate::(cluster|tmux)\b/.test(txt)) {
    errors.push(
      `Layering violation: ${path.relative(ROOT, file)} must not depend on cluster or tmux modules`,
    );
  }
}

if (errors.length > 0) {
  console.error(`[check-ipc] FAILED with ${errors.length} contract/architecture mismatch(es):`);
  for (const e of errors) {
    console.error(`  - ${e}`);
  }
  process.exit(1);
}

console.log(
  `[check-ipc] OK — ${registeredCommands.size} Tauri commands (${invokedCommands.size} invoked, ${checkedArgCalls} arg calls), ${listenedEvents.size} events, ${DTO_PAIRS.length} DTO pairs, and flip-core layering DAG verified.`,
);
