import { Channel, invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AppSettings,
  AttachSessionResponse,
  AuthPromptRequest,
  AuthPromptResponse,
  BootstrapState,
  ConnectionLogEntry,
  GroupInput,
  GroupRecord,
  HostChainRecord,
  HostInput,
  HostRecord,
  IdentityInput,
  IdentityRecord,
  KeyStorageMode,
  KnownHostRecord,
  MergedHostConfig,
  RuntimeMetrics,
  SessionEvent,
  SessionInfo,
  SessionLogEvent,
  SnippetInput,
  SnippetRecord,
  SshConfigImportPreview,
  SshConfigImportResult,
  SshConnectRequest,
  SshKeyGenerateInput,
  SshKeyImportInput,
  SshKeyRecord,
  VaultStatus,
} from '../types';

const textEncoder = new TextEncoder();

export function getBootstrapState(): Promise<BootstrapState> {
  return invoke<BootstrapState>('get_bootstrap_state');
}

export function saveSettings(settings: AppSettings): Promise<AppSettings> {
  return invoke<AppSettings>('save_settings', { settings });
}

export function saveWorkspace(layoutJson: string): Promise<void> {
  return invoke<void>('save_workspace', { layoutJson });
}

export function unlockVaultPassphrase(passphrase: string): Promise<VaultStatus> {
  return invoke<VaultStatus>('unlock_vault_passphrase', { passphrase });
}

export function rotateVaultKek(): Promise<VaultStatus> {
  return invoke<VaultStatus>('rotate_vault_kek');
}

// ---- M2 CRUD ----

export function listGroups(): Promise<GroupRecord[]> {
  return invoke<GroupRecord[]>('list_groups');
}

export function saveGroup(input: GroupInput): Promise<GroupRecord> {
  return invoke<GroupRecord>('save_group', { input });
}

export function deleteGroup(id: string): Promise<void> {
  return invoke<void>('delete_group', { id });
}

export function listHosts(): Promise<HostRecord[]> {
  return invoke<HostRecord[]>('list_hosts');
}

export function saveHost(input: HostInput): Promise<HostRecord> {
  return invoke<HostRecord>('save_host', { input });
}

export function deleteHost(id: string): Promise<void> {
  return invoke<void>('delete_host', { id });
}

export function resolveHostConfig(hostId: string): Promise<MergedHostConfig> {
  return invoke<MergedHostConfig>('resolve_host_config', { hostId });
}

export function listIdentities(): Promise<IdentityRecord[]> {
  return invoke<IdentityRecord[]>('list_identities');
}

export function saveIdentity(input: IdentityInput): Promise<IdentityRecord> {
  return invoke<IdentityRecord>('save_identity', { input });
}

export function deleteIdentity(id: string): Promise<void> {
  return invoke<void>('delete_identity', { id });
}

export function listSshKeys(): Promise<SshKeyRecord[]> {
  return invoke<SshKeyRecord[]>('list_ssh_keys');
}

export function importSshKey(input: SshKeyImportInput): Promise<SshKeyRecord> {
  return invoke<SshKeyRecord>('import_ssh_key', { input });
}

export function generateSshKey(input: SshKeyGenerateInput): Promise<SshKeyRecord> {
  return invoke<SshKeyRecord>('generate_ssh_key', { input });
}

export function deleteSshKey(id: string): Promise<void> {
  return invoke<void>('delete_ssh_key', { id });
}

export function listKnownHosts(): Promise<KnownHostRecord[]> {
  return invoke<KnownHostRecord[]>('list_known_hosts');
}

export function deleteKnownHost(id: string): Promise<void> {
  return invoke<void>('delete_known_host', { id });
}

export function listHostChains(): Promise<HostChainRecord[]> {
  return invoke<HostChainRecord[]>('list_host_chains');
}

export function listSnippets(): Promise<SnippetRecord[]> {
  return invoke<SnippetRecord[]>('list_snippets');
}

export function saveSnippet(input: SnippetInput): Promise<SnippetRecord> {
  return invoke<SnippetRecord>('save_snippet', { input });
}

export function deleteSnippet(id: string): Promise<void> {
  return invoke<void>('delete_snippet', { id });
}

// ---- ~/.ssh/config Importer ----

export function previewSshConfigImport(path?: string | null): Promise<SshConfigImportPreview> {
  return invoke<SshConfigImportPreview>('preview_ssh_config_import', {
    path: path ?? null,
  });
}

export function applySshConfigImport(opts: {
  path?: string | null;
  selectedAliases?: string[] | null;
  keyStorageMode: KeyStorageMode;
}): Promise<SshConfigImportResult> {
  return invoke<SshConfigImportResult>('apply_ssh_config_import_cmd', {
    path: opts.path ?? null,
    selectedAliases: opts.selectedAliases ?? null,
    keyStorageMode: opts.keyStorageMode,
  });
}

// ---- Sessions & SSH ----

export function createLocalSession(opts?: {
  shell?: string | null;
  cwd?: string | null;
  cols?: number;
  rows?: number;
}): Promise<SessionInfo> {
  return invoke<SessionInfo>('create_local_session', {
    shell: opts?.shell ?? null,
    cwd: opts?.cwd ?? null,
    cols: opts?.cols ?? 120,
    rows: opts?.rows ?? 34,
  });
}

export function connectSshSession(request: SshConnectRequest): Promise<SessionInfo> {
  return invoke<SessionInfo>('connect_ssh_session', { request });
}

export function reconnectSshSession(sessionId: string): Promise<SessionInfo> {
  return invoke<SessionInfo>('reconnect_ssh_session', { sessionId });
}

export function respondAuthPrompt(
  requestId: string,
  response: AuthPromptResponse,
): Promise<void> {
  return invoke<void>('respond_auth_prompt', { requestId, response });
}

export function getConnectionLogs(sessionId: string): Promise<ConnectionLogEntry[]> {
  return invoke<ConnectionLogEntry[]>('get_connection_logs', { sessionId });
}

export function sessionAttach(
  sessionId: string,
  onChunk: (chunk: Uint8Array) => void,
): Promise<AttachSessionResponse> {
  const onOutput = new Channel<ArrayBuffer>();
  onOutput.onmessage = (buf: ArrayBuffer) => {
    if (buf instanceof ArrayBuffer) {
      onChunk(new Uint8Array(buf));
    } else if (ArrayBuffer.isView(buf)) {
      const view = buf as ArrayBufferView;
      onChunk(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
    } else if (Array.isArray(buf)) {
      onChunk(new Uint8Array(buf));
    }
  };
  return invoke<AttachSessionResponse>('session_attach', {
    sessionId,
    onOutput,
  });
}

export function sessionDetach(sessionId: string): Promise<void> {
  return invoke<void>('session_detach', { sessionId });
}

export function ackTerminalOutput(sessionId: string, bytes: number): Promise<void> {
  return invoke<void>('ack_terminal_output', { sessionId, bytes });
}

export function sendTerminalInput(
  sessionId: string,
  input: string | Uint8Array,
): Promise<void> {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  return invoke<void>('send_terminal_input', {
    sessionId,
    data: Array.from(bytes),
  });
}

export function resizeSession(
  sessionId: string,
  cols: number,
  rows: number,
): Promise<void> {
  return invoke<void>('resize_session', { sessionId, cols, rows });
}

export function closeSession(sessionId: string): Promise<void> {
  return invoke<void>('close_session', { sessionId });
}

export function listSessions(): Promise<SessionInfo[]> {
  return invoke<SessionInfo[]>('list_sessions');
}

export function openExternalUrl(url: string): Promise<void> {
  return invoke<void>('open_external_url', { url });
}

export function clipboardReadText(): Promise<string> {
  return invoke<string>('clipboard_read_text');
}

export function clipboardWriteText(text: string): Promise<void> {
  return invoke<void>('clipboard_write_text', { text });
}

export function getUptimeMs(): Promise<number> {
  return invoke<number>('get_uptime_ms');
}

export function getRuntimeMetrics(): Promise<RuntimeMetrics> {
  return invoke<RuntimeMetrics>('get_runtime_metrics');
}

export function finishSmokeTest(report: Record<string, unknown>): Promise<void> {
  return invoke<void>('finish_smoke_test', { report });
}

export function onSessionStateChanged(
  handler: (event: SessionEvent) => void,
): Promise<UnlistenFn> {
  return listen<SessionEvent>('session_state_changed', (ev) => handler(ev.payload));
}

export function onConnectionLog(
  handler: (event: SessionLogEvent) => void,
): Promise<UnlistenFn> {
  return listen<SessionLogEvent>('connection_log', (ev) => handler(ev.payload));
}

export function onAuthPromptRequested(
  handler: (req: AuthPromptRequest) => void,
): Promise<UnlistenFn> {
  return listen<AuthPromptRequest>('auth_prompt_requested', (ev) => handler(ev.payload));
}
