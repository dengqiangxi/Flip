import { Channel, invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AiConnectionTestResult,
  AiExplainSelectionRequest,
  AiExplainSelectionResponse,
  AiGenerateCommandRequest,
  AiGenerateCommandResponse,
  AiOutboundPreviewResponse,
  AiPreviewOutboundRequest,
  AiStatus,
  AppSettings,
  AttachSessionResponse,
  AuthPromptRequest,
  AuthPromptResponse,
  AutomatedInputDispatchResult,
  AutomatedInputOrigin,
  BatchHostSshPatch,
  BiometricStatus,
  BootstrapState,
  BundleValidationReport,
  CliInstallScope,
  CliInstallStatus,
  CloneGroupResult,
  CloudCliStatus,
  CloudDiscoverRequest,
  CloudDiscoveryResult,
  CloudImportRequest,
  CloudImportResult,
  CloudProviderKind,
  CloudProxyTemplate,
  BuiltInClusterPreset,
  ClusterBaselineMeta,
  ClusterBaselineRecord,
  ClusterBaselineSaveInput,
  ClusterCsvExportMode,
  ClusterExecutePatchCmdInput,
  ClusterHealthCheckCmdInput,
  ClusterHealthReport,
  ClusterPatchExecutionReport,
  ClusterPreparePatchCmdInput,
  ClusterRollbackPatchCmdInput,
  ClusterRunTaskCmdInput,
  ClusterTakeoverMcpRollbackCmdInput,
  ClusterTaskProgressEvent,
  ClusterTaskReport,
  ClusterTaskSnapshot,
  ManualRollbackReport,
  PendingVerifyRecord,
  PreparedPatchPreview,
  RemoteBackupFileInfo,
  RemoteBackupRestoreRequest,
  RemoteBackupRestoreResult,
  RollbackBatchSummary,
  CommandBlock,
  CommandBlockDetail,
  CommandHistoryRecord,
  ConfirmCloseRequest,
  ConnectionLogEntry,
  ContainerDiscoveryResult,
  CustomLensRule,
  CustomLensTemplate,
  CustomLensTestResult,
  LiveBlockSearchHit,
  LiveBlockSearchQuery,
  TmuxCcAttachRequest,
  TmuxCcEvent,
  TmuxCcSessionState,
  TmuxCreateSessionRequest,
  TmuxCreateWindowRequest,
  TmuxDetachClientRequest,
  TmuxDiscoverRequest,
  TmuxHostInventory,
  TmuxKillSessionRequest,
  TmuxOpResult,
  TmuxRenameSessionRequest,
  ExternalMcpToolCallResult,
  ExternalMcpToolFull,
  ExternalMcpToolListResult,
  TailscaleDiscoveryResult,
  TrzszProgressEvent,
  TrzszTransferRequest,
  ContainerExecRequest,
  ExportOptions,
  ExportResult,
  ExportSensitiveSummary,
  FaultHandoffBundle,
  FaultHandoffSource,
  GroupInput,
  GroupRecord,
  HostChainRecord,
  HostEnvSuggestion,
  HostGovernanceUpdateItem,
  HostInput,
  HostRecord,
  HostTcpProbeResult,
  HostTestConnectionRequest,
  HostTestConnectionResult,
  IcloudSyncReport,
  IcloudSyncStatus,
  IdentityInput,
  IdentityRecord,
  ImportExecutionResult,
  ImportPreviewReport,
  ImportStrategy,
  KeyStorageMode,
  KnownHostRecord,
  KnownHostsImportPreview,
  KnownHostsImportResult,
  KubeContextsResult,
  KubeLogChunkEvent,
  KubePodLogRequest,
  KubePodLogSnapshot,
  KubePortForwardInfo,
  KubePortForwardStartRequest,
  LiveWindowLayoutSaveResult,
  LiveWindowLayoutSnapshot,
  InteractiveSessionLease,
  McpApprovalDecision,
  McpApprovalRequest,
  McpApprovalResolvedEvent,
  McpAuditLogRecord,
  McpAuditQueryFilter,
  McpBatchApproveResult,
  McpClientConfigApplyResult,
  McpClientConfigPreview,
  McpClientConfigSnippet,
  McpClientInstallStatus,
  McpClientPolicyPatch,
  McpClientRecord,
  McpFocusSessionEvent,
  McpHandshakeReport,
  McpServerHealthReport,
  McpServerImportResult,
  McpServerInput,
  McpServerRecord,
  McpServerRuntimeStatus,
  McpSessionOpenedEvent,
  McpSplitGroupOpenedEvent,
  MergedHostConfig,
  MoshAvailability,
  MoshConnectRequest,
  OpsKnowledgeInput,
  OpsKnowledgeRecord,
  OpsKnowledgeScopeType,
  PendingApprovalSnapshot,
  PortForwardRuleRecord,
  PortForwardState,
  PuttyImportPreview,
  PuttyImportResult,
  RecordingGroupRecord,
  RecordingIndexResult,
  ResolvedHostOpsKnowledge,
  RuntimeDiffRecord,
  RecordingPlaybackSlice,
  RecoveryProgressEvent,
  RecoveryTrigger,
  RedactionResult,
  RemoteEditHandle,
  RemoteHostStats,
  RemoteTextFile,
  RuntimeMetrics,
  SaveRemoteEditResult,
  SerialConnectRequest,
  SerialPortInfo,
  ServicesDatabaseInput,
  EphemeralForwardInfo,
  PathCompletionResult,
  SessionEvent,
  SessionInfo,
  SessionLogEvent,
  SessionLogRecord,
  SessionPathStat,
  SessionShellEvent,
  SessionMediaPreviewMeta,
  SessionTextPreview,
  SftpBatchTransferResult,
  SftpConflictCheckItem,
  SftpConflictEntry,
  SftpConflictPolicy,
  SftpDirListing,
  SftpEditSyncEvent,
  SftpReconnectResult,
  SftpResumeCheckpointRecord,
  SftpSessionInfo,
  SftpTransferProgress,
  SnippetExpandPreview,
  SnippetInput,
  SnippetRecord,
  SshAgentOption,
  SshCertificateRecord,
  SshCertificateSummary,
  SshConfigImportPreview,
  SshConfigImportResult,
  SshImportDuplicateStrategy,
  SshConnectRequest,
  SshKeyGenerateInput,
  SshKeyImportInput,
  SshKeyRecord,
  SyncTransportKind,
  SyncTransportTestResult,
  TeamCatalogExportResult,
  TeamCatalogSourceInput,
  TeamCatalogSourceRecord,
  TeamCatalogSyncPreview,
  TeamCatalogSyncResult,
  TempProtectionUnlockStatus,
  TermiusImportPreview,
  TermiusImportResult,
  ThemeDefinition,
  UpdateCheckResult,
  UpdateDownloadProgress,
  UpdateDownloadResult,
  UpdateInstallResult,
  VaultStatus,
  WorkspacePresetRecord,
  WriteRemoteTextResult,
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

export function checkBiometricStatus(): Promise<BiometricStatus> {
  return invoke<BiometricStatus>('check_biometric_status_cmd');
}

export function lockVault(): Promise<VaultStatus> {
  return invoke<VaultStatus>('lock_vault_cmd');
}

export function unlockVaultBiometric(reason?: string): Promise<VaultStatus> {
  return invoke<VaultStatus>('unlock_vault_biometric_cmd', { reason: reason ?? null });
}

export function takePendingOpenUrls(): Promise<string[]> {
  return invoke<string[]>('take_pending_open_urls_cmd');
}

export function onOpenSshUrl(cb: () => void): Promise<UnlistenFn> {
  return listen<void>('open_ssh_url', () => cb());
}

export function onSessionStateResync(cb: (skipped: number) => void): Promise<UnlistenFn> {
  return listen<number>('session_state_resync_required', (ev) => cb(ev.payload));
}

export function onPfStateResync(cb: (skipped: number) => void): Promise<UnlistenFn> {
  return listen<number>('pf_state_resync_required', (ev) => cb(ev.payload));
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

export function listUnclassifiedHosts(): Promise<HostEnvSuggestion[]> {
  return invoke<HostEnvSuggestion[]>('list_unclassified_hosts_cmd');
}

export function batchUpdateHostGovernance(
  updates: HostGovernanceUpdateItem[],
): Promise<number> {
  return invoke<number>('batch_update_host_governance_cmd', { updates });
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

export function saveHostChain(
  id: string | null,
  label: string,
  hopHostIds: string[],
): Promise<HostChainRecord> {
  return invoke<HostChainRecord>('save_host_chain', { id, label, hopHostIds });
}

export function deleteHostChain(id: string): Promise<void> {
  return invoke<void>('delete_host_chain', { id });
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
  duplicateStrategy?: SshImportDuplicateStrategy;
  perAliasStrategy?: Record<string, SshImportDuplicateStrategy> | null;
}): Promise<SshConfigImportResult> {
  return invoke<SshConfigImportResult>('apply_ssh_config_import_cmd', {
    path: opts.path ?? null,
    selectedAliases: opts.selectedAliases ?? null,
    keyStorageMode: opts.keyStorageMode,
    duplicateStrategy: opts.duplicateStrategy ?? 'skip',
    perAliasStrategy: opts.perAliasStrategy ?? null,
  });
}

// ---- Sessions & SSH ----

export function createLocalSession(opts?: {
  shell?: string | null;
  cwd?: string | null;
  cols?: number;
  rows?: number;
  privateMode?: boolean;
}): Promise<SessionInfo> {
  return invoke<SessionInfo>('create_local_session', {
    shell: opts?.shell ?? null,
    cwd: opts?.cwd ?? null,
    cols: opts?.cols ?? 120,
    rows: opts?.rows ?? 34,
    privateMode: opts?.privateMode ?? false,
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

export function sessionDetach(
  sessionId: string,
  attachToken?: number | null,
): Promise<void> {
  return invoke<void>('session_detach', {
    sessionId,
    attachToken: attachToken ?? null,
  });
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

export function completeSessionPath(
  sessionId: string,
  dirPath: string,
  opts?: { dirsOnly?: boolean; maxScan?: number; timeoutMs?: number },
): Promise<PathCompletionResult> {
  return invoke<PathCompletionResult>('complete_session_path', {
    sessionId,
    dirPath,
    dirsOnly: opts?.dirsOnly ?? false,
    maxScan: opts?.maxScan ?? 512,
    timeoutMs: opts?.timeoutMs ?? 250,
  });
}

export function statSessionPath(
  sessionId: string,
  targetPath: string,
): Promise<SessionPathStat> {
  return invoke<SessionPathStat>('stat_session_path', {
    sessionId,
    targetPath,
  });
}

export function readSessionTextPreview(
  sessionId: string,
  targetPath: string,
  maxBytes?: number,
): Promise<SessionTextPreview> {
  return invoke<SessionTextPreview>('read_session_text_preview', {
    sessionId,
    targetPath,
    maxBytes: maxBytes ?? null,
  });
}

export function prepareSessionMediaPreview(
  sessionId: string,
  targetPath: string,
  maxBytes?: number,
): Promise<SessionMediaPreviewMeta> {
  return invoke<SessionMediaPreviewMeta>('prepare_session_media_preview', {
    sessionId,
    targetPath,
    maxBytes: maxBytes ?? null,
  });
}

export function releaseMediaPreview(token: string): Promise<void> {
  return invoke<void>('release_media_preview', { token });
}

export function releaseAuxSftp(sessionId: string): Promise<void> {
  return invoke<void>('release_aux_sftp', { sessionId });
}

export function sendTerminalCd(sessionId: string, targetDir: string): Promise<void> {
  return invoke<void>('send_terminal_cd', { sessionId, targetDir });
}

export function readLocalTextPreview(
  path: string,
  maxBytes?: number,
): Promise<SessionTextPreview> {
  return invoke<SessionTextPreview>('read_local_text_preview', {
    path,
    maxBytes: maxBytes ?? null,
  });
}

export function openLocalFileSafe(path: string): Promise<void> {
  return invoke<void>('open_local_file_safe', { path });
}

export function dispatchAutomatedInput(
  sessionIds: string[],
  input: string | Uint8Array,
  origin: AutomatedInputOrigin,
  recordCommandText?: string | null,
): Promise<AutomatedInputDispatchResult> {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  return invoke<AutomatedInputDispatchResult>('dispatch_automated_input', {
    sessionIds,
    data: Array.from(bytes),
    origin,
    recordCommandText: recordCommandText ?? null,
  });
}

export function setSessionPrivateMode(
  sessionId: string,
  enabled: boolean,
  deletePriorRecording = false,
): Promise<SessionInfo> {
  return invoke<SessionInfo>('set_session_private_mode', {
    sessionId,
    enabled,
    deletePriorRecording,
  });
}

export function grantSessionTempUnlock(
  sessionId: string,
  durationSecs = 900,
): Promise<TempProtectionUnlockStatus> {
  return invoke<TempProtectionUnlockStatus>('grant_session_temp_unlock_cmd', {
    sessionId,
    durationSecs,
  });
}

export function revokeSessionTempUnlock(sessionId: string): Promise<void> {
  return invoke<void>('revoke_session_temp_unlock_cmd', { sessionId });
}

export function getSessionTempUnlock(
  sessionId: string,
): Promise<TempProtectionUnlockStatus | null> {
  return invoke<TempProtectionUnlockStatus | null>('get_session_temp_unlock_cmd', { sessionId });
}

export function grantSftpTempUnlock(
  sftpId: string,
  durationSecs = 900,
): Promise<TempProtectionUnlockStatus> {
  return invoke<TempProtectionUnlockStatus>('grant_sftp_temp_unlock_cmd', {
    sftpId,
    durationSecs,
  });
}

export function revokeSftpTempUnlock(sftpId: string): Promise<void> {
  return invoke<void>('revoke_sftp_temp_unlock_cmd', { sftpId });
}

export function getSftpTempUnlock(sftpId: string): Promise<TempProtectionUnlockStatus | null> {
  return invoke<TempProtectionUnlockStatus | null>('get_sftp_temp_unlock_cmd', { sftpId });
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

// Keep the initiating user gesture in the WebView for Windows and Linux permissions.
function webviewClipboard(): Clipboard | undefined {
  return /^(Win|Linux)/i.test(navigator.platform) ? navigator.clipboard : undefined;
}

export function clipboardReadText(): Promise<string> {
  const clipboard = webviewClipboard();
  if (clipboard) return clipboard.readText();
  return invoke<string>('clipboard_read_text');
}

export function clipboardWriteText(text: string): Promise<void> {
  const clipboard = webviewClipboard();
  if (clipboard) return clipboard.writeText(text);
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

// ---- M3 Shell Integration, History, SFTP & Port Forwarding ----

export function getCommandBlocks(sessionId: string): Promise<CommandBlock[]> {
  return invoke<CommandBlock[]>('get_command_blocks', { sessionId });
}

export function getCommandBlockDetail(
  sessionId: string,
  blockId: string,
): Promise<CommandBlockDetail> {
  return invoke<CommandBlockDetail>('get_command_block_detail', { sessionId, blockId });
}

export function exportCommandBlockCsv(sessionId: string, blockId: string): Promise<string> {
  return invoke<string>('export_command_block_csv', { sessionId, blockId });
}

export function searchLiveCommandBlocks(
  query: LiveBlockSearchQuery,
): Promise<LiveBlockSearchHit[]> {
  return invoke<LiveBlockSearchHit[]>('search_live_command_blocks', { query });
}

// ---- v0.6.0 Remote tmux Session Management ----

export function tmuxDiscover(req: TmuxDiscoverRequest): Promise<TmuxHostInventory> {
  return invoke<TmuxHostInventory>('tmux_discover_cmd', { req });
}

export function tmuxCreateSession(req: TmuxCreateSessionRequest): Promise<TmuxOpResult> {
  return invoke<TmuxOpResult>('tmux_create_session_cmd', { req });
}

export function tmuxRenameSession(req: TmuxRenameSessionRequest): Promise<TmuxOpResult> {
  return invoke<TmuxOpResult>('tmux_rename_session_cmd', { req });
}

export function tmuxCreateWindow(req: TmuxCreateWindowRequest): Promise<TmuxOpResult> {
  return invoke<TmuxOpResult>('tmux_create_window_cmd', { req });
}

export function tmuxDetachClient(req: TmuxDetachClientRequest): Promise<TmuxOpResult> {
  return invoke<TmuxOpResult>('tmux_detach_client_cmd', { req });
}

export function tmuxKillSession(req: TmuxKillSessionRequest): Promise<TmuxOpResult> {
  return invoke<TmuxOpResult>('tmux_kill_session_cmd', { req });
}

export function tmuxDetachSession(sessionId: string): Promise<void> {
  return invoke<void>('tmux_detach_session_cmd', { sessionId });
}

export function searchCommandHistory(
  query: string,
  hostId?: string | null,
  limit = 100,
  options?: { localOnly?: boolean; sessionId?: string | null },
): Promise<CommandHistoryRecord[]> {
  return invoke<CommandHistoryRecord[]>('search_command_history', {
    query,
    hostId: hostId ?? null,
    localOnly: options?.localOnly ?? false,
    sessionId: options?.sessionId ?? null,
    limit,
  });
}

export function deleteCommandHistoryEntry(id: string): Promise<void> {
  return invoke<void>('delete_command_history_entry', { id });
}

export function listBatchCommandHistory(limit = 30): Promise<string[]> {
  return invoke<string[]>('list_batch_command_history', { limit });
}

export function clearCommandHistory(scope: 'all' | 'batch' | 'terminal' = 'all'): Promise<number> {
  return invoke<number>('clear_command_history', { scope });
}

export function redactCheckText(text: string): Promise<RedactionResult> {
  return invoke<RedactionResult>('redact_check_text', { text });
}

export function sftpOpen(
  request: SshConnectRequest,
  reuseSessionId?: string | null,
  allowIndependentFallback?: boolean,
): Promise<SftpSessionInfo> {
  return invoke<SftpSessionInfo>('sftp_open', {
    request,
    reuseSessionId: reuseSessionId ?? null,
    allowIndependentFallback:
      allowIndependentFallback === undefined ? null : allowIndependentFallback,
  });
}

export function sftpClose(sftpId: string): Promise<void> {
  return invoke<void>('sftp_close', { sftpId });
}

export function sftpListEdits(sftpId: string): Promise<RemoteEditHandle[]> {
  return invoke<RemoteEditHandle[]>('sftp_list_edits', { sftpId });
}

export function sftpListSessions(): Promise<SftpSessionInfo[]> {
  return invoke<SftpSessionInfo[]>('sftp_list_sessions');
}

export function sftpListRemote(sftpId: string, path: string): Promise<SftpDirListing> {
  return invoke<SftpDirListing>('sftp_list_remote', { sftpId, path });
}

export function sftpListLocal(path?: string | null): Promise<SftpDirListing> {
  return invoke<SftpDirListing>('sftp_list_local', { path: path ?? null });
}

export function sftpMkdir(sftpId: string, path: string): Promise<void> {
  return invoke<void>('sftp_mkdir', { sftpId, path });
}

export function sftpRename(
  sftpId: string,
  oldPath: string,
  newPath: string,
): Promise<void> {
  return invoke<void>('sftp_rename', { sftpId, oldPath, newPath });
}

export function sftpDelete(sftpId: string, path: string, isDir: boolean): Promise<void> {
  return invoke<void>('sftp_delete', { sftpId, path, isDir });
}

export function sftpChmod(sftpId: string, path: string, mode: number): Promise<void> {
  return invoke<void>('sftp_chmod', { sftpId, path, mode });
}

export function sftpCheckConflicts(
  sftpId: string,
  direction: 'upload' | 'download',
  items: SftpConflictCheckItem[],
): Promise<SftpConflictEntry[]> {
  return invoke<SftpConflictEntry[]>('sftp_check_conflicts', {
    sftpId,
    direction,
    items,
  });
}

export function sftpUpload(
  sftpId: string,
  localPath: string,
  remotePath: string,
  opts?: {
    conflictPolicy?: SftpConflictPolicy;
    allowNonAtomicFallback?: boolean;
    allowOwnershipChange?: boolean;
  },
): Promise<SftpTransferProgress> {
  return invoke<SftpTransferProgress>('sftp_upload', {
    sftpId,
    localPath,
    remotePath,
    conflictPolicy: opts?.conflictPolicy ?? null,
    allowNonAtomicFallback: opts?.allowNonAtomicFallback ?? null,
    allowOwnershipChange: opts?.allowOwnershipChange ?? null,
  });
}

export function sftpDownload(
  sftpId: string,
  remotePath: string,
  localDir: string,
  conflictPolicy?: SftpConflictPolicy,
): Promise<SftpTransferProgress> {
  return invoke<SftpTransferProgress>('sftp_download', {
    sftpId,
    remotePath,
    localDir,
    conflictPolicy: conflictPolicy ?? null,
  });
}

export function sftpUploadPath(
  sftpId: string,
  localPath: string,
  remoteDir: string,
  opts?: {
    conflictPolicy?: SftpConflictPolicy;
    allowNonAtomicFallback?: boolean;
    allowOwnershipChange?: boolean;
  },
): Promise<SftpBatchTransferResult> {
  return invoke<SftpBatchTransferResult>('sftp_upload_path', {
    sftpId,
    localPath,
    remoteDir,
    conflictPolicy: opts?.conflictPolicy ?? null,
    allowNonAtomicFallback: opts?.allowNonAtomicFallback ?? null,
    allowOwnershipChange: opts?.allowOwnershipChange ?? null,
  });
}

export function sftpDownloadPath(
  sftpId: string,
  remotePath: string,
  localDir: string,
  conflictPolicy?: SftpConflictPolicy,
): Promise<SftpBatchTransferResult> {
  return invoke<SftpBatchTransferResult>('sftp_download_path', {
    sftpId,
    remotePath,
    localDir,
    conflictPolicy: conflictPolicy ?? null,
  });
}

export function sftpReadText(
  sftpId: string,
  remotePath: string,
  maxBytes?: number | null,
): Promise<RemoteTextFile> {
  return invoke<RemoteTextFile>('sftp_read_text', {
    sftpId,
    remotePath,
    maxBytes: maxBytes ?? null,
  });
}

export function sftpWriteText(opts: {
  sftpId: string;
  remotePath: string;
  content: string;
  expectedMtime?: number | null;
  expectedSize?: number | null;
  expectedSha256?: string | null;
  forceOverwrite?: boolean;
  allowNonAtomicFallback?: boolean;
  allowOwnershipChange?: boolean;
}): Promise<WriteRemoteTextResult> {
  return invoke<WriteRemoteTextResult>('sftp_write_text', {
    sftpId: opts.sftpId,
    remotePath: opts.remotePath,
    content: opts.content,
    expectedMtime: opts.expectedMtime ?? null,
    expectedSize: opts.expectedSize ?? null,
    expectedSha256: opts.expectedSha256 ?? null,
    forceOverwrite: opts.forceOverwrite ?? false,
    allowNonAtomicFallback: opts.allowNonAtomicFallback ?? null,
    allowOwnershipChange: opts.allowOwnershipChange ?? null,
  });
}

export function sftpSetEditAutoSync(editId: string, enabled: boolean): Promise<boolean> {
  return invoke<boolean>('sftp_set_edit_auto_sync', { editId, enabled });
}

export function onSftpEditSync(
  handler: (ev: SftpEditSyncEvent) => void,
): Promise<UnlistenFn> {
  return listen<SftpEditSyncEvent>('sftp_edit_sync', (ev) => handler(ev.payload));
}

export function sftpCancelTransfer(transferId: string): Promise<void> {
  return invoke<void>('sftp_cancel_transfer', { transferId });
}

export function sftpPrepareEdit(
  sftpId: string,
  remotePath: string,
  editorCommand?: string | null,
): Promise<RemoteEditHandle> {
  return invoke<RemoteEditHandle>('sftp_prepare_edit', {
    sftpId,
    remotePath,
    editorCommand: editorCommand ?? null,
  });
}

export function sftpSaveEdit(
  editId: string,
  forceOverwrite: boolean,
  opts?: {
    allowNonAtomicFallback?: boolean;
    allowOwnershipChange?: boolean;
  },
): Promise<SaveRemoteEditResult> {
  return invoke<SaveRemoteEditResult>('sftp_save_edit', {
    editId,
    forceOverwrite,
    allowNonAtomicFallback: opts?.allowNonAtomicFallback ?? null,
    allowOwnershipChange: opts?.allowOwnershipChange ?? null,
  });
}

export function sftpDiscardEdit(editId: string): Promise<void> {
  return invoke<void>('sftp_discard_edit', { editId });
}

export function listPfRules(): Promise<PortForwardRuleRecord[]> {
  return invoke<PortForwardRuleRecord[]>('list_pf_rules');
}

export function savePfRule(rule: PortForwardRuleRecord): Promise<PortForwardRuleRecord> {
  return invoke<PortForwardRuleRecord>('save_pf_rule', { rule });
}

export function deletePfRule(id: string): Promise<void> {
  return invoke<void>('delete_pf_rule', { id });
}

export function listPfStates(): Promise<PortForwardState[]> {
  return invoke<PortForwardState[]>('list_pf_states');
}

export function startPfRule(
  ruleId: string,
  socks5Username?: string | null,
  socks5Password?: string | null,
): Promise<PortForwardState> {
  return invoke<PortForwardState>('start_pf_rule', {
    ruleId,
    socks5Username: socks5Username ?? null,
    socks5Password: socks5Password ?? null,
  });
}

export function stopPfRule(ruleId: string): Promise<PortForwardState | null> {
  return invoke<PortForwardState | null>('stop_pf_rule', { ruleId });
}

export function startEphemeralLocalForward(
  sessionId: string,
  remoteHost: string,
  remotePort: number,
): Promise<EphemeralForwardInfo> {
  return invoke<EphemeralForwardInfo>('start_ephemeral_local_forward', {
    sessionId,
    remoteHost,
    remotePort,
  });
}

export function stopEphemeralLocalForward(ruleId: string): Promise<boolean> {
  return invoke<boolean>('stop_ephemeral_local_forward', { ruleId });
}

export function listSessionEphemeralForwards(
  sessionId: string,
): Promise<EphemeralForwardInfo[]> {
  return invoke<EphemeralForwardInfo[]>('list_session_ephemeral_forwards', {
    sessionId,
  });
}

export function onEphemeralPfChanged(
  handler: (sessionId: string) => void,
): Promise<UnlistenFn> {
  return listen<string>('ephemeral_pf_changed', (ev) => handler(ev.payload));
}

export function onShellEvent(
  handler: (event: SessionShellEvent) => void,
): Promise<UnlistenFn> {
  return listen<SessionShellEvent>('shell_event', (ev) => handler(ev.payload));
}

export function onSftpProgress(
  handler: (progress: SftpTransferProgress) => void,
): Promise<UnlistenFn> {
  return listen<SftpTransferProgress>('sftp_progress', (ev) => handler(ev.payload));
}

export function onPfState(
  handler: (state: PortForwardState) => void,
): Promise<UnlistenFn> {
  return listen<PortForwardState>('pf_state', (ev) => handler(ev.payload));
}

// ---- M4 Session Recording, Playback & asciicast v3 Export ----

export function startSessionRecording(
  sessionId: string,
  encrypted?: boolean | null,
  recordInput?: boolean | null,
): Promise<string> {
  return invoke<string>('start_session_recording', {
    sessionId,
    encrypted: encrypted ?? null,
    recordInput: recordInput ?? null,
  });
}

export function stopSessionRecording(sessionId: string): Promise<SessionLogRecord | null> {
  return invoke<SessionLogRecord | null>('stop_session_recording', { sessionId });
}

export function listSessionLogs(): Promise<SessionLogRecord[]> {
  return invoke<SessionLogRecord[]>('list_session_logs_cmd');
}

export function readSessionLogIndex(logId: string): Promise<RecordingIndexResult> {
  return invoke<RecordingIndexResult>('read_session_log_index_cmd', { logId });
}

export function readSessionLogEvents(
  logId: string,
  seekFrameSeq?: number | null,
  seekOffset?: number | null,
  maxFrames?: number | null,
): Promise<RecordingPlaybackSlice> {
  return invoke<RecordingPlaybackSlice>('read_session_log_events_cmd', {
    logId,
    seekFrameSeq: seekFrameSeq ?? null,
    seekOffset: seekOffset ?? null,
    maxFrames: maxFrames ?? null,
  });
}

export function exportSessionLogAsciicast(logId: string, destPath: string): Promise<number> {
  return invoke<number>('export_session_log_asciicast_cmd', { logId, destPath });
}

export function deleteSessionLog(logId: string): Promise<void> {
  return invoke<void>('delete_session_log_cmd', { logId });
}

export function renameSessionLog(logId: string, hostLabel: string): Promise<SessionLogRecord> {
  return invoke<SessionLogRecord>('rename_session_log_cmd', { logId, hostLabel });
}

export function deleteEmptySessionLogs(): Promise<number> {
  return invoke<number>('delete_empty_session_logs_cmd');
}

export function upsertRecordingGroup(opts: {
  groupId?: string | null;
  title: string;
  layoutJson: string;
  logIds: string[];
}): Promise<RecordingGroupRecord> {
  return invoke<RecordingGroupRecord>('upsert_recording_group_cmd', {
    groupId: opts.groupId ?? null,
    title: opts.title,
    layoutJson: opts.layoutJson,
    logIds: opts.logIds,
  });
}

export function listRecordingGroups(): Promise<RecordingGroupRecord[]> {
  return invoke<RecordingGroupRecord[]>('list_recording_groups_cmd');
}

export function renameRecordingGroup(
  groupId: string,
  title: string,
): Promise<RecordingGroupRecord> {
  return invoke<RecordingGroupRecord>('rename_recording_group_cmd', { groupId, title });
}

export function deleteRecordingGroup(groupId: string): Promise<number> {
  return invoke<number>('delete_recording_group_cmd', { groupId });
}

export function exportRecordingGroupHtml(groupId: string, destPath: string): Promise<number> {
  return invoke<number>('export_recording_group_html_cmd', { groupId, destPath });
}

// ---- M5 Encrypted Config Bundle (.flip), PuTTY/KnownHosts Import, Themes, Certs, Snippets ----

export function previewExportBundle(options: ExportOptions): Promise<ExportSensitiveSummary> {
  return invoke<ExportSensitiveSummary>('preview_export_bundle_cmd', { options });
}

export function exportBundle(
  destPath: string,
  options: ExportOptions,
  passphrase?: string | null,
): Promise<ExportResult> {
  return invoke<ExportResult>('export_bundle_cmd', {
    destPath,
    options,
    passphrase: passphrase ?? null,
  });
}

export function exportHostsList(
  destPath: string,
  format: 'json' | 'csv' | 'ssh_config',
): Promise<number> {
  return invoke<number>('export_hosts_list_cmd', { destPath, format });
}

export function validateBundle(
  bundlePath: string,
  passphrase?: string | null,
): Promise<BundleValidationReport> {
  return invoke<BundleValidationReport>('validate_bundle_cmd', {
    bundlePath,
    passphrase: passphrase ?? null,
  });
}

export function previewImportBundle(
  bundlePath: string,
  strategy: ImportStrategy,
  passphrase?: string | null,
): Promise<ImportPreviewReport> {
  return invoke<ImportPreviewReport>('preview_import_bundle_cmd', {
    bundlePath,
    strategy,
    passphrase: passphrase ?? null,
  });
}

export function importBundle(
  bundlePath: string,
  strategy: ImportStrategy,
  passphrase?: string | null,
  confirmGovernanceDowngrade = false,
): Promise<ImportExecutionResult> {
  return invoke<ImportExecutionResult>('import_bundle_cmd', {
    bundlePath,
    strategy,
    passphrase: passphrase ?? null,
    confirmGovernanceDowngrade,
  });
}

export function listThemes(): Promise<ThemeDefinition[]> {
  return invoke<ThemeDefinition[]>('list_themes_cmd');
}

export function importThemeJson(rawJson: string): Promise<ThemeDefinition> {
  return invoke<ThemeDefinition>('import_theme_json_cmd', { rawJson });
}

export function deleteCustomTheme(themeId: string): Promise<void> {
  return invoke<void>('delete_custom_theme_cmd', { themeId });
}

export function exportThemeJson(themeId: string, destPath: string): Promise<number> {
  return invoke<number>('export_theme_json_cmd', { themeId, destPath });
}

export function previewPuttyImport(regPath: string): Promise<PuttyImportPreview> {
  return invoke<PuttyImportPreview>('preview_putty_import_cmd', { regPath });
}

export function applyPuttyImport(regPath: string): Promise<PuttyImportResult> {
  return invoke<PuttyImportResult>('apply_putty_import_cmd', { regPath });
}

export function previewKnownHostsImport(
  customPath?: string | null,
): Promise<KnownHostsImportPreview> {
  return invoke<KnownHostsImportPreview>('preview_known_hosts_import_cmd', {
    customPath: customPath ?? null,
  });
}

export function applyKnownHostsImport(
  customPath: string | null,
  asSystemSource: boolean,
): Promise<KnownHostsImportResult> {
  return invoke<KnownHostsImportResult>('apply_known_hosts_import_cmd', {
    customPath,
    asSystemSource,
  });
}

export function listSshCertificates(): Promise<SshCertificateRecord[]> {
  return invoke<SshCertificateRecord[]>('list_ssh_certificates_cmd');
}

export function saveSshCertificate(
  sshKeyId: string,
  label: string,
  certificate: string,
): Promise<SshCertificateRecord> {
  return invoke<SshCertificateRecord>('save_ssh_certificate_cmd', {
    sshKeyId,
    label,
    certificate,
  });
}

export function deleteSshCertificate(id: string): Promise<void> {
  return invoke<void>('delete_ssh_certificate_cmd', { id });
}

export function expandSnippetPreview(
  script: string,
  ctx: {
    hostLabel?: string | null;
    hostAddress?: string | null;
    hostUsername?: string | null;
    sessionCwd?: string | null;
  },
): Promise<SnippetExpandPreview> {
  return invoke<SnippetExpandPreview>('expand_snippet_preview_cmd', {
    script,
    hostLabel: ctx.hostLabel ?? null,
    hostAddress: ctx.hostAddress ?? null,
    hostUsername: ctx.hostUsername ?? null,
    sessionCwd: ctx.sessionCwd ?? null,
  });
}

// ---- M6 MCP Integration ----

export function mcpGetStatus(): Promise<McpServerRuntimeStatus> {
  return invoke<McpServerRuntimeStatus>('mcp_get_status_cmd');
}

export function mcpRespondApproval(
  requestId: string,
  decision: McpApprovalDecision,
): Promise<boolean> {
  return invoke<boolean>('mcp_respond_approval_cmd', { requestId, decision });
}

export function mcpListPendingApprovals(): Promise<PendingApprovalSnapshot> {
  return invoke<PendingApprovalSnapshot>('mcp_list_pending_approvals_cmd');
}

export function mcpDenyAllPendingApprovals(): Promise<number> {
  return invoke<number>('mcp_deny_all_pending_approvals_cmd');
}

export function mcpApprovePendingBatch(requestIds: string[]): Promise<McpBatchApproveResult> {
  return invoke<McpBatchApproveResult>('mcp_approve_pending_batch_cmd', { requestIds });
}

export function mcpListInteractiveLeases(): Promise<InteractiveSessionLease[]> {
  return invoke<InteractiveSessionLease[]>('mcp_list_interactive_leases_cmd');
}

export function mcpRevokeInteractiveLease(
  clientId: string,
  sessionId: string,
): Promise<boolean> {
  return invoke<boolean>('mcp_revoke_interactive_lease_cmd', { clientId, sessionId });
}

export function mcpListClients(): Promise<McpClientRecord[]> {
  return invoke<McpClientRecord[]>('mcp_list_clients_cmd');
}

export function mcpUpdateClientScopes(clientId: string, scopes: string[]): Promise<void> {
  return invoke<void>('mcp_update_client_scopes_cmd', { clientId, scopes });
}

export function mcpUpdateClientPolicy(
  clientId: string,
  policy: McpClientPolicyPatch,
): Promise<McpClientRecord> {
  return invoke<McpClientRecord>('mcp_update_client_policy_cmd', { clientId, policy });
}

export function mcpRevokeClient(clientId: string): Promise<void> {
  return invoke<void>('mcp_revoke_client_cmd', { clientId });
}

export function mcpListAuditLogs(
  limit = 100,
  filter?: McpAuditQueryFilter | null,
): Promise<McpAuditLogRecord[]> {
  return invoke<McpAuditLogRecord[]>('mcp_list_audit_logs_cmd', {
    limit,
    filter: filter ?? null,
  });
}

export function mcpGetRuntimeDiff(auditId: string): Promise<RuntimeDiffRecord | null> {
  return invoke<RuntimeDiffRecord | null>('mcp_get_runtime_diff_cmd', { auditId });
}

export function mcpClearAuditLogs(): Promise<void> {
  return invoke<void>('mcp_clear_audit_logs_cmd');
}

export function mcpGenerateClientConfig(
  client: 'claude' | 'cursor' | 'codex' | 'vscode' | 'antigravity',
): Promise<McpClientConfigSnippet> {
  return invoke<McpClientConfigSnippet>('mcp_generate_client_config_cmd', { client });
}

export function mcpInspectClientConfigs(): Promise<McpClientInstallStatus[]> {
  return invoke<McpClientInstallStatus[]>('mcp_inspect_client_configs_cmd');
}

export function mcpPreviewClientConfigApply(
  client: string,
  remove = false,
): Promise<McpClientConfigPreview> {
  return invoke<McpClientConfigPreview>('mcp_preview_client_config_apply_cmd', {
    client,
    remove,
  });
}

export function mcpApplyClientConfig(
  client: string,
  remove = false,
): Promise<McpClientConfigApplyResult> {
  return invoke<McpClientConfigApplyResult>('mcp_apply_client_config_cmd', {
    client,
    remove,
  });
}

export function mcpTestHandshake(): Promise<McpHandshakeReport> {
  return invoke<McpHandshakeReport>('mcp_test_handshake_cmd');
}

export function mcpListServers(): Promise<McpServerRecord[]> {
  return invoke<McpServerRecord[]>('mcp_list_servers_cmd');
}

export function mcpSaveServer(input: McpServerInput): Promise<McpServerRecord> {
  return invoke<McpServerRecord>('mcp_save_server_cmd', { input });
}

export function mcpDeleteServer(id: string): Promise<void> {
  return invoke<void>('mcp_delete_server_cmd', { id });
}

export function mcpHealthCheckServer(id: string): Promise<McpServerHealthReport> {
  return invoke<McpServerHealthReport>('mcp_health_check_server_cmd', { id });
}

export function mcpExportServersJson(): Promise<string> {
  return invoke<string>('mcp_export_servers_json_cmd');
}

export function mcpImportServersJson(rawJson: string): Promise<McpServerImportResult> {
  return invoke<McpServerImportResult>('mcp_import_servers_json_cmd', { rawJson });
}

export function listSecretNames(): Promise<string[]> {
  return invoke<string[]>('list_secret_names_cmd');
}

export function setNamedSecret(name: string, value: string): Promise<void> {
  return invoke<void>('set_named_secret_cmd', { name, value });
}

export function deleteNamedSecret(name: string): Promise<void> {
  return invoke<void>('delete_named_secret_cmd', { name });
}

export function onMcpApprovalRequested(
  handler: (req: McpApprovalRequest) => void,
): Promise<UnlistenFn> {
  return listen<McpApprovalRequest>('mcp_approval_requested', (ev) => handler(ev.payload));
}

export function onMcpApprovalResolved(
  handler: (ev: McpApprovalResolvedEvent) => void,
): Promise<UnlistenFn> {
  return listen<McpApprovalResolvedEvent>('mcp_approval_resolved', (ev) => handler(ev.payload));
}

export function onMcpApprovalResyncRequired(handler: () => void): Promise<UnlistenFn> {
  return listen('mcp_approval_resync_required', () => handler());
}

export function onMcpSessionOpened(
  handler: (ev: McpSessionOpenedEvent) => void,
): Promise<UnlistenFn> {
  return listen<McpSessionOpenedEvent>('mcp_session_opened', (ev) => handler(ev.payload));
}

export function onMcpFocusSession(
  handler: (ev: McpFocusSessionEvent) => void,
): Promise<UnlistenFn> {
  return listen<McpFocusSessionEvent>('mcp_focus_session', (ev) => handler(ev.payload));
}

export function onMcpSplitGroupOpened(
  handler: (ev: McpSplitGroupOpenedEvent) => void,
): Promise<UnlistenFn> {
  return listen<McpSplitGroupOpenedEvent>('mcp_split_group_opened', (ev) => handler(ev.payload));
}

// ---- M7 & M8 IPC: Mosh, Agents/Certs, Containers, Serial, Presets, Stats, iCloud Sync ----

export function checkMoshAvailability(customBinary?: string | null): Promise<MoshAvailability> {
  return invoke<MoshAvailability>('check_mosh_availability_cmd', {
    customBinary: customBinary ?? null,
  });
}

export function connectMoshSession(request: MoshConnectRequest): Promise<SessionInfo> {
  return invoke<SessionInfo>('connect_mosh_session_cmd', { request });
}

export function listSshAgents(): Promise<SshAgentOption[]> {
  return invoke<SshAgentOption[]>('list_ssh_agents_cmd');
}

export function listSshCertificateSummaries(): Promise<SshCertificateSummary[]> {
  return invoke<SshCertificateSummary[]>('list_ssh_certificate_summaries_cmd');
}

export function discoverContainers(
  kubeContext?: string | null,
): Promise<ContainerDiscoveryResult> {
  return invoke<ContainerDiscoveryResult>('discover_containers_cmd', {
    kubeContext: kubeContext ?? null,
  });
}

export function discoverTailscale(): Promise<TailscaleDiscoveryResult> {
  return invoke<TailscaleDiscoveryResult>('discover_tailscale_cmd');
}

export function connectContainerSession(request: ContainerExecRequest): Promise<SessionInfo> {
  return invoke<SessionInfo>('connect_container_session_cmd', { request });
}

export function listSerialPorts(includeBluetooth = false): Promise<SerialPortInfo[]> {
  return invoke<SerialPortInfo[]>('list_serial_ports_cmd', { includeBluetooth });
}

export function connectSerialSession(request: SerialConnectRequest): Promise<SessionInfo> {
  return invoke<SessionInfo>('connect_serial_session_cmd', { request });
}

export function getSessionHostStats(sessionId: string): Promise<RemoteHostStats> {
  return invoke<RemoteHostStats>('get_session_host_stats_cmd', { sessionId });
}

export function listWorkspacePresets(): Promise<WorkspacePresetRecord[]> {
  return invoke<WorkspacePresetRecord[]>('list_workspace_presets_cmd');
}

export function saveWorkspacePreset(
  name: string,
  layoutJson: string,
  id?: string | null,
): Promise<WorkspacePresetRecord> {
  return invoke<WorkspacePresetRecord>('save_workspace_preset_cmd', {
    id: id ?? null,
    name,
    layoutJson,
  });
}

export function deleteWorkspacePreset(id: string): Promise<void> {
  return invoke<void>('delete_workspace_preset_cmd', { id });
}

export function exportTextFile(destPath: string, content: string): Promise<number> {
  return invoke<number>('export_text_file_cmd', { destPath, content });
}

export function icloudSyncStatus(): Promise<IcloudSyncStatus> {
  return invoke<IcloudSyncStatus>('icloud_sync_status_cmd');
}

export function icloudSyncSetPassphrase(passphrase: string): Promise<void> {
  return invoke<void>('icloud_sync_set_passphrase_cmd', { passphrase });
}

export function icloudSyncClearPassphrase(): Promise<void> {
  return invoke<void>('icloud_sync_clear_passphrase_cmd');
}

export function icloudSyncPush(passphrase?: string | null): Promise<IcloudSyncReport> {
  return invoke<IcloudSyncReport>('icloud_sync_push_cmd', { passphrase: passphrase ?? null });
}

export function icloudSyncPull(passphrase?: string | null): Promise<IcloudSyncReport> {
  return invoke<IcloudSyncReport>('icloud_sync_pull_cmd', { passphrase: passphrase ?? null });
}

export function icloudSyncNow(passphrase?: string | null): Promise<IcloudSyncReport> {
  return invoke<IcloudSyncReport>('icloud_sync_now_cmd', { passphrase: passphrase ?? null });
}

export function syncSetTransportSecret(
  transport: SyncTransportKind | string,
  secret: string,
): Promise<void> {
  return invoke<void>('sync_set_transport_secret_cmd', { transport, secret });
}

export function syncClearTransportSecret(transport: SyncTransportKind | string): Promise<void> {
  return invoke<void>('sync_clear_transport_secret_cmd', { transport });
}

export function syncTestTransport(): Promise<SyncTransportTestResult> {
  return invoke<SyncTransportTestResult>('sync_test_transport_cmd');
}

export function teamCatalogListSources(): Promise<TeamCatalogSourceRecord[]> {
  return invoke<TeamCatalogSourceRecord[]>('team_catalog_list_sources_cmd');
}

export function teamCatalogSaveSource(
  input: TeamCatalogSourceInput,
): Promise<TeamCatalogSourceRecord> {
  return invoke<TeamCatalogSourceRecord>('team_catalog_save_source_cmd', { input });
}

export function teamCatalogDeleteSource(
  id: string,
  removeSyncedEntries?: boolean,
): Promise<boolean> {
  return invoke<boolean>('team_catalog_delete_source_cmd', {
    id,
    removeSyncedEntries: removeSyncedEntries ?? false,
  });
}

export function teamCatalogPreviewSync(sourceId: string): Promise<TeamCatalogSyncPreview> {
  return invoke<TeamCatalogSyncPreview>('team_catalog_preview_sync_cmd', { sourceId });
}

export function teamCatalogApplySync(
  sourceId: string,
  pruneRemoved?: boolean,
): Promise<TeamCatalogSyncResult> {
  return invoke<TeamCatalogSyncResult>('team_catalog_apply_sync_cmd', {
    sourceId,
    pruneRemoved: pruneRemoved ?? false,
  });
}

export function teamCatalogExportSnapshot(
  catalogName: string,
  groupId?: string | null,
): Promise<TeamCatalogExportResult> {
  return invoke<TeamCatalogExportResult>('team_catalog_export_snapshot_cmd', {
    groupId: groupId ?? null,
    catalogName,
  });
}

export function applyGroupDefaultsToMembers(
  groupId: string,
  opts: {
    includeSubgroups?: boolean;
    clearUsername?: boolean;
    clearSshKey?: boolean;
    clearIdentity?: boolean;
    clearPassword?: boolean;
  },
): Promise<number> {
  return invoke<number>('apply_group_defaults_to_members_cmd', {
    groupId,
    includeSubgroups: opts.includeSubgroups ?? true,
    clearUsername: opts.clearUsername ?? false,
    clearSshKey: opts.clearSshKey ?? false,
    clearIdentity: opts.clearIdentity ?? false,
    clearPassword: opts.clearPassword ?? false,
  });
}

export function pickLocalPath(opts?: {
  title?: string;
  defaultDir?: string;
  directoryOnly?: boolean;
  allowBoth?: boolean;
  showHidden?: boolean;
}): Promise<string | null> {
  return invoke<string | null>('pick_local_path_cmd', {
    title: opts?.title ?? null,
    defaultDir: opts?.defaultDir ?? null,
    directoryOnly: opts?.directoryOnly ?? false,
    allowBoth: opts?.allowBoth ?? false,
    showHidden: opts?.showHidden ?? true,
  });
}

export function previewTermiusCsvImport(csvPath: string): Promise<TermiusImportPreview> {
  return invoke<TermiusImportPreview>('preview_termius_csv_import_cmd', { csvPath });
}

export function applyTermiusCsvImport(opts: {
  csvPath: string;
  skipExisting?: boolean;
  selectedIndices?: number[] | null;
}): Promise<TermiusImportResult> {
  return invoke<TermiusImportResult>('apply_termius_csv_import_cmd', {
    csvPath: opts.csvPath,
    skipExisting: opts.skipExisting ?? true,
    selectedIndices: opts.selectedIndices ?? null,
  });
}

export function exportSshPrivateKey(keyId: string, destPath: string): Promise<string> {
  return invoke<string>('export_ssh_private_key_cmd', { keyId, destPath });
}

export function batchMoveHostsToGroup(
  hostIds: string[],
  groupId: string | null,
): Promise<number> {
  return invoke<number>('batch_move_hosts_to_group_cmd', { hostIds, groupId });
}

export function batchDeleteHosts(hostIds: string[]): Promise<number> {
  return invoke<number>('batch_delete_hosts_cmd', { hostIds });
}

export function toggleHostFavorite(hostId: string, isFavorite: boolean): Promise<HostRecord> {
  return invoke<HostRecord>('toggle_host_favorite_cmd', { hostId, isFavorite });
}

export function batchUpdateHostTags(
  hostIds: string[],
  addTags: string[],
  removeTags: string[],
): Promise<number> {
  return invoke<number>('batch_update_host_tags_cmd', { hostIds, addTags, removeTags });
}

export function moveGroup(
  groupId: string,
  targetParentId: string | null,
): Promise<GroupRecord> {
  return invoke<GroupRecord>('move_group_cmd', { groupId, targetParentId });
}

export function cloneGroup(
  sourceGroupId: string,
  targetParentId: string | null,
  includeHosts: boolean,
  includeSubgroups: boolean,
): Promise<CloneGroupResult> {
  return invoke<CloneGroupResult>('clone_group_cmd', {
    sourceGroupId,
    targetParentId,
    includeHosts,
    includeSubgroups,
  });
}

export function batchUpdateHostSshConfig(
  hostIds: string[],
  patch: BatchHostSshPatch,
): Promise<number> {
  return invoke<number>('batch_update_host_ssh_config_cmd', { hostIds, patch });
}

export function probeHostsTcp(
  hostIds: string[],
  timeoutMs?: number | null,
): Promise<HostTcpProbeResult[]> {
  return invoke<HostTcpProbeResult[]>('probe_hosts_tcp_cmd', {
    hostIds,
    timeoutMs: timeoutMs ?? null,
  });
}

export function testHostConnection(
  request: HostTestConnectionRequest,
): Promise<HostTestConnectionResult> {
  return invoke<HostTestConnectionResult>('test_host_connection_cmd', { request });
}

export function renderHostsSshConfig(hostIds?: string[] | null): Promise<string> {
  return invoke<string>('render_hosts_ssh_config_cmd', {
    hostIds: hostIds ?? null,
  });
}

export function showMainWindow(): Promise<void> {
  return invoke<void>('show_main_window');
}

export interface CursorOutsideWindowCheck {
  outside: boolean;
  cursorX: number;
  cursorY: number;
}

export function checkCursorOutsideWindow(marginPx = 24): Promise<CursorOutsideWindowCheck> {
  return invoke<CursorOutsideWindowCheck>('check_cursor_outside_window_cmd', {
    marginPx,
  });
}

export function openNewWindow(opts?: {
  detachSessionId?: string | null;
  title?: string | null;
  x?: number | null;
  y?: number | null;
}): Promise<string> {
  return invoke<string>('open_new_window_cmd', {
    detachSessionId: opts?.detachSessionId ?? null,
    title: opts?.title ?? null,
    x: opts?.x ?? null,
    y: opts?.y ?? null,
  });
}

export function saveLiveWindowLayout(
  seq: number,
  layoutJson: string,
): Promise<LiveWindowLayoutSaveResult> {
  return invoke<LiveWindowLayoutSaveResult>('save_live_window_layout', {
    seq,
    layoutJson,
  });
}

export function getLiveWindowLayout(): Promise<LiveWindowLayoutSnapshot> {
  return invoke<LiveWindowLayoutSnapshot>('get_live_window_layout');
}

export function syncWindowTheme(uiBg: string, isLight: boolean): Promise<void> {
  return invoke<void>('sync_window_theme', { uiBg, isLight });
}

export function getCliInstallStatus(): Promise<CliInstallStatus> {
  return invoke<CliInstallStatus>('get_cli_install_status_cmd');
}

export function installCliEntry(
  scope: CliInstallScope,
  exeOverride?: string | null,
): Promise<CliInstallStatus> {
  return invoke<CliInstallStatus>('install_cli_entry_cmd', {
    scope,
    exeOverride: exeOverride ?? null,
  });
}

export function uninstallCliEntry(scope: CliInstallScope): Promise<CliInstallStatus> {
  return invoke<CliInstallStatus>('uninstall_cli_entry_cmd', { scope });
}

export function checkForUpdates(opts?: {
  endpointOverride?: string | null;
  publicKeyOverride?: string | null;
}): Promise<UpdateCheckResult> {
  return invoke<UpdateCheckResult>('check_for_updates_cmd', {
    endpointOverride: opts?.endpointOverride ?? null,
    publicKeyOverride: opts?.publicKeyOverride ?? null,
  });
}

export function downloadVerifiedUpdate(opts?: {
  endpointOverride?: string | null;
  publicKeyOverride?: string | null;
}): Promise<UpdateDownloadResult> {
  return invoke<UpdateDownloadResult>('download_verified_update_cmd', {
    endpointOverride: opts?.endpointOverride ?? null,
    publicKeyOverride: opts?.publicKeyOverride ?? null,
  });
}

export function cancelUpdateDownload(): Promise<void> {
  return invoke<void>('cancel_update_download_cmd');
}

export function installVerifiedUpdate(dmgPath: string): Promise<UpdateInstallResult> {
  return invoke<UpdateInstallResult>('install_verified_update_cmd', { dmgPath });
}

export function onUpdateDownloadProgress(
  handler: (ev: UpdateDownloadProgress) => void,
): Promise<UnlistenFn> {
  return listen<UpdateDownloadProgress>('update_download_progress', (ev) =>
    handler(ev.payload),
  );
}

export function revealInFinder(path: string): Promise<void> {
  return invoke<void>('reveal_in_finder_cmd', { path });
}

export function confirmAppExit(quit: boolean): Promise<void> {
  return invoke<void>('confirm_app_exit', { quit });
}

export function onMenuAction(handler: (actionId: string) => void): Promise<UnlistenFn> {
  return listen<string>('menu_action', (ev) => handler(ev.payload));
}

export function onSettingsChanged(handler: (next: AppSettings) => void): Promise<UnlistenFn> {
  return listen<AppSettings>('settings_changed', (ev) => handler(ev.payload));
}

export function onVaultStatusChanged(handler: (next: VaultStatus) => void): Promise<UnlistenFn> {
  return listen<VaultStatus>('vault_status_changed', (ev) => handler(ev.payload));
}

export function pickLocalPaths(opts?: {
  title?: string;
  defaultDir?: string;
  directoryOnly?: boolean;
  allowBoth?: boolean;
  allowMultiple?: boolean;
  showHidden?: boolean;
}): Promise<string[] | null> {
  return invoke<string[] | null>('pick_local_paths_cmd', {
    title: opts?.title ?? null,
    defaultDir: opts?.defaultDir ?? null,
    directoryOnly: opts?.directoryOnly ?? false,
    allowBoth: opts?.allowBoth ?? false,
    allowMultiple: opts?.allowMultiple ?? false,
    showHidden: opts?.showHidden ?? true,
  });
}

export function respondTrzsz(requestId: string, paths: string[] | null): Promise<void> {
  return invoke<void>('respond_trzsz_cmd', { requestId, paths });
}

export function cancelTrzsz(sessionId: string): Promise<void> {
  return invoke<void>('cancel_trzsz_cmd', { sessionId });
}

export function onTrzszRequested(
  handler: (req: TrzszTransferRequest) => void,
): Promise<UnlistenFn> {
  return listen<TrzszTransferRequest>('trzsz_requested', (ev) => handler(ev.payload));
}

export function onTrzszProgress(
  handler: (ev: TrzszProgressEvent) => void,
): Promise<UnlistenFn> {
  return listen<TrzszProgressEvent>('trzsz_progress', (ev) => handler(ev.payload));
}

// ---- Phase 3: Built-in BYO-Key AI Assistant & External MCP Tools ----

export function aiGetStatus(): Promise<AiStatus> {
  return invoke<AiStatus>('ai_get_status_cmd');
}

export function aiSetApiKey(apiKey: string): Promise<AiStatus> {
  return invoke<AiStatus>('ai_set_api_key_cmd', { apiKey });
}

export function aiClearApiKey(): Promise<AiStatus> {
  return invoke<AiStatus>('ai_clear_api_key_cmd');
}

export function aiPreviewOutbound(
  request: AiPreviewOutboundRequest,
): Promise<AiOutboundPreviewResponse> {
  return invoke<AiOutboundPreviewResponse>('ai_preview_outbound_cmd', { request });
}

export function aiGenerateCommand(
  request: AiGenerateCommandRequest,
): Promise<AiGenerateCommandResponse> {
  return invoke<AiGenerateCommandResponse>('ai_generate_command_cmd', { request });
}

export function aiExplainSelection(
  request: AiExplainSelectionRequest,
): Promise<AiExplainSelectionResponse> {
  return invoke<AiExplainSelectionResponse>('ai_explain_selection_cmd', { request });
}

export function aiTestConnection(
  profileId?: string | null,
): Promise<AiConnectionTestResult> {
  return invoke<AiConnectionTestResult>('ai_test_connection_cmd', {
    profileId: profileId ?? null,
  });
}

export function onAiStreamDelta(
  handler: (ev: { mode: string; delta: string }) => void,
): Promise<UnlistenFn> {
  return listen<{ mode: string; delta: string }>('ai_stream_delta', (ev) =>
    handler(ev.payload),
  );
}

export function mcpListExternalTools(): Promise<ExternalMcpToolListResult> {
  return invoke<ExternalMcpToolListResult>('mcp_list_external_tools_cmd');
}

export function mcpCallExternalTool(
  serverId: string,
  toolName: string,
  args: Record<string, unknown>,
): Promise<ExternalMcpToolCallResult> {
  return invoke<ExternalMcpToolCallResult>('mcp_call_external_tool_cmd', {
    serverId,
    toolName,
    arguments: args,
  });
}

export function aiListBuiltinTools(): Promise<ExternalMcpToolFull[]> {
  return invoke<ExternalMcpToolFull[]>('ai_list_builtin_tools_cmd');
}

export function aiRunBuiltinTool(params: {
  sessionId?: string | null;
  hostId?: string | null;
  toolName: string;
  args?: Record<string, unknown>;
}): Promise<ExternalMcpToolCallResult> {
  return invoke<ExternalMcpToolCallResult>('ai_run_builtin_tool_cmd', {
    sessionId: params.sessionId ?? null,
    hostId: params.hostId ?? null,
    toolName: params.toolName,
    arguments: params.args ?? {},
  });
}

export function onConfirmCloseRequested(
  handler: (req: ConfirmCloseRequest) => void,
): Promise<UnlistenFn> {
  return listen<ConfirmCloseRequest>('confirm_close_requested', (ev) => handler(ev.payload));
}

// =========================================================================
// v0.3 M1: Sleep/Wake & Unified 3-Stage Connection Recovery
// =========================================================================

export function triggerNetworkRecovery(
  reason?: RecoveryTrigger,
): Promise<RecoveryProgressEvent> {
  return invoke<RecoveryProgressEvent>('trigger_network_recovery_cmd', {
    reason: reason ?? 'manual_retry',
  });
}

export function recoverHostInteractive(groupKey: string): Promise<RecoveryProgressEvent> {
  return invoke<RecoveryProgressEvent>('recover_host_interactive_cmd', { groupKey });
}

export function getRecoveryStatus(): Promise<RecoveryProgressEvent | null> {
  return invoke<RecoveryProgressEvent | null>('get_recovery_status_cmd');
}

export function dismissRecoveryStatus(): Promise<void> {
  return invoke<void>('dismiss_recovery_status_cmd');
}

export function onRecoveryProgress(
  handler: (ev: RecoveryProgressEvent) => void,
): Promise<UnlistenFn> {
  return listen<RecoveryProgressEvent>('recovery_progress', (ev) => handler(ev.payload));
}

export function onSftpReconnected(
  handler: (ev: SftpReconnectResult) => void,
): Promise<UnlistenFn> {
  return listen<SftpReconnectResult>('sftp_reconnected', (ev) => handler(ev.payload));
}

// =========================================================================
// v0.3 M5: SFTP Large-File Resumable Transfer Checkpoints
// =========================================================================

export function sftpListResumeCheckpoints(
  hostId?: string | null,
): Promise<SftpResumeCheckpointRecord[]> {
  return invoke<SftpResumeCheckpointRecord[]>('sftp_list_resume_checkpoints', {
    hostId: hostId ?? null,
  });
}

export function sftpDiscardResumeCheckpoint(
  checkpointId: string,
  sftpId?: string | null,
): Promise<boolean> {
  return invoke<boolean>('sftp_discard_resume_checkpoint', {
    checkpointId,
    sftpId: sftpId ?? null,
  });
}

export function sftpResumeTransfer(
  checkpointId: string,
  sftpId: string,
): Promise<SftpTransferProgress> {
  return invoke<SftpTransferProgress>('sftp_resume_transfer', {
    checkpointId,
    sftpId,
  });
}

// =========================================================================
// v0.4.0 M4: Cluster Operations Workbench IPC
// =========================================================================

export function clusterListPresets(): Promise<BuiltInClusterPreset[]> {
  return invoke<BuiltInClusterPreset[]>('cluster_list_presets_cmd');
}

export function clusterHealthCheck(
  req: ClusterHealthCheckCmdInput,
): Promise<ClusterHealthReport> {
  return invoke<ClusterHealthReport>('cluster_health_check_cmd', { req });
}

export function clusterRunTask(req: ClusterRunTaskCmdInput): Promise<ClusterTaskReport> {
  return invoke<ClusterTaskReport>('cluster_run_task_cmd', { req });
}

export function clusterCancelTask(taskId: string): Promise<boolean> {
  return invoke<boolean>('cluster_cancel_task_cmd', { taskId });
}

export function clusterGetTaskSnapshot(taskId: string): Promise<ClusterTaskSnapshot | null> {
  return invoke<ClusterTaskSnapshot | null>('cluster_get_task_snapshot_cmd', { taskId });
}

export function clusterListHistory(): Promise<ClusterTaskReport[]> {
  return invoke<ClusterTaskReport[]>('cluster_list_history_cmd');
}

export function clusterClearHistory(): Promise<number> {
  return invoke<number>('cluster_clear_history_cmd');
}

export function clusterExportCsv(opts: {
  taskId?: string | null;
  mode?: ClusterCsvExportMode;
  report?: ClusterTaskReport | null;
}): Promise<string> {
  return invoke<string>('cluster_export_csv_cmd', {
    taskId: opts.taskId ?? null,
    mode: opts.mode ?? 'structured',
    report: opts.report ?? null,
  });
}

export function clusterListBaselines(
  lensKind?: string | null,
): Promise<ClusterBaselineMeta[]> {
  return invoke<ClusterBaselineMeta[]>('cluster_list_baselines_cmd', {
    lensKind: lensKind ?? null,
  });
}

export function clusterGetBaseline(id: string): Promise<ClusterBaselineRecord> {
  return invoke<ClusterBaselineRecord>('cluster_get_baseline_cmd', { id });
}

export function clusterSaveBaseline(
  input: ClusterBaselineSaveInput,
): Promise<ClusterBaselineMeta> {
  return invoke<ClusterBaselineMeta>('cluster_save_baseline_cmd', { input });
}

export function clusterDeleteBaseline(id: string): Promise<boolean> {
  return invoke<boolean>('cluster_delete_baseline_cmd', { id });
}

export function onClusterTaskProgress(
  handler: (ev: ClusterTaskProgressEvent) => void,
): Promise<UnlistenFn> {
  return listen<ClusterTaskProgressEvent>('cluster_task_progress', (ev) => handler(ev.payload));
}

// =========================================================================
// v0.4.0 M5: Unified Cluster Config Patch & Dual-Lifecycle Rollback IPC
// =========================================================================

export function clusterPreparePatch(
  req: ClusterPreparePatchCmdInput,
): Promise<PreparedPatchPreview> {
  return invoke<PreparedPatchPreview>('cluster_prepare_patch_cmd', { req });
}

export function clusterDiscardPreparedPatch(patchId: string): Promise<boolean> {
  return invoke<boolean>('cluster_discard_prepared_patch_cmd', { patchId });
}

export function clusterExecutePatch(
  req: ClusterExecutePatchCmdInput,
): Promise<ClusterPatchExecutionReport> {
  return invoke<ClusterPatchExecutionReport>('cluster_execute_patch_cmd', { req });
}

export function clusterRollbackPatch(
  req: ClusterRollbackPatchCmdInput,
): Promise<ManualRollbackReport> {
  return invoke<ManualRollbackReport>('cluster_rollback_patch_cmd', { req });
}

export function clusterPersistRollback(rollbackId: string): Promise<void> {
  return invoke<void>('cluster_persist_rollback_cmd', { rollbackId });
}

export function clusterListRollbacks(): Promise<RollbackBatchSummary[]> {
  return invoke<RollbackBatchSummary[]>('cluster_list_rollbacks_cmd');
}

export function clusterListPendingVerifies(): Promise<PendingVerifyRecord[]> {
  return invoke<PendingVerifyRecord[]>('cluster_list_pending_verifies_cmd');
}

export function clusterVerifyUnknownPatch(verifyId: string): Promise<PendingVerifyRecord> {
  return invoke<PendingVerifyRecord>('cluster_verify_unknown_patch_cmd', { verifyId });
}

export function clusterListRemoteBackups(
  hostId: string,
  remotePath: string,
  acceptNewHostKeys = false,
): Promise<RemoteBackupFileInfo[]> {
  return invoke<RemoteBackupFileInfo[]>('cluster_list_remote_backups_cmd', {
    hostId,
    remotePath,
    acceptNewHostKeys,
  });
}

export function clusterRestoreRemoteBackup(
  req: RemoteBackupRestoreRequest,
): Promise<RemoteBackupRestoreResult> {
  return invoke<RemoteBackupRestoreResult>('cluster_restore_remote_backup_cmd', { req });
}

export function clusterListMcpRollbacks(): Promise<RollbackBatchSummary[]> {
  return invoke<RollbackBatchSummary[]>('cluster_list_mcp_rollbacks_cmd');
}

export function clusterTakeoverMcpRollback(
  req: ClusterTakeoverMcpRollbackCmdInput,
): Promise<ManualRollbackReport> {
  return invoke<ManualRollbackReport>('cluster_takeover_mcp_rollback_cmd', { req });
}

export function clusterListMcpPendingVerifies(): Promise<PendingVerifyRecord[]> {
  return invoke<PendingVerifyRecord[]>('cluster_list_mcp_pending_verifies_cmd');
}

export function clusterVerifyMcpUnknownPatch(verifyId: string): Promise<PendingVerifyRecord> {
  return invoke<PendingVerifyRecord>('cluster_verify_mcp_unknown_patch_cmd', { verifyId });
}

// ---- v0.5 M3 Structured Ops Knowledge ----

export function getOpsKnowledge(
  scopeType: OpsKnowledgeScopeType,
  scopeId: string,
): Promise<OpsKnowledgeRecord | null> {
  return invoke<OpsKnowledgeRecord | null>('get_ops_knowledge_cmd', { scopeType, scopeId });
}

export function saveOpsKnowledge(input: OpsKnowledgeInput): Promise<OpsKnowledgeRecord> {
  return invoke<OpsKnowledgeRecord>('save_ops_knowledge_cmd', { input });
}

export function deleteOpsKnowledge(
  scopeType: OpsKnowledgeScopeType,
  scopeId: string,
): Promise<void> {
  return invoke<void>('delete_ops_knowledge_cmd', { scopeType, scopeId });
}

export function resolveHostOpsKnowledge(hostId: string): Promise<ResolvedHostOpsKnowledge> {
  return invoke<ResolvedHostOpsKnowledge>('resolve_host_ops_knowledge_cmd', { hostId });
}

// ---- v0.5 M4 Authoritative Fault Context Handoff ----

export function buildFaultHandoff(source: FaultHandoffSource): Promise<FaultHandoffBundle> {
  return invoke<FaultHandoffBundle>('build_fault_handoff_cmd', { source });
}

// ---- v0.5.1 M2 Declarative Custom Lenses ----

export function testCustomLens(
  rule: CustomLensRule,
  sampleCommand: string,
  sampleOutput: string,
): Promise<CustomLensTestResult> {
  return invoke<CustomLensTestResult>('test_custom_lens_cmd', {
    rule,
    sampleCommand,
    sampleOutput,
  });
}

export function listCustomLensTemplates(): Promise<CustomLensTemplate[]> {
  return invoke<CustomLensTemplate[]>('list_custom_lens_templates_cmd');
}

export function servicesDatabase(req: ServicesDatabaseInput): Promise<string> {
  return invoke<string>('services_database', { req });
}

// =========================================================================
// Phase 3: Kubernetes Context / Port-Forward / Pod Logs, Cloud Import, tmux -CC
// =========================================================================

export function listKubeContexts(): Promise<KubeContextsResult> {
  return invoke<KubeContextsResult>('list_kube_contexts_cmd');
}

export function kubePfList(): Promise<KubePortForwardInfo[]> {
  return invoke<KubePortForwardInfo[]>('kube_pf_list_cmd');
}

export function kubePfStart(req: KubePortForwardStartRequest): Promise<KubePortForwardInfo> {
  return invoke<KubePortForwardInfo>('kube_pf_start_cmd', { req });
}

export function kubePfStop(id: string): Promise<boolean> {
  return invoke<boolean>('kube_pf_stop_cmd', { id });
}

export function onKubePfChanged(
  handler: (list: KubePortForwardInfo[]) => void,
): Promise<UnlistenFn> {
  return listen<KubePortForwardInfo[]>('kube_pf_changed', (ev) => handler(ev.payload));
}

export function kubeLogsFetch(req: KubePodLogRequest): Promise<KubePodLogSnapshot> {
  return invoke<KubePodLogSnapshot>('kube_logs_fetch_cmd', { req });
}

export function kubeLogsStartStream(req: KubePodLogRequest): Promise<string> {
  return invoke<string>('kube_logs_start_stream_cmd', { req });
}

export function kubeLogsStopStream(streamId: string): Promise<boolean> {
  return invoke<boolean>('kube_logs_stop_stream_cmd', { streamId });
}

export function onKubeLogChunk(
  handler: (ev: KubeLogChunkEvent) => void,
): Promise<UnlistenFn> {
  return listen<KubeLogChunkEvent>('kube_log_chunk', (ev) => handler(ev.payload));
}

export function cloudListProxyTemplates(): Promise<CloudProxyTemplate[]> {
  return invoke<CloudProxyTemplate[]>('cloud_list_proxy_templates_cmd');
}

export function cloudCliStatus(provider: CloudProviderKind): Promise<CloudCliStatus> {
  return invoke<CloudCliStatus>('cloud_cli_status_cmd', { provider });
}

export function installCloudCli(provider: CloudProviderKind): Promise<CloudCliStatus> {
  return invoke<CloudCliStatus>('install_cloud_cli_cmd', { provider });
}

export function cloudDiscoverInstances(
  req: CloudDiscoverRequest,
): Promise<CloudDiscoveryResult> {
  return invoke<CloudDiscoveryResult>('cloud_discover_instances_cmd', { req });
}

export function cloudImportInstances(req: CloudImportRequest): Promise<CloudImportResult> {
  return invoke<CloudImportResult>('cloud_import_instances_cmd', { req });
}

export function tmuxCcList(): Promise<TmuxCcSessionState[]> {
  return invoke<TmuxCcSessionState[]>('tmux_cc_list_cmd');
}

export function tmuxCcAttach(req: TmuxCcAttachRequest): Promise<TmuxCcSessionState> {
  return invoke<TmuxCcSessionState>('tmux_cc_attach_cmd', { req });
}

export function tmuxCcNewWindow(ccId: string, windowName?: string | null): Promise<void> {
  return invoke<void>('tmux_cc_new_window_cmd', {
    ccId,
    windowName: windowName ?? null,
  });
}

export function tmuxCcSplitPane(
  ccId: string,
  paneId: string,
  horizontal: boolean,
): Promise<void> {
  return invoke<void>('tmux_cc_split_pane_cmd', { ccId, paneId, horizontal });
}

export function tmuxCcKillPane(ccId: string, paneId: string): Promise<void> {
  return invoke<void>('tmux_cc_kill_pane_cmd', { ccId, paneId });
}

export function tmuxCcKillWindow(ccId: string, windowId: string): Promise<void> {
  return invoke<void>('tmux_cc_kill_window_cmd', { ccId, windowId });
}

export function tmuxCcRenameWindow(
  ccId: string,
  windowId: string,
  newName: string,
): Promise<void> {
  return invoke<void>('tmux_cc_rename_window_cmd', { ccId, windowId, newName });
}

export function tmuxCcRefreshSize(ccId: string, cols: number, rows: number): Promise<void> {
  return invoke<void>('tmux_cc_refresh_size_cmd', { ccId, cols, rows });
}

export function tmuxCcDetach(ccId: string): Promise<boolean> {
  return invoke<boolean>('tmux_cc_detach_cmd', { ccId });
}

export function onTmuxCcState(handler: (ev: TmuxCcEvent) => void): Promise<UnlistenFn> {
  return listen<TmuxCcEvent>('tmux_cc_state', (ev) => handler(ev.payload));
}
