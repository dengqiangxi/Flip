export type AutocompleteMode = 'ghost' | 'manual' | 'off';

export interface TerminalSettings {
  fontFamily: string;
  fontSize: number;
  lineHeight: number;
  scrollback: number;
  cursorStyle: 'bar' | 'block' | 'underline';
  cursorBlink: boolean;
  bell: boolean;
  renderer: 'webgl' | 'dom';
  customShell: string | null;
  rightClickPaste: boolean;
  macOptionIsMeta: boolean;
  osc52Clipboard: boolean;
  pasteConfirmBytes: number;
  shellIntegrationEnabled: boolean;
  skipRuntimeShells: boolean;
  paddingPx?: number;
  autocompleteEnabled?: boolean;
  autocompleteMode?: AutocompleteMode | null;
  /** Opt-in Tab path-completion popup. Default false: Tab goes straight to the shell. */
  tabPathCompletion?: boolean;
  copyOnSelect?: boolean;
  confirmOnClose?: boolean;
  notifyBackgroundCommand?: boolean;
  oscNotificationsEnabled?: boolean;
  keepAliveInTray?: boolean;
  closePrivateOnHide?: boolean;
  enableLigatures?: boolean;
  enableInlineImages?: boolean;
  stickyCommandHeader?: boolean;
  globalHotkey?: string | null;
  quakeMode?: boolean;
  requireTouchIdOnLaunch?: boolean;
}

export interface BiometricStatus {
  available: boolean;
  biometryType: 'touch_id' | 'face_id' | 'none';
  message?: string | null;
}

export interface SftpBookmark {
  id: string;
  hostId?: string | null;
  label: string;
  path: string;
}

export type UiStyle = 'obsidian' | 'quartz' | 'braun' | 'zen';
export type UiDensity = 'compact' | 'comfortable' | 'spacious';
export type TabChromeStyle = 'auto' | 'pill' | 'underline' | 'machined';

export interface SftpSettings {
  defaultLocalDir: string | null;
  followCwd: boolean;
  maxConcurrentTransfers: number;
  editorCommand: string;
  autoBackupOnEdit?: 'prod_and_unknown' | 'prod_only' | 'always' | 'never';
  maxRemoteBackupsPerFile?: number;
  bookmarks?: SftpBookmark[];
}

export interface AppearanceSettings {
  themeId: string;
  language: 'zh-CN' | 'en';
  sidebarCollapsed: boolean;
  uiStyle?: UiStyle;
  uiDensity?: UiDensity;
  uiFontFamily?: string;
  uiFontSize?: number;
  tabStyle?: TabChromeStyle;
  showStatusBar?: boolean;
  reduceMotion?: boolean;
  highContrast?: boolean;
}

export interface SshGlobalSettings {
  strictHostKeyChecking: boolean;
  syncSystemKnownHosts: boolean;
  keepaliveIntervalSecs: number;
  keepaliveCountMax: number;
  autoReconnect: boolean;
  remoteShellIntegration?: boolean;
}

export interface RecordingSettings {
  enabled: boolean;
  recordInput: boolean;
  encrypt: boolean;
  retentionDays: number;
  maxTotalMib: number;
  confirmedFirstEnable: boolean;
}

export interface ShortcutSettings {
  newTab: string;
  closeTab: string;
  commandPalette: string;
  terminalSearch: string;
  settings: string;
  toggleSidebar: string;
  splitVertical: string;
  splitHorizontal: string;
  historySearch: string;
  nextTab: string;
  prevTab: string;
}

export type McpApprovalPolicy = 'strict' | 'smart' | 'auto';
export type McpApprovalPresentation = 'hybrid' | 'non_invasive' | 'modal';

export interface McpSettings {
  serverEnabled: boolean;
  autoLaunch: boolean;
  approvalTimeoutSecs: number;
  maxOutputLines: number;
  maxOutputBytes: number;
  maxSftpReadBytes: number;
  commandTimeoutSecs: number;
  exposeConfigTools: boolean;
  approvalPolicy?: McpApprovalPolicy;
  autoSplitSameGroup?: boolean;
  approvalPresentation?: McpApprovalPresentation;
}

export interface HighlightRule {
  id: string;
  name: string;
  pattern: string;
  color: string;
  bold: boolean;
  enabled: boolean;
  hostId?: string | null;
}

export interface HighlightSettings {
  enabled: boolean;
  rules: HighlightRule[];
}

export type SyncTransportKind = 'folder' | 'git' | 'webdav' | 's3';

export interface GitSyncConfig {
  repoUrl: string;
  branch: string;
  filePath: string;
  sshKeyPath?: string | null;
  username?: string | null;
}

export interface WebDavSyncConfig {
  endpointUrl: string;
  remotePath: string;
  username?: string | null;
  authMode: 'basic' | 'bearer' | string;
}

export interface S3SyncConfig {
  endpointUrl: string;
  region: string;
  bucket: string;
  objectKey: string;
  accessKeyId: string;
  forcePathStyle: boolean;
}

export interface IcloudSyncSettings {
  enabled: boolean;
  transport?: SyncTransportKind;
  folderPath: string;
  git?: GitSyncConfig;
  webdav?: WebDavSyncConfig;
  s3?: S3SyncConfig;
  autoSync: boolean;
  includeSecrets: boolean;
  includeHistory: boolean;
  lastSyncAt: string | null;
  lastSyncStatus: string | null;
  lastBundleSha256: string | null;
}

export interface UpdateSettings {
  enabled: boolean;
  autoCheckOnLaunch: boolean;
  endpointUrl: string;
  publicKey: string;
  skippedVersion: string | null;
  lastCheckedAt: string | null;
  lastKnownVersion: string | null;
}

export type AiProvider = 'openai' | 'anthropic' | 'ollama' | 'custom';

export interface AiProviderProfile {
  id: string;
  name: string;
  provider: AiProvider;
  baseUrl: string;
  model: string;
  apiKeySecretName: string;
}

export interface AiSettings {
  enabled: boolean;
  provider: AiProvider;
  baseUrl: string;
  model: string;
  apiKeySecretName: string;
  enableExternalMcpTools: boolean;
  profiles?: AiProviderProfile[];
  activeProfileId?: string | null;
}

export interface AppSettings {
  terminal: TerminalSettings;
  appearance: AppearanceSettings;
  ssh: SshGlobalSettings;
  sftp: SftpSettings;
  recording: RecordingSettings;
  shortcuts: ShortcutSettings;
  mcp: McpSettings;
  highlight?: HighlightSettings;
  icloudSync?: IcloudSyncSettings;
  updates?: UpdateSettings;
  ai?: AiSettings;
  customLenses?: CustomLensRule[];
}

export interface ThemeColors {
  uiBg: string;
  uiSurface: string;
  uiSurfaceAlt: string;
  uiBorder: string;
  uiText: string;
  uiTextMuted: string;
  uiAccent: string;
  uiDanger: string;
  termBackground: string;
  termForeground: string;
  termCursor: string;
  termSelection: string;
  ansi: string[];
}

export interface ThemeDefinition {
  id: string;
  name: string;
  isBuiltin: boolean;
  colors: ThemeColors;
}

export interface VaultStatus {
  unlocked: boolean;
  mode: 'keychain' | 'passphrase';
  keyVersion: number;
  keychainAvailable: boolean;
  warning: string | null;
}

export interface BootstrapState {
  version: string;
  dataDir: string;
  settings: AppSettings;
  themes: ThemeDefinition[];
  vault: VaultStatus;
  workspaceLayout: string | null;
  defaultShell: string;
  availableShells: string[];
  smokeMode: boolean;
}

export type SessionKind = 'local' | 'ssh' | 'mosh' | 'container' | 'serial';
export type SessionState = 'starting' | 'running' | 'exited' | 'failed' | 'closed';

export type ConnectionStage =
  | 'idle'
  | 'resolving'
  | 'tcp_connecting'
  | 'proxy_tunnel'
  | 'handshaking'
  | 'host_key_verify'
  | 'authenticating'
  | 'opening_shell'
  | 'connected'
  | 'reconnecting'
  | 'disconnecting'
  | 'disconnected'
  | 'failed';

export interface FlipErrorPayload {
  code: string;
  stage: string;
  messageKey: string;
  params: Record<string, string>;
  retryable: boolean;
  detail: string;
}

export type ProgramStatusKind = 'idle' | 'working' | 'waiting' | 'done' | 'failed';

export type TerminalNotificationUrgency = 'low' | 'normal' | 'critical';

export interface ParkedPaneEntry {
  sessionId: string;
  title: string;
  envTag?: EnvTag | null;
  parkedAtMs: number;
  sourceTabTitle?: string | null;
  privateMode?: boolean;
}

export interface SessionInfo {
  sessionId: string;
  kind: SessionKind;
  title: string;
  shell: string;
  cwd: string | null;
  hostId: string | null;
  state: SessionState;
  connectionStage: ConnectionStage | null;
  exitCode: number | null;
  error: string | null;
  errorPayload: FlipErrorPayload | null;
  negotiatedKex: string | null;
  autoReconnect: boolean;
  reconnectAttempt: number;
  cols: number;
  rows: number;
  pid: number | null;
  shellIntegrationStatus: ShellIntegrationStatus;
  recordingLogId: string | null;
  ownerWindow?: string | null;
  privateMode?: boolean;
  programStatus?: ProgramStatusKind | null;
  programStatusMessage?: string | null;
  programStatusUpdatedAtMs?: number | null;
  tmuxBinding?: TmuxSessionBinding | null;
  sshConnEpoch?: number;
  createdAt: string;
}

export interface PathCompletionEntry {
  name: string;
  isDir: boolean;
  isSymlink: boolean;
  isExecutable: boolean;
  size: number;
}

export interface PathCompletionResult {
  resolvedDir: string;
  entries: PathCompletionEntry[];
  truncated: boolean;
  fallbackToShell: boolean;
  sshConnEpoch: number;
}

export interface SessionPathStat {
  exists: boolean;
  resolvedPath: string;
  isDir: boolean;
  isFile: boolean;
  isSymlink: boolean;
  isExecutable: boolean;
  size: number;
  permissions: number;
  mtime: number | null;
  sshConnEpoch: number;
}

export interface SessionTextPreview {
  path: string;
  resolvedPath: string;
  content: string;
  originalSize: number;
  sizeBytes: number;
  permissions: number;
  mtime: number | null;
  lossyUtf8: boolean;
  readOnly: boolean;
}

export type MediaPreviewKind = 'image' | 'pdf';

export interface SessionMediaPreviewMeta {
  token: string;
  url: string;
  path: string;
  resolvedPath: string;
  fileName: string;
  mediaKind: MediaPreviewKind;
  mimeType: string;
  originalSize: number;
  sizeBytes: number;
  permissions: number;
  mtime: number | null;
}

export interface EphemeralForwardInfo {
  ruleId: string;
  sessionId: string;
  sshConnEpoch: number;
  hostId: string | null;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  activeConnections: number;
  createdAtMs: number;
}

export type AutomatedInputOrigin =
  | 'batch_command'
  | 'broadcast_input'
  | 'snippet'
  | 'block_rerun';

export interface AutomatedInputSessionFailure {
  sessionId: string;
  error: string;
}

export interface AutomatedInputDispatchResult {
  okSessionIds: string[];
  failed: AutomatedInputSessionFailure[];
  recordedHistory: boolean;
  redactedHistory: boolean;
}

export interface RedactionHit {
  kind: string;
  count: number;
}

export interface RedactionResult {
  redactedText: string;
  hadSecrets: boolean;
  hits: RedactionHit[];
}

export interface SessionEvent {
  sessionId: string;
  hostId?: string | null;
  eventSeq: number;
  state: SessionState;
  connectionStage: ConnectionStage | null;
  exitCode: number | null;
  error: string | null;
  errorPayload: FlipErrorPayload | null;
  negotiatedKex: string | null;
  reconnectAttempt: number;
  tmuxBinding?: TmuxSessionBinding | null;
  sshConnEpoch?: number;
}

export interface ConnectionLogEntry {
  ts: string;
  stage: ConnectionStage;
  level: 'info' | 'warn' | 'error' | string;
  message: string;
}

export interface SessionLogEvent {
  sessionId: string;
  entry: ConnectionLogEntry;
}

export interface AttachSnapshotMeta {
  outputSeq: number;
  firstBlockSeq: number;
  eventSeq: number;
  truncated: boolean;
  altScreen: boolean;
  needsSigwinch: boolean;
  snapshotBytes: number;
}

export interface AttachSessionResponse {
  info: SessionInfo;
  snapshot: AttachSnapshotMeta;
  attachToken?: number;
}

export interface RuntimeMetrics {
  uptimeMs: number;
  rustRssMib: number;
  webkitRssMib: number;
  webkitProcs: number;
  totalRssMib: number;
}

// =========================================================================
// M2 SSH Entities
// =========================================================================

export type ProxyType = 'http' | 'socks5' | 'socks4';

export interface ProxyConfig {
  proxyType: ProxyType;
  host: string;
  port: number;
  username?: string | null;
}

export interface MoshConfig {
  enabled: boolean;
  moshBinary?: string | null;
  serverBinary?: string | null;
  portRange?: string | null;
  predictMode?: 'adaptive' | 'always' | 'never' | null;
}

export type TmuxAutoAttachMode = 'off' | 'prompt' | 'attach_or_create';

export interface TmuxHostConfig {
  binaryPath?: string | null;
  socketName?: string | null;
  autoAttachMode?: TmuxAutoAttachMode;
  defaultSessionName?: string | null;
}

export type TmuxIdentityStrength = 'strong' | 'weak_legacy_tmux';

export interface TmuxSessionIdentity {
  connectionIdentityHash: string;
  socketName?: string | null;
  serverPid?: number | null;
  serverStartTime?: number | null;
  sessionId: string;
  sessionCreated?: number | null;
  sessionName: string;
  identityStrength: TmuxIdentityStrength;
}

export type TmuxPostExitState = 'active' | 'detached_alive' | 'session_ended' | 'unknown';

export type TmuxAttachIntent = 'manual_initial' | 'workspace_restore' | 'auto_reconnect';

export interface TmuxAttachConfig {
  sessionName: string;
  sessionId?: string | null;
  windowId?: string | null;
  socketName?: string | null;
  binaryPath?: string | null;
  readOnly?: boolean;
  createIfMissing?: boolean;
  expectedIdentity?: TmuxSessionIdentity | null;
  tmuxVersion?: [number, number] | null;
  intent?: TmuxAttachIntent;
}

export interface TmuxSessionBinding {
  sessionName: string;
  sessionId?: string | null;
  socketName?: string | null;
  readOnly: boolean;
  identity?: TmuxSessionIdentity | null;
  postExitState: TmuxPostExitState;
  postExitDetail?: string | null;
  tmuxVersion?: string | null;
  controlMode?: boolean;
  controlClientId?: string | null;
  controlPaneId?: string | null;
  controlWindowId?: string | null;
}

export interface TmuxCapabilities {
  supportsStartDir: boolean;
  supportsStrongIdentity: boolean;
  supportsAttachNoEnv: boolean;
  supportsExactNamePrefix: boolean;
  supportsPassthrough: boolean;
}

export interface TmuxPaneInfo {
  id: string;
  index: number;
  active: boolean;
  currentCommand: string;
  currentPath: string;
  title: string;
  pid?: number | null;
  width: number;
  height: number;
  dead: boolean;
}

export interface TmuxWindowInfo {
  id: string;
  index: number;
  name: string;
  active: boolean;
  panesCount: number;
  layout?: string | null;
  panes: TmuxPaneInfo[];
}

export interface TmuxClientInfo {
  tty: string;
  sessionName: string;
  sessionId?: string | null;
  width: number;
  height: number;
  readOnly: boolean;
  activityEpochSecs?: number | null;
}

export interface TmuxSessionInfo {
  id: string;
  name: string;
  windowsCount: number;
  attachedClients: number;
  createdEpochSecs?: number | null;
  activityEpochSecs?: number | null;
  groupName?: string | null;
  identity: TmuxSessionIdentity;
  windows: TmuxWindowInfo[];
  clients: TmuxClientInfo[];
  flipAttachedSessionIds: string[];
}

export interface TmuxHostInventory {
  hostId: string;
  hostLabel: string;
  environment: string;
  protectionMode: HostProtectionMode;
  installed: boolean;
  serverRunning: boolean;
  versionRaw?: string | null;
  versionMajorMinor?: [number, number] | null;
  capabilities: TmuxCapabilities;
  socketName?: string | null;
  serverPid?: number | null;
  serverStartTime?: number | null;
  connectionIdentityHash: string;
  sessions: TmuxSessionInfo[];
  totalClients: number;
  truncated: boolean;
  incomplete: boolean;
  warning?: string | null;
  collectedAt: string;
  transportSource: 'reused_session' | 'on_demand_ssh';
}

export type TmuxOpStatus = 'succeeded' | 'failed' | 'outcome_unknown';

export interface TmuxOpResult {
  status: TmuxOpStatus;
  outcomeUnknown: boolean;
  createdIdentity?: TmuxSessionIdentity | null;
  message?: string | null;
  errorCode?: string | null;
}

export interface TmuxDiscoverRequest {
  hostId: string;
  sourceSessionId?: string | null;
  socketName?: string | null;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxCreateSessionRequest {
  hostId: string;
  sourceSessionId?: string | null;
  name: string;
  windowName?: string | null;
  startDir?: string | null;
  socketName?: string | null;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxRenameSessionRequest {
  hostId: string;
  sourceSessionId?: string | null;
  expectedIdentity: TmuxSessionIdentity;
  newName: string;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxCreateWindowRequest {
  hostId: string;
  sourceSessionId?: string | null;
  expectedIdentity: TmuxSessionIdentity;
  windowName?: string | null;
  startDir?: string | null;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxDetachClientRequest {
  hostId: string;
  sourceSessionId?: string | null;
  clientTty: string;
  socketName?: string | null;
  socketFrozen?: boolean;
  expectedConnectionIdentityHash?: string | null;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxKillSessionRequest {
  hostId: string;
  sourceSessionId?: string | null;
  expectedIdentity: TmuxSessionIdentity;
  confirmSessionName: string;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxWorkspaceRestoreRef {
  hostId: string;
  hostLabel?: string | null;
  sessionName: string;
  sessionId?: string | null;
  socketName?: string | null;
  readOnly?: boolean;
  expectedIdentity?: TmuxSessionIdentity | null;
}

export interface SshConfigData {
  username?: string | null;
  identityId?: string | null;
  sshKeyId?: string | null;
  identitiesOnly?: boolean | null;
  agentForwarding?: boolean | null;
  strictHostKeyChecking?: boolean | null;
  hostKeyAlias?: string | null;
  hostChainId?: string | null;
  proxy?: ProxyConfig | null;
  proxyCommand?: string | null;
  keepaliveIntervalSecs?: number | null;
  keepaliveCountMax?: number | null;
  autoReconnect?: boolean | null;
  multiplexingEnabled?: boolean | null;
  envVariables?: Array<[string, string]>;
  charset?: string | null;
  startupSnippetId?: string | null;
  identityAgent?: string | null;
  mosh?: MoshConfig | null;
  tmux?: TmuxHostConfig | null;
}

export type HostEnvironment = 'dev' | 'staging' | 'unknown' | 'prod';
export type HostProtectionMode = 'standard' | 'guarded' | 'strict_readonly';

export interface HostEnvSuggestion {
  hostId: string;
  label: string;
  address: string;
  groupId: string | null;
  groupPath: string | null;
  tags: string[];
  suggestedEnvironment: HostEnvironment;
  reason: string;
}

export interface HostGovernanceUpdateItem {
  hostId: string;
  environment?: HostEnvironment | null;
  protectionMode?: HostProtectionMode | null;
}

export interface TempProtectionUnlockStatus {
  targetId: string;
  subject: string;
  expiresAtEpochMs: number;
  remainingSecs: number;
}

export interface BatchHostSshPatch {
  port?: number | null;
  username?: string | null;
  clearUsername?: boolean;
  sshKeyId?: string | null;
  clearSshKey?: boolean;
  identityId?: string | null;
  clearIdentity?: boolean;
  hostChainId?: string | null;
  clearHostChain?: boolean;
  keepaliveIntervalSecs?: number | null;
  clearKeepalive?: boolean;
}

export interface CloneGroupResult {
  rootGroup: GroupRecord;
  groupsCreated: number;
  hostsCreated: number;
}

export interface HostTcpProbeResult {
  hostId: string;
  reachable: boolean;
  latencyMs: number | null;
  sshBanner: string | null;
  via: string | null;
  error: string | null;
}

export interface HostTestConnectionRequest {
  hostId?: string | null;
  address?: string | null;
  port?: number | null;
  groupId?: string | null;
  hostChainId?: string | null;
  proxyCommand?: string | null;
  verifyAuth?: boolean;
}

export interface HostTestConnectionResult {
  ok: boolean;
  tcpOk: boolean;
  tcpLatencyMs: number | null;
  sshBanner: string | null;
  authChecked: boolean;
  authOk: boolean;
  totalLatencyMs: number;
  via: string | null;
  stage: string;
  detail: string;
}

export interface GroupRecord {
  id: string;
  label: string;
  parentGroupId: string | null;
  sshConfig: SshConfigData;
  environment?: HostEnvironment | null;
  protectionMode?: HostProtectionMode | null;
  effectiveEnvironment?: HostEnvironment;
  effectiveProtectionMode?: HostProtectionMode;
  hasPassword?: boolean;
  hasProxyPassword: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface GroupInput {
  id?: string | null;
  label: string;
  parentGroupId?: string | null;
  sshConfig: SshConfigData;
  environment?: HostEnvironment | null;
  protectionMode?: HostProtectionMode | null;
  password?: string | null;
  clearPassword?: boolean;
  proxyPassword?: string | null;
  clearProxyPassword?: boolean;
}

export interface HostRecord {
  id: string;
  label: string;
  address: string;
  port: number;
  groupId: string | null;
  ipVersion: string | null;
  osName: string | null;
  isFavorite?: boolean;
  notes?: string | null;
  owner?: string | null;
  purpose?: string | null;
  sshConfig: SshConfigData;
  environment?: HostEnvironment | null;
  protectionMode?: HostProtectionMode | null;
  effectiveEnvironment?: HostEnvironment;
  effectiveProtectionMode?: HostProtectionMode;
  hasPassword?: boolean;
  hasProxyPassword: boolean;
  tags: string[];
  createdAt: string;
  updatedAt: string;
  lastUsedAt: string | null;
}

export interface HostInput {
  id?: string | null;
  label: string;
  address: string;
  port: number;
  groupId?: string | null;
  ipVersion?: string | null;
  osName?: string | null;
  isFavorite?: boolean;
  notes?: string | null;
  owner?: string | null;
  purpose?: string | null;
  sshConfig: SshConfigData;
  environment?: HostEnvironment | null;
  protectionMode?: HostProtectionMode | null;
  password?: string | null;
  clearPassword?: boolean;
  proxyPassword?: string | null;
  clearProxyPassword?: boolean;
  tags: string[];
}

export interface MergedHostConfig {
  hostId: string;
  label: string;
  address: string;
  port: number;
  username: string | null;
  identityId: string | null;
  sshKeyId: string | null;
  hasPassword?: boolean;
  identitiesOnly: boolean;
  agentForwarding: boolean;
  strictHostKeyChecking: boolean;
  hostKeyAlias: string | null;
  hostChainId: string | null;
  proxy: ProxyConfig | null;
  proxyCommand?: string | null;
  hasProxyPassword: boolean;
  proxyPasswordSourceTable?: [string, string] | null;
  keepaliveIntervalSecs: number;
  keepaliveCountMax: number;
  autoReconnect: boolean;
  multiplexingEnabled?: boolean;
  envVariables: Array<[string, string]>;
  charset: string | null;
  startupSnippetId: string | null;
  identityAgent?: string | null;
  mosh?: MoshConfig | null;
  tmux?: TmuxHostConfig | null;
  environment?: HostEnvironment;
  protectionMode?: HostProtectionMode;
  fieldSources: Record<string, string>;
}

export interface IdentityRecord {
  id: string;
  label: string;
  username: string;
  hasPassword: boolean;
  sshKeyId: string | null;
  hardwareKeyId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface IdentityInput {
  id?: string | null;
  label: string;
  username: string;
  password?: string | null;
  clearPassword?: boolean;
  sshKeyId?: string | null;
}

export type KeyStorageMode = 'embedded' | 'file_ref';

export interface SshKeyRecord {
  id: string;
  label: string;
  keyType: string;
  storageMode: KeyStorageMode;
  publicKey: string;
  fingerprint: string;
  privateKeyPath: string | null;
  hasPrivateKey: boolean;
  hasPassphrase: boolean;
  isEncrypted: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SshKeyImportInput {
  label: string;
  storageMode: KeyStorageMode;
  privateKeyPath?: string | null;
  privateKeyPem?: string | null;
  passphrase?: string | null;
}

export interface SshKeyGenerateInput {
  label: string;
  keyType: 'ed25519' | 'ecdsa256' | 'rsa4096';
  passphrase?: string | null;
}

export interface KnownHostRecord {
  id: string;
  hostnames: string;
  marker: string;
  keyType: string;
  publicKey: string;
  fingerprint: string;
  addedAt: string;
  source: 'app' | 'system' | 'import' | string;
  overridesSystem: boolean;
}

export interface HostChainRecord {
  id: string;
  label: string;
  hopHostIds: string[];
  createdAt: string;
  updatedAt: string;
}

export interface SnippetRecord {
  id: string;
  label: string;
  script: string;
  folder?: string | null;
  confirmBeforeRun?: boolean;
  tags: string[];
  createdAt: string;
  updatedAt: string;
}

export interface SnippetInput {
  id?: string | null;
  label: string;
  script: string;
  folder?: string | null;
  confirmBeforeRun?: boolean;
  tags: string[];
}

export interface ImportForwardCandidate {
  ruleType: string;
  bindAddress: string;
  bindPort: number;
  targetHost: string;
  targetPort: number;
}

export type SshImportDuplicateStrategy = 'skip' | 'merge' | 'overwrite';

export interface ImportDuplicateMatch {
  existingHostId: string;
  existingLabel: string;
  matchKind: 'label' | 'endpoint';
  existingAddress: string;
  existingPort: number;
  existingUsername: string | null;
  diffFields: string[];
}

export interface ImportHostCandidate {
  alias: string;
  address: string;
  port: number;
  username: string | null;
  identityFiles: string[];
  identitiesOnly: boolean;
  agentForwarding: boolean;
  strictHostKeyChecking: boolean | null;
  keepaliveIntervalSecs: number | null;
  proxyJump: string[];
  proxyCommand?: string | null;
  forwards: ImportForwardCandidate[];
  skippedProxyCommand: string | null;
  duplicateMatch?: ImportDuplicateMatch | null;
}

export interface ImportWarning {
  host: string | null;
  directive: string;
  message: string;
}

export interface SshConfigImportPreview {
  sourcePath: string;
  hosts: ImportHostCandidate[];
  detectedKeyPaths: string[];
  warnings: ImportWarning[];
}

export interface SshConfigImportResult {
  hostsImported: number;
  hostsMerged?: number;
  hostsOverwritten?: number;
  hostsSkipped?: number;
  keysImported: number;
  chainsCreated: number;
  forwardsCreated: number;
  warnings: ImportWarning[];
}

export interface KbdIntPromptItem {
  prompt: string;
  echo: boolean;
}

export type AuthPromptKind =
  | {
      step: 'fingerprint';
      host: string;
      port: number;
      keyType: string;
      fingerprint: string;
      importedCandidateMatch: boolean;
    }
  | {
      step: 'fingerprintChanged';
      host: string;
      port: number;
      keyType: string;
      oldFingerprint: string;
      newFingerprint: string;
      source: string;
    }
  | {
      step: 'identity';
      currentHost: string;
      currentPort: number;
      currentUser: string;
    }
  | {
      step: 'chooseKey';
      keys: SshKeyRecord[];
      lastError: string | null;
    }
  | {
      step: 'requestPassphrase';
      keyId: string | null;
      keyLabel: string;
      keyPath: string | null;
      retryReason: string | null;
    }
  | {
      step: 'keyboardInteractive';
      name: string;
      instructions: string;
      prompts: KbdIntPromptItem[];
    }
  | {
      step: 'password';
      host: string;
      username: string;
      retryReason: string | null;
    }
  | {
      step: 'authInteractive';
      host: string;
      username: string;
      methods: string[];
      lastError: string | null;
    };

export interface AuthPromptRequest {
  requestId: string;
  sessionId: string;
  kind: AuthPromptKind;
}

export type AuthPromptResponse =
  | { action: 'cancel' }
  | { action: 'hostKeyDecision'; accept: boolean; replaceExisting?: boolean }
  | { action: 'identity'; host: string; port: number; username: string }
  | { action: 'keySelected'; keyId: string }
  | { action: 'passphrase'; passphrase: string; save?: boolean }
  | { action: 'keyboardInteractive'; responses: string[] }
  | { action: 'password'; password: string }
  | { action: 'authMethodSelected'; method: string };

export interface SshConnectRequest {
  hostId?: string | null;
  quickConnect?: string | null;
  address?: string | null;
  port?: number | null;
  username?: string | null;
  password?: string | null;
  sshKeyId?: string | null;
  identitiesOnly?: boolean | null;
  agentForwarding?: boolean | null;
  strictHostKeyChecking?: boolean | null;
  hostKeyAlias?: string | null;
  proxy?: ProxyConfig | null;
  proxyCommand?: string | null;
  proxyPassword?: string | null;
  keepaliveIntervalSecs?: number | null;
  keepaliveCountMax?: number | null;
  autoReconnect?: boolean | null;
  enableShellIntegration?: boolean;
  privateMode?: boolean;
  tmuxAttach?: TmuxAttachConfig | null;
  cols?: number;
  rows?: number;
}

// =========================================================================
// M3 Shell Integration, SFTP & Port Forwarding
// =========================================================================

export type ShellIntegrationStatus =
  | 'disabled'
  | 'injecting'
  | 'active'
  | 'unsupported'
  | 'limited'
  | 'failed';

export interface CommandBlock {
  id: string;
  blockSeq: number;
  sessionId: string;
  hostId: string | null;
  command: string;
  commandSource: 'osc1337' | 'input_fallback';
  cwd: string;
  exitCode: number | null;
  startedAt: string;
  endedAt: string | null;
  durationMs: number;
  shell: string | null;
  secretFiltered: boolean;
  hasCapturedOutput?: boolean;
  outputTruncated?: boolean;
  outputBytes?: number;
  altScreen?: boolean;
  lensKind?: ClusterLensKind | null;
  lensRowCount?: number | null;
  lensAnomalyCount?: number | null;
}

export interface CommandBlockDetail {
  block: CommandBlock;
  capturedOutput?: string | null;
  outputEvicted: boolean;
  outputTruncated: boolean;
  altScreen: boolean;
  parseStatus: ClusterParseStatus;
  structured?: StructuredTable | null;
}

export type ShellEvent =
  | {
      kind: 'integrationStatus';
      status: ShellIntegrationStatus;
      shell: string | null;
      hint: string | null;
    }
  | { kind: 'cwdChanged'; cwd: string }
  | { kind: 'commandStarted'; block: CommandBlock }
  | { kind: 'commandFinished'; block: CommandBlock }
  | {
      kind: 'programStatus';
      status: ProgramStatusKind;
      message?: string | null;
      updatedAtMs: number;
    }
  | {
      kind: 'notification';
      title?: string | null;
      body: string;
      urgency: TerminalNotificationUrgency;
      privateMasked?: boolean;
    };

export interface SessionShellEvent {
  sessionId: string;
  eventSeq: number;
  event: ShellEvent;
}

export interface CommandHistoryRecord {
  id: string;
  command: string;
  hostId: string | null;
  cwd: string | null;
  exitCode: number | null;
  durationMs: number | null;
  startedAt: string;
  source: string;
  sessionId: string | null;
  shell: string | null;
  environment?: string | null;
}

export interface SftpSessionInfo {
  sftpId: string;
  hostId: string | null;
  label: string;
  cwd: string;
  usedIndependentFallback: boolean;
  fallbackReason: string | null;
}

export interface SftpEntry {
  name: string;
  path: string;
  isDir: boolean;
  isSymlink: boolean;
  size: number;
  permissions: number;
  modifiedTs: number | null;
  linkTarget: string | null;
}

export interface SftpDirListing {
  path: string;
  entries: SftpEntry[];
}

export type SftpConflictPolicy = 'overwrite' | 'skip' | 'rename';

export interface SftpConflictCheckItem {
  sourcePath: string;
  destDir: string;
}

export interface SftpConflictEntry {
  sourcePath: string;
  destPath: string;
  name: string;
  isDir: boolean;
  existingSize: number;
  existingMtime: number | null;
  suggestedRename: string;
}

export type SftpBatchOutcome = 'completed' | 'partial_completed' | 'cancelled' | 'failed';

export interface SftpTransferFailureItem {
  path: string;
  error: string;
}

export interface SftpTransferProgress {
  transferId: string;
  sftpId: string;
  direction: 'upload' | 'download';
  localPath: string;
  remotePath: string;
  bytesTransferred: number;
  totalBytes: number;
  status: 'running' | 'completed' | 'skipped' | 'failed' | 'cancelled';
  error: string | null;
  resumedFromBytes?: number;
  resumable?: boolean;
  checkpointId?: string | null;
}

export interface SftpResumeCheckpointRecord {
  id: string;
  hostId: string | null;
  direction: 'upload' | 'download';
  localPath: string;
  remotePath: string;
  tempPath: string;
  sourceSize: number;
  sourceMtime: number | null;
  sourceHeadSha256: string;
  transferredBytes: number;
  tailWindowOffset: number;
  tailWindowSha256: string;
  conflictPolicy: SftpConflictPolicy;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
}

export interface RemoteEditHandle {
  editId: string;
  sftpId: string;
  remotePath: string;
  resolvedPath?: string;
  localTempPath: string;
  originalMtime: number | null;
  originalSize: number;
  originalSha256?: string | null;
  autoSync?: boolean;
}

export type SaveRemoteEditResult =
  | { outcome: 'saved' }
  | {
      outcome: 'conflict';
      remoteMtime: number | null;
      remoteSize: number;
      originalMtime: number | null;
      originalSize: number;
    };

export interface SftpBatchTransferResult {
  outcome: SftpBatchOutcome;
  filesTransferred: number;
  dirsCreated: number;
  totalBytes: number;
  skipped: number;
  failedCount: number;
  cancelled: boolean;
  failures: SftpTransferFailureItem[];
}

export interface RemoteTextFile {
  sftpId: string;
  remotePath: string;
  resolvedPath?: string;
  content: string;
  originalMtime: number | null;
  originalSize: number;
  originalSha256?: string | null;
  permissions: number;
  sizeBytes: number;
  lossyUtf8: boolean;
}

export type WriteRemoteTextResult =
  | {
      outcome: 'saved';
      newMtime: number | null;
      newSize: number;
      resolvedPath?: string;
      newSha256?: string | null;
      backupPath?: string | null;
    }
  | {
      outcome: 'conflict';
      remoteMtime: number | null;
      remoteSize: number;
      originalMtime: number | null;
      originalSize: number;
    };

export interface SftpEditSyncEvent {
  editId: string;
  sftpId: string;
  remotePath: string;
  status: 'synced' | 'conflict' | 'error';
  message: string;
  remoteSize: number | null;
  originalSize: number | null;
}

export interface TermiusHostDraft {
  rowIndex: number;
  label: string;
  groupPath: string | null;
  address: string;
  port: number;
  username: string | null;
  protocol: string;
  tags: string[];
  hasPassword: boolean;
  alreadyExists: boolean;
  supported: boolean;
  warnings: string[];
}

export interface TermiusImportPreview {
  sourcePath: string;
  hosts: TermiusHostDraft[];
  newGroups: string[];
  totalRows: number;
  unsupportedRows: number;
  warnings: string[];
}

export interface TermiusImportResult {
  createdGroups: number;
  importedHosts: number;
  updatedHosts: number;
  skippedHosts: number;
  warnings: string[];
}

export interface PortForwardRuleRecord {
  id: string;
  hostId: string;
  ruleType: 'local' | 'remote' | 'dynamic' | string;
  bindAddress: string;
  localPort: number;
  targetHost: string | null;
  targetPort: number | null;
  enabled: boolean;
  autoStart: boolean;
}

export interface PortForwardState {
  ruleId: string;
  hostId: string;
  ruleType: string;
  bindAddress: string;
  boundPort: number | null;
  targetHost: string | null;
  targetPort: number | null;
  status: 'stopped' | 'starting' | 'running' | 'error';
  nonLoopbackWarning: boolean;
  activeConnections: number;
  bytesTx: number;
  bytesRx: number;
  error: string | null;
}

// =========================================================================
// M4 Encrypted Session Recording & Playback
// =========================================================================

export interface SessionLogRecord {
  id: string;
  connectionId: string;
  hostLabel: string;
  fileName: string;
  size: number;
  encrypted: boolean;
  checksum: string | null;
  commandCount: number;
  status: string;
  startedAt: string;
  endedAt: string | null;
  sessionKind?: 'local' | 'ssh' | 'mosh' | 'container' | 'serial' | string;
  lastCwd?: string | null;
  commandPreview?: string | null;
  recordingGroupId?: string | null;
  startedAtMs?: number;
  hostId?: string | null;
  environment?: string | null;
}

export interface SplitRecordingLayoutNode {
  kind: 'pane' | 'split';
  logId?: string;
  title?: string;
  direction?: SplitDirection;
  ratio?: number;
  first?: SplitRecordingLayoutNode;
  second?: SplitRecordingLayoutNode;
}

export interface RecordingGroupRecord {
  id: string;
  title: string;
  layoutJson: string;
  startedAt: string;
  startedAtMs: number;
  endedAt: string | null;
  paneCount: number;
  totalSize: number;
  totalCommandCount: number;
  status: string;
  encrypted: boolean;
  panes: SessionLogRecord[];
}

export interface AsciicastTerm {
  cols: number;
  rows: number;
  type: string;
}

export interface AsciicastHeader {
  version: number;
  term: AsciicastTerm;
  timestamp: number;
  title?: string | null;
  nonce_prefix?: string | null;
}

export interface RecordingEvent {
  deltaSecs: number;
  elapsedMs: number;
  kind: string;
  data: string;
}

export interface RecordingIndexEntry {
  kind: string;
  elapsedMs: number;
  frameSeq: number;
  fileOffset: number;
  eventIndex: number;
  cols?: number | null;
  rows?: number | null;
  command?: string | null;
  cwd?: string | null;
  exitCode?: number | null;
  durationMs?: number | null;
}

export interface RecordingIndexResult {
  meta: SessionLogRecord;
  header: AsciicastHeader;
  entries: RecordingIndexEntry[];
  totalFrames: number;
  incomplete: boolean;
}

export interface RecordingPlaybackSlice {
  logId: string;
  header: AsciicastHeader;
  fromFrameSeq: number;
  nextFrameSeq: number | null;
  totalFrames: number;
  incomplete: boolean;
  events: RecordingEvent[];
}

// =========================================================================
// Workspace & UI
// =========================================================================

export type SplitDirection = 'horizontal' | 'vertical';
export type SplitDropPlacement = 'left' | 'right' | 'top' | 'bottom';

export interface PaneNode {
  kind: 'pane';
  id: string;
  sessionId: string;
  title: string;
  pendingTmuxRestore?: TmuxWorkspaceRestoreRef | null;
  pendingRemoteRestore?: {
    hostId?: string | null;
    quickConnect?: string | null;
    useMosh?: boolean;
    waitForUnlock: boolean;
  };
}

export interface SplitBranchNode {
  kind: 'split';
  id: string;
  direction: SplitDirection;
  ratio: number;
  first: SplitNode;
  second: SplitNode;
}

export type SplitNode = PaneNode | SplitBranchNode;

export type EnvTag = 'prod' | 'staging' | 'dev' | 'unknown' | 'local';

export interface TabTmuxCcBinding {
  ccId: string;
  windowId: string;
  hostId: string;
  sessionName: string;
  readOnly: boolean;
}

export interface TabState {
  id: string;
  title: string;
  customTitle?: string | null;
  root: SplitNode;
  activePaneId: string;
  mcpClientName?: string | null;
  mcpGroupPath?: string | null;
  envTag?: EnvTag | null;
  pinned?: boolean;
  unreadActivity?: boolean;
  bgAlert?: 'ok' | 'err' | 'bell' | null;
  tmuxCc?: TabTmuxCcBinding | null;
}

export interface ConfirmCloseRequest {
  activeSshCount: number;
  activeTunnelCount: number;
  isQuit: boolean;
}

export type NavSection =
  | 'terminals'
  | 'hosts'
  | 'cluster'
  | 'aiOps'
  | 'portForwarding'
  | 'sftp'
  | 'snippets'
  | 'knownHosts'
  | 'keychain'
  | 'logs';

export interface PasteConfirmation {
  sessionId: string;
  text: string;
  byteLength: number;
  lineCount: number;
  bracketed: boolean;
}

// =========================================================================
// M5 Config Bundles (.flip), PuTTY/KnownHosts Import, Certificates, Snippets
// =========================================================================

export type ImportStrategy = 'merge' | 'skip' | 'replace';

export interface BundleIncludes {
  secrets: boolean;
  history: boolean;
  logs: boolean;
}

export interface ExportOptions {
  withSecrets: boolean;
  includeHistory: boolean;
  includeLogs: boolean;
  plaintextJson?: boolean;
}

export interface ExportSensitiveSummary {
  hostsCount: number;
  groupsCount: number;
  identitiesCount: number;
  sshKeysCount: number;
  knownHostsCount: number;
  portForwardRulesCount: number;
  hostChainsCount: number;
  snippetsCount: number;
  customThemesCount: number;
  identityPasswords: number;
  proxyPasswords: number;
  embeddedPrivateKeys: number;
  keyPassphrases: number;
  namedSecrets: number;
  encryptedSessionLogs: number;
  plaintextSessionLogs: number;
  historyEntries: number;
  totalSensitiveItems: number;
}

export interface ExportResult {
  outputPath: string;
  bytesWritten: number;
  encrypted: boolean;
  authenticated: boolean;
  format: string;
  summary: ExportSensitiveSummary;
}

export interface BundleValidationReport {
  valid: boolean;
  formatVersion: number;
  appVersion: string;
  exportedAt: string;
  encrypted: boolean;
  authenticated: boolean;
  includes: BundleIncludes;
  fileCount: number;
  warnings: string[];
}

export interface ImportEntityCounts {
  added: number;
  updated: number;
  conflicts: number;
  skipped: number;
  deleted: number;
}

export interface ImportDiffItem {
  entityType: string;
  action: 'add' | 'update' | 'conflict_keep_local' | 'skip' | 'delete' | string;
  label: string;
  detail?: string | null;
}

export interface ImportPreviewReport {
  formatVersion: number;
  appVersion: string;
  exportedAt: string;
  strategy: ImportStrategy;
  encrypted: boolean;
  authenticated: boolean;
  includes: BundleIncludes;
  countsByType: Record<string, ImportEntityCounts>;
  totals: ImportEntityCounts;
  idMappingsCount: number;
  diffs: ImportDiffItem[];
  fileRefMissingWarnings: string[];
  warnings: string[];
  governanceDowngrades?: string[];
  requiresGovernanceDowngradeConfirm?: boolean;
}

export interface ImportExecutionResult {
  preview: ImportPreviewReport;
  applied: boolean;
}

export interface PuttyPortForwardDraft {
  ruleType: string;
  bindAddress: string;
  localPort: number;
  targetHost: string | null;
  targetPort: number | null;
}

export interface PuttySessionDraft {
  label: string;
  address: string;
  port: number;
  username: string | null;
  proxy: ProxyConfig | null;
  portForwards: PuttyPortForwardDraft[];
  ppkPath: string | null;
  alreadyExists: boolean;
  warnings: string[];
}

export interface PuttyImportPreview {
  sourcePath: string;
  sessions: PuttySessionDraft[];
  warnings: string[];
}

export interface PuttyImportResult {
  importedHosts: number;
  skippedHosts: number;
  importedPortForwards: number;
  warnings: string[];
}

export interface KnownHostsImportEntryPreview {
  hostnames: string;
  marker: string;
  keyType: string;
  fingerprint: string;
  publicKey: string;
  duplicate: boolean;
}

export interface KnownHostsImportPreview {
  sourcePath: string;
  totalEntries: number;
  newEntries: number;
  duplicateEntries: number;
  entries: KnownHostsImportEntryPreview[];
}

export interface KnownHostsImportResult {
  sourcePath: string;
  imported: number;
  skipped: number;
  source: string;
}

export interface SshCertificateRecord {
  id: string;
  sshKeyId: string;
  certificate: string;
  label: string;
  createdAt: string;
  updatedAt: string;
}

export interface SnippetExpandPreview {
  resolved: string;
  unresolvedVars: string[];
  substitutedCount: number;
}

// =========================================================================
// M6 MCP Integration (Server, Approvals, Audit, External Client)
// =========================================================================

export const ALL_MCP_SCOPES = [
  'hosts:read',
  'knowledge:read',
  'sessions:read',
  'history:read',
  'logs:read',
  'sessions:write',
  'sessions:exec',
  'sftp:read',
  'sftp:write',
  'pf:write',
  'config:write',
] as const;

export type McpScope = (typeof ALL_MCP_SCOPES)[number];

export interface McpCallerIdentity {
  clientName: string;
  clientVersion: string;
  transport: string;
  executablePath: string | null;
  ancestorChain: string[];
  origin: string | null;
  fingerprint: string;
}

export type ProdAccessPolicy = 'approve' | 'readonly' | 'deny';

export type McpTargetScopeMode = 'all' | 'allowlist';

export interface McpClientPolicy {
  prodAccess: ProdAccessPolicy;
  targetScopeMode?: McpTargetScopeMode;
  allowedGroupIds?: string[];
  allowedHostIds?: string[];
  deniedGroupIds?: string[];
  deniedHostIds?: string[];
  groupOverrides?: Record<string, ProdAccessPolicy>;
  hostOverrides?: Record<string, ProdAccessPolicy>;
  autoApproveGroupIds?: string[];
  autoApproveHostIds?: string[];
  allowLocalSessions?: boolean;
}

export interface McpClientPolicyPatch {
  prodAccess?: ProdAccessPolicy;
  targetScopeMode?: McpTargetScopeMode;
  allowedGroupIds?: string[];
  allowedHostIds?: string[];
  deniedGroupIds?: string[];
  deniedHostIds?: string[];
  groupOverrides?: Record<string, ProdAccessPolicy>;
  hostOverrides?: Record<string, ProdAccessPolicy>;
  autoApproveGroupIds?: string[];
  autoApproveHostIds?: string[];
  allowLocalSessions?: boolean;
  resetCorrupted?: boolean;
}

export type McpApprovalDetail =
  | {
      kind: 'clientAuthorize';
      caller: McpCallerIdentity;
      requestedTool: string;
      requiredScope: string;
      suggestedScopes: string[];
    }
  | {
      kind: 'toolConfirm';
      execMode?: 'pty' | 'exec_only' | null;
      clientId: string;
      clientName: string;
      tool: string;
      targetLabel: string;
      sessionId: string | null;
      summary: string;
      dangerous: boolean;
      hasMetacharacters: boolean;
      canAllowSessionPrefix: boolean;
      suggestedPrefix: string | null;
      isProdTarget?: boolean;
      targetEnvironment?: string | null;
      affectedHosts?: string[];
      allowTrustClient?: boolean;
      canGrantInteractiveLease?: boolean;
    };

export type McpApprovalPriority = 'high' | 'normal';

export interface McpApprovalRequest {
  requestId: string;
  queueSeq?: number;
  snapshotVersion?: number;
  createdAtMs?: number;
  timeoutSecs: number;
  expiresAtMs?: number;
  priority?: McpApprovalPriority;
  detail: McpApprovalDetail;
}

export interface PendingApprovalSnapshot {
  snapshotVersion: number;
  items: McpApprovalRequest[];
}

export interface McpBatchApproveResult {
  approvedCount: number;
  approvedIds: string[];
  skippedIds: string[];
}

export type McpApprovalResolutionReason =
  | 'responded'
  | 'timed_out'
  | 'server_stopped'
  | 'cancelled';

export interface McpApprovalResolvedEvent {
  requestId: string;
  queueSeq?: number;
  snapshotVersion?: number;
  reason: McpApprovalResolutionReason;
}

export interface McpApprovalDecision {
  approved: boolean;
  grantedScopes: string[];
  grantedPolicy?: McpClientPolicy | null;
  allowSessionPrefix: string | null;
  trustClientForRun?: boolean;
  grantInteractiveLeaseSecs?: number | null;
}

export interface InteractiveSessionLease {
  clientId: string;
  clientName: string;
  sessionId: string;
  sessionLabel: string;
  targetEnvironment?: string | null;
  grantedAtMs: number;
  expiresAtMs: number;
}

export interface McpSessionOpenedEvent {
  info: SessionInfo;
  clientName: string;
  bringToFront?: boolean;
  groupPath?: string | null;
}

export interface McpFocusSessionEvent {
  sessionId: string;
  bringToFront?: boolean;
  clientName: string;
}

export interface McpSplitGroupOpenedEvent {
  title: string;
  sessions: SessionInfo[];
  direction: 'grid' | 'horizontal' | 'vertical' | string;
  clientName: string;
  bringToFront?: boolean;
  groupPath?: string | null;
  enableBroadcast?: boolean;
  focusTab?: boolean;
}

export interface McpServerRuntimeStatus {
  enabled: boolean;
  running: boolean;
  port: number | null;
  token: string | null;
  controlPath: string;
  activeClients: number;
}

export interface McpClientRecord {
  id: string;
  clientName: string;
  clientFingerprint: string;
  scopes: string[];
  policy?: McpClientPolicy;
  policyCorrupted?: boolean;
  grantedAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface McpAuditChangeStats {
  remotePath?: string | null;
  filesChanged: number;
  addedLines: number;
  removedLines: number;
  replacements: number;
  bytesWritten: number;
}

export type McpAuditExecutionOutcome =
  | 'succeeded'
  | 'partial_failure'
  | 'outcome_unknown'
  | 'pending_verify'
  | 'rollback_failed'
  | 'failed'
  | 'denied'
  | 'timed_out'
  | string;

export interface McpAuditLogRecord {
  id: string;
  ts: string;
  clientId: string;
  tool: string;
  paramsSummary: string;
  resultStatus: string;
  sessionId: string | null;
  actorKind?: 'mcp' | 'builtin_ai' | 'human_takeover' | string;
  clientName?: string | null;
  targetHosts?: string[];
  maxEnv?: string | null;
  approvalOutcome?: string | null;
  executionOutcome?: McpAuditExecutionOutcome;
  failedHostCount?: number;
  unknownHostCount?: number;
  pendingVerifyCount?: number;
  durationMs?: number | null;
  changeStats?: McpAuditChangeStats | null;
  rollbackId?: string | null;
  pendingVerifyIds?: string[];
  errorCode?: string | null;
  privateSession?: boolean;
  hasRuntimeDiff?: boolean;
}

export interface McpAuditQueryFilter {
  limit?: number;
  actorKind?: string | null;
  clientId?: string | null;
  executionOutcome?: string | null;
  maxEnv?: string | null;
  tool?: string | null;
  search?: string | null;
}

export interface RuntimeDiffRecord {
  auditId: string;
  ts: string;
  tool: string;
  remotePath: string;
  targetLabel: string;
  addedLines: number;
  removedLines: number;
  truncated: boolean;
  diffText: string;
  rollbackId?: string | null;
}

export interface McpClientConfigSnippet {
  client: string;
  targetFileHint: string;
  commandResolved: string;
  snippet: string;
  notes: string[];
}

export type McpClientInstallState =
  | 'not_installed'
  | 'not_configured'
  | 'configured'
  | 'outdated'
  | 'parse_error';

export interface McpClientInstallStatus {
  client: 'claude' | 'cursor' | 'codex' | 'vscode' | 'antigravity' | string;
  displayName: string;
  configPath: string;
  configExists: boolean;
  clientDetected: boolean;
  status: McpClientInstallState;
  currentCommand?: string | null;
  recommendedCommand: string;
  canAutoApply: boolean;
  warning?: string | null;
}

export interface McpClientConfigPreview {
  client: string;
  displayName: string;
  configPath: string;
  action: 'install' | 'update' | 'remove' | 'noop' | string;
  changed: boolean;
  fileExisted: boolean;
  beforeContent: string;
  afterContent: string;
  unifiedDiff: string;
  recommendedCommand: string;
}

export interface McpClientConfigApplyResult {
  client: string;
  configPath: string;
  action: string;
  applied: boolean;
  changed: boolean;
  backupPath?: string | null;
  status: McpClientInstallStatus;
}

export interface McpHandshakeCheckItem {
  id: string;
  label: string;
  ok: boolean;
  detail: string;
}

export interface McpHandshakeReport {
  ok: boolean;
  serverEnabled: boolean;
  serverRunning: boolean;
  controlPort?: number | null;
  controlPath: string;
  serverVersion?: string | null;
  serverPid?: number | null;
  resolvedCommand: string;
  commandExecutable: boolean;
  latencyMs: number;
  checks: McpHandshakeCheckItem[];
  summary: string;
}

export interface McpServerRecord {
  id: string;
  name: string;
  transport: 'stdio' | 'streamable_http' | string;
  command: string | null;
  argsJson: string | null;
  envRefsJson: string | null;
  url: string | null;
  authRef: string | null;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface McpServerInput {
  id?: string | null;
  name: string;
  transport: 'stdio' | 'streamable_http';
  command?: string | null;
  args: string[];
  envRefs: Record<string, string>;
  url?: string | null;
  authRef?: string | null;
  enabled: boolean;
}

export interface ExternalMcpToolSummary {
  name: string;
  description: string | null;
}

export interface McpServerHealthReport {
  serverId: string;
  serverName: string;
  transport: string;
  ok: boolean;
  remoteServerName: string | null;
  remoteServerVersion: string | null;
  tools: ExternalMcpToolSummary[];
  latencyMs: number;
  error: string | null;
}

export interface McpServerImportResult {
  imported: number;
  warnings: string[];
}

// =========================================================================
// M7 & M8 Types: Broadcast, Mosh, Containers, Serial, Presets, Stats, iCloud Sync
// =========================================================================

export interface BroadcastTabState {
  mode: 'off' | 'all' | 'selected';
  selectedPaneIds: string[];
}

export interface MoshAvailability {
  available: boolean;
  binaryPath: string | null;
  version: string | null;
  installHint: string;
}

export interface MoshConnectRequest {
  hostId: string;
  moshBinary?: string | null;
  serverBinary?: string | null;
  portRange?: string | null;
  predictMode?: 'adaptive' | 'always' | 'never' | null;
  cols?: number;
  rows?: number;
  privateMode?: boolean;
}

export interface SshAgentOption {
  id: string;
  label: string;
  path: string | null;
  available: boolean;
  kind: string;
}

export interface SshCertificateSummary {
  id: string;
  sshKeyId: string;
  label: string;
  keyId: string;
  certType: string;
  principals: string[];
  validAfter: number;
  validBefore: number;
  isExpired: boolean;
  caFingerprint: string;
}

export interface ContainerTarget {
  id: string;
  runtime: 'docker' | 'k8s';
  name: string;
  namespace: string | null;
  containerName: string | null;
  containers?: string[];
  ports?: number[];
  image: string;
  status: string;
  context: string | null;
}

export interface KubeContextInfo {
  name: string;
  cluster: string;
  user: string;
  namespace?: string | null;
  isCurrent: boolean;
}

export interface KubeContextsResult {
  kubectlAvailable: boolean;
  currentContext?: string | null;
  contexts: KubeContextInfo[];
  warnings: string[];
}

export interface ContainerDiscoveryResult {
  dockerAvailable: boolean;
  kubectlAvailable: boolean;
  activeKubeContext?: string | null;
  targets: ContainerTarget[];
  warnings: string[];
}

export interface TailscalePeer {
  id: string;
  hostName: string;
  dnsName: string;
  tailscaleIps: string[];
  os: string;
  online: boolean;
  active: boolean;
  isSelf: boolean;
  exitNode: boolean;
  sshHostKeysPresent: boolean;
  tags: string[];
}

export interface TailscaleDiscoveryResult {
  tailscaleAvailable: boolean;
  backendState: string | null;
  magicDnsSuffix: string | null;
  selfHost: string | null;
  peers: TailscalePeer[];
  warnings: string[];
}

export type TrzszMode = 'download' | 'upload' | 'upload_dir';

export interface TrzszTransferRequest {
  requestId: string;
  sessionId: string;
  mode: TrzszMode;
  uniqueId: string;
}

export interface TrzszProgressEvent {
  sessionId: string;
  requestId: string;
  mode: TrzszMode;
  state: 'picking' | 'transferring' | 'done' | 'cancelled' | 'error';
  fileIndex: number;
  totalFiles: number;
  fileName: string;
  bytesDone: number;
  bytesTotal: number;
  message: string | null;
}

export interface ContainerExecRequest {
  runtime: 'docker' | 'k8s';
  name: string;
  namespace?: string | null;
  containerName?: string | null;
  context?: string | null;
  shell?: string | null;
  cols?: number;
  rows?: number;
  privateMode?: boolean;
}

export interface SerialPortInfo {
  path: string;
  name: string;
  kind: string;
}

export interface SerialConnectRequest {
  portPath: string;
  baudRate: number;
  dataBits?: number;
  parity?: 'none' | 'odd' | 'even';
  stopBits?: number;
  cols?: number;
  rows?: number;
  privateMode?: boolean;
}

export interface RemoteHostStats {
  osName: string;
  hostname: string;
  uptimeSecs: number | null;
  loadAvg1m: number | null;
  loadAvg5m?: number | null;
  loadAvg15m?: number | null;
  cpuCores: number | null;
  loadRatioPct?: number | null;
  cpuSamplePct?: number | null;
  cpuUsagePct: number | null;
  memUsedMib: number | null;
  memTotalMib: number | null;
  diskRootPct: number | null;
  disks?: MountDiskStat[];
  sampledAt: number;
}

export interface WorkspacePresetRecord {
  id: string;
  name: string;
  layoutJson: string;
  updatedAt: string;
}

export interface IcloudSyncStatus {
  enabled: boolean;
  transport: SyncTransportKind;
  locationLabel: string;
  folderPath: string;
  icloudDriveAvailable: boolean;
  folderExists: boolean;
  remoteBundleExists: boolean;
  remoteBundleBytes: number;
  remoteBundleSha256: string | null;
  remoteUpdatedAt: string | null;
  hasSyncPassphrase: boolean;
  hasTransportSecret: boolean;
  vaultUnlocked: boolean;
  lastSyncAt: string | null;
  lastSyncStatus: string | null;
  lastBundleSha256: string | null;
}

export interface IcloudSyncReport {
  direction: 'pushed' | 'pulled' | 'merged' | 'noop';
  transport: SyncTransportKind;
  bundlePath: string;
  bundleSha256: string;
  bytes: number;
  conflictBackupPath: string | null;
  importResult: ImportExecutionResult | null;
  syncedAt: string;
}

export interface SyncTransportTestResult {
  ok: boolean;
  transport: SyncTransportKind;
  locationLabel: string;
  remoteBundleExists: boolean;
  remoteBundleBytes: number;
  remoteBundleSha256?: string | null;
  latencyMs: number;
  message: string;
}

export interface TeamCatalogSourceRecord {
  id: string;
  name: string;
  repoUrl: string;
  branch: string;
  filePath: string;
  sshKeyPath?: string | null;
  username?: string | null;
  hasToken: boolean;
  autoRefresh: boolean;
  lastCommitSha?: string | null;
  lastSyncedAt?: string | null;
  lastStatus?: string | null;
  syncedGroupCount: number;
  syncedHostCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface TeamCatalogSourceInput {
  id?: string | null;
  name: string;
  repoUrl: string;
  branch?: string;
  filePath?: string;
  sshKeyPath?: string | null;
  username?: string | null;
  token?: string | null;
  clearToken?: boolean;
  autoRefresh?: boolean;
}

export interface TeamCatalogSyncPreview {
  sourceId: string;
  sourceName: string;
  catalogName: string;
  commitSha?: string | null;
  groupsToAdd: string[];
  groupsToUpdate: string[];
  hostsToAdd: string[];
  hostsToUpdate: string[];
  hostsToRemove: string[];
  knowledgeToUpsert: number;
  warnings: string[];
}

export interface TeamCatalogSyncResult {
  sourceId: string;
  catalogName: string;
  commitSha?: string | null;
  groupsAdded: number;
  groupsUpdated: number;
  hostsAdded: number;
  hostsUpdated: number;
  hostsRemoved: number;
  knowledgeUpserted: number;
  warnings: string[];
  syncedAt: string;
}

export interface TeamCatalogExportResult {
  catalogName: string;
  groupCount: number;
  hostCount: number;
  knowledgeCount: number;
  redactedFieldCount: number;
  json: string;
}

export type CliInstallScope = 'system' | 'user';

export interface CodeSignStatus {
  signed: boolean;
  kind: 'fixed' | 'ad_hoc' | 'unsigned' | 'unknown' | string;
  identifier: string | null;
  authority: string | null;
  teamIdentifier: string | null;
  designatedRequirement: string | null;
  keychainAclStable: boolean;
}

export interface CliTargetStatus {
  scope: CliInstallScope;
  path: string;
  exists: boolean;
  isSymlink: boolean;
  pointsTo: string | null;
  targetExists: boolean;
  matchesRecommendedExe: boolean;
  dirInPath: boolean;
  needsAdmin: boolean;
}

export interface CliInstallStatus {
  currentExePath: string;
  runningFromAppBundle: boolean;
  appBundleInstalled: boolean;
  appBundleExePath: string | null;
  recommendedExePath: string;
  systemTarget: CliTargetStatus;
  userTarget: CliTargetStatus;
  resolvedInPath: string | null;
  codeSign: CodeSignStatus;
}

export interface UpdatePlatformAsset {
  url: string;
  sha256: string;
  size: number;
  signature?: string | null;
}

export type UpdateAvailability = 'up_to_date' | 'update_available' | 'skipped' | 'dev_ahead';

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  platform: string;
  status: UpdateAvailability;
  pubDate: string;
  notes: string;
  asset: UpdatePlatformAsset | null;
  signatureVerified: boolean;
  endpointUrl: string;
  checkedAt: string;
}

export interface UpdateDownloadResult {
  savedPath: string;
  sha256: string;
  bytes: number;
  signatureVerified: boolean;
}

// =========================================================================
// Phase 3: Built-in BYO-Key AI Assistant & External MCP Tool Execution
// =========================================================================

export interface AiStatus {
  enabled: boolean;
  provider: AiProvider | string;
  baseUrl: string;
  model: string;
  apiKeySecretName: string;
  apiKeyConfigured: boolean;
  enableExternalMcpTools: boolean;
  vaultUnlocked: boolean;
  activeProfileId?: string | null;
  profilesCount?: number;
}

export interface AiChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AiConnectionTestResult {
  ok: boolean;
  provider: string;
  model: string;
  endpointUrl: string;
  latencyMs: number;
  message: string;
}

export interface UpdateDownloadProgress {
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
  stage: string;
}

export interface UpdateInstallResult {
  installed: boolean;
  targetAppPath: string | null;
  fallbackRevealedInFinder: boolean;
  message: string;
}

export interface AiContextInput {
  os?: string | null;
  shell?: string | null;
  cwd?: string | null;
  sessionKind?: string | null;
  hostLabel?: string | null;
  hostId?: string | null;
  language?: string | null;
  privateSession?: boolean;
}

export interface ExternalMcpToolFull {
  serverId: string;
  serverName: string;
  toolName: string;
  description: string | null;
  inputSchema: Record<string, unknown>;
  readOnlyHint: boolean | null;
  destructiveHint: boolean | null;
}

export interface ExternalMcpToolListResult {
  tools: ExternalMcpToolFull[];
  errors: string[];
}

export interface ExternalMcpToolCallResult {
  serverId: string;
  serverName: string;
  toolName: string;
  isError: boolean;
  outputText: string;
  truncated: boolean;
  redacted?: boolean;
  latencyMs: number;
}

export interface AiToolResultInput {
  serverId: string;
  serverName: string;
  toolName: string;
  isError: boolean;
  outputText: string;
  truncated?: boolean;
}

export interface AiSuggestedToolCall {
  serverId: string;
  serverName: string;
  toolName: string;
  arguments: Record<string, unknown>;
  reason: string | null;
}

export interface AiGenerateCommandRequest {
  prompt: string;
  context?: AiContextInput;
  availableMcpTools?: ExternalMcpToolFull[];
  toolResults?: AiToolResultInput[];
  conversationHistory?: AiChatMessage[];
  profileId?: string | null;
  confirmationToken?: string | null;
  expectedPayloadSha256?: string | null;
}

export interface AiGenerateCommandResponse {
  command: string;
  explanation: string;
  isDangerous: boolean;
  dangerReason: string | null;
  suggestedToolCalls: AiSuggestedToolCall[];
  contextSummary: string;
  model: string;
  provider: string;
  redactionHits?: RedactionHit[];
}

export interface AiExplainSelectionRequest {
  selection: string;
  question?: string | null;
  context?: AiContextInput;
  availableMcpTools?: ExternalMcpToolFull[];
  toolResults?: AiToolResultInput[];
  conversationHistory?: AiChatMessage[];
  profileId?: string | null;
  confirmationToken?: string | null;
  expectedPayloadSha256?: string | null;
}

export type FaultHandoffSource =
  | {
      kind: 'single_pane_block';
      sessionId: string;
      blockId: string;
    }
  | {
      kind: 'cluster_task';
      taskId: string;
      hostTargetKeys?: string[];
    }
  | {
      kind: 'terminal_selection';
      sessionId: string;
      selection: string;
      startLine?: number | null;
      endLine?: number | null;
    };

export interface FaultHandoffBundle {
  sourceKind: 'single_pane_block' | 'cluster_task' | 'terminal_selection' | string;
  title: string;
  suggestedQuestion: string;
  contextText: string;
  markdown: string;
  hostLabel?: string | null;
  environment?: string | null;
  exactOsc: boolean;
  outputTruncated: boolean;
  outputEvicted: boolean;
  altScreen: boolean;
  privateSession: boolean;
  includedOpsKnowledge: boolean;
  redactionHits: RedactionHit[];
  byteLen: number;
}

export interface AiExplainSelectionResponse {
  explanation: string;
  suggestedCommand: string | null;
  isDangerous: boolean;
  dangerReason: string | null;
  suggestedToolCalls?: AiSuggestedToolCall[];
  contextSummary: string;
  model: string;
  provider: string;
  redactionHits?: RedactionHit[];
}

export type AiPreviewOutboundRequest =
  | {
      mode: 'generate';
      request: AiGenerateCommandRequest;
      editedUserMessage?: string | null;
      keepManualEdit?: boolean;
    }
  | {
      mode: 'explain';
      request: AiExplainSelectionRequest;
      editedUserMessage?: string | null;
      keepManualEdit?: boolean;
    };

export interface AiOutboundPreviewResponse {
  confirmationToken: string;
  mode: string;
  provider: string;
  endpointUrl: string;
  model: string;
  userMessage: string;
  contextSummary: string;
  payloadSha256: string;
  hadSecrets: boolean;
  manualUnredacted: boolean;
  redactionHits: RedactionHit[];
  expiresInSecs: number;
}

export type LiveLayoutNode =
  | {
      kind: 'pane';
      id: string;
      sessionId: string;
      title: string;
    }
  | {
      kind: 'split';
      id: string;
      direction: SplitDirection;
      ratio: number;
      first: LiveLayoutNode;
      second: LiveLayoutNode;
    };

export interface LiveLayoutTab {
  id: string;
  title: string;
  customTitle?: string | null;
  activePaneId: string;
  envTag?: EnvTag | null;
  pinned?: boolean;
  mcpGroupPath?: string | null;
  zoomedPaneId?: string | null;
  root: LiveLayoutNode;
}

export interface LiveWindowLayoutDoc {
  version: 1;
  activeTabId: string;
  tabs: LiveLayoutTab[];
}

export interface LiveWindowLayoutSnapshot {
  windowLabel: string;
  seq: number;
  layoutJson: string | null;
}

export interface LiveWindowLayoutSaveResult {
  accepted: boolean;
  seq: number;
  closed: boolean;
  prunedSessionIds: string[];
}

// =========================================================================
// v0.3 M1: Sleep/Wake & Unified 3-Stage Connection Recovery
// =========================================================================

export type RecoveryTrigger =
  | 'system_wake'
  | 'network_online'
  | 'wall_clock_gap'
  | 'manual_retry'
  | 'manual_auth_host';

export type RecoveryStageStatus =
  | 'idle'
  | 'probing'
  | 'recovering'
  | 'healthy'
  | 'recovered'
  | 'needs_manual_auth'
  | 'failed'
  | 'skipped';

export interface SftpReconnectResult {
  sftpId: string;
  hostId: string | null;
  cwd: string;
  previousCwd: string;
  cwdFallback: boolean;
  usedIndependentFallback: boolean;
}

export interface HostRecoveryItem {
  groupKey: string;
  hostId: string | null;
  label: string;
  sshStatus: RecoveryStageStatus;
  sshSessionIds: string[];
  sshRecoveredCount: number;
  sshFailedCount: number;
  sftpStatus: RecoveryStageStatus;
  sftpIds: string[];
  sftpRecoveredCount: number;
  sftpCwdFallbackCount: number;
  pfStatus: RecoveryStageStatus;
  pfRuleIds: string[];
  pfRecoveredCount: number;
  pfFailedCount: number;
  overall: RecoveryStageStatus;
  error?: string | null;
  sftpReconnected?: SftpReconnectResult[];
}

export interface RecoveryProgressEvent {
  runId: string;
  trigger: RecoveryTrigger;
  inProgress: boolean;
  hadActionableWork: boolean;
  startedAt: string;
  finishedAt?: string | null;
  hosts: HostRecoveryItem[];
  totalHosts: number;
  completedHosts: number;
  needsManualAuthCount: number;
  failedCount: number;
}

// =========================================================================
// v0.4.0: Cluster Operations Workbench (M1–M4)
// =========================================================================

export type ClusterExecMode = 'auto' | 'exec_only' | 'interactive_pty';
export type ClusterStrategy = 'parallel' | 'canary' | 'serial';
export type ClusterChannelUsed = 'exec' | 'pty' | 'none';
export type ClusterParseStatus =
  | 'parsed'
  | 'fallback_raw'
  | 'skipped_incomplete'
  | 'not_applicable';
export type ClusterConsensus =
  | 'identical'
  | 'majority_with_outliers'
  | 'split'
  | 'single'
  | 'incomplete';

export type ClusterHostStatus =
  | 'pending'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'timed_out'
  | 'completed_missing_exit'
  | 'outcome_unknown'
  | 'cancelled_before_start'
  | 'cancelled_outcome_unknown'
  | 'skipped_by_fail_fast'
  | 'needs_manual_auth'
  | 'exec_rejected_before_send'
  | 'blocked_by_policy'
  | 'connect_failed';

export type ClusterLensKind =
  | 'disk_usage'
  | 'docker_ps'
  | 'kubectl_pods'
  | 'kubectl_resources'
  | 'systemctl_services'
  | 'listening_ports'
  | 'memory_usage'
  | 'process_list'
  | 'json_document'
  | 'journalctl_logs'
  | 'open_files'
  | 'git_status'
  | 'git_log'
  | 'git_diff'
  | 'terraform_plan'
  | 'helm_releases'
  | 'network_diag'
  | 'custom';

export type CustomLensParserKind = 'regex_rows' | 'delimited_table' | 'json_array';
export type CustomLensDelimiter = 'whitespace' | 'tab' | 'comma' | 'custom';
export type CustomLensSeverity = 'warn' | 'danger';

export interface CustomLensColumn {
  label: string;
  group?: number | null;
  path?: string | null;
  numeric?: boolean;
}

export interface CustomLensAnomalyRule {
  columnIndex: number;
  matchRegex: string;
  severity: CustomLensSeverity;
  reason?: string;
}

export interface CustomLensRule {
  id: string;
  name: string;
  enabled: boolean;
  overrideBuiltin?: boolean;
  commandPattern: string;
  parserKind: CustomLensParserKind;
  rowRegex?: string | null;
  delimiter?: CustomLensDelimiter | null;
  customDelimiter?: string | null;
  hasHeader?: boolean;
  maxColumns?: number | null;
  rootPath?: string | null;
  columns: CustomLensColumn[];
  anomalyRules: CustomLensAnomalyRule[];
}

export interface CustomLensTestResult {
  commandMatched: boolean;
  parseStatus: ClusterParseStatus;
  table?: StructuredTable | null;
  message?: string | null;
}

export interface CustomLensTemplate {
  id: string;
  category: string;
  descriptionZh: string;
  descriptionEn: string;
  sampleCommand: string;
  sampleOutput: string;
  rule: CustomLensRule;
}

export interface LiveBlockSearchQuery {
  query?: string;
  onlyFailed?: boolean;
  onlyAnomalies?: boolean;
  lensFilter?: ClusterLensKind | null;
  includePrivate?: boolean;
  limit?: number;
}

export interface LiveBlockSearchHit {
  sessionId: string;
  sessionTitle: string;
  hostId?: string | null;
  privateSession: boolean;
  blockId: string;
  blockSeq: number;
  command: string;
  cwd: string;
  exitCode?: number | null;
  durationMs: number;
  startedAt: string;
  endedAt?: string | null;
  lensKind?: ClusterLensKind | null;
  lensRowCount?: number | null;
  lensAnomalyCount?: number | null;
  outputEvicted: boolean;
  outputTruncated: boolean;
  matchSource: 'command' | 'output' | 'lens' | string;
  snippet: string;
}

export type StructuredRowSeverity = 'normal' | 'warn' | 'danger' | 'muted';

export interface StructuredColumn {
  key: string;
  label: string;
  align: 'left' | 'right' | string;
  numeric: boolean;
}

export interface StructuredRow {
  hostLabel: string;
  targetKey: string;
  environment: EnvTag;
  severity: StructuredRowSeverity;
  anomalyReason?: string | null;
  cells: string[];
}

export interface StructuredTable {
  lens: ClusterLensKind;
  title: string;
  columns: StructuredColumn[];
  rows: StructuredRow[];
  parsedHostCount: number;
  fallbackHostCount: number;
  skippedIncompleteHosts: string[];
  anomalyRowCount: number;
}

export interface BuiltInClusterPreset {
  id: string;
  label: string;
  command: string;
  description: string;
  lens?: ClusterLensKind | null;
}

export interface ClusterOutputGroup {
  count: number;
  exitCode: number | null;
  timedOut: boolean;
  truncated: boolean;
  channelUsed: ClusterChannelUsed;
  hosts: string[];
  sampleOutput: string;
  sampleStderr?: string;
}

export interface ClusterHostResult {
  index: number;
  targetKey: string;
  hostId: string | null;
  sessionId: string | null;
  hostLabel: string;
  environment: EnvTag;
  status: ClusterHostStatus;
  channelUsed: ClusterChannelUsed;
  exitCode: number | null;
  exitSignal?: string | null;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  truncated: boolean;
  parseStatus: ClusterParseStatus;
  durationMs: number;
  error?: string | null;
}

export interface ClusterTaskSummary {
  targetTotal: number;
  succeeded: number;
  failed: number;
  timedOut: number;
  truncated: number;
  unknownOutcome: number;
  missingExit: number;
  cancelled: number;
  skipped: number;
  blockedByPolicy: number;
  connectFailed: number;
  allComplete: boolean;
  allIdentical: boolean;
  consensus: ClusterConsensus;
  parseStatus: ClusterParseStatus;
  strategy: ClusterStrategy;
  abortedByFailFast: boolean;
}

export interface ClusterTaskReport {
  taskId: string;
  ownerWindow: string;
  createdAt: string;
  command: string;
  execMode: ClusterExecMode;
  privateTask: boolean;
  summary: ClusterTaskSummary;
  results: ClusterHostResult[];
  outputGroups: ClusterOutputGroup[];
  structured?: StructuredTable | null;
  outliers: string[];
  truncatedHosts: string[];
  unknownOutcomeHosts: string[];
}

export interface ClusterBaselineHostSnapshot {
  targetKey: string;
  hostId?: string | null;
  hostLabel: string;
  environment: EnvTag;
  status: ClusterHostStatus;
  complete: boolean;
  truncated: boolean;
}

export interface ClusterBaselinePayload {
  version: number;
  capturedAt: string;
  command: string;
  structured: StructuredTable;
  hosts: ClusterBaselineHostSnapshot[];
}

export interface ClusterBaselineMeta {
  id: string;
  name: string;
  command: string;
  lensKind: ClusterLensKind | string;
  hostCount: number;
  rowCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface ClusterBaselineRecord {
  id: string;
  name: string;
  command: string;
  lensKind: ClusterLensKind | string;
  hostCount: number;
  rowCount: number;
  payload: ClusterBaselinePayload;
  createdAt: string;
  updatedAt: string;
}

export interface ClusterBaselineSaveInput {
  name: string;
  command: string;
  lensKind: ClusterLensKind | string;
  hostCount: number;
  rowCount: number;
  privateTask: boolean;
  payload: ClusterBaselinePayload;
}

export interface ClusterTaskProgressEvent {
  taskId: string;
  ownerWindow: string;
  seq: number;
  hostIndex: number;
  targetKey: string;
  hostLabel: string;
  status: ClusterHostStatus;
  channelUsed: ClusterChannelUsed;
  doneCount: number;
  totalCount: number;
}

export interface ClusterTaskSnapshot {
  taskId: string;
  ownerWindow: string;
  command: string;
  totalCount: number;
  doneCount: number;
  cancelled: boolean;
  hostStatuses: Array<[number, string, string, ClusterHostStatus, ClusterChannelUsed]>;
}

export interface MountDiskStat {
  mountPoint: string;
  filesystem: string;
  usedKib: number;
  totalKib: number;
  usedPct: number;
}

export interface HealthThresholds {
  diskWarnPct: number;
  diskDangerPct: number;
  memWarnPct: number;
  memDangerPct: number;
  loadRatioWarnPct: number;
  loadRatioDangerPct: number;
  cpuWarnPct: number;
  cpuDangerPct: number;
}

export type HealthAlertLevel = 'warn' | 'danger';

export interface HealthAlert {
  metric: string;
  target?: string | null;
  value: number;
  level: HealthAlertLevel;
  message: string;
}

export type ClusterHealthStatus =
  | 'healthy'
  | 'warn'
  | 'danger'
  | 'unconnected'
  | 'needs_manual_auth'
  | 'exec_restricted'
  | 'blocked_by_policy'
  | 'failed';

export type ClusterRemoteHostStats = RemoteHostStats;

export interface ClusterHealthHostRow {
  index: number;
  targetKey: string;
  hostId: string | null;
  sessionId: string | null;
  hostLabel: string;
  address: string | null;
  environment: EnvTag;
  onDemandConnected: boolean;
  status: ClusterHealthStatus;
  stats?: ClusterRemoteHostStats | null;
  memUsagePct?: number | null;
  maxDiskPct?: number | null;
  maxDiskMount?: string | null;
  alerts: HealthAlert[];
  durationMs: number;
  error?: string | null;
}

export interface ClusterHealthSummary {
  matchedHosts: number;
  collectedCount: number;
  healthyCount: number;
  warnCount: number;
  dangerCount: number;
  unconnectedCount: number;
  execRestrictedCount: number;
  needsManualAuthCount: number;
  blockedByPolicyCount: number;
  errorCount: number;
  avgLoadRatioPct?: number | null;
  maxLoadRatioPct?: number | null;
  maxLoadRatioHost?: string | null;
  avgCpuUsagePct?: number | null;
  maxCpuUsagePct?: number | null;
  maxCpuHost?: string | null;
  maxMemUsagePct?: number | null;
  maxMemHost?: string | null;
  maxDiskRootPct?: number | null;
  maxDiskHost?: string | null;
  maxMountDiskPct?: number | null;
  maxMountDiskTarget?: string | null;
}

export interface ClusterHealthReport {
  sampledAt: string;
  sampleTrueCpu: boolean;
  thresholds: HealthThresholds;
  summary: ClusterHealthSummary;
  rows: ClusterHealthHostRow[];
  anomalyHosts: string[];
}

export interface ClusterHealthCheckCmdInput {
  groupId?: string | null;
  hostIds?: string[] | null;
  sessionIds?: string[] | null;
  includeSubgroups?: boolean;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
  sampleTrueCpu?: boolean;
  maxConcurrency?: number;
  perHostTimeoutSecs?: number;
  thresholds?: HealthThresholds | null;
}

export interface ClusterRunTaskCmdInput {
  omitHistory?: boolean;
  taskId?: string | null;
  groupId?: string | null;
  hostIds?: string[] | null;
  sessionIds?: string[] | null;
  includeSubgroups?: boolean;
  command: string;
  execMode?: ClusterExecMode | null;
  allowPtyFallback?: boolean;
  onDemandConnect?: boolean;
  acceptNewHostKeys?: boolean;
  strategy?: ClusterStrategy;
  failFast?: boolean;
  maxConcurrency?: number;
  perHostTimeoutSecs?: number;
  maxBytesPerHost?: number;
  stripAnsi?: boolean;
  confirmedProtectedHostIds?: string[] | null;
}

export type ServicesDatabaseEngine = 'mysql' | 'postgres' | 'redis';
export type ServicesDatabaseView = 'catalog' | 'status';

export interface ServicesDatabaseInput {
  sessionId: string;
  ruleId: string;
  engine: ServicesDatabaseEngine;
  view?: ServicesDatabaseView;
  username: string;
  database: string;
  password: string;
}

export type ClusterCsvExportMode = 'structured' | 'raw_summary';

// =========================================================================
// v0.4.0 M5: Unified Cluster Config Patch & Dual-Lifecycle Rollback
// =========================================================================

export interface ClusterPatchHunk {
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

export type ClusterPatchSpec =
  | { kind: 'hunks'; hunks: ClusterPatchHunk[] }
  | { kind: 'full_content'; content: string };

export type RollbackCapacityStatus =
  | {
      status: 'sufficient';
      requiredBytes: number;
      availableBytes: number;
      maxBytes: number;
    }
  | {
      status: 'insufficient';
      requiredBytes: number;
      availableBytes: number;
      maxBytes: number;
      message: string;
    };

export interface PreparedPatchDiffGroup {
  groupIndex: number;
  hosts: string[];
  diff: string;
}

export interface PreparedPatchHostPreview {
  hostId: string;
  hostLabel: string;
  displayName: string;
  environment: EnvTag;
  protectionMode: HostProtectionMode;
  resolvedPath: string;
  originalSizeBytes: number;
  patchedSizeBytes: number;
  replacements: number;
  originalSha256: string;
  patchedSha256: string;
  diff: string;
  diffGroupIndex: number;
}

export interface PreparedPatchFailedPrecheck {
  hostId: string;
  hostLabel: string;
  displayName: string;
  stage: string;
  error: string;
}

export interface PreparedPatchPreview {
  patchId: string;
  ownerWindow: string;
  remotePath: string;
  strategy: ClusterStrategy;
  failFast: boolean;
  backup: boolean;
  abortOnPrecheckFail: boolean;
  verifyCommand?: string | null;
  rollbackOnVerifyFail: boolean;
  rollbackOnVerifyTimeout: boolean;
  expiresAtMs: number;
  targetSetHash: string;
  readyHosts: PreparedPatchHostPreview[];
  failedPrecheckHosts: PreparedPatchFailedPrecheck[];
  diffGroups: PreparedPatchDiffGroup[];
  totalRollbackBytes: number;
  rollbackCapacity: RollbackCapacityStatus;
  unifiedPreviewText: string;
}

export type ClusterPatchHostStatus =
  | 'patched'
  | 'rolled_back_single_host'
  | 'rollback_aborted_conflict'
  | 'rollback_failed'
  | 'verify_failed'
  | 'verify_outcome_unknown'
  | 'replace_outcome_unknown'
  | 'conflict_modified_during_approval'
  | 'conflict_modified_before_replace'
  | 'post_verify_failed'
  | 'atomic_replace_unsupported'
  | 'ownership_preserve_failed'
  | 'blocked_by_policy'
  | 'skipped_by_fail_fast'
  | 'integrity_check_failed'
  | 'write_failed'
  | 'precheck_failed';

export interface ClusterPatchHostOutcome {
  hostId: string;
  hostLabel: string;
  sftpId: string;
  resolvedPath: string;
  ok: boolean;
  status: ClusterPatchHostStatus;
  replacements: number;
  bytesWritten: number;
  newSha256?: string | null;
  backupPath?: string | null;
  verifyExitCode?: number | null;
  verifyOutput?: string | null;
  rolledBack: boolean;
  rollbackAbortedConflict: boolean;
  pendingVerifyId?: string | null;
  error?: string | null;
}

export interface ClusterPatchExecutionReport {
  taskId: string;
  patchId: string;
  rollbackId?: string | null;
  ownerWindow: string;
  remotePath: string;
  strategy: ClusterStrategy;
  rolloutStatus: string;
  backup: boolean;
  abortOnPrecheckFail: boolean;
  distinctDiffGroups: number;
  verifyCommand?: string | null;
  rollbackOnVerifyFail: boolean;
  rollbackOnVerifyTimeout: boolean;
  abortedByFailFast: boolean;
  rollbackReserved: boolean;
  totalTargets: number;
  precheckFailed: number;
  succeeded: number;
  failed: number;
  skipped: number;
  rolledBackCount: number;
  rollbackAbortedConflictCount: number;
  rollbackFailedCount: number;
  unknownReplaceCount: number;
  unknownVerifyCount: number;
  results: ClusterPatchHostOutcome[];
  skippedHosts: ClusterPatchHostOutcome[];
  failedPrecheckHosts: PreparedPatchFailedPrecheck[];
  pendingVerifyIds: string[];
}

export interface RollbackHostSummary {
  hostId: string;
  hostLabel: string;
  environment: EnvTag;
  resolvedPath: string;
  originalSha256: string;
  writtenSha256: string;
  originalSizeBytes: number;
  backupPath?: string | null;
  hasInMemoryBytes?: boolean;
  rolledBack: boolean;
  rolledBackAt?: string | null;
}

export type RollbackInitiator =
  | { kind: 'human_gui'; ownerWindow: string }
  | { kind: 'mcp'; clientId: string; clientName: string };

export interface RollbackBatchSummary {
  rollbackId: string;
  taskId: string;
  ownerWindow: string;
  initiatedBy?: RollbackInitiator;
  createdAt: string;
  expiresAtMs: number;
  remotePath: string;
  totalBytes: number;
  hostCount: number;
  remainingRollbackableCount: number;
  hasInMemoryBytes?: boolean;
  persisted?: boolean;
  hosts: RollbackHostSummary[];
}

export interface RemoteBackupFileInfo {
  hostId: string;
  hostLabel: string;
  targetPath: string;
  backupPath: string;
  fileName: string;
  sizeBytes: number;
  mtime?: number | null;
  permissions: number;
}

export interface RemoteBackupRestoreRequest {
  hostId: string;
  targetPath: string;
  backupPath: string;
  expectedBackupSha256?: string | null;
  acceptNewHostKeys?: boolean;
  confirmedProtected?: boolean;
}

export interface RemoteBackupRestoreResult {
  hostId: string;
  hostLabel: string;
  targetPath: string;
  resolvedPath: string;
  backupPath: string;
  restoredSha256: string;
  bytesWritten: number;
  preRestoreBackupPath?: string | null;
}

export type ManualRollbackHostStatus =
  | 'rolled_back'
  | 'already_rolled_back'
  | 'rollback_aborted_conflict'
  | 'blocked_by_policy'
  | 'rollback_failed';

export interface ManualRollbackHostOutcome {
  hostId: string;
  hostLabel: string;
  resolvedPath: string;
  ok: boolean;
  status: ManualRollbackHostStatus;
  backupPath?: string | null;
  error?: string | null;
}

export interface ManualRollbackReport {
  rollbackId: string;
  remotePath: string;
  initiatedBy?: RollbackInitiator | null;
  succeeded: number;
  conflicted: number;
  blocked: number;
  failed: number;
  results: ManualRollbackHostOutcome[];
}

export type PendingVerifyOutcome =
  | { state: 'verified_written'; observedSha256: string; checkedAt: string }
  | { state: 'verified_unchanged'; observedSha256: string; checkedAt: string }
  | { state: 'diverged_external'; observedSha256: string; checkedAt: string }
  | { state: 'read_failed'; error: string; checkedAt: string };

export interface HopIdentity {
  hostId: string;
  address: string;
  port: number;
}

export interface ConnectionIdentitySnapshot {
  hostId: string | null;
  address: string | null;
  port: number | null;
  username: string | null;
  identityId: string | null;
  sshKeyId: string | null;
  hostKeyAlias: string | null;
  strictHostKeyChecking: boolean;
  hostChainId: string | null;
  chainHops: HopIdentity[];
  proxyType: string | null;
  proxyHost: string | null;
  proxyPort: number | null;
  proxyUsername: string | null;
  proxyCommand: string | null;
  sessionId: string | null;
  sshGeneration: number | null;
  identityHash: string;
}

export interface PendingVerifyRecord {
  verifyId: string;
  taskId: string;
  ownerWindow: string;
  createdAt: string;
  hostId: string;
  hostLabel: string;
  environment: EnvTag;
  connectionIdentity: ConnectionIdentitySnapshot;
  resolvedPath: string;
  originalSha256: string;
  writtenSha256: string;
  errorDetail: string;
  lastCheck?: PendingVerifyOutcome | null;
}

export interface ClusterPreparePatchCmdInput {
  groupId?: string | null;
  hostIds?: string[] | null;
  includeSubgroups?: boolean;
  remotePath: string;
  patchSpec: ClusterPatchSpec;
  strategy?: ClusterStrategy;
  failFast?: boolean;
  backup?: boolean;
  abortOnPrecheckFail?: boolean;
  verifyCommand?: string | null;
  verifyExecMode?: ClusterExecMode;
  verifyTimeoutSecs?: number;
  rollbackOnVerifyFail?: boolean;
  rollbackOnVerifyTimeout?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface ClusterExecutePatchCmdInput {
  patchId: string;
  expectedRemotePath?: string | null;
  expectedTargetSetHash?: string | null;
  allowWithoutFullRollback?: boolean;
  confirmedProtectedHostIds?: string[] | null;
}

export interface ClusterRollbackPatchCmdInput {
  rollbackId: string;
  hostIds?: string[] | null;
  confirmedProtectedHostIds?: string[] | null;
}

export interface ClusterTakeoverMcpRollbackCmdInput {
  rollbackId: string;
  hostIds?: string[] | null;
  confirmedProtectedHostIds?: string[] | null;
  acceptNewHostKeys?: boolean;
}

// =========================================================================
// v0.5 M3 Structured Host/Group Ops Knowledge
// =========================================================================

export type OpsKnowledgeScopeType = 'host' | 'group';

export type OpsKnowledgeSource =
  | { kind: 'host' }
  | { kind: 'group'; groupId: string; groupPath: string };

export interface OpsServiceEntry {
  name: string;
  kind: string;
  port?: number | null;
  notes?: string | null;
}

export interface OpsLogPathEntry {
  path: string;
  description?: string | null;
}

export interface OpsRunbookEntry {
  title: string;
  command: string;
  description?: string | null;
  readonlyHint: boolean;
}

export interface OpsKnowledgeRecord {
  id: string;
  scopeType: OpsKnowledgeScopeType;
  scopeId: string;
  roleSummary: string;
  services: OpsServiceEntry[];
  logPaths: OpsLogPathEntry[];
  runbooks: OpsRunbookEntry[];
  guardrailsText: string;
  updatedAt: string;
}

export interface OpsKnowledgeInput {
  scopeType: OpsKnowledgeScopeType;
  scopeId: string;
  roleSummary: string;
  services: OpsServiceEntry[];
  logPaths: OpsLogPathEntry[];
  runbooks: OpsRunbookEntry[];
  guardrailsText: string;
}

export interface ResolvedOpsTextLayer {
  source: OpsKnowledgeSource;
  text: string;
}

export interface ResolvedOpsServiceEntry extends OpsServiceEntry {
  source: OpsKnowledgeSource;
}

export interface ResolvedOpsLogPathEntry extends OpsLogPathEntry {
  source: OpsKnowledgeSource;
}

export interface ResolvedOpsRunbookEntry extends OpsRunbookEntry {
  source: OpsKnowledgeSource;
}

export interface ResolvedHostOpsKnowledge {
  hostId: string;
  hostLabel: string;
  groupPath?: string | null;
  roleSummary: string;
  roleSummarySource?: OpsKnowledgeSource | null;
  ancestorRoleSummaries: ResolvedOpsTextLayer[];
  guardrailsText: string;
  guardrailsSource?: OpsKnowledgeSource | null;
  ancestorGuardrails: ResolvedOpsTextLayer[];
  services: ResolvedOpsServiceEntry[];
  logPaths: ResolvedOpsLogPathEntry[];
  runbooks: ResolvedOpsRunbookEntry[];
  hasOwnKnowledge: boolean;
  updatedAt?: string | null;
}

// =========================================================================
// Phase 3: Kubernetes Port-Forward & Pod Logs, Cloud Dynamic Import, tmux -CC
// =========================================================================

export interface KubePortForwardStartRequest {
  context?: string | null;
  namespace: string;
  resource: string;
  bindAddress?: string | null;
  localPort?: number;
  remotePort: number;
}

export interface KubePortForwardInfo {
  id: string;
  context?: string | null;
  namespace: string;
  resource: string;
  bindAddress: string;
  localPort: number;
  remotePort: number;
  status: 'starting' | 'running' | 'stopped' | 'error' | string;
  nonLoopbackWarning: boolean;
  error?: string | null;
  startedAt: string;
}

export interface KubePodLogRequest {
  context?: string | null;
  namespace: string;
  pod: string;
  container?: string | null;
  tailLines?: number | null;
  since?: string | null;
  timestamps?: boolean;
  follow?: boolean;
}

export interface KubeLogChunkEvent {
  streamId: string;
  context?: string | null;
  namespace: string;
  pod: string;
  container?: string | null;
  lines: string[];
  redactedCount: number;
  ended: boolean;
  error?: string | null;
}

export interface KubePodLogSnapshot {
  context?: string | null;
  namespace: string;
  pod: string;
  container?: string | null;
  lines: string[];
  redactedCount: number;
  truncated: boolean;
}

export type CloudProviderKind =
  | 'aws_ssm'
  | 'gcp_iap'
  | 'hetzner'
  | 'aliyun_ecs'
  | 'tencent_cvm';

export interface CloudCliStatus {
  provider: CloudProviderKind;
  cliBinary: string;
  installed: boolean;
  installCommand: string | null;
}

export interface CloudProxyTemplate {
  id: string;
  provider: string;
  label: string;
  description: string;
  proxyCommand: string;
  addressHint: string;
  cliBinary: string;
  cliAvailable: boolean;
}

export interface CloudDiscoverRequest {
  provider: CloudProviderKind;
  region?: string | null;
  profile?: string | null;
  project?: string | null;
  usePrivateTunnel?: boolean;
}

export interface CloudInstanceItem {
  provider: CloudProviderKind;
  instanceId: string;
  name: string;
  address: string;
  privateIp?: string | null;
  publicIp?: string | null;
  regionOrZone?: string | null;
  state: string;
  osName?: string | null;
  inferredEnvironment: HostEnvironment;
  tags: string[];
  recommendedProxyCommand?: string | null;
  recommendedUsername?: string | null;
}

export interface CloudDiscoveryResult {
  provider: CloudProviderKind;
  cliBinary: string;
  cliAvailable: boolean;
  instances: CloudInstanceItem[];
  warnings: string[];
}

export interface CloudImportRequest {
  provider: CloudProviderKind;
  groupName: string;
  groupByEnvironment?: boolean;
  defaultUsername?: string | null;
  applyRecommendedProxyCommand?: boolean;
  instances: CloudInstanceItem[];
}

export interface CloudImportResult {
  groupId: string;
  groupName: string;
  groupsCreated: number;
  hostsAdded: number;
  hostsUpdated: number;
  skipped: number;
}

export type TmuxLayoutOrientation = 'horizontal' | 'vertical';

export type TmuxLayoutNode =
  | {
      kind: 'pane';
      paneId: string;
      width: number;
      height: number;
      x: number;
      y: number;
    }
  | {
      kind: 'split';
      orientation: TmuxLayoutOrientation;
      width: number;
      height: number;
      x: number;
      y: number;
      children: TmuxLayoutNode[];
    };

export interface TmuxCcAttachRequest {
  hostId: string;
  sourceSessionId?: string | null;
  attach: TmuxAttachConfig;
  cols?: number;
  rows?: number;
  ownerWindow?: string | null;
  privateMode?: boolean;
  acceptNewHostKeys?: boolean;
}

export interface TmuxCcWindowState {
  windowId: string;
  name: string;
  active: boolean;
  activePaneId?: string | null;
  layout: TmuxLayoutNode;
  paneSessions: Record<string, string>;
}

export interface TmuxCcSessionState {
  ccId: string;
  hostId: string;
  hostLabel: string;
  tmuxSessionId: string;
  tmuxSessionName: string;
  readOnly: boolean;
  privateMode: boolean;
  ownerWindow?: string | null;
  connected: boolean;
  windows: TmuxCcWindowState[];
  exitReason?: string | null;
}

export interface TmuxCcEvent {
  kind: 'state' | 'exit' | string;
  state: TmuxCcSessionState;
}
