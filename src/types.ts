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
}

export interface AppearanceSettings {
  themeId: string;
  language: 'zh-CN' | 'en';
  sidebarCollapsed: boolean;
}

export interface AppSettings {
  terminal: TerminalSettings;
  appearance: AppearanceSettings;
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

export type SessionKind = 'local' | 'ssh';
export type SessionState = 'starting' | 'running' | 'exited' | 'failed' | 'closed';

export interface SessionInfo {
  sessionId: string;
  kind: SessionKind;
  title: string;
  shell: string;
  cwd: string | null;
  state: SessionState;
  exitCode: number | null;
  error: string | null;
  cols: number;
  rows: number;
  pid: number | null;
  createdAt: string;
}

export interface SessionEvent {
  sessionId: string;
  eventSeq: number;
  state: SessionState;
  exitCode: number | null;
  error: string | null;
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
}

export interface RuntimeMetrics {
  uptimeMs: number;
  rustRssMib: number;
  webkitRssMib: number;
  webkitProcs: number;
  totalRssMib: number;
}

export interface FlipErrorPayload {
  code: string;
  stage: string;
  messageKey: string;
  params: Record<string, string>;
  retryable: boolean;
  detail: string;
}

export type SplitDirection = 'horizontal' | 'vertical';

export interface PaneNode {
  kind: 'pane';
  id: string;
  sessionId: string;
  title: string;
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

export interface TabState {
  id: string;
  title: string;
  root: SplitNode;
  activePaneId: string;
}

export type NavSection =
  | 'terminals'
  | 'hosts'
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
