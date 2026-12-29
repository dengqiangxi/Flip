import { checkTransfer, recordTransfer, transferBatch } from './lib/sftpTransfer';
import { SftpConflictDialog } from './components/SftpConflictDialog';
import React, { Suspense, lazy, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { getCurrentWindow } from '@tauri-apps/api/window';
import type {
  AppSettings,
  AuthPromptRequest,
  AuthPromptResponse,
  BootstrapState,
  BroadcastTabState,
  CommandBlock,
  ConfirmCloseRequest,
  ConnectionLogEntry,
  ContainerTarget,
  EnvTag,
  FlipErrorPayload,
  SftpConflictEntry,
  SftpConflictPolicy,
  FaultHandoffBundle,
  GroupRecord,
  HostChainRecord,
  HostRecord,
  IdentityRecord,
  KnownHostRecord,
  LiveBlockSearchHit,
  McpApprovalDecision,
  McpApprovalRequest,
  NavSection,
  PaneNode,
  ParkedPaneEntry,
  PasteConfirmation,
  PortForwardState,
  SerialConnectRequest,
  SessionInfo,
  SftpTransferProgress,
  SnippetRecord,
  SplitDirection,
  SplitDropPlacement,
  SplitNode,
  SshConnectRequest,
  SshKeyRecord,
  TabState,
  ThemeDefinition,
  TmuxAttachConfig,
  TmuxCcSessionState,
  TmuxWorkspaceRestoreRef,
  TrzszProgressEvent,
  VaultStatus,
  WorkspacePresetRecord,
} from './types';
import { createTranslator, syncDocumentLanguage, type I18nKey } from './lib/i18n';
import { resolveBroadcastTypingPlan } from './lib/broadcastTyping';
import { findTmuxPaneIdForNode, reconcileTmuxCcTabs } from './lib/tmuxControlLayout';
import { matchSavedHostForSshUrl } from './lib/sshUrl';
import { useSshUrlHandler } from './hooks/useSshUrlHandler';
import { useToastNotifications } from './hooks/useToastNotifications';
import { useRecoveryOrchestrator } from './hooks/useRecoveryOrchestrator';
import { useResyncListeners } from './hooks/useResyncListeners';
import { Dialog } from './components/ui/Dialog';
import {
  applyApprovalSnapshot,
  enqueueMcpApproval,
  pruneExpiredMcpApprovals,
  removeMcpApprovalById,
  shouldSurfaceApprovalModal,
} from './lib/mcpApproval';
import {
  derivePaneAttention,
  selectNextWaitingTarget,
} from './lib/parkedPanes';
import { mergePortForwardStates } from './lib/portForwardState';
import {
  buildFaultHandoff,
  cancelTrzsz,
  checkCursorOutsideWindow,
  checkForUpdates,
  clipboardWriteText,
  closeSession,
  confirmAppExit,
  connectContainerSession,
  connectMoshSession,
  connectSerialSession,
  connectSshSession,
  createLocalSession,
  deleteWorkspacePreset,
  dispatchAutomatedInput,
  expandSnippetPreview,
  finishSmokeTest,
  getBootstrapState,
  getLiveWindowLayout,
  getRuntimeMetrics,
  getUptimeMs,
  icloudSyncNow,
  listGroups,
  listHostChains,
  listHosts,
  listIdentities,
  listKnownHosts,
  listPfRules,
  listPfStates,
  listSessions,
  listSnippets,
  listSshKeys,
  listThemes,
  listWorkspacePresets,
  mcpApprovePendingBatch,
  mcpDenyAllPendingApprovals,
  mcpListPendingApprovals,
  mcpRespondApproval,
  onAuthPromptRequested,
  onConfirmCloseRequested,
  onConnectionLog,
  onMcpApprovalRequested,
  onMcpApprovalResolved,
  onMcpApprovalResyncRequired,
  onMcpFocusSession,
  onMcpSessionOpened,
  onMcpSplitGroupOpened,
  onMenuAction,
  onPfState,
  onSessionStateChanged,
  onSettingsChanged,
  onVaultStatusChanged,
  onSftpProgress,
  onShellEvent,
  onTmuxCcState,
  onTrzszProgress,
  onTrzszRequested,
  openNewWindow,
  pickLocalPaths,
  reconnectSshSession,
  resizeSession,
  resolveHostConfig,
  respondAuthPrompt,
  respondTrzsz,
  saveLiveWindowLayout,
  saveSettings,
  saveWorkspace,
  saveWorkspacePreset,
  searchCommandHistory,
  searchLiveCommandBlocks,
  sendTerminalInput,
  setSessionPrivateMode,
  sftpClose,
  sftpOpen,
  showMainWindow,
  startPfRule,
  startSessionRecording,
  stopSessionRecording,
  tmuxCcAttach,
  tmuxCcDetach,
  tmuxCcKillPane,
  tmuxCcKillWindow,
  tmuxCcList,
  tmuxCcSplitPane,
  tmuxDetachSession,
  upsertRecordingGroup,
} from './lib/ipc';
import {
  DEFAULT_HIGHLIGHT_SETTINGS,
  extractSnippetCustomVars,
  isDangerousSnippet,
  posixQuotePath,
} from './lib/highlighter';
import { applyThemeCssVars, isLightTheme, UI_STYLE_PRESETS } from './lib/theme';
import { sanitizeAiCommandForInsert } from './lib/aiHelpers';
import { planPaletteHistoryInsert } from './lib/paletteSearch';
import { runLegacyPrivacyStorageCleanup } from './lib/privacy';
import { InlineBanner, ToastStack } from './components/ui/Controls';
import {
  countUnreadErrors,
  countUnreadNotifications,
} from './lib/notificationCenter';
import {
  CLOSE_CONFIRM_TIMEOUT_MS,
  closeTargetKey,
  isArmedCloseMatch,
  isArmedCloseTargetAlive,
  resolveCloseShortcutPane,
  shouldGuardBulkClose,
  shouldGuardPaneClose,
  shouldGuardTabClose,
  type ArmedCloseState,
} from './lib/closeGuard';
import { StatusBar } from './components/StatusBar';
import {
  DEFAULT_SHORTCUTS,
  formatShortcutDisplay,
  isNativeTerminalControlShortcut,
  matchesShortcut,
} from './lib/shortcuts';
import {
  getGroupMemberHosts,
  paginateHostsForSplit,
  type GroupConnectLayout,
} from './lib/hostUtils';
import {
  commandBlocksStore,
  connectionLogsStore,
  sessionInfoStore,
} from './state/terminalStores';
import {
  TerminalHostPoolProvider,
  type PooledTerminalDescriptor,
  type PooledTerminalSharedCallbacks,
} from './components/TerminalHostPool';
import {
  buildBalancedSplitTree,
  buildSplitRecordingLayout,
  collectPanes,
  cyclePaneId,
  equalizeSplits,
  findAdjacentPaneId,
  findPane,
  findSiblingPaneId,
  movePaneInSplit,
  nextUiId,
  persistWorkspaceSnapshot,
  type WorkspaceSaveTracker,
  parseWorkspaceLayout,
  recoverLiveWindowLayout,
  removePane,
  replacePaneSession,
  rotateSplitDirections,
  serializeLiveWindowLayout,
  serializeWorkspaceLayout,
  splitPane,
  splitPaneWithNode,
  updateSplitRatio,
  type PersistedLayoutNode,
} from './state/workspace';
import { Sidebar, inferEnvFromText, inferHostEnv } from './components/Sidebar';
import { TabBar } from './components/TabBar';
import { SplitView } from './components/SplitView';
import type { ClusterWorkbenchInitialDraft } from './components/ClusterView';
import type { PaletteCommand } from './components/CommandPalette';
import type { SettingsTab } from './components/SettingsModal';
import { ParkedPanesDock } from './components/ParkedPanesDock';
import type { TerminalPaneHandle } from './components/TerminalPane';

// Code-split non-boot views & heavy modals so cold launch only parses the terminal shell
const RecoveryStatusBar = lazy(() =>
  import('./components/RecoveryStatusBar').then((m) => ({ default: m.RecoveryStatusBar })),
);
const NotificationCenterDrawer = lazy(() =>
  import('./components/NotificationCenterDrawer').then((m) => ({
    default: m.NotificationCenterDrawer,
  })),
);
const SnippetRunModal = lazy(() =>
  import('./components/SnippetRunModal').then((m) => ({ default: m.SnippetRunModal })),
);
const BatchCommandBar = lazy(() =>
  import('./components/BatchCommandBar').then((m) => ({ default: m.BatchCommandBar })),
);
const CommandPalette = lazy(() =>
  import('./components/CommandPalette').then((m) => ({ default: m.CommandPalette })),
);
const PasteConfirmModal = lazy(() =>
  import('./components/PasteConfirmModal').then((m) => ({ default: m.PasteConfirmModal })),
);
const AuthPromptModal = lazy(() =>
  import('./components/AuthPromptModal').then((m) => ({ default: m.AuthPromptModal })),
);
const McpApprovalModal = lazy(() =>
  import('./components/McpApprovalModal').then((m) => ({ default: m.McpApprovalModal })),
);
const ApprovalDrawer = lazy(() =>
  import('./components/ApprovalDrawer').then((m) => ({ default: m.ApprovalDrawer })),
);
const PipTerminalOverlay = lazy(() =>
  import('./components/PipTerminalOverlay').then((m) => ({ default: m.PipTerminalOverlay })),
);
const LiveBlockSearchModal = lazy(() =>
  import('./components/LiveBlockSearchModal').then((m) => ({ default: m.LiveBlockSearchModal })),
);
const TmuxDrawer = lazy(() =>
  import('./components/TmuxDrawer').then((m) => ({ default: m.TmuxDrawer })),
);
const SettingsModal = lazy(() =>
  import('./components/SettingsModal').then((m) => ({ default: m.SettingsModal })),
);
const HostsView = lazy(() =>
  import('./components/HostsView').then((m) => ({ default: m.HostsView })),
);
const ClusterView = lazy(() =>
  import('./components/ClusterView').then((m) => ({ default: m.ClusterView })),
);
const AiOpsCenterView = lazy(() =>
  import('./components/AiOpsCenterView').then((m) => ({ default: m.AiOpsCenterView })),
);
const KeychainView = lazy(() =>
  import('./components/KeychainView').then((m) => ({ default: m.KeychainView })),
);
const KnownHostsView = lazy(() =>
  import('./components/KnownHostsView').then((m) => ({ default: m.KnownHostsView })),
);
const SnippetsView = lazy(() =>
  import('./components/SnippetsView').then((m) => ({ default: m.SnippetsView })),
);
const SftpView = lazy(() =>
  import('./components/SftpView').then((m) => ({ default: m.SftpView })),
);
const PortForwardView = lazy(() =>
  import('./components/PortForwardView').then((m) => ({ default: m.PortForwardView })),
);
const SessionLogsView = lazy(() =>
  import('./components/SessionLogsView').then((m) => ({ default: m.SessionLogsView })),
);
const HistoryModal = lazy(() =>
  import('./components/HistoryModal').then((m) => ({ default: m.HistoryModal })),
);
const AiAssistantModal = lazy(() =>
  import('./components/AiAssistantModal').then((m) => ({ default: m.AiAssistantModal })),
);

// Prefetch bootstrap state in parallel with React initial tree creation
const initialBootstrapPromise = getBootstrapState();

const WINDOW_SEARCH_PARAMS =
  typeof window !== 'undefined' ? new URLSearchParams(window.location.search) : null;
const IS_SECONDARY_WINDOW = WINDOW_SEARCH_PARAMS?.get('windowMode') === 'secondary';
const INITIAL_DETACH_SESSION_ID = WINDOW_SEARCH_PARAMS?.get('detachSession') || null;
const INITIAL_DETACH_TITLE = WINDOW_SEARCH_PARAMS?.get('detachTitle') || null;

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

const EMPTY_PALETTE_COMMANDS: PaletteCommand[] = [];
interface TabSplitViewportProps {
  tabId: string;
  node: SplitNode;
  activePaneId: string;
  zoomedPaneId: string | null;
  visible: boolean;
  searchOpen: boolean;
  envTag: EnvTag | null;
  hosts: HostRecord[];
  mcpClientName: string | null;
  broadcastState?: BroadcastTabState;
  isDragOver: boolean;
  draggingTabId: string | null;
  onDropTabToSplit: (
    targetTabId: string,
    sourceTabId: string,
    targetPaneId: string,
    placement: SplitDropPlacement,
  ) => void;
  sessions?: Record<string, SessionInfo>;
  connectionLogs?: Record<string, ConnectionLogEntry[]>;
  commandBlocks?: Record<string, CommandBlock[]>;
  settings: AppSettings;
  theme: ThemeDefinition;
  t: (key: I18nKey) => string;
  onFocusPane: (tabId: string, paneId: string) => void;
  onToggleZoomPane: (tabId: string, paneId: string) => void;
  onToggleBroadcastPane: (tabId: string, paneId: string) => void;
  onBroadcastInput: (tabId: string, sourcePaneId: string, data: string | Uint8Array) => void;
  onResizeSplit: (tabId: string, splitId: string, ratio: number) => void;
  onCloseSearch: () => void;
  onRequestPasteConfirm: (req: PasteConfirmation) => void;
  onReopenPane: (paneId: string) => void;
  onReconnectSsh: (sessionId: string) => void;
  onClosePane: (paneId: string) => void;
  onOpenSftp: (hostId: string, sessionId: string, cwd?: string | null) => void;
  onConfirmPendingTmuxRestore: (paneId: string, ref: TmuxWorkspaceRestoreRef) => void;
  onOpenTmuxAttach: (
    hostId: string,
    attach: TmuxAttachConfig,
    opts?: { privateMode?: boolean; controlMode?: boolean; sourceSessionId?: string | null },
  ) => void;
  onFocusExistingSession: (sessionId: string) => void;
  onToggleRecording: (sessionId: string) => void;
  onTogglePrivateMode: (sessionId: string) => void;
  onSplitRight: (tabId: string) => void;
  onSplitDown: (tabId: string) => void;
  onParkPane: (paneId: string, tabId: string) => void;
  onFloatPipPane: (tabId: string, paneId: string) => void;
  onOpenSearch: () => void;
  onBell: (sessionId: string) => void;
  onBackgroundOutput: (sessionId: string) => void;
  onNotify: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onExplainError: (structuredContext: string) => void;
  onFaultHandoff: (bundle: FaultHandoffBundle) => void;
  onSnippetSaved: () => void;
  onRegisterHandle: (sessionId: string, handle: TerminalPaneHandle | null) => void;
  onFirstOutput: (sessionId: string) => void;
}

const TabSplitViewport = React.memo<TabSplitViewportProps>(
  ({
    tabId,
    node,
    activePaneId,
    zoomedPaneId,
    visible,
    searchOpen,
    envTag,
    hosts,
    mcpClientName,
    broadcastState,
    isDragOver,
    draggingTabId,
    onDropTabToSplit,
    sessions,
    connectionLogs,
    commandBlocks,
    settings,
    theme,
    t,
    onFocusPane,
    onToggleZoomPane,
    onToggleBroadcastPane,
    onBroadcastInput,
    onResizeSplit,
    onCloseSearch,
    onRequestPasteConfirm,
    onReopenPane,
    onReconnectSsh,
    onClosePane,
    onOpenSftp,
    onConfirmPendingTmuxRestore,
    onOpenTmuxAttach,
    onFocusExistingSession,
    onToggleRecording,
    onTogglePrivateMode,
    onSplitRight,
    onSplitDown,
    onParkPane,
    onFloatPipPane,
    onOpenSearch,
    onBell,
    onBackgroundOutput,
    onNotify,
    onExplainError,
    onFaultHandoff,
    onSnippetSaved,
    onRegisterHandle,
    onFirstOutput,
  }) => {
    const handleDrop = useCallback(
      (sourceTabId: string, targetPaneId: string, placement: SplitDropPlacement) =>
        onDropTabToSplit(tabId, sourceTabId, targetPaneId, placement),
      [onDropTabToSplit, tabId],
    );
    const handleFocus = useCallback(
      (paneId: string) => onFocusPane(tabId, paneId),
      [onFocusPane, tabId],
    );
    const handleToggleZoom = useCallback(
      (paneId: string) => onToggleZoomPane(tabId, paneId),
      [onToggleZoomPane, tabId],
    );
    const handleToggleBroadcast = useCallback(
      (paneId: string) => onToggleBroadcastPane(tabId, paneId),
      [onToggleBroadcastPane, tabId],
    );
    const handleBroadcast = useCallback(
      (sourcePaneId: string, data: string | Uint8Array) =>
        onBroadcastInput(tabId, sourcePaneId, data),
      [onBroadcastInput, tabId],
    );
    const handleResize = useCallback(
      (splitId: string, ratio: number) => onResizeSplit(tabId, splitId, ratio),
      [onResizeSplit, tabId],
    );
    const handleSplitR = useCallback(() => onSplitRight(tabId), [onSplitRight, tabId]);
    const handleSplitD = useCallback(() => onSplitDown(tabId), [onSplitDown, tabId]);
    const handlePark = useCallback(
      (paneId: string) => onParkPane(paneId, tabId),
      [onParkPane, tabId],
    );
    const handleFloatPip = useCallback(
      (paneId: string) => onFloatPipPane(tabId, paneId),
      [onFloatPipPane, tabId],
    );

    return (
      <div className="tab-viewport" style={{ display: visible ? 'flex' : 'none' }}>
        <SplitView
          node={node}
          activePaneId={activePaneId}
          zoomedPaneId={zoomedPaneId}
          isTabActive={visible}
          searchOpen={searchOpen}
          envTag={envTag}
          hosts={hosts}
          mcpClientName={mcpClientName}
          broadcastState={broadcastState}
          isDragOver={isDragOver}
          draggingTabId={draggingTabId}
          onDropTabToSplit={handleDrop}
          sessions={sessions}
          connectionLogs={connectionLogs}
          commandBlocks={commandBlocks}
          settings={settings}
          theme={theme}
          t={t}
          onFocusPane={handleFocus}
          onToggleZoomPane={handleToggleZoom}
          onToggleBroadcastPane={handleToggleBroadcast}
          onBroadcastInput={handleBroadcast}
          onResizeSplit={handleResize}
          onCloseSearch={onCloseSearch}
          onRequestPasteConfirm={onRequestPasteConfirm}
          onReopenPane={onReopenPane}
          onReconnectSsh={onReconnectSsh}
          onClosePane={onClosePane}
          onOpenSftp={onOpenSftp}
          onConfirmPendingTmuxRestore={onConfirmPendingTmuxRestore}
          onOpenTmuxAttach={onOpenTmuxAttach}
          onFocusExistingSession={onFocusExistingSession}
          onToggleRecording={onToggleRecording}
          onTogglePrivateMode={onTogglePrivateMode}
          onSplitRight={handleSplitR}
          onSplitDown={handleSplitD}
          onParkPane={handlePark}
          onFloatPipPane={handleFloatPip}
          onOpenSearch={onOpenSearch}
          onBell={onBell}
          onBackgroundOutput={onBackgroundOutput}
          onNotify={onNotify}
          onExplainError={onExplainError}
          onFaultHandoff={onFaultHandoff}
          onSnippetSaved={onSnippetSaved}
          onRegisterHandle={onRegisterHandle}
          onFirstOutput={onFirstOutput}
        />
      </div>
    );
  },
);
TabSplitViewport.displayName = 'TabSplitViewport';

export const App: React.FC = () => {
  const [bootstrap, setBootstrap] = useState<BootstrapState | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [themes, setThemes] = useState<ThemeDefinition[]>([]);
  const [vault, setVault] = useState<VaultStatus | null>(null);

  const [tabs, setTabs] = useState<TabState[]>([]);
  const [activeTabId, setActiveTabId] = useState<string>('');
  const [sessions, setSessions] = useState<Record<string, SessionInfo>>({});
  const [connectionLogs, setConnectionLogs] = useState<Record<string, ConnectionLogEntry[]>>({});
  const [pipCollapsed, setPipCollapsed] = useState(false);
  const [activeSection, setActiveSection] = useState<NavSection>('terminals');

  useLayoutEffect(() => {
    sessionInfoStore.syncRecord(sessions);
  }, [sessions]);

  useLayoutEffect(() => {
    connectionLogsStore.syncRecord(connectionLogs);
  }, [connectionLogs]);

  // M2 entities
  const [hosts, setHosts] = useState<HostRecord[]>([]);
  const [groups, setGroups] = useState<GroupRecord[]>([]);
  const [identities, setIdentities] = useState<IdentityRecord[]>([]);
  const [sshKeys, setSshKeys] = useState<SshKeyRecord[]>([]);
  const [knownHosts, setKnownHosts] = useState<KnownHostRecord[]>([]);
  const [snippets, setSnippets] = useState<SnippetRecord[]>([]);
  const [hostChains, setHostChains] = useState<HostChainRecord[]>([]);
  const [lastQuickConnect, setLastQuickConnect] = useState<string | null>(null);
  const [pendingClusterDraft, setPendingClusterDraft] =
    useState<ClusterWorkbenchInitialDraft | null>(null);
  const [clusterMounted, setClusterMounted] = useState(false);
  const [aiOpsMounted, setAiOpsMounted] = useState(false);

  useEffect(() => {
    if (activeSection === 'cluster') {
      setClusterMounted(true);
    } else if (activeSection === 'aiOps') {
      setAiOpsMounted(true);
    }
  }, [activeSection]);

  // Interactive prompt queue (HostKey / Passphrase / Password / KbdInt / AuthMethod)
  const [promptQueue, setPromptQueue] = useState<AuthPromptRequest[]>([]);
  // Buffer prompts that arrive from fast localhost/LAN SSH connections before `invoke(connectSshSession)`
  // resolves and registers the session in `sessionsRef.current` (prevents silently dropping ChooseKey/HostKey).
  const pendingEarlyPromptsRef = useRef<Map<string, { reqs: AuthPromptRequest[]; at: number }>>(
    new Map(),
  );
  const flushEarlyPromptsForSession = useCallback((sessionId: string) => {
    const entry = pendingEarlyPromptsRef.current.get(sessionId);
    if (!entry) return;
    pendingEarlyPromptsRef.current.delete(sessionId);
    if (entry.reqs.length > 0) {
      setPromptQueue((prev) => {
        const existing = new Set(prev.map((p) => p.requestId));
        const toAdd = entry.reqs.filter((r) => !existing.has(r.requestId));
        return toAdd.length > 0 ? [...prev, ...toAdd] : prev;
      });
    }
  }, []);
  // M6 / v0.5 interactive MCP authorization & write-operation confirmation queue (authoritative snapshotVersion)
  const [mcpApprovalQueue, setMcpApprovalQueue] = useState<McpApprovalRequest[]>([]);
  const approvalSnapshotVersionRef = useRef<number>(0);
  const snapshotFetch = useRef({running: false, requested: false});
  const refreshApprovals = useCallback(() => {
    if (IS_SECONDARY_WINDOW) return;
    const fetch = snapshotFetch.current;
    fetch.requested = true;
    if (fetch.running) return;
    fetch.running = true;
    void (async () => {
      try {
        while (fetch.requested) {
          fetch.requested = false;
          const snap = await mcpListPendingApprovals();
          const version = approvalSnapshotVersionRef.current;
          if (snap.snapshotVersion < version) continue;
          approvalSnapshotVersionRef.current = snap.snapshotVersion;
          setMcpApprovalQueue(prev => applyApprovalSnapshot(version, prev, snap).queue);
        }
      } catch (err) {
        console.warn('[flip] Failed to refresh approvals', err);
      } finally {
        fetch.running = false;
      }
    })();
  }, []);
  const acceptApprovalEvent = useCallback((version: number) => {
    if (IS_SECONDARY_WINDOW) return false;
    if (!version) return true;
    const previous = approvalSnapshotVersionRef.current;
    if (version <= previous) return false;
    if (version > previous + 1) refreshApprovals();
    approvalSnapshotVersionRef.current = version;
    return true;
  }, [refreshApprovals]);
  const [minimizedApprovalIds, setMinimizedApprovalIds] = useState<Set<string>>(() => new Set());
  const [inspectedApprovalId, setInspectedApprovalId] = useState<string | null>(null);
  const [approvalDrawerOpen, setApprovalDrawerOpen] = useState(false);

  // M3 state: Shell Integration blocks, SFTP transfers, PF runtime states, History modal
  const [commandBlocks, setCommandBlocks] = useState<Record<string, CommandBlock[]>>({});
  useLayoutEffect(() => {
    commandBlocksStore.syncRecord(commandBlocks);
  }, [commandBlocks]);
  const [liveBlockSearchOpen, setLiveBlockSearchOpen] = useState(false);
  const [tmuxModalTarget, setTmuxModalTarget] = useState<{
    hostId: string;
    hostLabel?: string;
    sourceSessionId?: string | null;
    sourcePrivateMode?: boolean;
    initialOpenCreate?: boolean;
  } | null>(null);
  const pendingBlockCardRef = useRef<{ sessionId: string; blockId: string } | null>(null);
  const [sftpTransfers, setSftpTransfers] = useState<Record<string, SftpTransferProgress>>({});
  const [pfStates, setPfStates] = useState<Record<string, PortForwardState>>({});
  const handlePfStatesLoaded = useCallback((list: PortForwardState[]) => {
    setPfStates((prev) => mergePortForwardStates(prev, list));
  }, []);
  const [pendingSftpOpen, setPendingSftpOpen] = useState<{
    hostId?: string;
    reuseSessionId?: string;
    remotePath?: string;
  } | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [aiModalOpen, setAiModalOpen] = useState(false);
  const [aiInitialSelection, setAiInitialSelection] = useState('');
  const [aiInitialHandoff, setAiInitialHandoff] = useState<FaultHandoffBundle | null>(null);

  const [searchOpen, setSearchOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const settingsMountedRef = useRef(false);
  if (settingsOpen) settingsMountedRef.current = true;
  const liveBlockSearchMountedRef = useRef(false);
  if (liveBlockSearchOpen) liveBlockSearchMountedRef.current = true;
  const approvalDrawerMountedRef = useRef(false);
  if (!IS_SECONDARY_WINDOW && approvalDrawerOpen) approvalDrawerMountedRef.current = true;
  const paletteMountedRef = useRef(false);
  if (paletteOpen) paletteMountedRef.current = true;
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('appearance');
  const [pasteRequest, setPasteRequest] = useState<PasteConfirmation | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [zoomedPaneByTab, setZoomedPaneByTab] = useState<Record<string, string | null>>({});
  const [broadcastByTab, setBroadcastByTab] = useState<Record<string, BroadcastTabState>>({});
  const [broadcastProdConfirmTabId, setBroadcastProdConfirmTabId] = useState<string | null>(null);
  const [privateStopRecSessionId, setPrivateStopRecSessionId] = useState<string | null>(null);
  const [batchBarOpen, setBatchBarOpen] = useState(false);
  const [snippetToRun, setSnippetToRun] = useState<SnippetRecord | null>(null);
  const [workspacePresets, setWorkspacePresets] = useState<WorkspacePresetRecord[]>([]);
  const [savePresetOpen, setSavePresetOpen] = useState(false);
  const [savePresetName, setSavePresetName] = useState('');
  const [isDragOverTerminal, setIsDragOverTerminal] = useState(false);
  const [draggingTabId, setDraggingTabId] = useState<string | null>(null);
  const [tabDragHoverPane, setTabDragHoverPane] = useState<{
    targetTabId: string;
    targetPaneId: string;
    placement: SplitDropPlacement;
  } | null>(null);
  const draggingTabIdRef = useRef<string | null>(null);
  const tabDropHandledRef = useRef<boolean>(false);
  const [tabDragOutsideWindow, setTabDragOutsideWindow] = useState(false);
  const nativeFileDragRef = useRef(false);
  const [armedClose, setArmedClose] = useState<ArmedCloseState | null>(null);
  const armedCloseRef = useRef<ArmedCloseState | null>(null);
  armedCloseRef.current = armedClose;
  const [trzszProgress, setTrzszProgress] = useState<TrzszProgressEvent | null>(null);
  const [fontZoomHud, setFontZoomHud] = useState<string | null>(null);
  const [confirmCloseReq, setConfirmCloseReq] = useState<ConfirmCloseRequest | null>(null);
  const [confirmCloseDontAsk, setConfirmCloseDontAsk] = useState(false);
  const [closedTabsCount, setClosedTabsCount] = useState(0);
  const [parkedPanes, setParkedPanes] = useState<ParkedPaneEntry[]>([]);
  const [parkedDockOpen, setParkedDockOpen] = useState(false);
  const [pipPane, setPipPane] = useState<ParkedPaneEntry | null>(null);

  const parkedPanesRef = useRef<ParkedPaneEntry[]>([]);
  parkedPanesRef.current = parkedPanes;
  const pipPaneRef = useRef<ParkedPaneEntry | null>(null);
  pipPaneRef.current = pipPane;
  const acknowledgedAttentionRef = useRef<Record<string, number>>({});

  const fontZoomTimerRef = useRef<number | null>(null);
  const lastMenuShortcutRef = useRef<{ key: string; at: number }>({ key: '', at: 0 });
  const lastBroadcastErrRef = useRef<{ code: string; at: number }>({ code: '', at: 0 });
  const closedTabsRef = useRef<
    Array<{ title: string; hostId?: string | null; kind: string }>
  >([]);
  const paneHandlesRef = useRef<Map<string, TerminalPaneHandle>>(new Map());
  const sessionEventSeqRef = useRef<Map<string, number>>(new Map());
  const firstOutputPromiseRef = useRef<{ resolve?: (sid: string) => void }>({});
  const visibleMsRef = useRef<number>(0);
  const windowRevealedRef = useRef(false);
  const smokeStartedRef = useRef(false);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const sessionsRef = useRef(sessions);
  sessionsRef.current = sessions;
  const hostsRef = useRef(hosts);
  hostsRef.current = hosts;
  const activeTabIdRef = useRef(activeTabId);
  activeTabIdRef.current = activeTabId;
  const activeSectionRef = useRef(activeSection);
  activeSectionRef.current = activeSection;
  const tabsRef = useRef(tabs);
  tabsRef.current = tabs;
  const zoomedPaneByTabRef = useRef(zoomedPaneByTab);
  zoomedPaneByTabRef.current = zoomedPaneByTab;
  const workspaceSaveTrackerRef = useRef<WorkspaceSaveTracker>({
    lastSavedJson: null,
    lastErrorToastAt: 0,
  });
  const liveLayoutSeqRef = useRef<number>(0);
  const lastSavedLiveLayoutJsonRef = useRef<string | null>(null);
  const liveLayoutHydratedRef = useRef<boolean>(false);
  const tabRecordingGroupRef = useRef<
    Map<
      string,
      {
        groupId: string;
        signature: string;
        paneLogs: Map<string, { logId: string; title: string }>;
      }
    >
  >(new Map());
  const autoSyncTriggeredRef = useRef(false);
  const autoUpdateCheckedRef = useRef(false);

  const activeTheme = useMemo<ThemeDefinition | null>(() => {
    if (!themes.length) return null;
    const id = settings?.appearance.themeId;
    return themes.find((th) => th.id === id) ?? themes[0];
  }, [themes, settings?.appearance.themeId]);

  const activeLocale = settings?.appearance.language ?? 'zh-CN';

  useEffect(() => {
    syncDocumentLanguage(activeLocale);
  }, [activeLocale]);

  const t = useMemo(
    () => createTranslator(activeLocale),
    [activeLocale],
  );
  const tRef = useRef(t);
  tRef.current = t;

  const {
    toasts,
    notifications,
    notifDrawerOpen,
    setNotifDrawerOpen,
    dismissToast,
    pauseToast,
    resumeToast,
    pushToast,
    handleToggleNotifDrawer,
    clearNotifications,
  } = useToastNotifications(activeSectionRef);
  const notifDrawerMountedRef = useRef(false);
  if (notifDrawerOpen) notifDrawerMountedRef.current = true;
  const batchBarMountedRef = useRef(false);
  if (activeSection === 'terminals' && batchBarOpen) batchBarMountedRef.current = true;

  const {
    recoveryEvent,
    recoveryRetryBusy,
    recoveryHostBusy,
    recoveryHostErrors,
    handleRetryFailedRecovery,
    handleAuthRecoveryHost,
    handleDismissRecovery,
  } = useRecoveryOrchestrator(IS_SECONDARY_WINDOW, pushToast);

  const handleSessionsResyncSnapshot = useCallback((list: SessionInfo[]) => {
    setSessions((prev) => {
      const next: Record<string, SessionInfo> = { ...prev };
      for (const info of list) {
        next[info.sessionId] = info;
      }
      sessionsRef.current = next;
      return next;
    });
  }, []);

  useResyncListeners(handleSessionsResyncSnapshot, handlePfStatesLoaded);

  const { pendingSshUrl, dismissPendingSshUrl } = useSshUrlHandler(
    !IS_SECONDARY_WINDOW && Boolean(bootstrap),
  );

  useEffect(() => {
    if (!activeTheme) return;
    applyThemeCssVars(activeTheme, settings?.appearance, settings?.terminal);
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-contrast: more)');
    const onContrastChange = () => {
      applyThemeCssVars(activeTheme, settings?.appearance, settings?.terminal);
    };
    mq.addEventListener('change', onContrastChange);
    return () => {
      mq.removeEventListener('change', onContrastChange);
    };
  }, [activeTheme, settings?.appearance, settings?.terminal]);

  const refreshEntities = useCallback(async () => {
    try {
      const [h, g, id, k, kh, sn, ch, pr] = await Promise.all([
        listHosts(),
        listGroups(),
        listIdentities(),
        listSshKeys(),
        listKnownHosts(),
        listSnippets(),
        listHostChains(),
        listWorkspacePresets(),
      ]);
      setHosts(h);
      setGroups(g);
      setIdentities(id);
      setSshKeys(k);
      setKnownHosts(kh);
      setSnippets(sn);
      setHostChains(ch);
      setWorkspacePresets(pr);
    } catch {
      // ignore transient errors during boot
    }
  }, []);

  const estimateViewportGrid = useCallback((): { cols: number; rows: number } => {
    const stage = document.querySelector('.viewport-frame') as HTMLElement | null;
    const width = stage?.clientWidth || Math.max(320, window.innerWidth - 72);
    const height = stage?.clientHeight || Math.max(240, window.innerHeight - 92);
    const rootStyle = getComputedStyle(document.documentElement);
    const fontSize = parseFloat(rootStyle.getPropertyValue('--term-font-size')) || 13.5;
    const charW = fontSize * 0.605;
    const lineH = fontSize * 1.38;
    const cols = Math.max(20, Math.min(300, Math.floor((width - 28) / charW)));
    const rows = Math.max(8, Math.min(120, Math.floor((height - 56) / lineH)));
    return { cols, rows };
  }, []);

  const spawnLocalPane = useCallback(
    async (dims?: {
      cols?: number;
      rows?: number;
      cwd?: string | null;
      privateMode?: boolean;
    }): Promise<{
      pane: PaneNode;
      info: SessionInfo;
    }> => {
      const target = dims?.cols && dims?.rows ? dims : estimateViewportGrid();
      const info = await createLocalSession({
        cols: target.cols,
        rows: target.rows,
        cwd: dims?.cwd ?? null,
        privateMode: dims?.privateMode ?? false,
      });
      setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
      const pane: PaneNode = {
        kind: 'pane',
        id: nextUiId('pane'),
        sessionId: info.sessionId,
        title: info.title,
      };
      return { pane, info };
    },
    [estimateViewportGrid],
  );

  const openSshTab = useCallback(
    async (request: SshConnectRequest) => {
      const info = await connectSshSession(request);
      sessionsRef.current = { ...sessionsRef.current, [info.sessionId]: info };
      setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
      setConnectionLogs((prev) => ({ ...prev, [info.sessionId]: prev[info.sessionId] ?? [] }));
      flushEarlyPromptsForSession(info.sessionId);
      const matchedHost = request.hostId ? hosts.find((h) => h.id === request.hostId) : undefined;
      const pane: PaneNode = {
        kind: 'pane',
        id: nextUiId('pane'),
        sessionId: info.sessionId,
        title: info.title,
      };
      const tab: TabState = {
        id: nextUiId('tab'),
        title: request.tmuxAttach
          ? `${info.title} · tmux:${request.tmuxAttach.sessionName}`
          : info.title,
        root: pane,
        activePaneId: pane.id,
        envTag: matchedHost
          ? inferHostEnv(matchedHost)
          : inferEnvFromText(`${request.quickConnect ?? ''} ${info.title}`),
      };
      setTabs((prev) => [...prev, tab]);
      setActiveTabId(tab.id);
      setActiveSection('terminals');
    },
    [hosts, flushEarlyPromptsForSession],
  );

  const closeSessionsRef = useRef<(ids: string[]) => void>(() => {});
  const tmuxCcSeqRef = useRef<Map<string, number>>(new Map());

  const applyTmuxCcSessionState = useCallback(
    async (ccState: TmuxCcSessionState, kind: 'state' | 'exit' | string) => {
      const nextSeq = (tmuxCcSeqRef.current.get(ccState.ccId) ?? 0) + 1;
      tmuxCcSeqRef.current.set(ccState.ccId, nextSeq);

      if (kind !== 'exit' && ccState.connected) {
        const neededIds: string[] = [];
        for (const win of ccState.windows) {
          for (const sid of Object.values(win.paneSessions)) {
            if (!sessionsRef.current[sid]) neededIds.push(sid);
          }
        }
        if (neededIds.length > 0) {
          try {
            const allSessions = await listSessions();
            const map: Record<string, SessionInfo> = { ...sessionsRef.current };
            for (const s of allSessions) {
              map[s.sessionId] = s;
            }
            sessionsRef.current = map;
            setSessions(map);
          } catch {
            // best-effort hydration
          }
        }
      }

      // Drop stale event if a newer state/exit arrived while awaiting listSessions()
      if (tmuxCcSeqRef.current.get(ccState.ccId) !== nextSeq) {
        return;
      }

      const host = hostsRef.current.find((h) => h.id === ccState.hostId);
      const envTag = host ? inferHostEnv(host) : null;

      const reconciled = reconcileTmuxCcTabs(tabsRef.current, ccState, kind, envTag);
      tabsRef.current = reconciled.nextTabs;
      setTabs((prev) => reconcileTmuxCcTabs(prev, ccState, kind, envTag).nextTabs);

      if (reconciled.removedSessionIds.length > 0) {
        closeSessionsRef.current(reconciled.removedSessionIds);
      }
      if (reconciled.activateTabId) {
        setActiveTabId(reconciled.activateTabId);
        setActiveSection('terminals');
      } else if (
        reconciled.removedTabIds.length > 0 &&
        reconciled.removedTabIds.includes(activeTabIdRef.current)
      ) {
        const fallback = reconciled.nextTabs[reconciled.nextTabs.length - 1];
        setActiveTabId(fallback?.id ?? '');
      }

      if (kind === 'exit') {
        tmuxCcSeqRef.current.delete(ccState.ccId);
        pushToast(
          `${t('tmux.ccDetachedToast')}: ${ccState.hostLabel} (${ccState.tmuxSessionName})`,
          'info',
        );
      }
    },
    [pushToast, t],
  );

  const applyTmuxCcSessionStateRef = useRef(applyTmuxCcSessionState);
  applyTmuxCcSessionStateRef.current = applyTmuxCcSessionState;

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    void onTmuxCcState((ev) => {
      if (!active) return;
      void applyTmuxCcSessionStateRef.current(ev.state, ev.kind);
    })
      .then((fn) => {
        if (!active) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const handleAttachTmuxSession = useCallback(
    async (
      hostId: string,
      attach: TmuxAttachConfig,
      opts?: { privateMode?: boolean; controlMode?: boolean; sourceSessionId?: string | null },
    ) => {
      try {
        const target = estimateViewportGrid();
        if (opts?.controlMode) {
          const ccState = await tmuxCcAttach({
            hostId,
            sourceSessionId: opts.sourceSessionId ?? null,
            attach,
            cols: target.cols,
            rows: target.rows,
            privateMode: Boolean(opts?.privateMode),
          });
          await applyTmuxCcSessionState(ccState, 'state');
          pushToast(
            `${t('tmux.ccAttachedToast')}: ${ccState.hostLabel} (${ccState.tmuxSessionName})`,
            'ok',
          );
          return;
        }
        await openSshTab({
          hostId,
          cols: target.cols,
          rows: target.rows,
          enableShellIntegration: false,
          privateMode: Boolean(opts?.privateMode),
          tmuxAttach: attach,
        });
      } catch (err) {
        pushToast(
          (err as { detail?: string })?.detail || String(err),
          'danger',
        );
      }
    },
    [applyTmuxCcSessionState, estimateViewportGrid, openSshTab, pushToast, t],
  );

  const handleConnectHostEntry = useCallback(
    async (host: HostRecord) => {
      let effectiveTmux = host.sshConfig.tmux ?? null;
      try {
        const merged = await resolveHostConfig(host.id);
        effectiveTmux = merged.tmux ?? effectiveTmux;
      } catch {
        // Fallback to direct host config if resolve fails
      }
      const mode = effectiveTmux?.autoAttachMode ?? 'off';
      if (
        mode === 'attach_or_create' &&
        host.effectiveProtectionMode !== 'strict_readonly' &&
        effectiveTmux?.defaultSessionName?.trim()
      ) {
        await handleAttachTmuxSession(host.id, {
          sessionName: effectiveTmux.defaultSessionName.trim(),
          socketName: effectiveTmux.socketName ?? null,
          readOnly: false,
          createIfMissing: true,
          intent: 'manual_initial',
        });
        return;
      }
      await openSshTab({ hostId: host.id });
      if (mode === 'prompt') {
        setTmuxModalTarget({
          hostId: host.id,
          hostLabel: host.label,
        });
      }
    },
    [handleAttachTmuxSession, openSshTab],
  );

  const handleOpenHostInActiveSplit = useCallback(
    async (host: HostRecord, direction: SplitDirection) => {
      const tid = activeTabId;
      const targetTab = tabsRef.current.find((tb) => tb.id === tid);
      if (!targetTab) {
        await handleConnectHostEntry(host);
        return;
      }
      const activePane =
        findPane(targetTab.root, targetTab.activePaneId) ?? collectPanes(targetTab.root)[0];
      const liveDims = activePane
        ? paneHandlesRef.current.get(activePane.sessionId)?.getDimensions()
        : undefined;
      const fallbackDims = estimateViewportGrid();
      const curCols = liveDims?.cols || fallbackDims.cols;
      const curRows = liveDims?.rows || fallbackDims.rows;
      const targetCols =
        direction === 'horizontal' ? Math.max(10, Math.floor((curCols - 1) / 2)) : curCols;
      const targetRows =
        direction === 'vertical' ? Math.max(4, Math.floor((curRows - 2) / 2)) : curRows;

      if (activePane) {
        void resizeSession(activePane.sessionId, targetCols, targetRows).catch(() => {});
      }

      try {
        const info = await connectSshSession({
          hostId: host.id,
          cols: targetCols,
          rows: targetRows,
        });
        sessionsRef.current = { ...sessionsRef.current, [info.sessionId]: info };
        setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
        setConnectionLogs((prev) => ({ ...prev, [info.sessionId]: prev[info.sessionId] ?? [] }));
        flushEarlyPromptsForSession(info.sessionId);
        const pane: PaneNode = {
          kind: 'pane',
          id: nextUiId('pane'),
          sessionId: info.sessionId,
          title: info.title,
        };
        setZoomedPaneByTab((prev) => (prev[tid] ? { ...prev, [tid]: null } : prev));
        setTabs((prev) =>
          prev.map((tb) => {
            if (tb.id !== tid) return tb;
            const hostEnv = inferHostEnv(host);
            const nextEnv =
              tb.envTag === 'prod' || hostEnv === 'prod' ? 'prod' : (tb.envTag ?? hostEnv);
            return {
              ...tb,
              envTag: nextEnv,
              root: splitPane(tb.root, tb.activePaneId, direction, pane),
              activePaneId: pane.id,
            };
          }),
        );
        setActiveTabId(tid);
        setActiveSection('terminals');
      } catch (err) {
        pushToast((err as { detail?: string })?.detail || String(err), 'danger');
      }
    },
    [activeTabId, handleConnectHostEntry, estimateViewportGrid, flushEarlyPromptsForSession, pushToast],
  );

  const handleConnectHostsLayout = useCallback(
    async (
      targetHosts: HostRecord[],
      opts: { layout: GroupConnectLayout; title?: string },
    ) => {
      if (targetHosts.length === 0) {
        pushToast(t('hosts.groupEmptyToast'), 'info');
        return;
      }
      if (targetHosts.length === 1) {
        await handleConnectHostEntry(targetHosts[0]);
        return;
      }

      const fallbackDims = estimateViewportGrid();
      const baseTitle = opts.title?.trim() || `${targetHosts.length} hosts`;

      if (opts.layout === 'tabs') {
        const createdTabs: TabState[] = [];
        let failedCount = 0;
        const chunks = paginateHostsForSplit(targetHosts, 6);
        for (const chunk of chunks) {
          const settled = await Promise.allSettled(
            chunk.map((h) =>
              connectSshSession({
                hostId: h.id,
                cols: fallbackDims.cols,
                rows: fallbackDims.rows,
              }).then((info) => ({ host: h, info })),
            ),
          );
          for (const res of settled) {
            if (res.status === 'fulfilled') {
              const { host, info } = res.value;
              sessionsRef.current = { ...sessionsRef.current, [info.sessionId]: info };
              setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
              setConnectionLogs((prev) => ({
                ...prev,
                [info.sessionId]: prev[info.sessionId] ?? [],
              }));
              flushEarlyPromptsForSession(info.sessionId);
              const pane: PaneNode = {
                kind: 'pane',
                id: nextUiId('pane'),
                sessionId: info.sessionId,
                title: info.title,
              };
              createdTabs.push({
                id: nextUiId('tab'),
                title: info.title,
                root: pane,
                activePaneId: pane.id,
                envTag: inferHostEnv(host),
              });
            } else {
              failedCount += 1;
            }
          }
        }
        if (createdTabs.length > 0) {
          setTabs((prev) => [...prev, ...createdTabs]);
          setActiveTabId(createdTabs[0].id);
          setActiveSection('terminals');
          pushToast(
            `${t('hosts.groupConnectStarted')}: ${createdTabs.length}${failedCount > 0 ? ` (${failedCount} failed)` : ''}`,
            failedCount > 0 ? 'warn' : 'ok',
          );
        } else {
          pushToast(`${t('hosts.groupConnectStarted')}: 0/${targetHosts.length}`, 'danger');
        }
        return;
      }

      const pages = paginateHostsForSplit(targetHosts, 6);
      const createdTabs: TabState[] = [];
      let connectedTotal = 0;
      let failedCount = 0;

      for (let pageIdx = 0; pageIdx < pages.length; pageIdx += 1) {
        const page = pages[pageIdx];
        const colsPerPane =
          opts.layout === 'horizontal'
            ? Math.max(20, Math.floor(fallbackDims.cols / page.length))
            : opts.layout === 'grid' && page.length > 1
              ? Math.max(24, Math.floor(fallbackDims.cols / Math.ceil(page.length / 2)))
              : fallbackDims.cols;
        const rowsPerPane =
          opts.layout === 'vertical'
            ? Math.max(8, Math.floor(fallbackDims.rows / page.length))
            : opts.layout === 'grid' && page.length > 2
              ? Math.max(10, Math.floor(fallbackDims.rows / 2))
              : fallbackDims.rows;

        const settled = await Promise.allSettled(
          page.map((h) =>
            connectSshSession({
              hostId: h.id,
              cols: colsPerPane,
              rows: rowsPerPane,
            }).then((info) => ({ host: h, info })),
          ),
        );

        const panes: PaneNode[] = [];
        const envs: EnvTag[] = [];
        for (const res of settled) {
          if (res.status === 'fulfilled') {
            const { host, info } = res.value;
            sessionsRef.current = { ...sessionsRef.current, [info.sessionId]: info };
            setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
            setConnectionLogs((prev) => ({
              ...prev,
              [info.sessionId]: prev[info.sessionId] ?? [],
            }));
            flushEarlyPromptsForSession(info.sessionId);
            panes.push({
              kind: 'pane',
              id: nextUiId('pane'),
              sessionId: info.sessionId,
              title: info.title,
            });
            envs.push(inferHostEnv(host));
            connectedTotal += 1;
          } else {
            failedCount += 1;
          }
        }

        if (panes.length > 0) {
          const derivedEnv: EnvTag | undefined = envs.includes('prod')
            ? 'prod'
            : envs.includes('staging')
              ? 'staging'
              : envs.includes('dev')
                ? 'dev'
                : envs[0];
          const tabTitle =
            pages.length > 1 ? `${baseTitle} (${pageIdx + 1}/${pages.length})` : baseTitle;
          createdTabs.push({
            id: nextUiId('tab'),
            title: tabTitle,
            root: buildBalancedSplitTree(panes, opts.layout),
            activePaneId: panes[0].id,
            envTag: derivedEnv,
          });
        }
      }

      if (createdTabs.length > 0) {
        setTabs((prev) => [...prev, ...createdTabs]);
        setActiveTabId(createdTabs[0].id);
        setActiveSection('terminals');
        pushToast(
          `${t('hosts.groupConnectStarted')}: ${connectedTotal}/${targetHosts.length}${failedCount > 0 ? ` (${failedCount} failed)` : ''}`,
          failedCount > 0 ? 'warn' : 'ok',
        );
      } else {
        pushToast(`${t('hosts.groupConnectStarted')}: 0/${targetHosts.length}`, 'danger');
      }
    },
    [estimateViewportGrid, flushEarlyPromptsForSession, handleConnectHostEntry, pushToast, t],
  );

  // Drop per-session state only on close, not when parking or moving a pane.
  const closeSessions = useCallback((ids: string[]) => {
    if (!ids.length) return;
    for (const id of ids) {
      sessionEventSeqRef.current.delete(id);
      pendingEarlyPromptsRef.current.delete(id);
      void closeSession(id).catch((err) => console.warn('[flip] Session close failed', err));
    }
    const withoutClosed = <T,>(prev: Record<string, T>) => {
      const next = { ...prev };
      for (const id of ids) delete next[id];
      return next;
    };
    sessionsRef.current = withoutClosed(sessionsRef.current);
    setSessions(withoutClosed);
    setCommandBlocks(withoutClosed);
    setConnectionLogs(withoutClosed);
    setPromptQueue((prev) => prev.filter((req) => !ids.includes(req.sessionId)));
  }, []);
  closeSessionsRef.current = closeSessions;

  const restoringPanes = useRef(new Set<string>());
  const handleConfirmPendingTmuxRestore = useCallback(
    async (paneId: string, ref: TmuxWorkspaceRestoreRef) => {
      if (restoringPanes.current.has(paneId)) return;
      restoringPanes.current.add(paneId);
      try {
        const target = estimateViewportGrid();
        const info = await connectSshSession({
          hostId: ref.hostId,
          cols: target.cols,
          rows: target.rows,
          enableShellIntegration: false,
          tmuxAttach: {
            sessionName: ref.sessionName,
            sessionId: ref.sessionId ?? null,
            socketName: ref.socketName ?? null,
            readOnly: Boolean(ref.readOnly),
            createIfMissing: false,
            expectedIdentity: ref.expectedIdentity ?? null,
            intent: 'workspace_restore',
          },
        });
        const pane = tabsRef.current
          .map((tb) => findPane(tb.root, paneId))
          .find((node) => node?.pendingTmuxRestore);
        if (!pane) {
          closeSessions([info.sessionId]);
          return;
        }
        sessionsRef.current = { ...sessionsRef.current, [info.sessionId]: info };
        setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
        setConnectionLogs((prev) => ({ ...prev, [info.sessionId]: prev[info.sessionId] ?? [] }));
        flushEarlyPromptsForSession(info.sessionId);
        setTabs((prev) =>
          prev.map((tb) => {
            if (!findPane(tb.root, paneId)?.pendingTmuxRestore) return tb;
            return {
              ...tb,
              title: `${info.title} · tmux:${ref.sessionName}`,
              root: replacePaneSession(tb.root, paneId, info.sessionId, info.title),
            };
          }),
        );
        if (!pane.sessionId.startsWith('pending-tmux-')) closeSessions([pane.sessionId]);
      } catch (err) {
        pushToast((err as { detail?: string })?.detail || String(err), 'warn');
        setTmuxModalTarget({
          hostId: ref.hostId,
          hostLabel: ref.hostLabel ?? undefined,
        });
      } finally {
        restoringPanes.current.delete(paneId);
      }
    },
    [closeSessions, estimateViewportGrid, flushEarlyPromptsForSession, pushToast],
  );

  const openMoshTab = useCallback(
    async (host: HostRecord) => {
      try {
        const info = await connectMoshSession({ hostId: host.id });
        setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
        const pane: PaneNode = {
          kind: 'pane',
          id: nextUiId('pane'),
          sessionId: info.sessionId,
          title: info.title,
        };
        const tab: TabState = {
          id: nextUiId('tab'),
          title: info.title,
          root: pane,
          activePaneId: pane.id,
          envTag: inferHostEnv(host),
        };
        setTabs((prev) => [...prev, tab]);
        setActiveTabId(tab.id);
        setActiveSection('terminals');
      } catch (err) {
        const msg = (err as { detail?: string })?.detail || String(err);
        pushToast(`Mosh: ${msg}`, 'danger');
      }
    },
    [pushToast],
  );

  const openContainerTab = useCallback(
    async (target: ContainerTarget) => {
      try {
        const info = await connectContainerSession({
          runtime: target.runtime,
          name: target.name,
          namespace: target.namespace,
          containerName: target.containerName,
          context: target.context,
        });
        setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
        const pane: PaneNode = {
          kind: 'pane',
          id: nextUiId('pane'),
          sessionId: info.sessionId,
          title: info.title,
        };
        const tab: TabState = {
          id: nextUiId('tab'),
          title: info.title,
          root: pane,
          activePaneId: pane.id,
          envTag: inferEnvFromText(`${target.namespace ?? ''} ${target.name}`),
        };
        setTabs((prev) => [...prev, tab]);
        setActiveTabId(tab.id);
        setActiveSection('terminals');
      } catch (err) {
        const msg = (err as { detail?: string })?.detail || String(err);
        pushToast(msg, 'danger');
      }
    },
    [pushToast],
  );

  const openSerialTab = useCallback(
    async (req: SerialConnectRequest) => {
      try {
        const info = await connectSerialSession(req);
        setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
        const pane: PaneNode = {
          kind: 'pane',
          id: nextUiId('pane'),
          sessionId: info.sessionId,
          title: info.title,
        };
        const tab: TabState = {
          id: nextUiId('tab'),
          title: info.title,
          root: pane,
          activePaneId: pane.id,
          envTag: 'local',
        };
        setTabs((prev) => [...prev, tab]);
        setActiveTabId(tab.id);
        setActiveSection('terminals');
      } catch (err) {
        const msg = (err as { detail?: string })?.detail || String(err);
        pushToast(msg, 'danger');
      }
    },
    [pushToast],
  );

  const vaultReady = useRef(false);
  vaultReady.current = Boolean(vault?.unlocked);
  const hydratePersistedNode = useCallback(
    async (
      node: PersistedLayoutNode,
      retry = false,
    ): Promise<SplitNode> => {
      if (node.kind === 'split' && node.first && node.second && node.direction) {
        const [first, second] = await Promise.all([
          hydratePersistedNode(node.first, retry),
          hydratePersistedNode(node.second, retry),
        ]);
        return {
          kind: 'split',
          id: nextUiId('split'),
          direction: node.direction,
          ratio: node.ratio ?? 0.5,
          first,
          second,
        };
      }
      const target = estimateViewportGrid();
      if (node.hostId && node.tmuxRestore) {
        // v0.6.0 Rev.2 P1-1 + CR P1-07: Never blindly auto-attach on Flip restart AND never
        // spawn a live local shell under a remote host title; restore as a pure non-PTY
        // placeholder pane that persists across consecutive restarts until confirmed.
        return {
          kind: 'pane',
          id: nextUiId('pane'),
          sessionId: nextUiId('pending-tmux'),
          title: `${node.tmuxRestore.hostLabel ?? 'SSH'} · tmux:${node.tmuxRestore.sessionName}`,
          pendingTmuxRestore: node.tmuxRestore,
        };
      }
      if (node.hostId || node.quickConnect) {
        const { hostId, useMosh, quickConnect } = node;
        const pending = (waitForUnlock: boolean): PaneNode => ({
          kind: 'pane',
          id: nextUiId('pane'),
          sessionId: nextUiId('pending-remote'),
          title: quickConnect || (useMosh ? 'Mosh' : 'SSH'),
          pendingRemoteRestore: { hostId, useMosh, quickConnect, waitForUnlock },
        });
        if (hostId && !retry && !vaultReady.current) return pending(true);
        try {
          const dims = { cols: target.cols, rows: target.rows };
          const info = hostId && useMosh
            ? await connectMoshSession({ hostId, ...dims })
            : await connectSshSession(hostId ? { hostId, ...dims } : { quickConnect: quickConnect!, ...dims });
          sessionsRef.current = { ...sessionsRef.current, [info.sessionId]: info };
          setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
          setConnectionLogs((prev) => ({ ...prev, [info.sessionId]: prev[info.sessionId] ?? [] }));
          flushEarlyPromptsForSession(info.sessionId);
          return {kind: 'pane', id: nextUiId('pane'), sessionId: info.sessionId, title: info.title};
        } catch (err) {
          const locked = (err as FlipErrorPayload)?.code === 'VAULT_LOCKED';
          return pending(locked && !vaultReady.current);
        }
      }
      const { pane } = await spawnLocalPane(node.cwd ? { cwd: node.cwd } : undefined);
      return pane;
    },
    [estimateViewportGrid, flushEarlyPromptsForSession, spawnLocalPane],
  );

  const persistWorkspaceNow = useCallback(
    async (
      curTabs: TabState[],
      curActiveTabId: string,
      curSessions: Record<string, SessionInfo>,
      options?: { suppressToast?: boolean },
    ): Promise<void> => {
      if (IS_SECONDARY_WINDOW || curTabs.length === 0) return;
      const allPanesKnown = curTabs.every((tb) =>
        collectPanes(tb.root).every((p) => Boolean(p.pendingTmuxRestore || p.pendingRemoteRestore || curSessions[p.sessionId])),
      );
      if (!allPanesKnown) return;
      const json = serializeWorkspaceLayout(curTabs, curActiveTabId, curSessions);
      await persistWorkspaceSnapshot({
        tracker: workspaceSaveTrackerRef.current,
        json,
        saveWorkspace,
        suppressToast: options?.suppressToast,
        onError: (err) => {
          const detail =
            (err as { detail?: string; message?: string })?.detail ||
            (err instanceof Error ? err.message : String(err));
          pushToast(`${t('workspace.saveFailed')}: ${detail}`, 'warn', 'System');
        },
      });
    },
    [pushToast, t],
  );

  const persistLiveWindowLayoutNow = useCallback(
    async (
      curTabs: TabState[],
      curActiveTabId: string,
      curZoomed: Record<string, string | null>,
      force = false,
      isRetry = false,
    ): Promise<void> => {
      if (!liveLayoutHydratedRef.current || curTabs.length === 0) return;
      const json = serializeLiveWindowLayout(curTabs, curActiveTabId, curZoomed);
      if (!force && json === lastSavedLiveLayoutJsonRef.current) return;
      const nextSeq = liveLayoutSeqRef.current + 1;
      liveLayoutSeqRef.current = nextSeq;
      try {
        const res = await saveLiveWindowLayout(nextSeq, json);
        if (res.accepted) {
          lastSavedLiveLayoutJsonRef.current = json;
          if (res.seq > liveLayoutSeqRef.current) {
            liveLayoutSeqRef.current = res.seq;
          }
        } else {
          const wasLatest = liveLayoutSeqRef.current === nextSeq;
          if (res.seq > liveLayoutSeqRef.current) {
            liveLayoutSeqRef.current = res.seq;
          }
          // If backend atomically bumped seq (e.g. session detached to another window),
          // resync once with latest tabs using `res.seq + 1` (never retry closed windows).
          if (!res.closed && !isRetry && wasLatest && res.seq >= nextSeq) {
            await persistLiveWindowLayoutNow(
              tabsRef.current,
              activeTabIdRef.current,
              zoomedPaneByTabRef.current,
              true,
              true,
            );
          }
        }
      } catch {
        // Ignore transient IPC errors during shutdown
      }
    },
    [],
  );

  const handleReloadWindowUi = useCallback(async () => {
    await persistLiveWindowLayoutNow(
      tabsRef.current,
      activeTabIdRef.current,
      zoomedPaneByTabRef.current,
      true,
    );
    await persistWorkspaceNow(
      tabsRef.current,
      activeTabIdRef.current,
      sessionsRef.current,
    );
    window.location.reload();
  }, [persistLiveWindowLayoutNow, persistWorkspaceNow]);

  // Initial bootstrap + event listeners
  useEffect(() => {
    let cancelled = false;
    let unlistenState: (() => void) | null = null;
    let unlistenLog: (() => void) | null = null;
    let unlistenPrompt: (() => void) | null = null;
    let unlistenShell: (() => void) | null = null;
    let unlistenSftp: (() => void) | null = null;
    let unlistenTrzszReq: (() => void) | null = null;
    let unlistenTrzszProg: (() => void) | null = null;
    let unlistenPf: (() => void) | null = null;
    let unlistenMcpApproval: (() => void) | null = null;
    let unlistenMcpApprovalResolved: (() => void) | null = null;
    let unlistenMcpApprovalResync: (() => void) | null = null;
    let unlistenMcpSession: (() => void) | null = null;
    let unlistenMcpFocus: (() => void) | null = null;
    let unlistenMcpSplit: (() => void) | null = null;
    let unlistenVaultStatus: (() => void) | null = null;

    const init = async () => {
      try {
        // v0.2 M3: one-time cleanup of legacy localStorage batch history & sensitive snippet vars
        runLegacyPrivacyStorageCleanup();
        const boot = await initialBootstrapPromise;
        if (cancelled) return;

        setBootstrap(boot);
        setSettings(boot.settings);
        setThemes(boot.themes);
        vaultReady.current = boot.vault.unlocked;
        setVault(boot.vault);

        const initialTheme =
          boot.themes.find((th) => th.id === boot.settings.appearance.themeId) ??
          boot.themes[0];
        if (initialTheme) {
          applyThemeCssVars(initialTheme, boot.settings.appearance, boot.settings.terminal);
        }

        // Register all backend event listeners and query active sessions in parallel
        // so cold start avoids 9 sequential IPC roundtrips before spawning the first terminal.
        const [
          uState,
          uLog,
          uPrompt,
          uShell,
          uSftp,
          uTrzszReq,
          uTrzszProg,
          uPf,
          uMcpApproval,
          uMcpApprovalResolved,
          uMcpApprovalResync,
          uMcpSession,
          uMcpFocus,
          uMcpSplit,
          uVaultStatus,
          rawExistingSessions,
          liveLayoutSnapshot,
        ] = await Promise.all([
          onSessionStateChanged((ev) => {
            const prevSeq = sessionEventSeqRef.current.get(ev.sessionId) ?? 0;
            if (ev.eventSeq <= prevSeq) return;
            if (ev.state === 'closed') sessionEventSeqRef.current.delete(ev.sessionId);
            else sessionEventSeqRef.current.set(ev.sessionId, ev.eventSeq);
            setSessions((prev) => {
              const cur = prev[ev.sessionId];
              if (!cur) return prev;
              return {
                ...prev,
                [ev.sessionId]: {
                  ...cur,
                  state: ev.state,
                  connectionStage: ev.connectionStage ?? cur.connectionStage,
                  exitCode: ev.exitCode ?? cur.exitCode,
                  error: ev.error ?? cur.error,
                  errorPayload: ev.errorPayload ?? cur.errorPayload,
                  negotiatedKex: ev.negotiatedKex ?? cur.negotiatedKex,
                  reconnectAttempt: ev.reconnectAttempt,
                  tmuxBinding: ev.tmuxBinding ?? cur.tmuxBinding,
                  sshConnEpoch: ev.sshConnEpoch ?? cur.sshConnEpoch,
                  recordingLogId:
                    ev.state === 'exited' || ev.state === 'failed' || ev.state === 'closed'
                      ? null
                      : cur.recordingLogId,
                },
              };
            });
            if (ev.state === 'closed') {
              setParkedPanes((prev) =>
                prev.some((p) => p.sessionId === ev.sessionId)
                  ? prev.filter((p) => p.sessionId !== ev.sessionId)
                  : prev,
              );
              setPipPane((cur) => (cur?.sessionId === ev.sessionId ? null : cur));
            }
            if (ev.connectionStage === 'connected') {
              void refreshEntities();
              // P1-3: Auto-start any enabled Port Forward rules marked `autoStart` for this host
              if (ev.hostId && Boolean(sessionsRef.current[ev.sessionId])) {
                const targetHostId = ev.hostId;
                void Promise.all([listPfRules(), listPfStates()])
                  .then(async ([rules, states]) => {
                    const runningIds = new Set(
                      states.filter((s) => s.status === 'running').map((s) => s.ruleId),
                    );
                    for (const rule of rules) {
                      if (
                        rule.hostId === targetHostId &&
                        rule.enabled &&
                        rule.autoStart &&
                        !runningIds.has(rule.id)
                      ) {
                        try {
                          const st = await startPfRule(rule.id, null, null);
                          setPfStates((prev) => ({ ...prev, [st.ruleId]: st }));
                          pushToast(
                            `Auto-started tunnel :${st.boundPort ?? rule.localPort} (${rule.ruleType})`,
                            'ok',
                          );
                        } catch {
                          // ignore individual auto-start failure
                        }
                      }
                    }
                  })
                  .catch(() => {});
              }
            }
          }),
          onConnectionLog((ev) => {
            setConnectionLogs((prev) => {
              const list = prev[ev.sessionId] ?? [];
              const next = list.length >= 400 ? [...list.slice(-399), ev.entry] : [...list, ev.entry];
              return { ...prev, [ev.sessionId]: next };
            });
          }),
          onAuthPromptRequested((req) => {
            const ownedHere =
              Boolean(sessionsRef.current[req.sessionId]) ||
              tabsRef.current.some((tb) =>
                collectPanes(tb.root).some((p) => p.sessionId === req.sessionId),
              ) ||
              parkedPanesRef.current.some((p) => p.sessionId === req.sessionId) ||
              pipPaneRef.current?.sessionId === req.sessionId;
            const isMainNonTerminal =
              !IS_SECONDARY_WINDOW &&
              (!req.sessionId ||
                req.sessionId.startsWith('sftp-') ||
                req.sessionId.startsWith('pf-'));
            if (!ownedHere && !isMainNonTerminal) {
              if (req.sessionId) {
                const now = Date.now();
                for (const [k, v] of pendingEarlyPromptsRef.current) {
                  if (now - v.at > 15_000) pendingEarlyPromptsRef.current.delete(k);
                }
                const cur = pendingEarlyPromptsRef.current.get(req.sessionId);
                if (cur) {
                  cur.reqs.push(req);
                  cur.at = now;
                } else {
                  pendingEarlyPromptsRef.current.set(req.sessionId, { reqs: [req], at: now });
                }
              }
              return;
            }
            setPromptQueue((prev) =>
              prev.some((p) => p.requestId === req.requestId) ? prev : [...prev, req],
            );
          }),
          onShellEvent((ev) => {
            const { sessionId, event } = ev;
            if (event.kind === 'cwdChanged') {
              setSessions((prev) => {
                const cur = prev[sessionId];
                if (!cur) return prev;
                return { ...prev, [sessionId]: { ...cur, cwd: event.cwd } };
              });
            } else if (event.kind === 'integrationStatus') {
              setSessions((prev) => {
                const cur = prev[sessionId];
                if (!cur) return prev;
                return {
                  ...prev,
                  [sessionId]: { ...cur, shellIntegrationStatus: event.status },
                };
              });
            } else if (event.kind === 'programStatus') {
              setSessions((prev) => {
                const cur = prev[sessionId];
                if (!cur) return prev;
                return {
                  ...prev,
                  [sessionId]: {
                    ...cur,
                    programStatus: event.status,
                    programStatusMessage: cur.privateMode ? null : (event.message ?? null),
                    programStatusUpdatedAtMs: event.updatedAtMs,
                  },
                };
              });
              if (event.status === 'waiting') {
                const sess = sessionsRef.current[sessionId];
                const isParked = parkedPanesRef.current.some((p) => p.sessionId === sessionId);
                const owner = tabsRef.current.find((tb) =>
                  collectPanes(tb.root).some((p) => p.sessionId === sessionId),
                );
                const isBg =
                  isParked ||
                  (owner &&
                    (owner.id !== activeTabIdRef.current ||
                      activeSectionRef.current !== 'terminals'));
                if (isBg) {
                  if (owner) {
                    setTabs((prev) =>
                      prev.map((tb) => (tb.id === owner.id ? { ...tb, bgAlert: 'bell' } : tb)),
                    );
                  }
                  const label = sess?.title || owner?.customTitle || owner?.title || 'Terminal';
                  const detail =
                    !sess?.privateMode && event.message ? `: ${event.message}` : '';
                  pushToast(`${label}${detail}`, 'warn');
                }
              }
            } else if (event.kind === 'notification') {
              if (settingsRef.current?.terminal.oscNotificationsEnabled !== false) {
                const sess = sessionsRef.current[sessionId];
                const owner = tabsRef.current.find((tb) =>
                  collectPanes(tb.root).some((p) => p.sessionId === sessionId),
                );
                const isBg =
                  owner &&
                  (owner.id !== activeTabIdRef.current ||
                    activeSectionRef.current !== 'terminals');
                if (owner && isBg) {
                  setTabs((prev) =>
                    prev.map((tb) => (tb.id === owner.id ? { ...tb, bgAlert: 'bell' } : tb)),
                  );
                }
                const prefix = event.privateMasked
                  ? ''
                  : `${sess?.title || owner?.customTitle || owner?.title || 'Terminal'} · `;
                const text = event.title
                  ? `${prefix}${event.title}: ${event.body}`
                  : `${prefix}${event.body}`;
                pushToast(
                  text,
                  event.urgency === 'critical' ? 'danger' : 'info',
                );
              }
            } else if (event.kind === 'commandStarted' || event.kind === 'commandFinished') {
              const blk = event.block;
              setCommandBlocks((prev) => {
                const cur = prev[sessionId] ?? [];
                const idx = cur.findIndex((b) => b.id === blk.id);
                const next =
                  idx >= 0
                    ? [...cur.slice(0, idx), blk, ...cur.slice(idx + 1)]
                    : [...cur.slice(-199), blk];
                return { ...prev, [sessionId]: next };
              });
              if (
                event.kind === 'commandFinished' &&
                blk.durationMs != null &&
                blk.durationMs >= 5000 &&
                settingsRef.current?.terminal.notifyBackgroundCommand !== false
              ) {
                const owner = tabsRef.current.find((tb) =>
                  collectPanes(tb.root).some((p) => p.sessionId === sessionId),
                );
                const isBg =
                  owner &&
                  (owner.id !== activeTabIdRef.current ||
                    activeSectionRef.current !== 'terminals');
                if (owner && isBg) {
                  const tone = blk.exitCode === 0 ? 'ok' : 'err';
                  setTabs((prev) =>
                    prev.map((tb) => (tb.id === owner.id ? { ...tb, bgAlert: tone } : tb)),
                  );
                  const secs = (blk.durationMs / 1000).toFixed(1);
                  const cmdPreview = (blk.command || 'command').slice(0, 36);
                  pushToast(
                    `${tone === 'ok' ? '✓' : '✕'} ${owner.customTitle || owner.title}: ${cmdPreview} (${secs}s)`,
                    tone === 'ok' ? 'ok' : 'danger',
                  );
                }
              }
            }
          }),
          onSftpProgress((progress) => {
            setSftpTransfers((prev) => recordTransfer(prev, progress));
          }),
          onTrzszRequested((req) => {
            if (!sessionsRef.current[req.sessionId]) return;
            void (async () => {
              try {
                const picked = await pickLocalPaths({
                  title:
                    req.mode === 'download'
                      ? 'trzsz — Choose Save Directory'
                      : req.mode === 'upload_dir'
                        ? 'trzsz — Choose Files or Directories to Upload'
                        : 'trzsz — Choose Files to Upload',
                  defaultDir:
                    req.mode === 'download'
                      ? (settingsRef.current?.sftp?.defaultLocalDir || '~/Downloads')
                      : '~',
                  directoryOnly: req.mode === 'download',
                  allowBoth: req.mode === 'upload_dir',
                  allowMultiple: req.mode !== 'download',
                  showHidden: true,
                });
                await respondTrzsz(req.requestId, picked);
              } catch (err) {
                await respondTrzsz(req.requestId, null).catch(() => {});
                pushToast(`trzsz dialog error: ${String(err)}`, 'danger');
              }
            })();
          }),
          onTrzszProgress((ev) => {
            if (!sessionsRef.current[ev.sessionId]) return;
            setTrzszProgress(ev);
            if (ev.state === 'done' || ev.state === 'cancelled' || ev.state === 'error') {
              if (ev.message) {
                pushToast(
                  `trzsz: ${ev.message}`,
                  ev.state === 'done' ? 'ok' : ev.state === 'error' ? 'danger' : 'info',
                );
              }
              window.setTimeout(() => {
                setTrzszProgress((cur) => (cur?.requestId === ev.requestId ? null : cur));
              }, 2600);
            }
          }),
          onPfState((st) => {
            setPfStates((prev) => ({ ...prev, [st.ruleId]: st }));
          }),
          onMcpApprovalRequested((req) => {
            if (!acceptApprovalEvent(req.snapshotVersion ?? 0)) return;
            setMcpApprovalQueue((prev) => enqueueMcpApproval(pruneExpiredMcpApprovals(prev), req));
          }),
          onMcpApprovalResolved((ev) => {
            if (!acceptApprovalEvent(ev.snapshotVersion ?? 0)) return;
            setMcpApprovalQueue((prev) => removeMcpApprovalById(prev, ev.requestId));
            setMinimizedApprovalIds((prev) => {
              if (!prev.has(ev.requestId)) return prev;
              const next = new Set(prev);
              next.delete(ev.requestId);
              return next;
            });
            setInspectedApprovalId((cur) => (cur === ev.requestId ? null : cur));
          }),
          onMcpApprovalResyncRequired(refreshApprovals),
          onMcpSessionOpened((ev) => {
            if (IS_SECONDARY_WINDOW) return;
            setSessions((prev) => ({ ...prev, [ev.info.sessionId]: ev.info }));
            // Preserve single-mount invariant: evacuate from Parked/PiP before mounting in tab
            setParkedPanes((prev) =>
              prev.some((p) => p.sessionId === ev.info.sessionId)
                ? prev.filter((p) => p.sessionId !== ev.info.sessionId)
                : prev,
            );
            setPipPane((cur) => (cur?.sessionId === ev.info.sessionId ? null : cur));
            setTabs((prev) => {
              const existingTab = prev.find((tb) =>
                collectPanes(tb.root).some((p) => p.sessionId === ev.info.sessionId),
              );
              if (existingTab) {
                const matchPane = collectPanes(existingTab.root).find(
                  (p) => p.sessionId === ev.info.sessionId,
                );
                setActiveTabId(existingTab.id);
                setActiveSection('terminals');
                if (matchPane && existingTab.activePaneId !== matchPane.id) {
                  return prev.map((tb) =>
                    tb.id === existingTab.id ? { ...tb, activePaneId: matchPane.id } : tb,
                  );
                }
                return prev;
              }
              const pane: PaneNode = {
                kind: 'pane',
                id: nextUiId('pane'),
                sessionId: ev.info.sessionId,
                title: ev.info.title,
              };

              // Auto-split same-group MCP hosts into one shared multi-pane tab!
              const gp = ev.groupPath?.trim() || null;
              const autoSplit = settingsRef.current?.mcp?.autoSplitSameGroup !== false;
              if (gp && autoSplit) {
                const sameGroupTab = prev.find(
                  (tb) =>
                    tb.mcpGroupPath === gp &&
                    Boolean(tb.mcpClientName) &&
                    collectPanes(tb.root).length < 6,
                );
                if (sameGroupTab) {
                  const combinedPanes = [...collectPanes(sameGroupTab.root), pane];
                  const nextRoot = buildBalancedSplitTree(combinedPanes, 'grid');
                  setZoomedPaneByTab((zp) =>
                    zp[sameGroupTab.id] ? { ...zp, [sameGroupTab.id]: null } : zp,
                  );
                  setActiveTabId(sameGroupTab.id);
                  setActiveSection('terminals');
                  return prev.map((tb) =>
                    tb.id === sameGroupTab.id
                      ? {
                          ...tb,
                          title: `${gp} (${combinedPanes.length})`,
                          root: nextRoot,
                          activePaneId: pane.id,
                        }
                      : tb,
                  );
                }
              }

              const tab: TabState = {
                id: nextUiId('tab'),
                title: ev.info.title,
                root: pane,
                activePaneId: pane.id,
                mcpClientName: ev.clientName,
                mcpGroupPath: gp,
              };
              setActiveTabId(tab.id);
              setActiveSection('terminals');
              return [...prev, tab];
            });
          }),
          onMcpFocusSession((ev) => {
            // If session is currently parked, restore it cleanly to a tab instead of silently dropping focus
            const parkedHit = parkedPanesRef.current.find((p) => p.sessionId === ev.sessionId);
            if (parkedHit) {
              setParkedPanes((prev) => prev.filter((p) => p.sessionId !== ev.sessionId));
              const sess = sessionsRef.current[parkedHit.sessionId];
              const newPane: PaneNode = {
                kind: 'pane',
                id: nextUiId('pane'),
                sessionId: parkedHit.sessionId,
                title: sess?.title || parkedHit.title,
              };
              const newTab: TabState = {
                id: nextUiId('tab'),
                title: sess?.title || parkedHit.title,
                envTag: parkedHit.envTag ?? null,
                root: newPane,
                activePaneId: newPane.id,
              };
              setTabs((prev) => [...prev, newTab]);
              setActiveTabId(newTab.id);
              setActiveSection('terminals');
              requestAnimationFrame(() => {
                paneHandlesRef.current.get(ev.sessionId)?.focus();
              });
              return;
            }
            if (pipPaneRef.current?.sessionId === ev.sessionId) {
              requestAnimationFrame(() => {
                paneHandlesRef.current.get(ev.sessionId)?.focus();
              });
              return;
            }
            setActiveSection('terminals');
            setTabs((prev) => {
              const targetTab = prev.find((tb) =>
                collectPanes(tb.root).some((p) => p.sessionId === ev.sessionId),
              );
              if (!targetTab) return prev;
              const targetPane = collectPanes(targetTab.root).find(
                (p) => p.sessionId === ev.sessionId,
              );
              setActiveTabId(targetTab.id);
              requestAnimationFrame(() => {
                paneHandlesRef.current.get(ev.sessionId)?.focus();
              });
              if (targetPane && targetTab.activePaneId !== targetPane.id) {
                return prev.map((tb) =>
                  tb.id === targetTab.id ? { ...tb, activePaneId: targetPane.id } : tb,
                );
              }
              return prev;
            });
          }),
          onMcpSplitGroupOpened((ev) => {
            if (IS_SECONDARY_WINDOW) return;
            if (!ev.sessions || ev.sessions.length === 0) return;
            setSessions((prev) => {
              const next = { ...prev };
              for (const info of ev.sessions) {
                next[info.sessionId] = info;
              }
              return next;
            });
            const incomingIds = new Set(ev.sessions.map((s) => s.sessionId));
            // Preserve single-mount invariant across Parked & PiP before opening MCP split tab
            setParkedPanes((prev) =>
              prev.some((p) => incomingIds.has(p.sessionId))
                ? prev.filter((p) => !incomingIds.has(p.sessionId))
                : prev,
            );
            setPipPane((cur) => (cur && incomingIds.has(cur.sessionId) ? null : cur));
            const shouldFocus = ev.focusTab !== false;
            const existingExactTab = tabsRef.current.find((tb) => {
              const ep = collectPanes(tb.root);
              return (
                ep.length === incomingIds.size && ep.every((p) => incomingIds.has(p.sessionId))
              );
            });
            if (existingExactTab) {
              if (ev.enableBroadcast && incomingIds.size > 1) {
                const ep = collectPanes(existingExactTab.root);
                setBroadcastByTab((prev) => ({
                  ...prev,
                  [existingExactTab.id]: {
                    mode: 'all',
                    selectedPaneIds: ep.map((p) => p.id),
                  },
                }));
              }
              if (shouldFocus) {
                setActiveTabId(existingExactTab.id);
                setActiveSection('terminals');
              }
              return;
            }
            const panes: PaneNode[] = ev.sessions.map((info) => ({
              kind: 'pane',
              id: nextUiId('pane'),
              sessionId: info.sessionId,
              title: info.title,
            }));
            const root = buildBalancedSplitTree(panes, ev.direction);
            const inferredEnvs = ev.sessions
              .map((s) => inferEnvFromText(`${ev.groupPath ?? ''} ${s.title}`))
              .filter((e): e is EnvTag => Boolean(e));
            const derivedEnv: EnvTag | undefined = inferredEnvs.includes('prod')
              ? 'prod'
              : inferredEnvs.includes('staging')
                ? 'staging'
                : inferredEnvs.includes('dev')
                  ? 'dev'
                  : (inferredEnvs[0] ?? inferEnvFromText(ev.title));
            const tab: TabState = {
              id: nextUiId('tab'),
              title: ev.title,
              root,
              activePaneId: panes[0].id,
              mcpClientName: ev.clientName,
              mcpGroupPath: ev.groupPath?.trim() || null,
              envTag: derivedEnv,
            };
            // Ensure each sessionId is mounted in at most ONE TerminalPane across all tabs
            setTabs((prev) => {
              const cleaned: TabState[] = [];
              for (const tb of prev) {
                let nextRoot: SplitNode | null = tb.root;
                for (const existingPane of collectPanes(tb.root)) {
                  if (incomingIds.has(existingPane.sessionId) && nextRoot) {
                    nextRoot = removePane(nextRoot, existingPane.id);
                  }
                }
                if (!nextRoot) continue;
                const remaining = collectPanes(nextRoot);
                const nextActive = remaining.some((p) => p.id === tb.activePaneId)
                  ? tb.activePaneId
                  : remaining[0].id;
                cleaned.push({ ...tb, root: nextRoot, activePaneId: nextActive });
              }
              return [...cleaned, tab];
            });
            if (ev.enableBroadcast && panes.length > 1) {
              setBroadcastByTab((prev) => ({
                ...prev,
                [tab.id]: {
                  mode: 'all',
                  selectedPaneIds: panes.map((p) => p.id),
                },
              }));
            }
            if (shouldFocus) {
              setActiveTabId(tab.id);
              setActiveSection('terminals');
            }
          }),
          onVaultStatusChanged((next) => setVault(next)),
          boot.smokeMode ? Promise.resolve([] as SessionInfo[]) : listSessions(),
          boot.smokeMode
            ? Promise.resolve({
                windowLabel: IS_SECONDARY_WINDOW ? 'secondary' : 'main',
                seq: 0,
                layoutJson: null,
              })
            : getLiveWindowLayout().catch(() => ({
                windowLabel: IS_SECONDARY_WINDOW ? '' : 'main',
                seq: 0,
                layoutJson: null,
              })),
        ]);

        unlistenState = uState;
        unlistenLog = uLog;
        unlistenPrompt = uPrompt;
        unlistenShell = uShell;
        unlistenSftp = uSftp;
        unlistenTrzszReq = uTrzszReq;
        unlistenTrzszProg = uTrzszProg;
        unlistenPf = uPf;
        unlistenMcpApproval = uMcpApproval;
        unlistenMcpApprovalResolved = uMcpApprovalResolved;
        unlistenMcpApprovalResync = uMcpApprovalResync;
        refreshApprovals();
        unlistenMcpSession = uMcpSession;
        unlistenMcpFocus = uMcpFocus;
        unlistenMcpSplit = uMcpSplit;
        unlistenVaultStatus = uVaultStatus;

        if (cancelled) {
          unlistenState();
          unlistenLog();
          unlistenPrompt();
          unlistenShell();
          unlistenSftp();
          unlistenTrzszReq();
          unlistenTrzszProg();
          unlistenPf();
          unlistenMcpApproval();
          unlistenMcpApprovalResolved();
          unlistenMcpApprovalResync();
          unlistenMcpSession();
          unlistenMcpFocus();
          unlistenMcpSplit();
          unlistenVaultStatus();
          return;
        }

        // v0.2 M4: Multi-window isolated live split-tree recovery across WebView reloads.
        // Inherit backend's authoritative seq for THIS window so subsequent saves strictly increase.
        const curWindowLabel =
          liveLayoutSnapshot.windowLabel || (IS_SECONDARY_WINDOW ? '' : 'main');
        liveLayoutSeqRef.current = liveLayoutSnapshot.seq;
        lastSavedLiveLayoutJsonRef.current = liveLayoutSnapshot.layoutJson;

        // Filter strictly to live sessions owned by THIS window (never steal sessions from other windows).
        const existingWindowSessions = rawExistingSessions.filter((s) => {
          if (s.state !== 'running' && s.state !== 'starting') return false;
          if (curWindowLabel === 'main') {
            return !s.ownerWindow || s.ownerWindow === 'main';
          }
          return curWindowLabel !== '' && s.ownerWindow === curWindowLabel;
        });
        const liveCcClients = boot.smokeMode
          ? []
          : (await tmuxCcList().catch(() => [])).filter(
              (cc) => cc.connected && cc.windows.length > 0,
            );
        if (cancelled) {
          return;
        }
        const existingNonCcWindowSessions = existingWindowSessions.filter(
          (s) => !s.tmuxBinding?.controlMode,
        );
        const hydrateLiveCcTabs = (
          baseTabs: TabState[],
        ): { tabs: TabState[]; activateTabId?: string } => {
          let merged = baseTabs;
          let firstCcActivate: string | undefined;
          for (const cc of liveCcClients) {
            const res = reconcileTmuxCcTabs(merged, cc, 'state');
            merged = res.nextTabs;
            if (!firstCcActivate && res.activateTabId) {
              firstCcActivate = res.activateTabId;
            }
          }
          return { tabs: merged, activateTabId: firstCcActivate };
        };

        const persisted = boot.smokeMode
          ? null
          : parseWorkspaceLayout(boot.workspaceLayout);
        workspaceSaveTrackerRef.current.lastSavedJson = boot.workspaceLayout ?? null;

        if (
          liveLayoutSnapshot.layoutJson &&
          (existingNonCcWindowSessions.length > 0 || liveCcClients.length > 0) &&
          !cancelled
        ) {
          // Recover exact split tree(s), ratios, active pane/tab, zoomed pane, and append any orphan sessions
          const map: Record<string, SessionInfo> = {};
          for (const info of existingWindowSessions) {
            map[info.sessionId] = info;
          }
          const recovered = recoverLiveWindowLayout(
            liveLayoutSnapshot.layoutJson,
            existingNonCcWindowSessions,
          );
          const ccHydrated = hydrateLiveCcTabs(recovered.tabs);
          sessionsRef.current = map;
          setSessions(map);
          setZoomedPaneByTab(recovered.zoomedPaneByTab);
          setTabs(ccHydrated.tabs);
          setActiveTabId(
            recovered.activeTabId || ccHydrated.activateTabId || ccHydrated.tabs[0]?.id || '',
          );
        } else if (INITIAL_DETACH_SESSION_ID && !cancelled) {
          const detached = rawExistingSessions.find(
            (s) =>
              s.sessionId === INITIAL_DETACH_SESSION_ID &&
              (s.state === 'running' || s.state === 'starting') &&
              (!s.ownerWindow || !curWindowLabel || s.ownerWindow === curWindowLabel),
          );
          if (detached) {
            const pane: PaneNode = {
              kind: 'pane',
              id: nextUiId('pane'),
              sessionId: detached.sessionId,
              title: detached.title,
            };
            const detachedTab: TabState = {
              id: nextUiId('tab'),
              title: INITIAL_DETACH_TITLE || detached.title,
              root: pane,
              activePaneId: pane.id,
            };
            const map: Record<string, SessionInfo> = { [detached.sessionId]: detached };
            for (const s of existingWindowSessions) {
              map[s.sessionId] = s;
            }
            const extraTabs: TabState[] = [];
            for (const s of existingNonCcWindowSessions) {
              if (s.sessionId === detached.sessionId) continue;
              const ep: PaneNode = {
                kind: 'pane',
                id: nextUiId('pane'),
                sessionId: s.sessionId,
                title: s.title,
              };
              extraTabs.push({
                id: nextUiId('tab'),
                title: s.title,
                root: ep,
                activePaneId: ep.id,
              });
            }
            const ccHydrated = hydrateLiveCcTabs([detachedTab, ...extraTabs]);
            sessionsRef.current = map;
            setSessions(map);
            setTabs(ccHydrated.tabs);
            setActiveTabId(detachedTab.id);
          } else if (existingNonCcWindowSessions.length > 0 || liveCcClients.length > 0) {
            const map: Record<string, SessionInfo> = {};
            for (const info of existingWindowSessions) {
              map[info.sessionId] = info;
            }
            const recoveredTabs: TabState[] = existingNonCcWindowSessions.map((info) => {
              const pane: PaneNode = {
                kind: 'pane',
                id: nextUiId('pane'),
                sessionId: info.sessionId,
                title: info.title,
              };
              return {
                id: nextUiId('tab'),
                title: info.title,
                root: pane,
                activePaneId: pane.id,
              };
            });
            const ccHydrated = hydrateLiveCcTabs(recoveredTabs);
            sessionsRef.current = map;
            setSessions(map);
            setTabs(ccHydrated.tabs);
            setActiveTabId(ccHydrated.activateTabId || ccHydrated.tabs[0]?.id || '');
          } else {
            const { pane, info } = await spawnLocalPane();
            if (!cancelled) {
              const fallbackTab: TabState = {
                id: nextUiId('tab'),
                title: info.title,
                root: pane,
                activePaneId: pane.id,
              };
              setTabs([fallbackTab]);
              setActiveTabId(fallbackTab.id);
            }
          }
        } else if ((existingNonCcWindowSessions.length > 0 || liveCcClients.length > 0) && !cancelled) {
          const map: Record<string, SessionInfo> = {};
          for (const info of existingWindowSessions) {
            map[info.sessionId] = info;
          }
          const recoveredTabs: TabState[] = existingNonCcWindowSessions.map((info) => {
            const pane: PaneNode = {
              kind: 'pane',
              id: nextUiId('pane'),
              sessionId: info.sessionId,
              title: info.title,
            };
            return {
              id: nextUiId('tab'),
              title: info.title,
              root: pane,
              activePaneId: pane.id,
            };
          });
          const ccHydrated = hydrateLiveCcTabs(recoveredTabs);
          sessionsRef.current = map;
          setSessions(map);
          setTabs(ccHydrated.tabs);
          setActiveTabId(ccHydrated.activateTabId || ccHydrated.tabs[0]?.id || '');
        } else if (IS_SECONDARY_WINDOW && !cancelled) {
          const { pane, info } = await spawnLocalPane();
          if (!cancelled) {
            const freshTab: TabState = {
              id: nextUiId('tab'),
              title: info.title,
              root: pane,
              activePaneId: pane.id,
            };
            setTabs([freshTab]);
            setActiveTabId(freshTab.id);
          }
        } else if (persisted && persisted.tabs.length > 0) {
          const restoredTabs: TabState[] = [];
          // Bound concurrent PTY creation, without dropping tabs from the saved snapshot.
          for (let i = 0; i < persisted.tabs.length && !cancelled; i += 6) {
            const batch = await Promise.all(persisted.tabs.slice(i, i + 6).map(async (spec) => {
              const root = await hydratePersistedNode(spec.root);
              return {
                id: nextUiId('tab'), title: spec.title || collectPanes(root)[0].title,
                customTitle: spec.customTitle || undefined, root,
                activePaneId: collectPanes(root)[0].id, envTag: spec.envTag || undefined,
                pinned: Boolean(spec.pinned), mcpGroupPath: spec.groupPath ?? null,
              };
            }));
            restoredTabs.push(...batch);
          }
          if (!cancelled && restoredTabs.length) {
            setTabs(restoredTabs);
            const idx = Math.min(persisted.activeTabIndex, restoredTabs.length - 1);
            setActiveTabId(restoredTabs[idx].id);
          }
        } else {
          const { pane, info } = await spawnLocalPane();
          if (!cancelled) {
            const firstTab: TabState = {
              id: nextUiId('tab'),
              title: info.title,
              root: pane,
              activePaneId: pane.id,
            };
            setTabs([firstTab]);
            setActiveTabId(firstTab.id);
          }
        }
        if (!cancelled) {
          liveLayoutHydratedRef.current = true;
        }

        // Load M2 entities lazily AFTER first terminal is mounted so cold start stays <400ms
        if (!boot.smokeMode) {
          void refreshEntities();
        }
      } catch (err) {
        if (!cancelled) {
          setBootError(String(err));
        }
      }
    };

    void init();
    return () => {
      cancelled = true;
      unlistenState?.();
      unlistenLog?.();
      unlistenPrompt?.();
      unlistenShell?.();
      unlistenSftp?.();
      unlistenTrzszReq?.();
      unlistenTrzszProg?.();
      unlistenPf?.();
      unlistenMcpApproval?.();
      unlistenMcpApprovalResolved?.();
      unlistenMcpApprovalResync?.();
      unlistenMcpSession?.();
      unlistenMcpFocus?.();
      unlistenMcpSplit?.();
      unlistenVaultStatus?.();
    };
  }, [hydratePersistedNode, spawnLocalPane, refreshEntities, pushToast, acceptApprovalEvent, refreshApprovals]);

  // Reveal native window only after React commits the styled first frame + initial terminal tab.
  // Race double-rAF against a 48ms timer so hidden-window rAF throttling on macOS never stalls reveal.
  useEffect(() => {
    if (windowRevealedRef.current) return;
    const shellReady = Boolean(bootstrap && settings && activeTheme && vault);
    const ready =
      Boolean(bootError) ||
      (shellReady && (tabs.length > 0 || activeSection !== 'terminals'));

    if (!ready && !shellReady) return;

    const doReveal = () => {
      if (windowRevealedRef.current) return;
      windowRevealedRef.current = true;
      void document.documentElement.offsetHeight;
      void showMainWindow()
        .then(() => {
          const curTab = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
          const activePane = curTab ? findPane(curTab.root, curTab.activePaneId) : null;
          if (activePane) {
            paneHandlesRef.current.get(activePane.sessionId)?.focus();
          }
        })
        .catch(() => {});
      void getUptimeMs().then((ms) => {
        visibleMsRef.current = ms;
      });
      // Silently preload heavy lazy views after first paint so switching sections feels 0ms instant
      const preload = () => {
        void import('./components/HostsView');
        void import('./components/SftpView');
        void import('./components/SettingsModal');
      };
      if (typeof window.requestIdleCallback === 'function') {
        window.requestIdleCallback(preload, { timeout: 2000 });
      } else {
        window.setTimeout(preload, 900);
      }
    };

    if (!ready) {
      const safetyTimer = window.setTimeout(doReveal, 600);
      return () => window.clearTimeout(safetyTimer);
    }

    let raf1 = 0;
    let raf2 = 0;
    const fallbackTimer = window.setTimeout(doReveal, 48);
    raf1 = window.requestAnimationFrame(() => {
      raf2 = window.requestAnimationFrame(() => {
        window.clearTimeout(fallbackTimer);
        doReveal();
      });
    });

    return () => {
      window.clearTimeout(fallbackTimer);
      window.cancelAnimationFrame(raf1);
      window.cancelAnimationFrame(raf2);
    };
  }, [bootError, bootstrap, settings, activeTheme, vault, tabs.length, activeSection]);

  // Persist live window split layout to Rust RAM (per-window isolated, strict monotonic seq, 120ms debounce)
  useEffect(() => {
    if (!bootstrap || bootstrap.smokeMode || tabs.length === 0) return;
    const timer = window.setTimeout(() => {
      void persistLiveWindowLayoutNow(tabs, activeTabId, zoomedPaneByTab);
    }, 120);
    return () => window.clearTimeout(timer);
  }, [tabs, activeTabId, zoomedPaneByTab, bootstrap, persistLiveWindowLayoutNow]);

  // Persist workspace layout with session bindings (debounced 300ms; deduplicated; skipped in smoke mode)
  useEffect(() => {
    if (!bootstrap || bootstrap.smokeMode || tabs.length === 0) return;
    const timer = window.setTimeout(() => {
      void persistWorkspaceNow(tabs, activeTabId, sessions);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [tabs, activeTabId, sessions, bootstrap, persistWorkspaceNow]);

  // Flush latest workspace + live window layout snapshots before window unload
  useEffect(() => {
    if (!bootstrap || bootstrap.smokeMode) return;
    const onBeforeUnload = () => {
      void persistLiveWindowLayoutNow(
        tabsRef.current,
        activeTabIdRef.current,
        zoomedPaneByTabRef.current,
      );
      void persistWorkspaceNow(tabsRef.current, activeTabIdRef.current, sessionsRef.current, {
        suppressToast: true,
      });
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [bootstrap, persistLiveWindowLayoutNow, persistWorkspaceNow]);

  // Automatically bind split-pane tabs with >=2 actively recording sessions into ONE split recording group
  useEffect(() => {
    if (!bootstrap || bootstrap.smokeMode || tabs.length === 0) return;
    const timer = window.setTimeout(() => {
      const liveTabIds = new Set(tabs.map((tb) => tb.id));
      for (const knownId of Array.from(tabRecordingGroupRef.current.keys())) {
        if (!liveTabIds.has(knownId)) {
          tabRecordingGroupRef.current.delete(knownId);
        }
      }
      for (const tb of tabs) {
        const panes = collectPanes(tb.root);
        if (panes.length < 2) {
          tabRecordingGroupRef.current.delete(tb.id);
          continue;
        }
        const existing = tabRecordingGroupRef.current.get(tb.id);
        const paneLogs = existing?.paneLogs ?? new Map<string, { logId: string; title: string }>();
        // Drop paneLogs entries for panes no longer in this tab, and capture any active recordingLogId
        const livePaneIds = new Set(panes.map((p) => p.id));
        for (const pid of Array.from(paneLogs.keys())) {
          if (!livePaneIds.has(pid)) paneLogs.delete(pid);
        }
        for (const p of panes) {
          const sess = sessions[p.sessionId];
          if (sess?.recordingLogId) {
            paneLogs.set(p.id, { logId: sess.recordingLogId, title: sess.title || p.title });
          }
        }
        const { layout, logIds } = buildSplitRecordingLayout(tb.root, sessions, paneLogs);
        if (!layout || logIds.length < 2) {
          continue;
        }
        const title = (tb.customTitle || tb.title || 'Split').trim();
        const layoutJson = JSON.stringify(layout);
        const signature = `${title}|${layoutJson}`;
        if (existing?.signature === signature) continue;
        const groupId =
          existing?.groupId ??
          (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
            ? crypto.randomUUID()
            : nextUiId('recgrp'));
        tabRecordingGroupRef.current.set(tb.id, { groupId, signature, paneLogs });
        void upsertRecordingGroup({ groupId, title, layoutJson, logIds }).catch(() => {
          // Clear cached signature so a subsequent state tick can retry binding
          const cur = tabRecordingGroupRef.current.get(tb.id);
          if (cur && cur.signature === signature) {
            tabRecordingGroupRef.current.set(tb.id, {
              groupId: cur.groupId,
              signature: '',
              paneLogs: cur.paneLogs,
            });
          }
        });
      }
    }, 260);
    return () => window.clearTimeout(timer);
  }, [tabs, sessions, bootstrap]);

  // Automated M1/M2 release GUI smoke benchmark when FLIP_M1_SMOKE=1
  useEffect(() => {
    if (!bootstrap?.smokeMode || smokeStartedRef.current || tabs.length === 0) return;
    const firstPane = collectPanes(tabs[0].root)[0];
    if (!firstPane) return;
    smokeStartedRef.current = true;

    const runSmoke = async () => {
      try {
        const sid = firstPane.sessionId;
        const terminalReadyMs = await getUptimeMs();
        const handle = paneHandlesRef.current.get(sid);

        await new Promise<void>((resolve) => {
          const check = () => {
            const h = paneHandlesRef.current.get(sid);
            if (h && h.getTotalReceivedBytes() > 0) {
              resolve();
              return;
            }
            window.setTimeout(check, 15);
          };
          firstOutputPromiseRef.current.resolve = () => resolve();
          check();
          window.setTimeout(resolve, 3500);
        });
        const shellFirstPromptMs = await getUptimeMs();

        await new Promise((r) => window.setTimeout(r, 400));
        const idleMetrics = await getRuntimeMetrics();

        const echoLatencies: number[] = [];
        if (handle) {
          const chars = 'abcdefghijklmnopqrst';
          for (let i = 0; i < chars.length; i += 1) {
            const ch = chars[i];
            const latency = await new Promise<number | null>((resolve) => {
              const t0 = performance.now();
              let done = false;
              const unsub = handle.subscribeRawChunk((chunk) => {
                if (!done && chunk.includes(ch)) {
                  done = true;
                  unsub();
                  resolve(performance.now() - t0);
                }
              });
              const timer = window.setTimeout(() => {
                if (!done) {
                  done = true;
                  unsub();
                  resolve(null);
                }
              }, 1000);
              void sendTerminalInput(sid, ch).catch(() => {
                window.clearTimeout(timer);
                if (!done) {
                  done = true;
                  unsub();
                  resolve(null);
                }
              });
            });
            if (latency !== null) echoLatencies.push(latency);
            await new Promise((r) => window.setTimeout(r, 20));
          }
          await sendTerminalInput(sid, '\x15');
          await new Promise((r) => window.setTimeout(r, 80));
        }

        const waitForText = async (needle: string, timeoutMs: number): Promise<boolean> => {
          if (handle?.getRecentText().includes(needle)) return true;
          return new Promise<boolean>((resolve) => {
            if (!handle) {
              resolve(false);
              return;
            }
            let done = false;
            const unsub = handle.subscribeRawChunk(() => {
              if (!done && handle.getRecentText().includes(needle)) {
                done = true;
                window.clearTimeout(timer);
                unsub();
                resolve(true);
              }
            });
            const timer = window.setTimeout(() => {
              if (!done) {
                done = true;
                unsub();
                resolve(false);
              }
            }, timeoutMs);
          });
        };

        let longTasksOver100ms = 0;
        let maxRafGapMs = 0;
        let trackingRaf = true;
        let prevTs = performance.now();
        const rafTick = (ts: number) => {
          const gap = ts - prevTs;
          prevTs = ts;
          if (gap > maxRafGapMs) maxRafGapMs = gap;
          if (gap > 100) longTasksOver100ms += 1;
          if (trackingRaf) requestAnimationFrame(rafTick);
        };
        requestAnimationFrame(rafTick);

        const bytesBefore10M = handle?.getTotalReceivedBytes() ?? 0;
        const t10mStart = performance.now();
        await sendTerminalInput(
          sid,
          "dd if=/dev/zero bs=65536 count=160 2>/dev/null | tr '\\0' 'Q'; printf '\\n__FLIP_M1_10M_%s__\\n' DONE\n",
        );
        const tenMibOk = await waitForText('__FLIP_M1_10M_DONE__', 15000);
        const tenMibMs = performance.now() - t10mStart;
        trackingRaf = false;
        const bytesReceived10M = (handle?.getTotalReceivedBytes() ?? 0) - bytesBefore10M;
        const post10mMetrics = await getRuntimeMetrics();

        await finishSmokeTest({
          version: bootstrap.version,
          renderer: handle?.getRendererMode() ?? 'unknown',
          coldStartVisibleMs: visibleMsRef.current || terminalReadyMs,
          coldStartReadyMs: terminalReadyMs,
          shellFirstPromptMs,
          idleRss: idleMetrics,
          post10MibRss: post10mMetrics,
          echoSamples: echoLatencies.length,
          echoP50Ms: percentile(echoLatencies, 50),
          echoP95Ms: percentile(echoLatencies, 95),
          echoMaxMs: Number(Math.max(0, ...echoLatencies).toFixed(2)),
          tenMibOk,
          tenMibElapsedMs: Number(tenMibMs.toFixed(1)),
          tenMibReceivedBytes: bytesReceived10M,
          tenMibThroughputMibPerSec:
            tenMibMs > 0 ? Number((10.0 / (tenMibMs / 1000)).toFixed(1)) : 0,
          maxRafGapMs: Number(maxRafGapMs.toFixed(1)),
          longTasksOver100ms,
          themesCount: bootstrap.themes.length,
          vault: bootstrap.vault,
        });
      } catch (err) {
        await finishSmokeTest({ error: String(err) });
      }
    };

    void runSmoke();
  }, [bootstrap, tabs]);

  const handleNewTab = useCallback(async () => {
    const { pane, info } = await spawnLocalPane();
    const tab: TabState = {
      id: nextUiId('tab'),
      title: info.title,
      root: pane,
      activePaneId: pane.id,
    };
    setTabs((prev) => [...prev, tab]);
    setActiveTabId(tab.id);
    setActiveSection('terminals');
  }, [spawnLocalPane]);

  const handleNewPrivateLocalTerminal = useCallback(async () => {
    const { pane, info } = await spawnLocalPane({ privateMode: true });
    const tab: TabState = {
      id: nextUiId('tab'),
      title: info.title,
      root: pane,
      activePaneId: pane.id,
    };
    setTabs((prev) => [...prev, tab]);
    setActiveTabId(tab.id);
    setActiveSection('terminals');
    pushToast(t('pane.privateModeEnabled'), 'ok');
  }, [spawnLocalPane, pushToast, t]);

  const recordClosedTab = useCallback((tb: TabState) => {
    const pane = findPane(tb.root, tb.activePaneId) ?? collectPanes(tb.root)[0];
    const sess = pane ? sessionsRef.current[pane.sessionId] : undefined;
    if (sess?.privateMode) return;
    closedTabsRef.current = [
      {
        title: tb.customTitle || tb.title,
        hostId: sess?.hostId ?? null,
        kind: sess?.kind ?? 'local',
      },
      ...closedTabsRef.current.slice(0, 9),
    ];
    setClosedTabsCount(closedTabsRef.current.length);
  }, []);

  const handleDetachTabToNewWindow = useCallback(
    async (tabId: string, pos?: { x: number; y: number }) => {
      const target = tabsRef.current.find((tb) => tb.id === tabId);
      if (!target) return;
      const panes = collectPanes(target.root);
      const activePane = findPane(target.root, target.activePaneId) ?? panes[0];
      if (!activePane) return;

      const detachSessionId = activePane.sessionId;
      const detachTitle =
        panes.length === 1 ? target.customTitle || target.title : activePane.title;
      const wasOnlyTab = tabsRef.current.length <= 1 && panes.length === 1;

      try {
        await openNewWindow({
          detachSessionId,
          title: detachTitle,
          x: pos?.x ?? null,
          y: pos?.y ?? null,
        });
      } catch (err) {
        pushToast(`Failed to open new window: ${String(err)}`, 'danger');
        return;
      }

      if (panes.length > 1) {
        setZoomedPaneByTab((prev) => {
          if (panes.length - 1 <= 1 || prev[tabId] === activePane.id) {
            if (!(tabId in prev)) return prev;
            const copy = { ...prev };
            delete copy[tabId];
            return copy;
          }
          return prev;
        });
        setBroadcastByTab((prev) => {
          const cur = prev[tabId];
          if (!cur) return prev;
          if (panes.length - 1 <= 1) {
            const copy = { ...prev };
            delete copy[tabId];
            return copy;
          }
          return {
            ...prev,
            [tabId]: {
              ...cur,
              selectedPaneIds: cur.selectedPaneIds.filter((id) => id !== activePane.id),
            },
          };
        });
        setTabs((prev) =>
          prev.map((tb) => {
            if (tb.id !== tabId) return tb;
            const nextRoot = removePane(tb.root, activePane.id);
            if (!nextRoot) return tb;
            const remaining = collectPanes(nextRoot);
            const nextActive =
              tb.activePaneId === activePane.id
                ? findSiblingPaneId(tb.root, activePane.id) ?? remaining[0].id
                : tb.activePaneId;
            return { ...tb, root: nextRoot, activePaneId: nextActive };
          }),
        );
      } else {
        setZoomedPaneByTab((prev) => {
          if (!(tabId in prev)) return prev;
          const copy = { ...prev };
          delete copy[tabId];
          return copy;
        });
        setBroadcastByTab((prev) => {
          if (!(tabId in prev)) return prev;
          const copy = { ...prev };
          delete copy[tabId];
          return copy;
        });
        setTabs((prev) => {
          const next = prev.filter((tb) => tb.id !== tabId);
          if (activeTabIdRef.current === tabId) {
            const idx = prev.findIndex((tb) => tb.id === tabId);
            const fallback = next[Math.max(0, idx - 1)] ?? next[0];
            setActiveTabId(fallback?.id ?? '');
          }
          return next;
        });
      }

      setSessions((prev) => {
        if (!(detachSessionId in prev)) return prev;
        const copy = { ...prev };
        delete copy[detachSessionId];
        return copy;
      });
      if (detachSessionId in sessionsRef.current) {
        const nextRef = { ...sessionsRef.current };
        delete nextRef[detachSessionId];
        sessionsRef.current = nextRef;
      }

      if (wasOnlyTab) {
        if (IS_SECONDARY_WINDOW) {
          void getCurrentWindow().close().catch(() => window.close());
        } else {
          await handleNewTab();
        }
      }
    },
    [handleNewTab, pushToast],
  );

  const notifyBlockedPinnedTab = useCallback(
    (tab: TabState) => {
      const title = tab.customTitle || tab.title;
      const msg =
        settingsRef.current?.appearance.language === 'en'
          ? `Unpin ${title} before closing`
          : `${t('tab.pinnedCloseBlocked')}：${title}`;
      pushToast(msg, 'warn', 'Tabs');
    },
    [pushToast, t],
  );

  const executeCloseTab = useCallback(
    (tabId: string) => {
      const target = tabsRef.current.find((tb) => tb.id === tabId);
      if (target?.tmuxCc) {
        const { ccId, windowId, readOnly } = target.tmuxCc;
        const ccTabCount = tabsRef.current.filter((tb) => tb.tmuxCc?.ccId === ccId).length;
        if (readOnly || ccTabCount <= 1) {
          void tmuxCcDetach(ccId).catch((err) => {
            pushToast((err as { detail?: string })?.detail || String(err), 'danger');
          });
        } else {
          void tmuxCcKillWindow(ccId, windowId).catch((err) => {
            pushToast((err as { detail?: string })?.detail || String(err), 'danger');
          });
        }
        return;
      }
      const closedIds: string[] = [];
      if (target) {
        recordClosedTab(target);
        for (const p of collectPanes(target.root)) {
          if (!p.pendingTmuxRestore && !p.pendingRemoteRestore) {
            closedIds.push(p.sessionId);
          }
        }
      }
      closeSessions(closedIds);
      setZoomedPaneByTab((prev) => {
        if (!(tabId in prev)) return prev;
        const copy = { ...prev };
        delete copy[tabId];
        return copy;
      });
      setBroadcastByTab((prev) => {
        if (!(tabId in prev)) return prev;
        const copy = { ...prev };
        delete copy[tabId];
        return copy;
      });
      setTabs((prev) => {
        const next = prev.filter((tb) => tb.id !== tabId);
        if (activeTabIdRef.current === tabId) {
          const idx = prev.findIndex((tb) => tb.id === tabId);
          const fallback = next[Math.max(0, idx - 1)] ?? next[0];
          setActiveTabId(fallback?.id ?? '');
        }
        return next;
      });
    },
    [recordClosedTab, closeSessions, pushToast],
  );

  const handleCloseTab = useCallback(
    (tabId: string) => {
      const target = tabs.find((tb) => tb.id === tabId);
      if (!target) return;
      if (target.pinned) {
        notifyBlockedPinnedTab(target);
        return;
      }
      const confirmOnClose = settingsRef.current?.terminal.confirmOnClose !== false;
      if (shouldGuardTabClose(target, sessionsRef.current, confirmOnClose)) {
        if (isArmedCloseMatch(armedCloseRef.current, tabs, 'tab', tabId)) {
          setArmedClose(null);
          executeCloseTab(tabId);
          return;
        }
        setArmedClose({
          kind: 'tab',
          targetKey: closeTargetKey(tabs, 'tab', tabId),
          tabId,
          message: t('tab.confirmCloseTab').replace('{name}', () => target.customTitle || target.title),
          expiresAt: Date.now() + CLOSE_CONFIRM_TIMEOUT_MS,
        });
        return;
      }
      executeCloseTab(tabId);
    },
    [tabs, notifyBlockedPinnedTab, executeCloseTab, t],
  );

  const handleSplitActivePane = useCallback(
    async (direction: SplitDirection, targetTabId?: string) => {
      const tid = targetTabId ?? activeTabId;
      const targetTab = tabs.find((tb) => tb.id === tid);
      if (!targetTab) {
        await handleNewTab();
        return;
      }

      const activePane =
        findPane(targetTab.root, targetTab.activePaneId) ?? collectPanes(targetTab.root)[0];

      if (targetTab.tmuxCc && activePane) {
        const tmuxPaneId = findTmuxPaneIdForNode(activePane, targetTab.tmuxCc.ccId);
        if (tmuxPaneId) {
          try {
            await tmuxCcSplitPane(
              targetTab.tmuxCc.ccId,
              tmuxPaneId,
              direction === 'horizontal',
            );
          } catch (err) {
            pushToast((err as { detail?: string })?.detail || String(err), 'danger');
          }
          return;
        }
      }

      // Compute exact post-split dimensions BEFORE spawning so:
      // 1) the existing pane receives SIGWINCH immediately (preventing zsh PROMPT_SP width races)
      // 2) the new pane's PTY spawns at its real split dimensions from byte 0
      const liveDims = activePane
        ? paneHandlesRef.current.get(activePane.sessionId)?.getDimensions()
        : undefined;
      const fallbackDims = estimateViewportGrid();
      const curCols = liveDims?.cols || fallbackDims.cols;
      const curRows = liveDims?.rows || fallbackDims.rows;
      const targetCols =
        direction === 'horizontal' ? Math.max(10, Math.floor((curCols - 1) / 2)) : curCols;
      const targetRows =
        direction === 'vertical' ? Math.max(4, Math.floor((curRows - 2) / 2)) : curRows;

      if (activePane) {
        void resizeSession(activePane.sessionId, targetCols, targetRows).catch(() => {});
      }

      const { pane } = await spawnLocalPane({ cols: targetCols, rows: targetRows });
      setZoomedPaneByTab((prev) => (prev[tid] ? { ...prev, [tid]: null } : prev));
      setTabs((prev) =>
        prev.map((tb) => {
          if (tb.id !== tid) return tb;
          return {
            ...tb,
            root: splitPane(tb.root, tb.activePaneId, direction, pane),
            activePaneId: pane.id,
          };
        }),
      );
      setActiveTabId(tid);
      setActiveSection('terminals');
    },
    [tabs, activeTabId, handleNewTab, spawnLocalPane, estimateViewportGrid, pushToast],
  );

  const executeClosePane = useCallback((paneId: string) => {
    const ownerTab = tabsRef.current.find((tb) => findPane(tb.root, paneId));
    if (ownerTab?.tmuxCc) {
      const { ccId, readOnly } = ownerTab.tmuxCc;
      const closingPane = findPane(ownerTab.root, paneId);
      const tmuxPaneId = closingPane ? findTmuxPaneIdForNode(closingPane, ccId) : null;
      const totalCcPanes = tabsRef.current
        .filter((tb) => tb.tmuxCc?.ccId === ccId)
        .reduce((acc, tb) => acc + collectPanes(tb.root).length, 0);
      if (readOnly || totalCcPanes <= 1 || !tmuxPaneId) {
        void tmuxCcDetach(ccId).catch((err) => {
          pushToast((err as { detail?: string })?.detail || String(err), 'danger');
        });
      } else {
        void tmuxCcKillPane(ccId, tmuxPaneId).catch((err) => {
          pushToast((err as { detail?: string })?.detail || String(err), 'danger');
        });
      }
      return;
    }
    if (ownerTab) {
      const remaining = collectPanes(ownerTab.root).filter((p) => p.id !== paneId);
      setZoomedPaneByTab((prev) => {
        if (remaining.length <= 1 || prev[ownerTab.id] === paneId) {
          if (!(ownerTab.id in prev)) return prev;
          const copy = { ...prev };
          delete copy[ownerTab.id];
          return copy;
        }
        return prev;
      });
      setBroadcastByTab((prev) => {
        const cur = prev[ownerTab.id];
        if (!cur) return prev;
        if (remaining.length <= 1) {
          const copy = { ...prev };
          delete copy[ownerTab.id];
          return copy;
        }
        return {
          ...prev,
          [ownerTab.id]: {
            ...cur,
            selectedPaneIds: cur.selectedPaneIds.filter((id) => id !== paneId),
          },
        };
      });
      const closingPane = findPane(ownerTab.root, paneId);
      if (closingPane && !closingPane.pendingTmuxRestore && !closingPane.pendingRemoteRestore) {
        closeSessions([closingPane.sessionId]);
      }
    }
    setTabs((prev) => {
      const out: TabState[] = [];
      let nextActive = activeTabIdRef.current;

      for (const tb of prev) {
        const found = findPane(tb.root, paneId);
        if (!found) {
          out.push(tb);
          continue;
        }
        const nextRoot = removePane(tb.root, paneId);
        if (!nextRoot) {
          if (activeTabIdRef.current === tb.id) nextActive = '';
          continue;
        }
        const sibling =
          tb.activePaneId === paneId
            ? findSiblingPaneId(tb.root, paneId) ?? collectPanes(nextRoot)[0].id
            : tb.activePaneId;
        out.push({
          ...tb,
          root: nextRoot,
          activePaneId: sibling,
        });
      }

      if (!nextActive && out.length > 0) {
        setActiveTabId(out[out.length - 1].id);
      } else if (out.length === 0) {
        setActiveTabId('');
      }
      return out;
    });
  }, [closeSessions, pushToast]);

  const handleClosePane = useCallback(
    (paneId: string) => {
      const ownerTab = tabs.find((tb) => findPane(tb.root, paneId));
      if (!ownerTab) return;
      const panesInTab = collectPanes(ownerTab.root);
      if (panesInTab.length <= 1 && ownerTab.pinned) {
        notifyBlockedPinnedTab(ownerTab);
        return;
      }
      const confirmOnClose = settingsRef.current?.terminal.confirmOnClose !== false;
      if (shouldGuardPaneClose(ownerTab, paneId, sessionsRef.current, confirmOnClose)) {
        if (isArmedCloseMatch(armedCloseRef.current, tabs, 'pane', ownerTab.id, paneId)) {
          setArmedClose(null);
          executeClosePane(paneId);
          return;
        }
        setArmedClose({
          kind: 'pane',
          targetKey: closeTargetKey(tabs, 'pane', ownerTab.id, paneId),
          tabId: ownerTab.id,
          paneId,
          message: t('tab.confirmClosePane').replace('{name}', () => findPane(ownerTab.root, paneId)?.title || ownerTab.title),
          expiresAt: Date.now() + CLOSE_CONFIRM_TIMEOUT_MS,
        });
        return;
      }
      executeClosePane(paneId);
    },
    [tabs, notifyBlockedPinnedTab, executeClosePane, t],
  );

  const handleCloseActivePane = useCallback((repeat = false) => {
    const paneId = resolveCloseShortcutPane(tabsRef.current, activeTabIdRef.current, armedCloseRef.current, repeat);
    if (paneId) handleClosePane(paneId);
  }, [handleClosePane]);

  const restoreRemotePane = useCallback(async (pane: PaneNode) => {
    if (!pane.pendingRemoteRestore || restoringPanes.current.has(pane.id)) return;
    restoringPanes.current.add(pane.id);
    try {
      const next = await hydratePersistedNode({ kind: 'pane', ...pane.pendingRemoteRestore }, true);
      if (next.kind !== 'pane') return;
      if (!tabsRef.current.some(tb => findPane(tb.root, pane.id)?.sessionId === pane.sessionId)) {
        if (!next.pendingRemoteRestore) closeSessions([next.sessionId]);
        return;
      }
      setTabs(prev => prev.map(tb => {
        if (findPane(tb.root, pane.id)?.sessionId !== pane.sessionId) return tb;
        return { ...tb, root: replacePaneSession(tb.root, pane.id, next.sessionId, next.title, next.pendingRemoteRestore) };
      }));
    } finally {
      restoringPanes.current.delete(pane.id);
    }
  }, [hydratePersistedNode, closeSessions]);

  useEffect(() => {
    if (!vault?.unlocked) return;
    for (const tab of tabs) {
      for (const pane of collectPanes(tab.root)) {
        if (restoringPanes.current.size >= 6) return;
        if (pane.pendingRemoteRestore?.waitForUnlock) void restoreRemotePane(pane);
      }
    }
  }, [vault?.unlocked, tabs, restoreRemotePane]);

  const handleReopenPane = useCallback(
    async (paneId: string) => {
      const owner = tabs.find((tb) => findPane(tb.root, paneId));
      const oldPane = owner ? findPane(owner.root, paneId) : null;
      if (oldPane?.pendingRemoteRestore) return restoreRemotePane(oldPane);
      const dims = oldPane
        ? paneHandlesRef.current.get(oldPane.sessionId)?.getDimensions()
        : undefined;
      const { info } = await spawnLocalPane(dims);
      if (oldPane && !oldPane.pendingTmuxRestore) closeSessions([oldPane.sessionId]);
      setTabs((prev) =>
        prev.map((tb) => {
          const found = findPane(tb.root, paneId);
          if (!found) return tb;
          return {
            ...tb,
            root: replacePaneSession(tb.root, paneId, info.sessionId, info.title),
          };
        }),
      );
    },
    [tabs, spawnLocalPane, restoreRemotePane, closeSessions],
  );

  const handleReconnectSsh = useCallback(async (sessionId: string) => {
    try {
      const info = await reconnectSshSession(sessionId);
      setSessions((prev) => ({ ...prev, [sessionId]: info }));
    } catch {
      // handled by session events
    }
  }, []);

  const handleRespondPrompt = useCallback(
    (requestId: string, response: AuthPromptResponse) => {
      setPromptQueue((prev) => prev.filter((p) => p.requestId !== requestId));
      void respondAuthPrompt(requestId, response);
    },
    [],
  );

  const handleToggleRecording = useCallback(
    async (sessionId: string) => {
      const cur = sessionsRef.current[sessionId];
      if (!cur) return;
      const ownerTab = tabsRef.current.find((tb) =>
        collectPanes(tb.root).some((p) => p.sessionId === sessionId),
      );
      const tabPanes = ownerTab ? collectPanes(ownerTab.root) : [];
      const isSplitTab = Boolean(ownerTab && tabPanes.length > 1);
      const isEn = settingsRef.current?.appearance.language === 'en';

      try {
        if (isSplitTab && ownerTab) {
          const recordingSids = tabPanes
            .map((p) => p.sessionId)
            .filter((sid) => Boolean(sessionsRef.current[sid]?.recordingLogId));
          if (recordingSids.length > 0) {
            await Promise.allSettled(recordingSids.map((sid) => stopSessionRecording(sid)));
            setSessions((prev) => {
              const next = { ...prev };
              for (const sid of recordingSids) {
                if (next[sid]) next[sid] = { ...next[sid], recordingLogId: null };
              }
              return next;
            });
            tabRecordingGroupRef.current.delete(ownerTab.id);
            pushToast(
              isEn
                ? `Stopped split recording (${recordingSids.length} panes)`
                : `已停止分屏整体录制（${recordingSids.length} 窗格）`,
              'info',
            );
          } else {
            const recordablePanes = tabPanes.filter(
              (p) => !sessionsRef.current[p.sessionId]?.privateMode,
            );
            const skippedPrivateCount = tabPanes.length - recordablePanes.length;
            if (recordablePanes.length === 0) {
              pushToast(t('pane.privateModeRecordingBlocked'), 'warn');
              return;
            }
            const settled = await Promise.allSettled(
              recordablePanes.map(async (p) => {
                const logId = await startSessionRecording(p.sessionId);
                return [p.id, p.sessionId, logId] as const;
              }),
            );
            const startedEntries: Array<readonly [string, string, string]> = [];
            let vaultLocked = false;
            for (const item of settled) {
              if (item.status === 'fulfilled') {
                startedEntries.push(item.value);
              } else if ((item.reason as { code?: string })?.code === 'VAULT_LOCKED') {
                vaultLocked = true;
              }
            }
            if (vaultLocked) {
              if (startedEntries.length > 0) {
                await Promise.allSettled(
                  startedEntries.map(([, sid]) => stopSessionRecording(sid)),
                );
              }
              setSettingsTab('security');
              setSettingsOpen(true);
              return;
            }
            if (startedEntries.length === 0) return;

            const nextSessions = { ...sessionsRef.current };
            const paneLogs = new Map<string, { logId: string; title: string }>();
            for (const [paneId, sid, logId] of startedEntries) {
              if (nextSessions[sid]) {
                nextSessions[sid] = { ...nextSessions[sid], recordingLogId: logId };
                paneLogs.set(paneId, { logId, title: nextSessions[sid].title });
              }
            }
            setSessions((prev) => {
              const next = { ...prev };
              for (const [, sid, logId] of startedEntries) {
                if (next[sid]) next[sid] = { ...next[sid], recordingLogId: logId };
              }
              return next;
            });
            const { layout, logIds } = buildSplitRecordingLayout(
              ownerTab.root,
              nextSessions,
              paneLogs,
            );
            if (layout && logIds.length >= 2) {
              const title = (ownerTab.customTitle || ownerTab.title || 'Split').trim();
              const layoutJson = JSON.stringify(layout);
              const groupId =
                typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
                  ? crypto.randomUUID()
                  : nextUiId('recgrp');
              tabRecordingGroupRef.current.set(ownerTab.id, {
                groupId,
                signature: `${title}|${layoutJson}`,
                paneLogs,
              });
              void upsertRecordingGroup({ groupId, title, layoutJson, logIds }).catch(() => {});
            }
            const skippedNote =
              skippedPrivateCount > 0
                ? isEn
                  ? ` (${skippedPrivateCount} private skipped)`
                  : `（已跳过 ${skippedPrivateCount} 个隐私窗格）`
                : '';
            pushToast(
              isEn
                ? `Started unified split recording (${startedEntries.length}/${recordablePanes.length} panes)${skippedNote}`
                : `已开始分屏整体录制（${startedEntries.length}/${recordablePanes.length} 窗格）${skippedNote}`,
              startedEntries.length < recordablePanes.length || skippedPrivateCount > 0
                ? 'warn'
                : 'ok',
            );
          }
          return;
        }

        if (cur.recordingLogId) {
          await stopSessionRecording(sessionId);
          setSessions((prev) => {
            const s = prev[sessionId];
            if (!s) return prev;
            return { ...prev, [sessionId]: { ...s, recordingLogId: null } };
          });
        } else {
          if (cur.privateMode) {
            pushToast(t('pane.privateModeRecordingBlocked'), 'warn');
            return;
          }
          const logId = await startSessionRecording(sessionId);
          setSessions((prev) => {
            const s = prev[sessionId];
            if (!s) return prev;
            return { ...prev, [sessionId]: { ...s, recordingLogId: logId } };
          });
        }
      } catch (err) {
        const code = (err as { code?: string })?.code;
        if (code === 'VAULT_LOCKED') {
          setSettingsTab('security');
          setSettingsOpen(true);
        } else if (code === 'PRIVATE_SESSION_RECORDING_BLOCKED') {
          pushToast(t('pane.privateModeRecordingBlocked'), 'warn');
        }
      }
    },
    [pushToast, t],
  );

  const applyPrivateMode = useCallback(
    async (sessionId: string, enabled: boolean, deletePriorRecording: boolean) => {
      try {
        const updated = await setSessionPrivateMode(sessionId, enabled, deletePriorRecording);
        sessionsRef.current = { ...sessionsRef.current, [sessionId]: updated };
        setSessions((prev) => ({ ...prev, [sessionId]: updated }));
        setParkedPanes((prev) =>
          prev.some((p) => p.sessionId === sessionId)
            ? prev.map((p) => (p.sessionId === sessionId ? { ...p, privateMode: enabled } : p))
            : prev,
        );
        setPipPane((cur) =>
          cur?.sessionId === sessionId ? { ...cur, privateMode: enabled } : cur,
        );
        if (enabled) {
          setCommandBlocks((prev) => ({ ...prev, [sessionId]: [] }));
          setConnectionLogs((prev) => ({ ...prev, [sessionId]: [] }));
        }
        pushToast(
          enabled ? t('pane.privateModeEnabled') : t('pane.privateModeDisabled'),
          enabled ? 'ok' : 'info',
        );
      } catch (err) {
        const msg =
          (err as { detail?: string; message?: string })?.detail ||
          (err as { message?: string })?.message ||
          String(err);
        pushToast(msg, 'danger');
      }
    },
    [pushToast, t],
  );

  const handleTogglePrivateMode = useCallback(
    async (sessionId: string) => {
      const cur = sessionsRef.current[sessionId];
      if (!cur) return;
      if (cur.privateMode) {
        await applyPrivateMode(sessionId, false, false);
        return;
      }
      if (cur.recordingLogId) {
        setPrivateStopRecSessionId(sessionId);
        return;
      }
      await applyPrivateMode(sessionId, true, false);
    },
    [applyPrivateMode],
  );

  const handleSaveSettings = useCallback(async (next: AppSettings) => {
    const saved = await saveSettings(next);
    setSettings(saved);
  }, []);

  const handleToggleSidebar = useCallback(() => {
    if (!settings) return;
    const nextCollapsed = !settings.appearance.sidebarCollapsed;
    void handleSaveSettings({
      ...settings,
      appearance: {
        ...settings.appearance,
        sidebarCollapsed: nextCollapsed,
      },
    });
  }, [settings, handleSaveSettings]);

  const handleReorderTabs = useCallback((fromId: string, toId: string) => {
    setTabs((prev) => {
      const fromIdx = prev.findIndex((tb) => tb.id === fromId);
      const toIdx = prev.findIndex((tb) => tb.id === toId);
      if (fromIdx < 0 || toIdx < 0 || fromIdx === toIdx) return prev;
      const next = [...prev];
      const [moved] = next.splice(fromIdx, 1);
      next.splice(toIdx, 0, moved);
      return next;
    });
  }, []);

  const handleRenameTab = useCallback((tabId: string, nextTitle: string) => {
    setTabs((prev) =>
      prev.map((tb) => (tb.id === tabId ? { ...tb, customTitle: nextTitle || null } : tb)),
    );
  }, []);

  const closeTmuxCcTabsBulk = useCallback(
    (ccTabs: TabState[]) => {
      if (ccTabs.length === 0) return;
      const byCcId = new Map<string, TabState[]>();
      for (const tb of ccTabs) {
        if (!tb.tmuxCc) continue;
        const list = byCcId.get(tb.tmuxCc.ccId) ?? [];
        list.push(tb);
        byCcId.set(tb.tmuxCc.ccId, list);
      }
      for (const [ccId, closingList] of byCcId.entries()) {
        const totalForCc = tabsRef.current.filter((tb) => tb.tmuxCc?.ccId === ccId).length;
        const readOnly = Boolean(closingList[0]?.tmuxCc?.readOnly);
        if (readOnly || closingList.length >= totalForCc) {
          void tmuxCcDetach(ccId).catch((err) => {
            pushToast((err as { detail?: string })?.detail || String(err), 'danger');
          });
        } else {
          for (const tb of closingList) {
            if (!tb.tmuxCc) continue;
            void tmuxCcKillWindow(ccId, tb.tmuxCc.windowId).catch((err) => {
              pushToast((err as { detail?: string })?.detail || String(err), 'danger');
            });
          }
        }
      }
    },
    [pushToast],
  );

  const executeCloseOtherTabs = useCallback(
    (keepTabId: string) => {
      const toClose = tabsRef.current.filter((tb) => tb.id !== keepTabId && !tb.pinned);
      const ccToClose = toClose.filter((tb) => Boolean(tb.tmuxCc));
      const regularToClose = toClose.filter((tb) => !tb.tmuxCc);
      closeTmuxCcTabsBulk(ccToClose);

      const closedSessionIds: string[] = [];
      for (const tb of regularToClose) {
        recordClosedTab(tb);
        for (const pane of collectPanes(tb.root)) {
          if (!pane.pendingTmuxRestore && !pane.pendingRemoteRestore) {
            closedSessionIds.push(pane.sessionId);
          }
        }
      }
      closeSessions(closedSessionIds);
      const closedIds = new Set(regularToClose.map((tb) => tb.id));
      if (closedIds.size > 0) {
        setZoomedPaneByTab((prev) => {
          const next: Record<string, string | null> = {};
          for (const [k, v] of Object.entries(prev)) {
            if (!closedIds.has(k)) next[k] = v;
          }
          return next;
        });
        setBroadcastByTab((prev) => {
          const next: Record<string, BroadcastTabState> = {};
          for (const [k, v] of Object.entries(prev)) {
            if (!closedIds.has(k)) next[k] = v;
          }
          return next;
        });
        setTabs((prev) => prev.filter((tb) => !closedIds.has(tb.id)));
      }
      setActiveTabId(keepTabId);
    },
    [recordClosedTab, closeSessions, closeTmuxCcTabsBulk],
  );

  const handleCloseOtherTabs = useCallback(
    (keepTabId: string) => {
      const toClose = tabs.filter((tb) => tb.id !== keepTabId && !tb.pinned);
      if (toClose.length === 0) return;
      const confirmOnClose = settingsRef.current?.terminal.confirmOnClose !== false;
      if (shouldGuardBulkClose(toClose, sessionsRef.current, confirmOnClose)) {
        if (isArmedCloseMatch(armedCloseRef.current, tabs, 'close_others', keepTabId)) {
          setArmedClose(null);
          executeCloseOtherTabs(keepTabId);
          return;
        }
        setArmedClose({
          kind: 'close_others',
          targetKey: closeTargetKey(tabs, 'close_others', keepTabId),
          tabId: keepTabId,
          message: t('tab.confirmCloseActiveBulk'),
          expiresAt: Date.now() + CLOSE_CONFIRM_TIMEOUT_MS,
        });
        return;
      }
      executeCloseOtherTabs(keepTabId);
    },
    [tabs, executeCloseOtherTabs, t],
  );

  const executeCloseTabsToRight = useCallback(
    (tabId: string) => {
      const idx = tabsRef.current.findIndex((tb) => tb.id === tabId);
      if (idx < 0) return;
      const toClose = tabsRef.current.slice(idx + 1).filter((tb) => !tb.pinned);
      if (toClose.length === 0) return;
      const ccToClose = toClose.filter((tb) => Boolean(tb.tmuxCc));
      const regularToClose = toClose.filter((tb) => !tb.tmuxCc);
      closeTmuxCcTabsBulk(ccToClose);

      const closedSessionIds: string[] = [];
      for (const tb of regularToClose) {
        recordClosedTab(tb);
        for (const pane of collectPanes(tb.root)) {
          if (!pane.pendingTmuxRestore && !pane.pendingRemoteRestore) {
            closedSessionIds.push(pane.sessionId);
          }
        }
      }
      closeSessions(closedSessionIds);
      const closedIds = new Set(regularToClose.map((tb) => tb.id));
      if (closedIds.size > 0) {
        setZoomedPaneByTab((prev) => {
          const next: Record<string, string | null> = {};
          for (const [k, v] of Object.entries(prev)) {
            if (!closedIds.has(k)) next[k] = v;
          }
          return next;
        });
        setBroadcastByTab((prev) => {
          const next: Record<string, BroadcastTabState> = {};
          for (const [k, v] of Object.entries(prev)) {
            if (!closedIds.has(k)) next[k] = v;
          }
          return next;
        });
        setTabs((prev) => prev.filter((tb) => !closedIds.has(tb.id)));
      }
      if (closedIds.has(activeTabIdRef.current) || ccToClose.some((tb) => tb.id === activeTabIdRef.current)) {
        setActiveTabId(tabId);
      }
    },
    [recordClosedTab, closeSessions, closeTmuxCcTabsBulk],
  );

  const handleCloseTabsToRight = useCallback(
    (tabId: string) => {
      const idx = tabs.findIndex((tb) => tb.id === tabId);
      if (idx < 0) return;
      const toClose = tabs.slice(idx + 1).filter((tb) => !tb.pinned);
      if (toClose.length === 0) return;
      const confirmOnClose = settingsRef.current?.terminal.confirmOnClose !== false;
      if (shouldGuardBulkClose(toClose, sessionsRef.current, confirmOnClose)) {
        if (isArmedCloseMatch(armedCloseRef.current, tabs, 'close_right', tabId)) {
          setArmedClose(null);
          executeCloseTabsToRight(tabId);
          return;
        }
        setArmedClose({
          kind: 'close_right',
          targetKey: closeTargetKey(tabs, 'close_right', tabId),
          tabId,
          message: t('tab.confirmCloseActiveBulk'),
          expiresAt: Date.now() + CLOSE_CONFIRM_TIMEOUT_MS,
        });
        return;
      }
      executeCloseTabsToRight(tabId);
    },
    [tabs, executeCloseTabsToRight, t],
  );

  useEffect(() => {
    if (!armedClose) return;
    if (!isArmedCloseTargetAlive(armedClose, tabs)) {
      setArmedClose(null);
      return;
    }
    const remaining = Math.max(0, armedClose.expiresAt - Date.now());
    const timer = window.setTimeout(() => {
      setArmedClose((cur) => (cur === armedClose ? null : cur));
    }, remaining);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setArmedClose(null);
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', onKey, true);
    };
  }, [armedClose, tabs]);

  const handleConfirmArmedClose = useCallback(() => {
    const armed = armedCloseRef.current;
    setArmedClose(null);
    if (!armed || Date.now() >= armed.expiresAt) return;
    if (!isArmedCloseTargetAlive(armed, tabsRef.current)) return;
    if (armed.kind === 'tab') {
      executeCloseTab(armed.tabId);
    } else if (armed.kind === 'pane' && armed.paneId) {
      executeClosePane(armed.paneId);
    } else if (armed.kind === 'close_others') {
      executeCloseOtherTabs(armed.tabId);
    } else if (armed.kind === 'close_right') {
      executeCloseTabsToRight(armed.tabId);
    }
  }, [executeCloseTab, executeClosePane, executeCloseOtherTabs, executeCloseTabsToRight]);

  const handleTogglePinTab = useCallback((tabId: string) => {
    setTabs((prev) => {
      const updated = prev.map((tb) => (tb.id === tabId ? { ...tb, pinned: !tb.pinned } : tb));
      return [...updated.filter((tb) => tb.pinned), ...updated.filter((tb) => !tb.pinned)];
    });
  }, []);

  const handleDuplicateTab = useCallback(
    async (tabId: string) => {
      const tb = tabs.find((x) => x.id === tabId);
      if (!tb) return;
      const pane = findPane(tb.root, tb.activePaneId) ?? collectPanes(tb.root)[0];
      const sess = pane ? sessionsRef.current[pane.sessionId] : undefined;
      if (sess?.kind === 'ssh' && sess.hostId) {
        await openSshTab({ hostId: sess.hostId });
      } else {
        await handleNewTab();
      }
    },
    [tabs, openSshTab, handleNewTab],
  );

  const handleReopenClosedTab = useCallback(async () => {
    const now = performance.now();
    if (
      lastMenuShortcutRef.current.key === 'reopen' &&
      now - lastMenuShortcutRef.current.at < 80
    ) {
      return;
    }
    lastMenuShortcutRef.current = { key: 'reopen', at: now };
    const entry = closedTabsRef.current.shift();
    setClosedTabsCount(closedTabsRef.current.length);
    if (!entry) return;
    if (entry.kind === 'ssh' && entry.hostId) {
      await openSshTab({ hostId: entry.hostId });
    } else {
      await handleNewTab();
    }
  }, [openSshTab, handleNewTab]);

  const handleZoomTerminalFont = useCallback(
    (delta: 1 | -1 | 0) => {
      const now = performance.now();
      const k = `zoom:${delta}`;
      if (
        lastMenuShortcutRef.current.key === k &&
        now - lastMenuShortcutRef.current.at < 80
      ) {
        return;
      }
      lastMenuShortcutRef.current = { key: k, at: now };
      const cur = settingsRef.current;
      if (!cur) return;
      const nextSize = delta === 0 ? 13 : Math.min(32, Math.max(9, cur.terminal.fontSize + delta));
      if (nextSize !== cur.terminal.fontSize) {
        void handleSaveSettings({
          ...cur,
          terminal: { ...cur.terminal, fontSize: nextSize },
        });
      }
      setFontZoomHud(`${nextSize}px`);
      if (fontZoomTimerRef.current !== null) window.clearTimeout(fontZoomTimerRef.current);
      fontZoomTimerRef.current = window.setTimeout(() => setFontZoomHud(null), 950);
    },
    [handleSaveSettings],
  );

  const handleClearActiveBuffer = useCallback(() => {
    const curTab = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
    const activePane = curTab ? findPane(curTab.root, curTab.activePaneId) : null;
    if (activePane) {
      paneHandlesRef.current.get(activePane.sessionId)?.clearBuffer();
    }
  }, []);

  const handleFocusAdjacentPane = useCallback(
    (dir: 'left' | 'right' | 'up' | 'down' | 'next' | 'prev') => {
      const tid = activeTabIdRef.current;
      const curTab = tabsRef.current.find((tb) => tb.id === tid);
      if (!curTab) return;
      const targetId =
        dir === 'next'
          ? cyclePaneId(curTab.root, curTab.activePaneId, 1)
          : dir === 'prev'
            ? cyclePaneId(curTab.root, curTab.activePaneId, -1)
            : findAdjacentPaneId(curTab.root, curTab.activePaneId, dir);
      if (!targetId || targetId === curTab.activePaneId) return;
      setTabs((prev) =>
        prev.map((tb) => (tb.id === tid ? { ...tb, activePaneId: targetId } : tb)),
      );
      const targetPane = findPane(curTab.root, targetId);
      if (targetPane) {
        requestAnimationFrame(() => {
          paneHandlesRef.current.get(targetPane.sessionId)?.focus();
        });
      }
    },
    [],
  );

  const handlePaneBell = useCallback((sessionId: string) => {
    if (settingsRef.current?.terminal.notifyBackgroundCommand === false) return;
    const owner = tabsRef.current.find((tb) =>
      collectPanes(tb.root).some((p) => p.sessionId === sessionId),
    );
    if (!owner) return;
    if (owner.id !== activeTabIdRef.current || activeSectionRef.current !== 'terminals') {
      setTabs((prev) =>
        prev.map((tb) => (tb.id === owner.id ? { ...tb, bgAlert: 'bell' } : tb)),
      );
    }
  }, []);

  const handlePaneBackgroundOutput = useCallback((sessionId: string) => {
    const owner = tabsRef.current.find((tb) =>
      collectPanes(tb.root).some((p) => p.sessionId === sessionId),
    );
    if (!owner || owner.unreadActivity) return;
    if (owner.id !== activeTabIdRef.current || activeSectionRef.current !== 'terminals') {
      setTabs((prev) =>
        prev.map((tb) =>
          tb.id === owner.id && !tb.unreadActivity ? { ...tb, unreadActivity: true } : tb,
        ),
      );
    }
  }, []);

  // Clear unread/background badges whenever the user switches to a tab
  useEffect(() => {
    if (activeSection !== 'terminals' || !activeTabId) return;
    setTabs((prev) => {
      const target = prev.find((tb) => tb.id === activeTabId);
      if (!target || (!target.unreadActivity && !target.bgAlert)) return prev;
      return prev.map((tb) =>
        tb.id === activeTabId ? { ...tb, unreadActivity: false, bgAlert: null } : tb,
      );
    });
  }, [activeTabId, activeSection]);

  const handleToggleZoomPane = useCallback(
    (tabId?: string, paneId?: string) => {
      const tid = tabId ?? activeTabId;
      const curTab = tabs.find((tb) => tb.id === tid);
      if (!curTab) return;
      const panes = collectPanes(curTab.root);
      if (panes.length <= 1) {
        setZoomedPaneByTab((prev) => (prev[tid] ? { ...prev, [tid]: null } : prev));
        return;
      }
      const targetPane = paneId ?? curTab.activePaneId;
      setZoomedPaneByTab((prev) => ({
        ...prev,
        [tid]: prev[tid] === targetPane ? null : targetPane,
      }));
    },
    [tabs, activeTabId],
  );

  const handleOpenSftpForTab = useCallback(
    (tabId: string) => {
      const tb = tabs.find((x) => x.id === tabId);
      if (!tb) return;
      const pane = findPane(tb.root, tb.activePaneId) ?? collectPanes(tb.root)[0];
      const sess = pane ? sessions[pane.sessionId] : undefined;
      if (sess?.kind === 'ssh' && sess.hostId) {
        setPendingSftpOpen({
          hostId: sess.hostId,
          reuseSessionId: sess.sessionId,
          remotePath: sess.cwd ?? undefined,
        });
        setActiveSection('sftp');
      }
    },
    [tabs, sessions],
  );

  const handleSwitchTabDelta = useCallback(
    (delta: number) => {
      if (tabs.length <= 1) return;
      const idx = tabs.findIndex((tb) => tb.id === activeTabId);
      const nextIdx = (idx + delta + tabs.length) % tabs.length;
      setActiveTabId(tabs[nextIdx].id);
      setActiveSection('terminals');
    },
    [tabs, activeTabId],
  );

  // Listen for native macOS menu bar events and active-session close/quit confirmation
  useEffect(() => {
    let unMenu: (() => void) | null = null;
    let unClose: (() => void) | null = null;
    let unSettings: (() => void) | null = null;
    let alive = true;

    void Promise.all([
      onMenuAction((actionId) => {
        switch (actionId) {
          case 'open_settings':
            setSettingsTab('appearance');
            setSettingsOpen(true);
            break;
          case 'check_updates':
          case 'open_app_updates':
            setSettingsTab('app');
            setSettingsOpen(true);
            break;
          case 'open_history':
            setHistoryOpen(true);
            break;
          case 'new_tab':
            void handleNewTab();
            break;
          case 'reopen_closed_tab':
            void handleReopenClosedTab();
            break;
          case 'split_right':
            void handleSplitActivePane('horizontal');
            break;
          case 'split_down':
            void handleSplitActivePane('vertical');
            break;
          case 'close_pane':
            handleCloseActivePane();
            break;
          case 'find':
            setActiveSection('terminals');
            setSearchOpen(true);
            break;
          case 'clear_buffer':
            handleClearActiveBuffer();
            break;
          case 'command_palette':
            setPaletteOpen((v) => !v);
            break;
          case 'open_ai_assistant': {
            const curTab = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
            const pane = curTab
              ? findPane(curTab.root, curTab.activePaneId) ?? collectPanes(curTab.root)[0]
              : null;
            const sel = pane ? paneHandlesRef.current.get(pane.sessionId)?.getSelectedText() ?? '' : '';
            setAiInitialSelection(sel);
            setAiModalOpen(true);
            break;
          }
          case 'toggle_sidebar':
            handleToggleSidebar();
            break;
          case 'zoom_in':
            handleZoomTerminalFont(1);
            break;
          case 'zoom_out':
            handleZoomTerminalFont(-1);
            break;
          case 'zoom_reset':
            handleZoomTerminalFont(0);
            break;
          case 'zoom_pane':
            handleToggleZoomPane();
            break;
          case 'reload_webview':
            void handleReloadWindowUi();
            break;
          case 'prev_tab':
            handleSwitchTabDelta(-1);
            break;
          case 'next_tab':
            handleSwitchTabDelta(1);
            break;
          case 'open_ai_ops':
            setActiveSection('aiOps');
            break;
          default:
            if (actionId.startsWith('connect_host:')) {
              const hostId = actionId.slice('connect_host:'.length);
              if (hostId) {
                setActiveSection('terminals');
                void openSshTab({ hostId });
              }
            }
            break;
        }
      }),
      onConfirmCloseRequested((req) => {
        setConfirmCloseDontAsk(false);
        setConfirmCloseReq(req);
      }),
      onSettingsChanged((nextSettings) => {
        setSettings(nextSettings);
      }),
    ]).then(([u1, u2, u3]) => {
      if (!alive) {
        u1();
        u2();
        u3();
      } else {
        unMenu = u1;
        unClose = u2;
        unSettings = u3;
      }
    });

    return () => {
      alive = false;
      unMenu?.();
      unClose?.();
      unSettings?.();
    };
  }, [
    handleNewTab,
    handleReopenClosedTab,
    handleSplitActivePane,
    handleCloseActivePane,
    handleClearActiveBuffer,
    handleToggleSidebar,
    handleZoomTerminalFont,
    handleToggleZoomPane,
    handleReloadWindowUi,
    handleSwitchTabDelta,
    openSshTab,
  ]);

  const activeSessionId = useMemo(() => {
    const curTab = tabs.find((tb) => tb.id === activeTabId);
    if (!curTab) return null;
    const p = findPane(curTab.root, curTab.activePaneId) ?? collectPanes(curTab.root)[0];
    return p?.sessionId ?? null;
  }, [tabs, activeTabId]);

  const activeSnippetContext = useMemo(() => {
    const sess = activeSessionId ? sessions[activeSessionId] : null;
    const host = sess?.hostId ? hosts.find((h) => h.id === sess.hostId) : null;
    const ident = host?.sshConfig.identityId
      ? identities.find((i) => i.id === host.sshConfig.identityId)
      : null;
    return {
      hostLabel: host?.label ?? sess?.title ?? null,
      hostAddress: host?.address ?? null,
      hostUsername: host?.sshConfig.username ?? ident?.username ?? null,
      sessionCwd: sess?.cwd ?? null,
    };
  }, [activeSessionId, sessions, hosts, identities]);

  const resolveSnippetTargets = useCallback(
    (tab: TabState | null | undefined): { sessionIds: string[]; hasProd: boolean } => {
      if (!tab) return { sessionIds: activeSessionId ? [activeSessionId] : [], hasProd: false };
      const panes = collectPanes(tab.root);
      const bc = broadcastByTab[tab.id];
      const targetPanes =
        bc && bc.mode !== 'off'
          ? bc.mode === 'all'
            ? panes
            : bc.selectedPaneIds.includes(tab.activePaneId)
              ? panes.filter((p) => bc.selectedPaneIds.includes(p.id))
              : panes.filter((p) => p.id === tab.activePaneId)
          : panes.filter((p) => p.id === tab.activePaneId);
      const livePanes = targetPanes.filter((p) => {
        const st = sessions[p.sessionId]?.state;
        return st !== 'exited' && st !== 'failed' && st !== 'closed';
      });
      const hasProd = livePanes.some((p) => {
        const s = sessions[p.sessionId];
        const h = s?.hostId ? hosts.find((x) => x.id === s.hostId) : undefined;
        return h
          ? inferHostEnv(h) === 'prod'
          : (panes.length === 1 && tab.envTag === 'prod') ||
              (s ? inferEnvFromText(s.title) === 'prod' : false);
      });
      return {
        sessionIds: livePanes.map((p) => p.sessionId),
        hasProd,
      };
    },
    [activeSessionId, broadcastByTab, sessions, hosts],
  );

  const handleSendSnippet = useCallback(
    (script: string, executeEnter: boolean) => {
      if (!activeSessionId) return;
      const normalized = script.replace(/\r\n/g, '\n').replace(/\n/g, '\r');
      const payload = executeEnter
        ? normalized.endsWith('\r')
          ? normalized
          : `${normalized}\r`
        : normalized;
      const curTab = tabs.find((tb) => tb.id === activeTabId);
      const { sessionIds: targetIds } = resolveSnippetTargets(curTab);
      const effectiveTargets = targetIds.length > 0 ? targetIds : [activeSessionId];
      void dispatchAutomatedInput(effectiveTargets, payload, 'snippet')
        .then((res) => {
          if (effectiveTargets.length > 1) {
            const okCount = res.okSessionIds.length;
            const failCount = res.failed.length;
            pushToast(
              okCount > 0
                ? `${t('batch.snippetBroadcastToast')} ${okCount}${failCount > 0 ? ` (${failCount} failed)` : ''}`
                : `${t('batch.sendFailedToast')} (${failCount} failed)`,
              okCount === 0 ? 'danger' : failCount > 0 ? 'warn' : 'ok',
            );
          } else if (res.failed.length > 0) {
            pushToast(res.failed[0].error || t('batch.sendFailedToast'), 'danger');
          }
        })
        .catch((err) => {
          const code = (err as { code?: string })?.code;
          const msg =
            code === 'MIXED_PRIVATE_BATCH_DENIED'
              ? t('batch.mixedPrivateWarn')
              : (err as { detail?: string; message?: string })?.detail ||
                (err as { message?: string })?.message ||
                String(err);
          pushToast(msg, 'danger');
        });
      setActiveSection('terminals');
      paneHandlesRef.current.get(activeSessionId)?.focus();
    },
    [activeSessionId, tabs, activeTabId, resolveSnippetTargets, pushToast, t],
  );

  const handleSendBatchCommand = useCallback(
    async (
      sessionIds: string[],
      payload: string,
      summaryLabel: string,
      rawCommand?: string | null,
    ): Promise<{ ok: number; failed: number }> => {
      if (sessionIds.length === 0) return { ok: 0, failed: 0 };
      try {
        const res = await dispatchAutomatedInput(
          sessionIds,
          payload,
          'batch_command',
          rawCommand ?? null,
        );
        const ok = res.okSessionIds.length;
        const failed = res.failed.length;
        pushToast(
          ok > 0
            ? `${t('batch.sentToast')} ${ok} (${summaryLabel})${failed > 0 ? ` · ${failed} failed` : ''}`
            : `${t('batch.sendFailedToast')} (${summaryLabel})`,
          ok === 0 ? 'danger' : failed > 0 ? 'warn' : 'ok',
        );
        return { ok, failed };
      } catch (err) {
        const code = (err as { code?: string })?.code;
        const msg =
          code === 'MIXED_PRIVATE_BATCH_DENIED'
            ? t('batch.mixedPrivateWarn')
            : (err as { detail?: string; message?: string })?.detail ||
              (err as { message?: string })?.message ||
              String(err);
        pushToast(msg, 'danger');
        return { ok: 0, failed: sessionIds.length };
      }
    },
    [pushToast, t],
  );

  const handleRunSnippet = useCallback(
    (script: string) => {
      handleSendSnippet(script, true);
    },
    [handleSendSnippet],
  );

  const handleDismissExpiredMcpApproval = useCallback((requestId: string) => {
    setMcpApprovalQueue((prev) => removeMcpApprovalById(prev, requestId));
    setInspectedApprovalId((cur) => (cur === requestId ? null : cur));
    setMinimizedApprovalIds((prev) => {
      if (!prev.has(requestId)) return prev;
      const next = new Set(prev);
      next.delete(requestId);
      return next;
    });
  }, []);

  const handleMinimizeMcpApproval = useCallback(
    (requestId: string) => {
      setMinimizedApprovalIds((prev) => {
        const next = new Set(prev);
        next.add(requestId);
        return next;
      });
      setInspectedApprovalId((cur) => (cur === requestId ? null : cur));
      setApprovalDrawerOpen(true);
      pushToast(t('aiOps.minimizedToQueue'), 'info', 'AI Ops');
    },
    [pushToast, t],
  );

  const handleInspectMcpApproval = useCallback((requestId: string) => {
    setMinimizedApprovalIds((prev) => {
      if (!prev.has(requestId)) return prev;
      const next = new Set(prev);
      next.delete(requestId);
      return next;
    });
    setInspectedApprovalId(requestId);
    setApprovalDrawerOpen(false);
  }, []);

  const handleApproveBatchMcpApprovals = useCallback(
    async (requestIds: string[]) => {
      if (requestIds.length === 0) return;
      try {
        const res = await mcpApprovePendingBatch(requestIds);
        if (res.approvedIds.length > 0) {
          const approvedSet = new Set(res.approvedIds);
          setMcpApprovalQueue((prev) => prev.filter((r) => !approvedSet.has(r.requestId)));
          setInspectedApprovalId((cur) => (cur && approvedSet.has(cur) ? null : cur));
          setMinimizedApprovalIds((prev) => {
            if (prev.size === 0) return prev;
            const next = new Set(prev);
            for (const id of res.approvedIds) next.delete(id);
            return next.size === prev.size ? prev : next;
          });
        }
        if (res.skippedIds.length > 0) refreshApprovals();
        if (res.approvedCount > 0) {
          const skippedSuffix =
            res.skippedIds.length > 0
              ? ` · ${t('aiOps.approveBatchSkipped')} (${res.skippedIds.length})`
              : '';
          pushToast(
            `${t('aiOps.approveBatchConfirm')} (${res.approvedCount})${skippedSuffix}`,
            res.skippedIds.length > 0 ? 'warn' : 'ok',
          );
        } else if (res.skippedIds.length > 0) {
          pushToast(`${t('aiOps.approveBatchSkipped')} (${res.skippedIds.length})`, 'warn');
        }
      } catch (err) {
        pushToast(String(err), 'danger');
      }
    },
    [pushToast, t, refreshApprovals],
  );

  const handleDenyAllMcpApprovals = useCallback(async () => {
    try {
      const n = await mcpDenyAllPendingApprovals();
      setMcpApprovalQueue([]);
      setInspectedApprovalId(null);
      setMinimizedApprovalIds(new Set());
      if (n > 0) {
        pushToast(`${t('aiOps.denyAllConfirm')} (${n})`, 'info');
      }
    } catch (err) {
      pushToast(String(err), 'danger');
    }
  }, [pushToast, t]);

  const handleRespondMcpApproval = useCallback(
    async (requestId: string, decision: McpApprovalDecision) => {
      setMcpApprovalQueue((prev) => removeMcpApprovalById(prev, requestId));
      setInspectedApprovalId((cur) => (cur === requestId ? null : cur));
      setMinimizedApprovalIds((prev) => {
        if (!prev.has(requestId)) return prev;
        const next = new Set(prev);
        next.delete(requestId);
        return next;
      });
      try {
        const accepted = await mcpRespondApproval(requestId, decision);
        if (!accepted) {
          pushToast(t('mcp.approvalExpired'), 'warn');
        }
      } catch {
        pushToast(t('mcp.approvalExpired'), 'warn');
      }
    },
    [pushToast, t],
  );

  const handleDropTabToSplit = useCallback(
    (
      targetTabId: string,
      sourceTabId: string,
      targetPaneId: string,
      placement: SplitDropPlacement,
    ) => {
      tabDropHandledRef.current = true;
      draggingTabIdRef.current = null;
      setDraggingTabId(null);
      setTabDragHoverPane(null);
      setTabDragOutsideWindow(false);
      setIsDragOverTerminal(false);
      if (!sourceTabId || sourceTabId === targetTabId) return;
      setTabs((prev) => {
        const sourceTab = prev.find((tb) => tb.id === sourceTabId);
        const targetTab = prev.find((tb) => tb.id === targetTabId);
        if (!sourceTab || !targetTab) return prev;
        const incomingFirstPane = collectPanes(sourceTab.root)[0];
        const mergedRoot = splitPaneWithNode(
          targetTab.root,
          targetPaneId,
          sourceTab.root,
          placement,
        );
        return prev
          .filter((tb) => tb.id !== sourceTabId)
          .map((tb) =>
            tb.id === targetTabId
              ? {
                  ...tb,
                  root: mergedRoot,
                  activePaneId: incomingFirstPane?.id ?? tb.activePaneId,
                  mcpClientName: tb.mcpClientName ?? sourceTab.mcpClientName ?? null,
                }
              : tb,
          );
      });
      setZoomedPaneByTab((prev) => {
        if (!prev[sourceTabId] && !prev[targetTabId]) return prev;
        const next = { ...prev };
        delete next[sourceTabId];
        delete next[targetTabId];
        return next;
      });
      setBroadcastByTab((prev) => {
        if (!prev[sourceTabId]) return prev;
        const next = { ...prev };
        delete next[sourceTabId];
        return next;
      });
      setActiveTabId(targetTabId);
      setActiveSection('terminals');
    },
    [],
  );

  const [dropConflict, setDropConflict] = useState<{
    host: string;
    conflicts: SftpConflictEntry[];
    resolve: (policy: SftpConflictPolicy | null) => void;
  } | null>(null);
  const dropBusy = useRef(false);
  const pendingDrop = useRef<((policy: SftpConflictPolicy | null) => void) | null>(null);

  // P0-2: Native Tauri Finder Drag-and-Drop directly onto active Terminal canvas
  useEffect(() => {
    let unmounted = false;
    let unlisten: (() => void) | undefined;
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (activeSectionRef.current !== 'terminals' || draggingTabIdRef.current) {
          nativeFileDragRef.current = false;
          setIsDragOverTerminal(false);
          return;
        }
        const payload = event.payload;
        if (payload.type === 'enter') {
          const hasPaths = Array.isArray(payload.paths) && payload.paths.length > 0;
          nativeFileDragRef.current = hasPaths;
          setIsDragOverTerminal(hasPaths);
        } else if (payload.type === 'over') {
          if (nativeFileDragRef.current) {
            setIsDragOverTerminal(true);
          }
        } else if (payload.type === 'leave') {
          nativeFileDragRef.current = false;
          setIsDragOverTerminal(false);
        } else if (payload.type === 'drop') {
          nativeFileDragRef.current = false;
          setIsDragOverTerminal(false);
          const paths = payload.paths;
          if (!paths || paths.length === 0) return;
          const curTab = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
          if (!curTab) return;
          const pane = findPane(curTab.root, curTab.activePaneId) ?? collectPanes(curTab.root)[0];
          if (!pane) return;
          const sess = sessionsRef.current[pane.sessionId];
          if (sess?.kind === 'ssh' && sess.hostId && sess.state === 'running') {
            const destDir = (sess.cwd || '.').replace(/\/+$/, '') || '/';
            if (dropBusy.current) {
              pushToast('Another terminal upload is pending', 'warn');
              return;
            }
            dropBusy.current = true;
            pushToast(`Uploading ${paths.length} item(s) → ${destDir}…`, 'info');
            void sftpOpen({ hostId: sess.hostId }, sess.sessionId)
              .then(async (sf) => {
                try {
                  const conflicts = await checkTransfer(sf.sftpId, 'upload', paths, destDir);
                  if (unmounted) return;
                  const policy = conflicts.length
                    ? await new Promise<SftpConflictPolicy | null>((resolve) => {
                        pendingDrop.current = resolve;
                        setDropConflict({host: sf.label, conflicts, resolve});
                      })
                    : 'skip';
                  if (!policy || unmounted) return;
                  const result = await transferBatch(sf.sftpId, 'upload', paths, destDir, policy);
                  pushToast(result.message, result.level);
                } finally {
                  pendingDrop.current = null;
                  await sftpClose(sf.sftpId);
                }
              })
              .finally(() => { dropBusy.current = false; })
              .catch((err) => {
                pushToast(
                  `Upload failed: ${(err as { detail?: string })?.detail || String(err)}`,
                  'danger',
                );
              });
          } else {
            const quoted = paths.map(posixQuotePath).join(' ') + ' ';
            void sendTerminalInput(pane.sessionId, quoted).catch((err) => {
              const code = (err as { code?: string })?.code;
              if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
                pushToast(
                  code === 'HOST_STRICT_READONLY_DENIED'
                    ? tRef.current('protect.blockedStrict')
                    : tRef.current('protect.blockedGuarded'),
                  'warn',
                );
              }
            });
            paneHandlesRef.current.get(pane.sessionId)?.focus();
          }
        }
      })
      .then((fn) => {
        if (unmounted) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unmounted = true;
      pendingDrop.current?.(null);
      unlisten?.();
    };
  }, [pushToast]);

  // P1-1: Optional iCloud Drive Auto-Sync on Startup (zero blocking, Vault must be unlocked)
  useEffect(() => {
    if (
      IS_SECONDARY_WINDOW ||
      autoSyncTriggeredRef.current ||
      !bootstrap ||
      bootstrap.smokeMode ||
      !settings?.icloudSync?.enabled ||
      !settings?.icloudSync?.autoSync ||
      !vault?.unlocked
    ) {
      return;
    }
    autoSyncTriggeredRef.current = true;
    void icloudSyncNow()
      .then(async (rep) => {
        if (rep.direction === 'merged' || rep.direction === 'pulled') {
          await refreshEntities();
        }
        pushToast(`iCloud Sync (${rep.direction})`, 'ok');
      })
      .catch((err) => {
        pushToast(`iCloud Sync: ${(err as FlipErrorPayload)?.detail || String(err)}`, 'warn', 'System');
      });
  }, [bootstrap, settings?.icloudSync?.enabled, settings?.icloudSync?.autoSync, vault?.unlocked, refreshEntities, pushToast]);

  // V1: Optional quiet update check on launch (strictly opt-in; default OFF for zero unsolicited traffic)
  useEffect(() => {
    if (
      IS_SECONDARY_WINDOW ||
      autoUpdateCheckedRef.current ||
      !bootstrap ||
      bootstrap.smokeMode ||
      !settings?.updates?.enabled ||
      !settings?.updates?.autoCheckOnLaunch
    ) {
      return;
    }
    autoUpdateCheckedRef.current = true;
    const timer = window.setTimeout(() => {
      void checkForUpdates()
        .then((res) => {
          if (res.status === 'update_available') {
            pushToast(`flip v${res.latestVersion} available (Ed25519 verified)`, 'info');
          }
        })
        .catch(() => {
          // Silent on offline launch
        });
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [
    bootstrap,
    settings?.updates?.enabled,
    settings?.updates?.autoCheckOnLaunch,
    settings?.updates?.endpointUrl,
    pushToast,
  ]);

  const handleBroadcastInput = useCallback(
    (tabId: string, sourcePaneId: string, data: string | Uint8Array) => {
      const tab = tabs.find((tb) => tb.id === tabId);
      if (!tab) return;
      const bc = broadcastByTab[tabId];
      const panes = collectPanes(tab.root);
      const plan = resolveBroadcastTypingPlan({
        panes,
        sourcePaneId,
        mode: bc?.mode ?? 'off',
        selectedPaneIds: bc?.selectedPaneIds,
        sessions,
        hosts,
      });
      const liveTargetIds = plan.liveTargetSessionIds;
      if (liveTargetIds.length === 0) return;
      if (liveTargetIds.length > 1) {
        void dispatchAutomatedInput(liveTargetIds, data, 'broadcast_input').catch((err) => {
          const code = (err as { code?: string })?.code ?? 'BROADCAST_ERR';
          const now = Date.now();
          if (
            lastBroadcastErrRef.current.code !== code ||
            now - lastBroadcastErrRef.current.at > 2500
          ) {
            lastBroadcastErrRef.current = { code, at: now };
            const msg =
              code === 'MIXED_PRIVATE_BATCH_DENIED'
                ? t('batch.mixedPrivateWarn')
                : (err as { detail?: string; message?: string })?.detail ||
                  (err as { message?: string })?.message ||
                  String(err);
            pushToast(msg, 'warn');
          }
        });
      } else {
        void sendTerminalInput(liveTargetIds[0], data).catch((err) => {
          const code = (err as { code?: string })?.code;
          if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
            const now = Date.now();
            if (
              lastBroadcastErrRef.current.code !== code ||
              now - lastBroadcastErrRef.current.at > 2000
            ) {
              lastBroadcastErrRef.current = { code, at: now };
              pushToast(
                code === 'HOST_STRICT_READONLY_DENIED'
                  ? t('protect.blockedStrict')
                  : t('protect.blockedGuarded'),
                'warn',
              );
            }
          }
        });
      }
    },
    [tabs, broadcastByTab, sessions, hosts, pushToast, t],
  );

  const enableBroadcastForTab = useCallback(
    (tabId: string, mode: 'all' | 'selected') => {
      const tab = tabs.find((tb) => tb.id === tabId);
      const paneIds = tab ? collectPanes(tab.root).map((p) => p.id) : [];
      setBroadcastByTab((prev) => ({
        ...prev,
        [tabId]: { mode, selectedPaneIds: paneIds },
      }));
    },
    [tabs],
  );

  const handleCycleBroadcast = useCallback(
    (tabId?: string) => {
      const tid = tabId ?? activeTabId;
      const tab = tabs.find((tb) => tb.id === tid);
      if (!tab || collectPanes(tab.root).length <= 1) return;
      const cur = broadcastByTab[tid]?.mode ?? 'off';
      if (cur === 'off') {
        const hasProd =
          tab.envTag === 'prod' ||
          collectPanes(tab.root).some((p) => {
            const s = sessions[p.sessionId];
            const h = s?.hostId ? hosts.find((x) => x.id === s.hostId) : undefined;
            return h ? inferHostEnv(h) === 'prod' : false;
          });
        if (hasProd) {
          setBroadcastProdConfirmTabId(tid);
          return;
        }
        enableBroadcastForTab(tid, 'all');
        pushToast(t('broadcast.all'), 'warn');
      } else if (cur === 'all') {
        enableBroadcastForTab(tid, 'selected');
        pushToast(t('broadcast.selected'), 'info');
      } else {
        setBroadcastByTab((prev) => {
          const next = { ...prev };
          delete next[tid];
          return next;
        });
        pushToast(t('broadcast.off'), 'info');
      }
    },
    [activeTabId, tabs, broadcastByTab, sessions, hosts, enableBroadcastForTab, pushToast, t],
  );

  const handleToggleBroadcastPane = useCallback((tabId: string, paneId: string) => {
    setBroadcastByTab((prev) => {
      const cur = prev[tabId];
      if (!cur || cur.mode !== 'selected') return prev;
      const exists = cur.selectedPaneIds.includes(paneId);
      const nextIds = exists
        ? cur.selectedPaneIds.filter((id) => id !== paneId)
        : [...cur.selectedPaneIds, paneId];
      return { ...prev, [tabId]: { ...cur, selectedPaneIds: nextIds } };
    });
  }, []);

  const handleTriggerSnippet = useCallback(
    (sn: SnippetRecord) => {
      if (!activeSessionId) {
        setActiveSection('snippets');
        return;
      }
      const activeTabObj = tabs.find((tb) => tb.id === activeTabId);
      const { sessionIds: targetIds, hasProd } = resolveSnippetTargets(activeTabObj);
      const needsInteractiveModal =
        extractSnippetCustomVars(sn.script).length > 0 ||
        Boolean(sn.confirmBeforeRun) ||
        isDangerousSnippet(sn.script) ||
        hasProd ||
        activeTabObj?.envTag === 'prod' ||
        targetIds.length > 1;
      if (needsInteractiveModal) {
        setSnippetToRun(sn);
      } else {
        void expandSnippetPreview(sn.script, activeSnippetContext).then((res) => {
          handleSendSnippet(res.resolved, false);
        });
      }
    },
    [
      activeSessionId,
      tabs,
      activeTabId,
      resolveSnippetTargets,
      activeSnippetContext,
      handleSendSnippet,
    ],
  );

  const handleSaveCurrentPreset = useCallback(async () => {
    const name = savePresetName.trim();
    if (!name || tabs.length === 0) return;
    try {
      const layoutJson = serializeWorkspaceLayout(tabs, activeTabId, sessions);
      await saveWorkspacePreset(name, layoutJson);
      setSavePresetOpen(false);
      setSavePresetName('');
      await refreshEntities();
      pushToast(`Saved preset "${name}"`, 'ok');
    } catch (err) {
      pushToast((err as { detail?: string })?.detail || String(err), 'danger');
    }
  }, [savePresetName, tabs, activeTabId, sessions, refreshEntities, pushToast]);

  const handleLaunchPreset = useCallback(
    async (preset: WorkspacePresetRecord) => {
      const parsed = parseWorkspaceLayout(preset.layoutJson);
      if (!parsed) return;
      const collectHostIds = (node: PersistedLayoutNode): string[] => {
        if (node.kind === 'split') {
          return [
            ...(node.first ? collectHostIds(node.first) : []),
            ...(node.second ? collectHostIds(node.second) : []),
          ];
        }
        return node.hostId ? [node.hostId] : [];
      };
      try {
        const newTabs: TabState[] = [];
        for (const pt of parsed.tabs) {
          const root = await hydratePersistedNode(pt.root);
          const panes = collectPanes(root);
          const matchedTags = collectHostIds(pt.root)
            .map((hid) => hosts.find((h) => h.id === hid))
            .filter((h): h is HostRecord => Boolean(h))
            .map((h) => inferHostEnv(h));
          const derivedEnv = matchedTags.includes('prod')
            ? 'prod'
            : matchedTags.includes('unknown')
              ? 'unknown'
              : matchedTags.includes('staging')
                ? 'staging'
                : matchedTags.includes('dev')
                  ? 'dev'
                  : (matchedTags[0] ?? undefined);
          newTabs.push({
            id: nextUiId('tab'),
            title: pt.title || panes[0]?.title || 'shell',
            root,
            activePaneId: panes[0].id,
            envTag: derivedEnv,
          });
        }
        if (newTabs.length > 0) {
          setTabs((prev) => [...prev, ...newTabs]);
          setActiveTabId(newTabs[0].id);
          setActiveSection('terminals');
          pushToast(`Launched "${preset.name}"`, 'ok');
        }
      } catch (err) {
        pushToast((err as { detail?: string })?.detail || String(err), 'danger');
      }
    },
    [hydratePersistedNode, hosts, pushToast],
  );

  // Keep open tab envTags synchronized when host/group governance changes
  useEffect(() => {
    if (hosts.length === 0) return;
    const byId = new Map(hosts.map((h) => [h.id, h]));
    setTabs((prev) => {
      let changed = false;
      const next = prev.map((tb) => {
        const panes = collectPanes(tb.root);
        const hostEnvs: EnvTag[] = [];
        for (const p of panes) {
          const hid = sessionsRef.current[p.sessionId]?.hostId;
          if (!hid) continue;
          const h = byId.get(hid);
          if (h) hostEnvs.push(inferHostEnv(h));
        }
        if (hostEnvs.length === 0) return tb;
        const derived: EnvTag = hostEnvs.includes('prod')
          ? 'prod'
          : hostEnvs.includes('unknown')
            ? 'unknown'
            : hostEnvs.includes('staging')
              ? 'staging'
              : 'dev';
        if (tb.envTag === derived) return tb;
        changed = true;
        return { ...tb, envTag: derived };
      });
      return changed ? next : prev;
    });
  }, [hosts]);

  // Show subtle tear-off hint while dragging a tab outside the window frame
  useEffect(() => {
    if (!draggingTabId) {
      setTabDragOutsideWindow(false);
      return;
    }
    const targetTab = tabsRef.current.find((tb) => tb.id === draggingTabId);
    const canTearOff = Boolean(
      targetTab && (tabsRef.current.length > 1 || collectPanes(targetTab.root).length > 1),
    );
    if (!canTearOff) return;

    const onDragLeave = (e: DragEvent) => {
      if (
        e.relatedTarget === null ||
        e.clientX <= 0 ||
        e.clientY <= 0 ||
        e.clientX >= window.innerWidth ||
        e.clientY >= window.innerHeight
      ) {
        setTabDragOutsideWindow(true);
      }
    };
    const onDragOver = (e: DragEvent) => {
      if (
        e.clientX > 4 &&
        e.clientY > 4 &&
        e.clientX < window.innerWidth - 4 &&
        e.clientY < window.innerHeight - 4
      ) {
        setTabDragOutsideWindow(false);
      }
    };
    const onDragEnd = () => {
      setTabDragOutsideWindow(false);
    };
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('dragend', onDragEnd);
    return () => {
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('dragend', onDragEnd);
    };
  }, [draggingTabId]);

  const handleOpenAiAssistant = useCallback((prefillContext?: string) => {
    const sel =
      typeof prefillContext === 'string'
        ? prefillContext
        : activeSessionId
          ? (paneHandlesRef.current.get(activeSessionId)?.getSelectedText() ?? '')
          : '';
    setAiInitialHandoff(null);
    setAiInitialSelection(sel);
    setAiModalOpen(true);
  }, [activeSessionId]);

  const handleOpenFaultHandoff = useCallback((bundle: FaultHandoffBundle) => {
    setAiInitialSelection('');
    setAiInitialHandoff(bundle);
    setAiModalOpen(true);
  }, []);

  const handleSelectionFaultHandoff = useCallback(async () => {
    const sid =
      activeSectionRef.current === 'terminals'
        ? activeSessionId
        : (pipPaneRef.current?.sessionId ?? activeSessionId);
    if (!sid) {
      pushToast(t('handoff.noSelectionOrBlock'), 'info');
      return;
    }
    const sel = paneHandlesRef.current.get(sid)?.getSelectionWithRange();
    if (sel && sel.text.trim().length > 0) {
      try {
        const bundle = await buildFaultHandoff({
          kind: 'terminal_selection',
          sessionId: sid,
          selection: sel.text,
          startLine: sel.startLine ?? null,
          endLine: sel.endLine ?? null,
        });
        handleOpenFaultHandoff(bundle);
      } catch (err) {
        pushToast((err as { detail?: string })?.detail || String(err), 'danger');
      }
      return;
    }
    const blks = commandBlocks[sid] ?? [];
    const lastBlk = blks.length > 0 ? blks[blks.length - 1] : null;
    if (lastBlk) {
      try {
        const bundle = await buildFaultHandoff({
          kind: 'single_pane_block',
          sessionId: sid,
          blockId: lastBlk.id,
        });
        handleOpenFaultHandoff(bundle);
      } catch (err) {
        pushToast((err as { detail?: string })?.detail || String(err), 'danger');
      }
      return;
    }
    pushToast(t('handoff.noSelectionOrBlock'), 'info');
  }, [activeSessionId, commandBlocks, handleOpenFaultHandoff, pushToast, t]);

  const handleConsumeInitialHandoff = useCallback(() => {
    setAiInitialHandoff(null);
  }, []);

  const handleInsertAiCommand = useCallback(
    (rawCommand: string) => {
      if (!activeSessionId) return;
      const plan = sanitizeAiCommandForInsert(rawCommand);
      if (plan.kind === 'empty') return;
      setAiModalOpen(false);
      setActiveSection('terminals');
      if (plan.kind === 'multi_line_confirm') {
        setPasteRequest({
          sessionId: activeSessionId,
          text: plan.text,
          byteLength: plan.byteLength,
          lineCount: plan.lineCount,
          bracketed: true,
        });
        return;
      }
      void sendTerminalInput(activeSessionId, plan.text).catch((err) => {
        const code = (err as { code?: string })?.code;
        if (code === 'HOST_STRICT_READONLY_DENIED' || code === 'HOST_PROTECTED_DENIED') {
          pushToast(
            code === 'HOST_STRICT_READONLY_DENIED'
              ? t('protect.blockedStrict')
              : t('protect.blockedGuarded'),
            'warn',
          );
        }
      });
      requestAnimationFrame(() => {
        paneHandlesRef.current.get(activeSessionId)?.focus();
      });
    },
    [activeSessionId, pushToast, t],
  );

  const detachPaneFromTabsWithoutClose = useCallback(
    (targetPaneId?: string, targetTabId?: string): ParkedPaneEntry | null => {
      const tid = targetTabId ?? activeTabIdRef.current;
      const curTab = tabsRef.current.find((tb) => tb.id === tid);
      if (!curTab) return null;
      const pid = targetPaneId ?? curTab.activePaneId;
      const pane = findPane(curTab.root, pid) ?? collectPanes(curTab.root)[0];
      if (!pane) return null;

      const sess = sessionsRef.current[pane.sessionId];
      const paneHost = sess?.hostId ? hosts.find((h) => h.id === sess.hostId) : undefined;
      const entry: ParkedPaneEntry = {
        sessionId: pane.sessionId,
        title: sess?.title || pane.title || curTab.customTitle || curTab.title,
        envTag: paneHost
          ? inferHostEnv(paneHost)
          : sess?.kind === 'local'
            ? 'local'
            : (curTab.envTag ?? null),
        parkedAtMs: Date.now(),
        sourceTabTitle: curTab.customTitle || curTab.title,
        privateMode: Boolean(sess?.privateMode),
      };

      const remaining = removePane(curTab.root, pane.id);
      setZoomedPaneByTab((prev) => {
        if (!prev[curTab.id]) return prev;
        if (!remaining || prev[curTab.id] === pane.id || collectPanes(remaining).length <= 1) {
          const copy = { ...prev };
          delete copy[curTab.id];
          return copy;
        }
        return prev;
      });
      if (!remaining) {
        setBroadcastByTab((prev) => {
          if (!(curTab.id in prev)) return prev;
          const copy = { ...prev };
          delete copy[curTab.id];
          return copy;
        });
        setTabs((prev) => {
          const next = prev.filter((tb) => tb.id !== curTab.id);
          if (activeTabIdRef.current === curTab.id) {
            const idx = prev.findIndex((tb) => tb.id === curTab.id);
            const fallback = next[Math.max(0, idx - 1)] ?? next[0];
            setActiveTabId(fallback?.id ?? '');
          }
          return next;
        });
      } else {
        const nextPanes = collectPanes(remaining);
        const nextActivePaneId = nextPanes.some((p) => p.id === curTab.activePaneId)
          ? curTab.activePaneId
          : (nextPanes[0]?.id ?? '');
        setTabs((prev) =>
          prev.map((tb) =>
            tb.id === curTab.id
              ? { ...tb, root: remaining, activePaneId: nextActivePaneId }
              : tb,
          ),
        );
      }

      return entry;
    },
    [hosts],
  );

  const restoreEntryIntoNewTab = useCallback((entry: ParkedPaneEntry) => {
    const sess = sessionsRef.current[entry.sessionId];
    const newPane: PaneNode = {
      kind: 'pane',
      id: nextUiId('pane'),
      sessionId: entry.sessionId,
      title: sess?.title || entry.title,
    };
    const newTab: TabState = {
      id: nextUiId('tab'),
      title: sess?.title || entry.title,
      envTag: entry.envTag ?? null,
      root: newPane,
      activePaneId: newPane.id,
    };
    acknowledgedAttentionRef.current[entry.sessionId] = Date.now();
    setTabs((prev) => [...prev, newTab]);
    setActiveTabId(newTab.id);
    setActiveSection('terminals');
    requestAnimationFrame(() => {
      paneHandlesRef.current.get(entry.sessionId)?.focus();
    });
  }, []);

  // Automatically clean up Broadcast Typing and Zoom state whenever a split tab
  // shrinks back to a single pane or is closed.
  useEffect(() => {
    const splitTabIds = new Set(
      tabs.filter((tb) => collectPanes(tb.root).length > 1).map((tb) => tb.id),
    );
    setBroadcastByTab((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const tid of Object.keys(next)) {
        if (!splitTabIds.has(tid)) {
          delete next[tid];
          changed = true;
        }
      }
      return changed ? next : prev;
    });
    setZoomedPaneByTab((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const tid of Object.keys(next)) {
        if (!splitTabIds.has(tid)) {
          delete next[tid];
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [tabs]);

  const handleDetachPaneToTab = useCallback(
    (tabId: string, paneId: string) => {
      const curTab = tabsRef.current.find((tb) => tb.id === tabId);
      if (!curTab || collectPanes(curTab.root).length <= 1) return;
      const entry = detachPaneFromTabsWithoutClose(paneId, tabId);
      if (!entry) return;
      // Sync surviving tab title if it now has only 1 pane left
      setTabs((prev) =>
        prev.map((tb) => {
          if (tb.id !== tabId) return tb;
          const remainingPanes = collectPanes(tb.root);
          if (remainingPanes.length !== 1) return tb;
          const surviving = remainingPanes[0];
          const sess = sessionsRef.current[surviving.sessionId];
          const host = sess?.hostId ? hosts.find((h) => h.id === sess.hostId) : undefined;
          return {
            ...tb,
            title: sess?.title || surviving.title || tb.title,
            envTag: host
              ? inferHostEnv(host)
              : sess?.kind === 'local'
                ? 'local'
                : (tb.envTag ?? null),
          };
        }),
      );
      restoreEntryIntoNewTab(entry);
      pushToast(`${t('split.detachedToast')}: ${entry.title}`, 'info');
    },
    [detachPaneFromTabsWithoutClose, hosts, restoreEntryIntoNewTab, pushToast, t],
  );

  const handleUnsplitTab = useCallback(
    (tabId: string) => {
      const targetTab = tabsRef.current.find((tb) => tb.id === tabId);
      if (!targetTab) return;
      const panes = collectPanes(targetTab.root);
      if (panes.length <= 1) return;
      const hostMap = new Map<string, HostRecord>();
      for (const h of hosts) hostMap.set(h.id, h);

      let activeResultTabId = targetTab.id;
      const expandedTabs: TabState[] = panes.map((pane, idx) => {
        const sess = sessionsRef.current[pane.sessionId];
        const paneHost = sess?.hostId ? hostMap.get(sess.hostId) : undefined;
        const paneEnv: EnvTag | null = paneHost
          ? inferHostEnv(paneHost)
          : sess?.kind === 'local'
            ? 'local'
            : (targetTab.envTag ?? null);
        const nextId = idx === 0 ? targetTab.id : nextUiId('tab');
        if (pane.id === targetTab.activePaneId) {
          activeResultTabId = nextId;
        }
        return {
          id: nextId,
          title: sess?.title || pane.title || targetTab.title,
          envTag: paneEnv,
          pinned: idx === 0 ? targetTab.pinned : false,
          mcpClientName: targetTab.mcpClientName ?? null,
          root: { ...pane },
          activePaneId: pane.id,
        };
      });

      setTabs((prev) => {
        const out: TabState[] = [];
        for (const tb of prev) {
          if (tb.id === tabId) {
            out.push(...expandedTabs);
          } else {
            out.push(tb);
          }
        }
        return out;
      });
      setBroadcastByTab((prev) => {
        if (!(tabId in prev)) return prev;
        const copy = { ...prev };
        delete copy[tabId];
        return copy;
      });
      setZoomedPaneByTab((prev) => {
        if (!(tabId in prev)) return prev;
        const copy = { ...prev };
        delete copy[tabId];
        return copy;
      });
      setActiveTabId(activeResultTabId);
      setActiveSection('terminals');
      pushToast(t('split.unsplitToast'), 'info');
    },
    [hosts, pushToast, t],
  );

  const handleRotateSplit = useCallback((tabId: string) => {
    setTabs((prev) =>
      prev.map((tb) => {
        if (tb.id !== tabId || collectPanes(tb.root).length <= 1) return tb;
        return { ...tb, root: rotateSplitDirections(tb.root) };
      }),
    );
  }, []);

  const handleEqualizeSplit = useCallback((tabId: string) => {
    setTabs((prev) =>
      prev.map((tb) => {
        if (tb.id !== tabId || collectPanes(tb.root).length <= 1) return tb;
        return { ...tb, root: equalizeSplits(tb.root) };
      }),
    );
  }, []);

  const handleMovePaneInSplit = useCallback(
    (tabId: string, sourcePaneId: string, targetPaneId: string, placement: SplitDropPlacement) => {
      setTabDragHoverPane(null);
      setTabs((prev) =>
        prev.map((tb) => {
          if (tb.id !== tabId) return tb;
          return {
            ...tb,
            root: movePaneInSplit(tb.root, sourcePaneId, targetPaneId, placement),
            activePaneId: sourcePaneId,
          };
        }),
      );
    },
    [],
  );

  const handleParkPane = useCallback(
    (paneId?: string, tabId?: string) => {
      const entry = detachPaneFromTabsWithoutClose(paneId, tabId);
      if (!entry) return;
      setPipPane((cur) => (cur?.sessionId === entry.sessionId ? null : cur));
      setParkedPanes((prev) => [
        entry,
        ...prev.filter((p) => p.sessionId !== entry.sessionId),
      ]);
      pushToast(`${t('park.parkedToast')}: ${entry.title}`, 'info');
    },
    [detachPaneFromTabsWithoutClose, pushToast, t],
  );

  const handleRestoreParkedPane = useCallback(
    (sessionId: string) => {
      const found = parkedPanesRef.current.find((p) => p.sessionId === sessionId);
      if (!found) return;
      setParkedPanes((prev) => prev.filter((p) => p.sessionId !== sessionId));
      restoreEntryIntoNewTab(found);
    },
    [restoreEntryIntoNewTab],
  );

  const handleFloatPaneAsPip = useCallback(
    (target?: { sessionId?: string; paneId?: string; tabId?: string }) => {
      let incoming: ParkedPaneEntry | null = null;
      if (target?.sessionId) {
        if (pipPaneRef.current?.sessionId === target.sessionId) return;
        const fromParked = parkedPanesRef.current.find((p) => p.sessionId === target.sessionId);
        if (fromParked) {
          incoming = fromParked;
          setParkedPanes((prev) => prev.filter((p) => p.sessionId !== target.sessionId));
        }
      } else {
        incoming = detachPaneFromTabsWithoutClose(target?.paneId, target?.tabId);
      }
      if (!incoming) return;

      const prevPip = pipPaneRef.current;
      if (prevPip && prevPip.sessionId !== incoming.sessionId) {
        setParkedPanes((prev) => [
          { ...prevPip, parkedAtMs: Date.now() },
          ...prev.filter(
            (p) => p.sessionId !== prevPip.sessionId && p.sessionId !== incoming!.sessionId,
          ),
        ]);
        pushToast(t('pip.swappedToast'), 'info');
      }
      setPipPane(incoming);
    },
    [detachPaneFromTabsWithoutClose, pushToast, t],
  );

  const handleParkPip = useCallback(() => {
    const cur = pipPaneRef.current;
    if (!cur) return;
    setPipPane(null);
    setParkedPanes((prev) => [
      { ...cur, parkedAtMs: Date.now() },
      ...prev.filter((p) => p.sessionId !== cur.sessionId),
    ]);
  }, []);

  const handleRestorePipToTab = useCallback(() => {
    const cur = pipPaneRef.current;
    if (!cur) return;
    setPipPane(null);
    restoreEntryIntoNewTab(cur);
  }, [restoreEntryIntoNewTab]);

  const handleTogglePipActive = useCallback(() => {
    if (activeSectionRef.current === 'terminals' && activeTabIdRef.current) {
      const curTab = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
      if (curTab) {
        handleFloatPaneAsPip({ paneId: curTab.activePaneId, tabId: curTab.id });
        return;
      }
    }
    if (pipPaneRef.current) {
      handleRestorePipToTab();
    } else if (parkedPanesRef.current.length > 0) {
      handleFloatPaneAsPip({ sessionId: parkedPanesRef.current[0].sessionId });
    }
  }, [handleFloatPaneAsPip, handleRestorePipToTab]);

  const handleJumpToLiveBlock = useCallback(
    (hit: LiveBlockSearchHit) => {
      const sid = hit.sessionId;
      let located = false;

      // 1. Tab / split pane in current window
      for (const tb of tabsRef.current) {
        const match = collectPanes(tb.root).find((p) => p.sessionId === sid);
        if (match) {
          setActiveSection('terminals');
          setActiveTabId(tb.id);
          setTabs((prev) =>
            prev.map((x) => (x.id === tb.id ? { ...x, activePaneId: match.id } : x)),
          );
          setZoomedPaneByTab((prev) =>
            prev[tb.id] && prev[tb.id] !== match.id ? { ...prev, [tb.id]: null } : prev,
          );
          located = true;
          break;
        }
      }

      // 2. Parked Pane -> restore into a new tab without closing session
      if (!located && parkedPanesRef.current.some((p) => p.sessionId === sid)) {
        handleRestoreParkedPane(sid);
        located = true;
      }

      // 3. Picture-in-Picture floating pane
      if (!located && pipPaneRef.current?.sessionId === sid) {
        located = true;
      }

      if (!located) {
        pushToast(t('liveSearch.empty'), 'warn');
        return;
      }

      const handle = paneHandlesRef.current.get(sid);
      if (handle) {
        requestAnimationFrame(() => {
          handle.focus();
          handle.openBlockCard(hit.blockId);
        });
      } else {
        // Pane is mounting (e.g. restored from Parked Panes) -> flush on handle registration
        pendingBlockCardRef.current = { sessionId: sid, blockId: hit.blockId };
      }
    },
    [handleRestoreParkedPane, pushToast, t],
  );

  const handleCloseParkedOrPipSession = useCallback((sessionId: string) => {
    setParkedPanes((prev) => prev.filter((p) => p.sessionId !== sessionId));
    setPipPane((cur) => (cur?.sessionId === sessionId ? null : cur));
    closeSessions([sessionId]);
  }, [closeSessions]);

  const handlePeekNextWaiting = useCallback(() => {
    const target = selectNextWaitingTarget({
      mcpApprovals: mcpApprovalQueue,
      authPrompts: promptQueue,
      parkedPanes: parkedPanesRef.current,
      tabs: tabsRef.current,
      activeTabId: activeTabIdRef.current,
      activeSection: activeSectionRef.current,
      sessions: sessionsRef.current,
      commandBlocks,
      acknowledgedAtBySession: acknowledgedAttentionRef.current,
    });
    if (!target) {
      pushToast(t('peek.noneWaiting'), 'info');
      return;
    }
    if (target.kind === 'mcp_approval') {
      handleInspectMcpApproval(target.requestId);
      pushToast(t('peek.jumpedApproval'), 'warn');
      return;
    }
    if (target.kind === 'auth_prompt') {
      pushToast(t('peek.jumpedAuth'), 'warn');
      return;
    }
    if (target.kind === 'parked_pane') {
      acknowledgedAttentionRef.current[target.sessionId] = Date.now();
      if (activeSectionRef.current === 'terminals') {
        handleRestoreParkedPane(target.sessionId);
      } else {
        handleFloatPaneAsPip({ sessionId: target.sessionId });
        setParkedDockOpen(true);
      }
      pushToast(t('peek.jumpedPane'), 'ok');
      return;
    }
    if (target.kind === 'tab_pane') {
      acknowledgedAttentionRef.current[target.sessionId] = Date.now();
      setActiveSection('terminals');
      setActiveTabId(target.tabId);
      setTabs((prev) =>
        prev.map((tb) =>
          tb.id === target.tabId ? { ...tb, activePaneId: target.paneId, bgAlert: undefined } : tb,
        ),
      );
      setZoomedPaneByTab((prev) => {
        if (!prev[target.tabId] || prev[target.tabId] === target.paneId) return prev;
        const copy = { ...prev };
        delete copy[target.tabId];
        return copy;
      });
      requestAnimationFrame(() => {
        paneHandlesRef.current.get(target.sessionId)?.focus();
      });
      pushToast(t('peek.jumpedPane'), 'ok');
    }
  }, [
    mcpApprovalQueue,
    promptQueue,
    commandBlocks,
    handleInspectMcpApproval,
    handleRestoreParkedPane,
    handleFloatPaneAsPip,
    pushToast,
    t,
  ]);

  const parkedUrgentCount = useMemo(() => {
    const authIds = new Set(promptQueue.map((p) => p.sessionId));
    let count = 0;
    for (const entry of parkedPanes) {
      const att = derivePaneAttention({
        session: sessions[entry.sessionId],
        blocks: commandBlocks[entry.sessionId],
        hasActiveAuthPrompt: authIds.has(entry.sessionId),
        fallbackTimestampMs: entry.parkedAtMs,
      });
      if (att.bucket === 'needs_you' || att.bucket === 'failed') count += 1;
    }
    return count;
  }, [parkedPanes, sessions, commandBlocks, promptQueue]);

  // Global keyboard shortcuts (driven dynamically by settings.shortcuts, §6.12)
  useEffect(() => {
    const sc = { ...DEFAULT_SHORTCUTS, ...(settings?.shortcuts ?? {}) };
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        !settingsOpen &&
        !aiModalOpen &&
        !pasteRequest &&
        !paletteOpen &&
        !historyOpen &&
        !snippetToRun &&
        !broadcastProdConfirmTabId &&
        !savePresetOpen &&
        e.metaKey &&
        e.shiftKey &&
        !e.ctrlKey &&
        !e.altKey &&
        (e.code === 'KeyU' || e.key.toLowerCase() === 'u')
      ) {
        e.preventDefault();
        e.stopPropagation();
        handlePeekNextWaiting();
        return;
      }
      if (
        settingsOpen ||
        aiModalOpen ||
        pasteRequest ||
        promptQueue.length > 0 ||
        mcpApprovalQueue.length > 0 ||
        Boolean(snippetToRun) ||
        Boolean(broadcastProdConfirmTabId) ||
        savePresetOpen
      ) {
        return;
      }
      const target = e.target as HTMLElement | null;
      const isXtermTextarea = Boolean(target?.classList?.contains('xterm-helper-textarea'));
      const isTextInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);
      // Park active pane (`Ctrl+Shift+ArrowDown`) must work when focus is inside xterm's helper textarea,
      // while still avoiding regular form text inputs.
      if (
        !paletteOpen &&
        !historyOpen &&
        activeSectionRef.current === 'terminals' &&
        (!isTextInput || isXtermTextarea) &&
        e.ctrlKey &&
        e.shiftKey &&
        !e.metaKey &&
        !e.altKey &&
        e.key === 'ArrowDown'
      ) {
        e.preventDefault();
        e.stopPropagation();
        handleParkPane();
        return;
      }
      // Non-Cmd shortcuts must not hijack regular form text inputs, while custom user
      // bindings inside xterm's helper textarea are allowed (except native Ctrl+C/D/R/L/etc.).
      if (isTextInput && !isXtermTextarea && !e.metaKey) return;
      if (isXtermTextarea && isNativeTerminalControlShortcut(e)) return;

      if (matchesShortcut(e, sc.commandPalette)) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        !e.shiftKey &&
        !e.altKey &&
        !e.ctrlKey &&
        e.key.toLowerCase() === 'i'
      ) {
        e.preventDefault();
        handleOpenAiAssistant();
      } else if (matchesShortcut(e, sc.settings)) {
        e.preventDefault();
        setSettingsTab('appearance');
        setSettingsOpen(true);
      } else if (matchesShortcut(e, sc.newTab)) {
        e.preventDefault();
        void handleNewTab();
      } else if (matchesShortcut(e, sc.closeTab)) {
        e.preventDefault();
        if (!e.isComposing) handleCloseActivePane(e.repeat);
      } else if (matchesShortcut(e, sc.splitHorizontal)) {
        e.preventDefault();
        void handleSplitActivePane('vertical');
      } else if (matchesShortcut(e, sc.splitVertical)) {
        e.preventDefault();
        void handleSplitActivePane('horizontal');
      } else if (matchesShortcut(e, sc.terminalSearch)) {
        e.preventDefault();
        setActiveSection('terminals');
        setSearchOpen((v) => !v);
      } else if (matchesShortcut(e, sc.historySearch)) {
        e.preventDefault();
        setHistoryOpen((v) => !v);
      } else if (matchesShortcut(e, sc.toggleSidebar)) {
        e.preventDefault();
        handleToggleSidebar();
      } else if (matchesShortcut(e, sc.prevTab)) {
        e.preventDefault();
        handleSwitchTabDelta(-1);
      } else if (matchesShortcut(e, sc.nextTab)) {
        e.preventDefault();
        handleSwitchTabDelta(1);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        (e.metaKey || e.ctrlKey) &&
        e.shiftKey &&
        e.key.toLowerCase() === 'b'
      ) {
        e.preventDefault();
        handleCycleBroadcast();
      } else if (
        !paletteOpen &&
        !historyOpen &&
        (e.metaKey || e.ctrlKey) &&
        e.shiftKey &&
        e.key.toLowerCase() === 'e'
      ) {
        e.preventDefault();
        if (activeSectionRef.current !== 'terminals') {
          setActiveSection('terminals');
          setBatchBarOpen(true);
        } else {
          setBatchBarOpen((v) => !v);
        }
      } else if (
        !paletteOpen &&
        !historyOpen &&
        (e.metaKey || e.ctrlKey) &&
        e.shiftKey &&
        e.key === 'Enter'
      ) {
        e.preventDefault();
        handleToggleZoomPane();
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        e.shiftKey &&
        !e.altKey &&
        e.key.toLowerCase() === 'k'
      ) {
        e.preventDefault();
        handleClearActiveBuffer();
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        e.shiftKey &&
        !e.altKey &&
        e.key.toLowerCase() === 't'
      ) {
        e.preventDefault();
        void handleReopenClosedTab();
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        !e.altKey &&
        !e.ctrlKey &&
        (e.key === '=' || e.key === '+')
      ) {
        e.preventDefault();
        handleZoomTerminalFont(1);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        !e.altKey &&
        !e.ctrlKey &&
        (e.key === '-' || e.key === '_')
      ) {
        e.preventDefault();
        handleZoomTerminalFont(-1);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        !e.altKey &&
        !e.shiftKey &&
        !e.ctrlKey &&
        e.key === '0'
      ) {
        e.preventDefault();
        handleZoomTerminalFont(0);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        e.shiftKey &&
        !e.altKey &&
        !e.ctrlKey &&
        (e.code === 'KeyF' || e.key.toLowerCase() === 'f')
      ) {
        e.preventDefault();
        e.stopPropagation();
        setLiveBlockSearchOpen((v) => !v);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        e.altKey &&
        !e.shiftKey &&
        (e.key === 'ArrowLeft' ||
          e.key === 'ArrowRight' ||
          e.key === 'ArrowUp' ||
          e.key === 'ArrowDown')
      ) {
        e.preventDefault();
        const dir =
          e.key === 'ArrowLeft'
            ? 'left'
            : e.key === 'ArrowRight'
              ? 'right'
              : e.key === 'ArrowUp'
                ? 'up'
                : 'down';
        handleFocusAdjacentPane(dir);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        !e.shiftKey &&
        !e.altKey &&
        (e.key === '[' || e.key === ']')
      ) {
        const curTab = tabs.find((tb) => tb.id === activeTabId);
        if (curTab && collectPanes(curTab.root).length > 1) {
          e.preventDefault();
          handleFocusAdjacentPane(e.key === '[' ? 'prev' : 'next');
        }
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.metaKey &&
        e.altKey &&
        !e.shiftKey &&
        !e.ctrlKey &&
        (e.code === 'KeyL' || e.key.toLowerCase() === 'l')
      ) {
        e.preventDefault();
        e.stopPropagation();
        void handleSelectionFaultHandoff();
      } else if (
        !paletteOpen &&
        !historyOpen &&
        e.ctrlKey &&
        e.metaKey &&
        !e.shiftKey &&
        !e.altKey &&
        (e.code === 'KeyP' || e.key.toLowerCase() === 'p')
      ) {
        e.preventDefault();
        e.stopPropagation();
        handleTogglePipActive();
      } else if (e.metaKey && !e.shiftKey && !e.altKey && e.key >= '1' && e.key <= '9') {
        const idx = Number(e.key) - 1;
        if (idx < tabs.length) {
          e.preventDefault();
          setActiveTabId(tabs[idx].id);
          setActiveSection('terminals');
        }
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [
    settings?.shortcuts,
    settingsOpen,
    aiModalOpen,
    paletteOpen,
    historyOpen,
    handleOpenAiAssistant,
    pasteRequest,
    promptQueue.length,
    mcpApprovalQueue.length,
    snippetToRun,
    broadcastProdConfirmTabId,
    savePresetOpen,
    tabs,
    sessions,
    activeTabId,
    handleNewTab,
    handleCloseActivePane,
    handleSplitActivePane,
    handleSwitchTabDelta,
    handleToggleSidebar,
    handleToggleZoomPane,
    handleCycleBroadcast,
    handleClearActiveBuffer,
    handleReopenClosedTab,
    handleZoomTerminalFont,
    handleFocusAdjacentPane,
    handleParkPane,
    handleTogglePipActive,
    handlePeekNextWaiting,
    handleSelectionFaultHandoff,
  ]);

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    if (!paletteOpen) return EMPTY_PALETTE_COMMANDS;
    const sc = { ...DEFAULT_SHORTCUTS, ...(settings?.shortcuts ?? {}) };
    const cmds: PaletteCommand[] = [
      {
        id: 'new-terminal',
        label: t('palette.newTerminal'),
        shortcut: formatShortcutDisplay(sc.newTab),
        keywords: 'new tab local shell terminal',
        run: () => void handleNewTab(),
      },
      {
        id: 'action-new-private-local',
        label: t('cmd.newPrivateLocal'),
        keywords: 'private incognito privacy local shell terminal 隐私 临时会话',
        run: () => void handleNewPrivateLocalTerminal(),
      },
      {
        id: 'new-window',
        label: t('palette.newWindow'),
        shortcut: '⌘⇧N',
        keywords: 'new window multi window detach secondary',
        run: () => void openNewWindow().catch((err) => pushToast(String(err), 'danger')),
      },
      {
        id: 'open-ai-assistant',
        label: t('palette.aiAssistant'),
        shortcut: '⌘I',
        keywords: 'ai assistant llm command generate explain byo-key mcp openai claude ollama',
        run: () => handleOpenAiAssistant(),
      },
      {
        id: 'open-hosts',
        label: t('palette.openHosts'),
        keywords: 'hosts ssh connect quick',
        run: () => setActiveSection('hosts'),
      },
      {
        id: 'open-cluster',
        label: t('palette.openCluster'),
        keywords: 'cluster workbench batch health patch diff multi-host 集群 批量 体检 配置 工作台',
        run: () => setActiveSection('cluster'),
      },
      {
        id: 'open-sftp',
        label: t('palette.openSftp'),
        keywords: 'sftp files upload download dual pane',
        run: () => setActiveSection('sftp'),
      },
      {
        id: 'open-pf',
        label: t('palette.openPf'),
        keywords: 'port forward tunnel socks5 local remote dynamic',
        run: () => setActiveSection('portForwarding'),
      },
      {
        id: 'open-history',
        label: t('palette.openHistory'),
        shortcut: formatShortcutDisplay(sc.historySearch),
        keywords: 'history fts5 search command',
        run: () => setHistoryOpen(true),
      },
      {
        id: 'split-right',
        label: t('palette.splitRight'),
        shortcut: formatShortcutDisplay(sc.splitVertical),
        keywords: 'split horizontal right pane',
        run: () => void handleSplitActivePane('horizontal'),
      },
      {
        id: 'split-down',
        label: t('palette.splitDown'),
        shortcut: formatShortcutDisplay(sc.splitHorizontal),
        keywords: 'split vertical down pane',
        run: () => void handleSplitActivePane('vertical'),
      },
      {
        id: 'detach-pane-to-tab',
        label: t('pane.detachToTab'),
        keywords: 'split detach unmerge break pane tab',
        run: () => {
          const cur = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
          if (cur && collectPanes(cur.root).length > 1) {
            handleDetachPaneToTab(cur.id, cur.activePaneId);
          }
        },
      },
      {
        id: 'unsplit-all',
        label: t('tab.unsplitAll'),
        keywords: 'unsplit break separate merge panes tabs',
        run: () => {
          const cur = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
          if (cur && collectPanes(cur.root).length > 1) {
            handleUnsplitTab(cur.id);
          }
        },
      },
      {
        id: 'rotate-split',
        label: t('tab.rotateSplit'),
        keywords: 'split rotate flip horizontal vertical orientation',
        run: () => {
          const cur = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
          if (cur && collectPanes(cur.root).length > 1) {
            handleRotateSplit(cur.id);
          }
        },
      },
      {
        id: 'equalize-split',
        label: t('tab.equalizeSplit'),
        keywords: 'split equalize balance reset sizes ratio',
        run: () => {
          const cur = tabsRef.current.find((tb) => tb.id === activeTabIdRef.current);
          if (cur && collectPanes(cur.root).length > 1) {
            handleEqualizeSplit(cur.id);
          }
        },
      },
      {
        id: 'close-pane',
        label: t('palette.closePane'),
        shortcut: formatShortcutDisplay(sc.closeTab),
        keywords: 'close pane tab exit',
        run: () => handleCloseActivePane(),
      },
      {
        id: 'find',
        label: t('palette.find'),
        shortcut: formatShortcutDisplay(sc.terminalSearch),
        keywords: 'search find regex terminal',
        run: () => {
          setActiveSection('terminals');
          setSearchOpen(true);
        },
      },
      {
        id: 'prev-tab',
        label: t('palette.prevTab'),
        shortcut: formatShortcutDisplay(sc.prevTab),
        keywords: 'tab previous left',
        run: () => handleSwitchTabDelta(-1),
      },
      {
        id: 'next-tab',
        label: t('palette.nextTab'),
        shortcut: formatShortcutDisplay(sc.nextTab),
        keywords: 'tab next right',
        run: () => handleSwitchTabDelta(1),
      },
      {
        id: 'toggle-sidebar',
        label: t('palette.toggleSidebar'),
        shortcut: formatShortcutDisplay(sc.toggleSidebar),
        keywords: 'sidebar collapse expand',
        run: handleToggleSidebar,
      },
      {
        id: 'settings',
        label: t('palette.openSettings'),
        shortcut: formatShortcutDisplay(sc.settings),
        keywords: 'settings preferences font shell vault ssh',
        run: () => {
          setSettingsTab('terminal');
          setSettingsOpen(true);
        },
      },
      {
        id: 'open-data-backup',
        label: t('settings.tab.data'),
        keywords: 'export import backup flip bundle putty',
        run: () => {
          setSettingsTab('data');
          setSettingsOpen(true);
        },
      },
      {
        id: 'open-mcp-settings',
        label: t('palette.openMcp'),
        keywords: 'mcp ai claude cursor codex vscode server client audit scope',
        run: () => {
          setSettingsTab('mcp');
          setSettingsOpen(true);
        },
      },
      {
        id: 'zoom-pane',
        label: t('tab.zoomPane'),
        shortcut: '⌘⇧↵',
        keywords: 'zoom maximize restore split pane focus',
        run: () => handleToggleZoomPane(),
      },
      {
        id: 'park-active-pane',
        label: t('park.parkPane'),
        shortcut: '⌃⇧↓',
        keywords: 'park pane background dock stash 停泊 停机坪 后台',
        run: () => handleParkPane(),
      },
      {
        id: 'toggle-pip-pane',
        label: t('pip.toggle'),
        shortcut: '⌃⌘P',
        keywords: 'pip picture in picture float overlay 画中画 悬浮终端',
        run: () => handleTogglePipActive(),
      },
      {
        id: 'peek-next-waiting',
        label: t('peek.action'),
        shortcut: '⇧⌘U',
        keywords: 'peek next waiting attention approval 跳至最久等待 审批',
        run: () => handlePeekNextWaiting(),
      },
      {
        id: 'selection-fault-handoff',
        label: t('palette.selectionHandoff'),
        shortcut: '⌥⌘L',
        keywords: 'ai troubleshoot handoff selection context ops knowledge 选区 排障 交接',
        run: () => void handleSelectionFaultHandoff(),
      },
      {
        id: 'live-block-search',
        label: t('palette.liveBlockSearchAction'),
        shortcut: '⇧⌘F',
        keywords: 'search live blocks output lens failed anomaly 跨会话 搜索 命令块 输出',
        run: () => setLiveBlockSearchOpen(true),
      },
      {
        id: 'tmux-manage-current',
        label: t('tmux.cmdManage'),
        keywords: 'tmux session attach discover remote 远端 会话 管理 接管',
        run: () => {
          const activeSess = activeSessionId ? sessions[activeSessionId] : undefined;
          if (!activeSess?.hostId) {
            pushToast(t('tmux.noActiveSshTitle'), 'info');
            return;
          }
          setTmuxModalTarget({
            hostId: activeSess.hostId,
            hostLabel: activeSess.title,
            sourceSessionId: activeSess.sessionId,
            sourcePrivateMode: Boolean(activeSess.privateMode),
          });
        },
      },
      {
        id: 'tmux-new-current',
        label: t('tmux.cmdNew'),
        keywords: 'tmux new create session remote 新建 远端 会话',
        run: () => {
          const activeSess = activeSessionId ? sessions[activeSessionId] : undefined;
          if (!activeSess?.hostId) {
            pushToast(t('tmux.noActiveSshTitle'), 'info');
            return;
          }
          setTmuxModalTarget({
            hostId: activeSess.hostId,
            hostLabel: activeSess.title,
            sourceSessionId: activeSess.sessionId,
            sourcePrivateMode: Boolean(activeSess.privateMode),
            initialOpenCreate: true,
          });
        },
      },
      {
        id: 'tmux-detach-current',
        label: t('tmux.cmdDetach'),
        keywords: 'tmux detach disconnect 分离 断开 后台保活',
        run: () => {
          const activeSess = activeSessionId ? sessions[activeSessionId] : undefined;
          if (!activeSess?.tmuxBinding) {
            pushToast(t('tmux.noServerTitle'), 'info');
            return;
          }
          void tmuxDetachSession(activeSess.sessionId).catch((err) => {
            pushToast((err as { detail?: string })?.detail || String(err), 'danger');
          });
        },
      },
      {
        id: 'toggle-parked-dock',
        label: `${t('park.title')} (${parkedPanes.length})`,
        keywords: 'parked panes dock drawer 停机坪 面板',
        run: () => setParkedDockOpen((v) => !v),
      },
      {
        id: 'reload-webview',
        label: t('palette.reloadWebview'),
        keywords: 'reload webview refresh ui recover split layout window 重载 刷新 恢复分屏',
        run: () => void handleReloadWindowUi(),
      },
      {
        id: 'clear-buffer',
        label: t('palette.clearBuffer'),
        shortcut: '⌘⇧K',
        keywords: 'clear buffer screen scrollback reset terminal',
        run: handleClearActiveBuffer,
      },
      {
        id: 'font-zoom-in',
        label: t('palette.zoomIn'),
        shortcut: '⌘+',
        keywords: 'zoom in font size larger terminal',
        run: () => handleZoomTerminalFont(1),
      },
      {
        id: 'font-zoom-out',
        label: t('palette.zoomOut'),
        shortcut: '⌘-',
        keywords: 'zoom out font size smaller terminal',
        run: () => handleZoomTerminalFont(-1),
      },
      {
        id: 'font-zoom-reset',
        label: t('palette.zoomReset'),
        shortcut: '⌘0',
        keywords: 'zoom reset default font size terminal',
        run: () => handleZoomTerminalFont(0),
      },
      ...(closedTabsCount > 0
        ? [
            {
              id: 'reopen-closed-tab',
              label: t('palette.reopenTab'),
              shortcut: '⌘⇧T',
              keywords: 'reopen restore closed tab undo',
              run: () => void handleReopenClosedTab(),
            },
          ]
        : []),
      {
        id: 'toggle-broadcast',
        label: t('broadcast.title'),
        shortcut: '⌘⇧B',
        keywords: 'broadcast input sync panes cluster multi',
        run: () => handleCycleBroadcast(),
      },
      {
        id: 'toggle-batch-bar',
        label: t('batch.title'),
        shortcut: '⌘⇧E',
        keywords: 'batch compose broadcast send multi command 批量 群发 撰写栏',
        run: () => {
          if (activeSectionRef.current !== 'terminals') {
            setActiveSection('terminals');
            setBatchBarOpen(true);
          } else {
            setBatchBarOpen((v) => !v);
          }
        },
      },
      {
        id: 'toggle-highlight',
        label: t('highlight.enable'),
        keywords: 'highlight keyword regex color error warn',
        run: () => {
          if (!settings) return;
          const cur = settings.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS;
          const nextEnabled = !cur.enabled;
          void handleSaveSettings({
            ...settings,
            highlight: { ...cur, enabled: nextEnabled },
          });
          pushToast(nextEnabled ? 'Keyword Highlight: ON' : 'Keyword Highlight: OFF', 'ok');
        },
      },
      {
        id: 'copy-last-output',
        label: t('block.copyLastOutput'),
        keywords: 'copy block output last command',
        run: () => {
          if (!activeSessionId) return;
          const text = paneHandlesRef.current.get(activeSessionId)?.getLastBlockOutput() ?? '';
          if (text) {
            void clipboardWriteText(text);
            pushToast(t('block.copyOutput'), 'ok');
          }
        },
      },
      {
        id: 'save-preset',
        label: t('presets.saveCurrent'),
        keywords: 'workspace layout preset save template',
        run: () => {
          setSavePresetName('');
          setSavePresetOpen(true);
        },
      },
      {
        id: 'icloud-sync-now',
        label: t('sync.now'),
        keywords: 'icloud drive sync encrypted backup cloud',
        run: () => {
          setSettingsTab('sync');
          setSettingsOpen(true);
        },
      },
      {
        id: 'open-app-updates',
        label: t('palette.appUpdates'),
        keywords: 'update check latest.json ed25519 cli install /usr/local/bin/flip codesign dmg',
        run: () => {
          setSettingsTab('app');
          setSettingsOpen(true);
        },
      },
      {
        id: 'toggle-language',
        label: t('palette.toggleLang'),
        keywords: 'language chinese english i18n zh en',
        run: () => {
          if (!settings) return;
          void handleSaveSettings({
            ...settings,
            appearance: {
              ...settings.appearance,
              language: settings.appearance.language === 'zh-CN' ? 'en' : 'zh-CN',
            },
          });
        },
      },
    ];

    // Active panes & tabs in the current window (`/`) — jumping switches tab, focuses exact pane, and clears conflicting zoom
    for (const tb of tabs) {
      const panesInTab = collectPanes(tb.root);
      const tabTitle = tb.customTitle || tb.title;
      panesInTab.forEach((pane, idx) => {
        const sess = sessions[pane.sessionId];
        const paneHost = sess?.hostId ? hosts.find((h) => h.id === sess.hostId) : undefined;
        const paneEnv: EnvTag = paneHost
          ? inferHostEnv(paneHost)
          : sess?.kind === 'local'
            ? 'local'
            : (tb.envTag ?? 'unknown');
        const splitBadge =
          panesInTab.length > 1 ? `${idx + 1}/${panesInTab.length}` : undefined;
        const subParts: string[] = [];
        if (sess?.title && sess.title !== tabTitle) subParts.push(sess.title);
        if (sess?.cwd) subParts.push(sess.cwd);
        if (sess?.privateMode) subParts.push('Private');
        cmds.push({
          id: `pane-${tb.id}-${pane.id}`,
          label: panesInTab.length > 1 ? `${tabTitle} · ${sess?.title || pane.id.slice(0, 6)}` : tabTitle,
          subtitle: subParts.join(' · ') || undefined,
          category: 'pane',
          envTag: paneEnv,
          isPrivate: Boolean(sess?.privateMode),
          badge: splitBadge,
          keywords: `pane tab split window active ${tabTitle} ${sess?.title ?? ''} ${sess?.cwd ?? ''} ${paneHost?.address ?? ''} ${paneEnv}`,
          run: () => {
            setActiveSection('terminals');
            setActiveTabId(tb.id);
            setTabs((prev) =>
              prev.map((x) => (x.id === tb.id ? { ...x, activePaneId: pane.id } : x)),
            );
            setZoomedPaneByTab((prev) => {
              const curZoom = prev[tb.id];
              if (curZoom && curZoom !== pane.id) {
                return { ...prev, [tb.id]: null };
              }
              return prev;
            });
            requestAnimationFrame(() => {
              paneHandlesRef.current.get(pane.sessionId)?.focus();
            });
          },
        });
      });
    }

    const sortedHosts = [...hosts].sort((a, b) => {
      const favDiff = Number(Boolean(b.isFavorite)) - Number(Boolean(a.isFavorite));
      if (favDiff !== 0) return favDiff;
      return (b.lastUsedAt ?? '').localeCompare(a.lastUsedAt ?? '') || a.label.localeCompare(b.label);
    });

    for (const h of sortedHosts) {
      const endpoint = `${h.sshConfig.username ? `${h.sshConfig.username}@` : ''}${h.address}:${h.port}`;
      const assetSummary = [h.owner, h.purpose].filter(Boolean).join(' · ');
      cmds.push({
        id: `host-${h.id}`,
        label: h.label,
        subtitle: assetSummary ? `${endpoint} · ${assetSummary}` : endpoint,
        category: 'host',
        envTag: inferHostEnv(h),
        isFavorite: Boolean(h.isFavorite),
        keywords: `ssh host ${h.label} ${h.address} ${h.tags.join(' ')} ${h.owner ?? ''} ${h.purpose ?? ''} ${h.notes ?? ''}`,
        run: () => void openSshTab({ hostId: h.id }),
      });
    }

    for (const g of groups) {
      const members = getGroupMemberHosts(hosts, groups, g.id, true);
      if (members.length === 0) continue;
      const sample = members
        .slice(0, 3)
        .map((m) => m.label)
        .join(', ');
      const suffix = members.length > 3 ? ` +${members.length - 3}` : '';
      cmds.push({
        id: `group-split-${g.id}`,
        label: `${t('hosts.paletteGroupSplit')}: ${g.label}`,
        subtitle: `${members.length} hosts · ${sample}${suffix}`,
        category: 'host',
        envTag:
          g.effectiveEnvironment && g.effectiveEnvironment !== 'unknown'
            ? g.effectiveEnvironment
            : undefined,
        keywords: `group split quick connect ${g.label} ${members.map((m) => m.label).join(' ')}`,
        run: () => void handleConnectHostsLayout(members, { layout: 'grid', title: g.label }),
      });
    }

    for (const pr of workspacePresets) {
      let tabCountSub: string | undefined;
      try {
        const parsedLayout = JSON.parse(pr.layoutJson) as { tabs?: unknown[] };
        if (Array.isArray(parsedLayout?.tabs)) {
          tabCountSub = `${parsedLayout.tabs.length} tab(s)`;
        }
      } catch {
        // ignore malformed preset json
      }
      cmds.push({
        id: `preset-${pr.id}`,
        label: `${t('presets.launch')}: ${pr.name}`,
        subtitle: tabCountSub,
        category: 'preset',
        keywords: `preset workspace layout ${pr.name}`,
        run: () => void handleLaunchPreset(pr),
      });
    }

    for (const sn of snippets) {
      cmds.push({
        id: `snippet-${sn.id}`,
        label: sn.label,
        subtitle: sn.folder
          ? `[${sn.folder}] ${sn.script.split('\n')[0].slice(0, 40)}`
          : sn.script.split('\n')[0].slice(0, 48),
        category: 'snippet',
        keywords: `snippet command ${sn.label} ${sn.folder ?? ''} ${sn.tags.join(' ')} ${sn.script}`,
        run: () => handleTriggerSnippet(sn),
      });
    }

    for (const preset of UI_STYLE_PRESETS) {
      const isZh = (settings?.appearance.language ?? 'zh-CN') === 'zh-CN';
      cmds.push({
        id: `uistyle-${preset.id}`,
        label: `UI Style: ${isZh ? preset.nameZh : preset.nameEn}`,
        keywords: `style ui obsidian quartz braun zen ${preset.id}`,
        run: () => {
          if (!settings) return;
          const lightNow = activeTheme ? isLightTheme(activeTheme) : false;
          const recTheme = lightNow ? preset.recommendedLightTheme : preset.recommendedDarkTheme;
          void handleSaveSettings({
            ...settings,
            appearance: {
              ...settings.appearance,
              uiStyle: preset.id,
              themeId: themes.some((x) => x.id === recTheme)
                ? recTheme
                : settings.appearance.themeId,
            },
          });
          pushToast(`${isZh ? preset.nameZh : preset.nameEn}`, 'ok');
        },
      });
    }

    for (const th of themes) {
      cmds.push({
        id: `theme-${th.id}`,
        label: `${t('palette.switchTheme')}: ${th.name}`,
        keywords: `theme color ${th.name} ${th.id}`,
        run: () => {
          if (!settings) return;
          void handleSaveSettings({
            ...settings,
            appearance: { ...settings.appearance, themeId: th.id },
          });
        },
      });
    }
    return cmds;
  }, [
    paletteOpen,
    t,
    hosts,
    groups,
    snippets,
    themes,
    settings,
    tabs,
    sessions,
    activeSessionId,
    handleNewTab,
    handleNewPrivateLocalTerminal,
    openSshTab,
    handleConnectHostsLayout,
    handleSplitActivePane,
    handleDetachPaneToTab,
    handleUnsplitTab,
    handleRotateSplit,
    handleEqualizeSplit,
    handleCloseActivePane,
    handleSwitchTabDelta,
    activeTheme,
    pushToast,
    handleToggleSidebar,
    handleToggleZoomPane,
    handleReloadWindowUi,
    handleCycleBroadcast,
    handleTriggerSnippet,
    handleLaunchPreset,
    workspacePresets,
    handleSaveSettings,
    handleClearActiveBuffer,
    handleZoomTerminalFont,
    handleReopenClosedTab,
    handleOpenAiAssistant,
    closedTabsCount,
    parkedPanes.length,
    handleParkPane,
    handleTogglePipActive,
    handlePeekNextWaiting,
    handleSelectionFaultHandoff,
  ]);

  const hostLabelsById = useMemo(
    () => Object.fromEntries(hosts.map((h) => [h.id, { label: h.label, envTag: inferHostEnv(h) }])),
    [hosts],
  );

  const handleFocusTabPane = useCallback((tabId: string, paneId: string) => {
    setTabs((prev) =>
      prev.map((tb) => (tb.id === tabId ? { ...tb, activePaneId: paneId } : tb)),
    );
  }, []);

  const handleResizeTabSplit = useCallback((tabId: string, splitId: string, ratio: number) => {
    setTabs((prev) =>
      prev.map((tb) =>
        tb.id === tabId ? { ...tb, root: updateSplitRatio(tb.root, splitId, ratio) } : tb,
      ),
    );
  }, []);

  const handleCloseSearch = useCallback(() => setSearchOpen(false), []);
  const handleOpenSearch = useCallback(() => setSearchOpen(true), []);

  const handleReopenPaneVoid = useCallback(
    (paneId: string) => {
      void handleReopenPane(paneId);
    },
    [handleReopenPane],
  );

  const handleReconnectSshVoid = useCallback(
    (sid: string) => {
      void handleReconnectSsh(sid);
    },
    [handleReconnectSsh],
  );

  const handleOpenSftpFromPane = useCallback(
    (hostId: string, sessionId: string, cwd?: string | null) => {
      setPendingSftpOpen({
        hostId,
        reuseSessionId: sessionId,
        remotePath: cwd ?? undefined,
      });
      setActiveSection('sftp');
    },
    [],
  );

  const handleConfirmPendingTmuxRestoreVoid = useCallback(
    (paneId: string, ref: TmuxWorkspaceRestoreRef) => {
      void handleConfirmPendingTmuxRestore(paneId, ref);
    },
    [handleConfirmPendingTmuxRestore],
  );

  const handleOpenTmuxAttachVoid = useCallback(
    (
      hid: string,
      attach: TmuxAttachConfig,
      opts?: { privateMode?: boolean; controlMode?: boolean; sourceSessionId?: string | null },
    ) => {
      void handleAttachTmuxSession(hid, attach, opts);
    },
    [handleAttachTmuxSession],
  );

  const handleFocusExistingSession = useCallback(
    (sid: string) => {
      for (const tb of tabsRef.current) {
        const match = collectPanes(tb.root).find((p) => p.sessionId === sid);
        if (match) {
          setActiveSection('terminals');
          setActiveTabId(tb.id);
          setTabs((prev) =>
            prev.map((x) => (x.id === tb.id ? { ...x, activePaneId: match.id } : x)),
          );
          setZoomedPaneByTab((prev) =>
            prev[tb.id] && prev[tb.id] !== match.id ? { ...prev, [tb.id]: null } : prev,
          );
          requestAnimationFrame(() => {
            paneHandlesRef.current.get(sid)?.focus();
          });
          return;
        }
      }
      if (parkedPanesRef.current.some((p) => p.sessionId === sid)) {
        handleRestoreParkedPane(sid);
        return;
      }
      if (pipPane?.sessionId === sid) {
        setPipCollapsed(false);
        setActiveSection('terminals');
      }
    },
    [handleRestoreParkedPane, pipPane],
  );

  const handleToggleRecordingVoid = useCallback(
    (sid: string) => {
      void handleToggleRecording(sid);
    },
    [handleToggleRecording],
  );

  const handleTogglePrivateModeVoid = useCallback(
    (sid: string) => {
      void handleTogglePrivateMode(sid);
    },
    [handleTogglePrivateMode],
  );

  const handleSplitRightTab = useCallback(
    (tabId: string) => {
      void handleSplitActivePane('horizontal', tabId);
    },
    [handleSplitActivePane],
  );

  const handleSplitDownTab = useCallback(
    (tabId: string) => {
      void handleSplitActivePane('vertical', tabId);
    },
    [handleSplitActivePane],
  );

  const handleFloatTabPaneAsPip = useCallback(
    (tabId: string, paneId: string) => {
      handleFloatPaneAsPip({ paneId, tabId });
    },
    [handleFloatPaneAsPip],
  );

  const handleExplainErrorFromPane = useCallback(
    (ctx: string) => {
      handleOpenAiAssistant(ctx);
    },
    [handleOpenAiAssistant],
  );

  const handleSnippetSavedVoid = useCallback(() => {
    void refreshEntities();
  }, [refreshEntities]);

  const registerHandle = useCallback(
    (sessionId: string, handle: TerminalPaneHandle | null) => {
      if (handle) {
        paneHandlesRef.current.set(sessionId, handle);
        const pending = pendingBlockCardRef.current;
        if (pending && pending.sessionId === sessionId) {
          pendingBlockCardRef.current = null;
          requestAnimationFrame(() => {
            handle.focus();
            handle.openBlockCard(pending.blockId);
          });
        }
      } else {
        paneHandlesRef.current.delete(sessionId);
      }
    },
    [],
  );

  const handleFirstOutput = useCallback((sessionId: string) => {
    if (firstOutputPromiseRef.current.resolve) {
      firstOutputPromiseRef.current.resolve(sessionId);
      firstOutputPromiseRef.current.resolve = undefined;
    }
  }, []);

  const handleAfterTerminalReparent = useCallback((sessionId: string, restoreFocus: boolean) => {
    paneHandlesRef.current.get(sessionId)?.fitAndRefresh(restoreFocus);
  }, []);

  useEffect(() => {
    setPipCollapsed(false);
  }, [pipPane?.sessionId]);

  const hostsById = useMemo(() => {
    const map = new Map<string, HostRecord>();
    for (const h of hosts) map.set(h.id, h);
    return map;
  }, [hosts]);

  const pooledDescriptors = useMemo<PooledTerminalDescriptor[]>(() => {
    const list: PooledTerminalDescriptor[] = [];
    const seen = new Set<string>();

    for (const tab of tabs) {
      const tabVisible = activeSection === 'terminals' && tab.id === activeTabId;
      const zoomedId = zoomedPaneByTab[tab.id] ?? null;
      const bcState = broadcastByTab[tab.id];
      const bcMode = bcState?.mode ?? 'off';
      const panes = collectPanes(tab.root);
      const isSplitPane = panes.length > 1;
      const tabDraggingId = draggingTabId && draggingTabId !== tab.id ? draggingTabId : null;
      const tabDragOver = tabVisible && isDragOverTerminal && !draggingTabId;

      for (const pane of panes) {
        if (pane.pendingRemoteRestore || seen.has(pane.sessionId)) continue;
        seen.add(pane.sessionId);
        const sess = sessions[pane.sessionId];
        const paneHost = sess?.hostId ? hostsById.get(sess.hostId) : undefined;
        const paneEnvTag: EnvTag | null = paneHost
          ? inferHostEnv(paneHost)
          : sess?.kind === 'local'
            ? 'local'
            : (tab.envTag ?? null);
        const paneProtectionMode = paneHost?.effectiveProtectionMode ?? 'standard';
        const isBroadcastTarget =
          bcMode === 'all' ||
          (bcMode === 'selected' && Boolean(bcState?.selectedPaneIds.includes(pane.id)));
        const isPaneVisible = tabVisible && (!zoomedId || zoomedId === pane.id);

        list.push({
          sessionId: pane.sessionId,
          paneId: pane.id,
          tabId: tab.id,
          isTabActive: isPaneVisible,
          isPaneFocused: tab.activePaneId === pane.id,
          isSplitPane,
          isZoomed: zoomedId === pane.id,
          isPip: false,
          broadcastMode: bcMode,
          isBroadcastTarget,
          isDragOver: tabDragOver && tab.activePaneId === pane.id,
          draggingTabId: tabDraggingId,
          tabDropPreviewPlacement:
            tabDragHoverPane &&
            tabDragHoverPane.targetTabId === tab.id &&
            tabDragHoverPane.targetPaneId === pane.id
              ? tabDragHoverPane.placement
              : null,
          envTag: paneEnvTag,
          protectionMode: paneProtectionMode,
          mcpClientName: tab.mcpClientName ?? null,
          searchOpen: tabVisible && searchOpen,
          pendingTmuxRestore: pane.pendingTmuxRestore ?? null,
        });
      }
    }

    if (pipPane && !seen.has(pipPane.sessionId)) {
      seen.add(pipPane.sessionId);
      const sess = sessions[pipPane.sessionId];
      const paneHost = sess?.hostId ? hostsById.get(sess.hostId) : undefined;
      const paneEnvTag: EnvTag | null = paneHost
        ? inferHostEnv(paneHost)
        : sess?.kind === 'local'
          ? 'local'
          : (pipPane.envTag ?? null);
      list.push({
        sessionId: pipPane.sessionId,
        paneId: `pip-${pipPane.sessionId}`,
        tabId: null,
        isTabActive: !pipCollapsed,
        isPaneFocused: !pipCollapsed,
        isSplitPane: false,
        isZoomed: false,
        isPip: true,
        broadcastMode: 'off',
        isBroadcastTarget: false,
        isDragOver: false,
        draggingTabId: null,
        tabDropPreviewPlacement: null,
        envTag: paneEnvTag,
        protectionMode: paneHost?.effectiveProtectionMode ?? 'standard',
        mcpClientName: null,
        searchOpen: false,
        pendingTmuxRestore: null,
      });
    }

    for (const parked of parkedPanes) {
      if (seen.has(parked.sessionId)) continue;
      seen.add(parked.sessionId);
      const sess = sessions[parked.sessionId];
      const paneHost = sess?.hostId ? hostsById.get(sess.hostId) : undefined;
      const paneEnvTag: EnvTag | null = paneHost
        ? inferHostEnv(paneHost)
        : sess?.kind === 'local'
          ? 'local'
          : (parked.envTag ?? null);
      list.push({
        sessionId: parked.sessionId,
        paneId: `parked-${parked.sessionId}`,
        tabId: null,
        isTabActive: false,
        isPaneFocused: false,
        isSplitPane: false,
        isZoomed: false,
        isPip: false,
        broadcastMode: 'off',
        isBroadcastTarget: false,
        isDragOver: false,
        draggingTabId: null,
        tabDropPreviewPlacement: null,
        envTag: paneEnvTag,
        protectionMode: paneHost?.effectiveProtectionMode ?? 'standard',
        mcpClientName: null,
        searchOpen: false,
        pendingTmuxRestore: null,
      });
    }

    return list;
  }, [
    tabs,
    activeSection,
    activeTabId,
    zoomedPaneByTab,
    broadcastByTab,
    draggingTabId,
    tabDragHoverPane,
    isDragOverTerminal,
    searchOpen,
    pipPane,
    pipCollapsed,
    parkedPanes,
    sessions,
    hostsById,
  ]);

  // Keep volatile callback references inside a ref so `pooledSharedCallbacks` stays
  // referentially stable across tab/session/block updates, preserving `TerminalPane` React.memo.
  const pooledCallbackTargetsRef = useRef({
    onDropTabToSplit: handleDropTabToSplit,
    onDetachPaneToTab: handleDetachPaneToTab,
    onMovePaneInSplit: handleMovePaneInSplit,
    onPaneDragHover: setTabDragHoverPane,
    onFocusPane: handleFocusTabPane,
    onToggleZoomPane: handleToggleZoomPane,
    onToggleBroadcastPane: handleToggleBroadcastPane,
    onBroadcastInput: handleBroadcastInput,
    onCloseSearch: handleCloseSearch,
    onRequestPasteConfirm: setPasteRequest,
    onReopenPane: handleReopenPaneVoid,
    onReconnectSsh: handleReconnectSshVoid,
    onClosePane: handleClosePane,
    onClosePipSession: handleCloseParkedOrPipSession,
    onOpenSftp: handleOpenSftpFromPane,
    onConfirmPendingTmuxRestore: handleConfirmPendingTmuxRestoreVoid,
    onOpenTmuxAttach: handleOpenTmuxAttachVoid,
    onFocusExistingSession: handleFocusExistingSession,
    onToggleRecording: handleToggleRecordingVoid,
    onTogglePrivateMode: handleTogglePrivateModeVoid,
    onSplitRight: handleSplitRightTab,
    onSplitDown: handleSplitDownTab,
    onParkPane: handleParkPane,
    onFloatPipPane: handleFloatTabPaneAsPip,
    onOpenSearch: handleOpenSearch,
    onBell: handlePaneBell,
    onBackgroundOutput: handlePaneBackgroundOutput,
    onNotify: pushToast,
    onExplainError: handleExplainErrorFromPane,
    onFaultHandoff: handleOpenFaultHandoff,
    onSnippetSaved: handleSnippetSavedVoid,
    onRegisterHandle: registerHandle,
    onFirstOutput: handleFirstOutput,
  });
  pooledCallbackTargetsRef.current = {
    onDropTabToSplit: handleDropTabToSplit,
    onDetachPaneToTab: handleDetachPaneToTab,
    onMovePaneInSplit: handleMovePaneInSplit,
    onPaneDragHover: setTabDragHoverPane,
    onFocusPane: handleFocusTabPane,
    onToggleZoomPane: handleToggleZoomPane,
    onToggleBroadcastPane: handleToggleBroadcastPane,
    onBroadcastInput: handleBroadcastInput,
    onCloseSearch: handleCloseSearch,
    onRequestPasteConfirm: setPasteRequest,
    onReopenPane: handleReopenPaneVoid,
    onReconnectSsh: handleReconnectSshVoid,
    onClosePane: handleClosePane,
    onClosePipSession: handleCloseParkedOrPipSession,
    onOpenSftp: handleOpenSftpFromPane,
    onConfirmPendingTmuxRestore: handleConfirmPendingTmuxRestoreVoid,
    onOpenTmuxAttach: handleOpenTmuxAttachVoid,
    onFocusExistingSession: handleFocusExistingSession,
    onToggleRecording: handleToggleRecordingVoid,
    onTogglePrivateMode: handleTogglePrivateModeVoid,
    onSplitRight: handleSplitRightTab,
    onSplitDown: handleSplitDownTab,
    onParkPane: handleParkPane,
    onFloatPipPane: handleFloatTabPaneAsPip,
    onOpenSearch: handleOpenSearch,
    onBell: handlePaneBell,
    onBackgroundOutput: handlePaneBackgroundOutput,
    onNotify: pushToast,
    onExplainError: handleExplainErrorFromPane,
    onFaultHandoff: handleOpenFaultHandoff,
    onSnippetSaved: handleSnippetSavedVoid,
    onRegisterHandle: registerHandle,
    onFirstOutput: handleFirstOutput,
  };

  const pooledSharedCallbacks = useMemo<PooledTerminalSharedCallbacks | null>(() => {
    if (!settings || !activeTheme) return null;
    return {
      settings,
      theme: activeTheme,
      t,
      onDropTabToSplit: (targetTabId, sourceTabId, targetPaneId, placement) =>
        pooledCallbackTargetsRef.current.onDropTabToSplit(
          targetTabId,
          sourceTabId,
          targetPaneId,
          placement,
        ),
      onDetachPaneToTab: (tabId, paneId) =>
        pooledCallbackTargetsRef.current.onDetachPaneToTab(tabId, paneId),
      onMovePaneInSplit: (tabId, sourcePaneId, targetPaneId, placement) =>
        pooledCallbackTargetsRef.current.onMovePaneInSplit(
          tabId,
          sourcePaneId,
          targetPaneId,
          placement,
        ),
      onPaneDragHover: (hover) => pooledCallbackTargetsRef.current.onPaneDragHover(hover),
      onFocusPane: (tabId, paneId) => pooledCallbackTargetsRef.current.onFocusPane(tabId, paneId),
      onToggleZoomPane: (tabId, paneId) =>
        pooledCallbackTargetsRef.current.onToggleZoomPane(tabId, paneId),
      onToggleBroadcastPane: (tabId, paneId) =>
        pooledCallbackTargetsRef.current.onToggleBroadcastPane(tabId, paneId),
      onBroadcastInput: (tabId, sourcePaneId, data) =>
        pooledCallbackTargetsRef.current.onBroadcastInput(tabId, sourcePaneId, data),
      onCloseSearch: () => pooledCallbackTargetsRef.current.onCloseSearch(),
      onRequestPasteConfirm: (req) => pooledCallbackTargetsRef.current.onRequestPasteConfirm(req),
      onReopenPane: (paneId) => pooledCallbackTargetsRef.current.onReopenPane(paneId),
      onReconnectSsh: (sid) => pooledCallbackTargetsRef.current.onReconnectSsh(sid),
      onClosePane: (paneId) => pooledCallbackTargetsRef.current.onClosePane(paneId),
      onClosePipSession: (sid) => pooledCallbackTargetsRef.current.onClosePipSession(sid),
      onOpenSftp: (hostId, sid, cwd) =>
        pooledCallbackTargetsRef.current.onOpenSftp(hostId, sid, cwd),
      onConfirmPendingTmuxRestore: (paneId, ref) =>
        pooledCallbackTargetsRef.current.onConfirmPendingTmuxRestore(paneId, ref),
      onOpenTmuxAttach: (hostId, attach, opts) =>
        pooledCallbackTargetsRef.current.onOpenTmuxAttach(hostId, attach, opts),
      onFocusExistingSession: (sid) =>
        pooledCallbackTargetsRef.current.onFocusExistingSession(sid),
      onToggleRecording: (sid) => pooledCallbackTargetsRef.current.onToggleRecording(sid),
      onTogglePrivateMode: (sid) => pooledCallbackTargetsRef.current.onTogglePrivateMode(sid),
      onSplitRight: (tabId) => pooledCallbackTargetsRef.current.onSplitRight(tabId),
      onSplitDown: (tabId) => pooledCallbackTargetsRef.current.onSplitDown(tabId),
      onParkPane: (paneId, tabId) => pooledCallbackTargetsRef.current.onParkPane(paneId, tabId),
      onFloatPipPane: (tabId, paneId) =>
        pooledCallbackTargetsRef.current.onFloatPipPane(tabId, paneId),
      onOpenSearch: () => pooledCallbackTargetsRef.current.onOpenSearch(),
      onBell: (sid) => pooledCallbackTargetsRef.current.onBell(sid),
      onBackgroundOutput: (sid) => pooledCallbackTargetsRef.current.onBackgroundOutput(sid),
      onNotify: (text, tone) => pooledCallbackTargetsRef.current.onNotify(text, tone),
      onExplainError: (ctx) => pooledCallbackTargetsRef.current.onExplainError(ctx),
      onFaultHandoff: (bundle) => pooledCallbackTargetsRef.current.onFaultHandoff(bundle),
      onSnippetSaved: () => pooledCallbackTargetsRef.current.onSnippetSaved(),
      onRegisterHandle: (sid, h) => pooledCallbackTargetsRef.current.onRegisterHandle(sid, h),
      onFirstOutput: (sid) => pooledCallbackTargetsRef.current.onFirstOutput(sid),
    };
  }, [settings, activeTheme, t]);

  if (bootError) {
    return (
      <InlineBanner tone="error" className="boot-error">
        <h2>flip failed to initialize</h2>
        <pre>{bootError}</pre>
      </InlineBanner>
    );
  }

  if (!bootstrap || !settings || !activeTheme || !vault || !pooledSharedCallbacks) {
    return <div className="app-loading" />;
  }

  const activeTabObj = tabs.find((tb) => tb.id === activeTabId) ?? null;
  const isActiveTabSplit = activeTabObj ? collectPanes(activeTabObj.root).length > 1 : false;
  const isActivePaneZoomed = Boolean(activeTabObj && zoomedPaneByTab[activeTabObj.id]);
  const activeTunnelsCount = Object.values(pfStates).filter((s) => s.status === 'running').length;

  return (
    <div className="app-shell">
      <Sidebar
        collapsed={settings.appearance.sidebarCollapsed}
        activeSection={activeSection}
        vault={vault}
        mcpEnabled={Boolean(settings.mcp?.serverEnabled)}
        tabsCount={tabs.length}
        hosts={hosts}
        activeTunnelsCount={activeTunnelsCount}
        pendingApprovalsCount={mcpApprovalQueue.length}
        t={t}
        onSelectSection={(sec) => {
          setActiveSection(sec);
          if (
            sec === 'hosts' ||
            sec === 'keychain' ||
            sec === 'knownHosts' ||
            sec === 'snippets' ||
            sec === 'sftp' ||
            sec === 'portForwarding'
          ) {
            void refreshEntities();
          }
        }}
        onToggleCollapsed={handleToggleSidebar}
        onNewLocalTerminal={() => void handleNewTab()}
        onOpenPalette={() => setPaletteOpen(true)}
        onQuickConnectHost={(h) => void handleConnectHostEntry(h)}
        onOpenSettings={(tab = 'appearance') => {
          setSettingsTab(tab);
          setSettingsOpen(true);
        }}
      />

      <main className="main-workspace">
        <TabBar
          tabs={tabs}
          activeTabId={activeTabId}
          sessions={sessions}
          sidebarCollapsed={settings.appearance.sidebarCollapsed}
          isActiveTabSplit={isActiveTabSplit}
          isActivePaneZoomed={isActivePaneZoomed}
          broadcastMode={activeTabObj ? (broadcastByTab[activeTabObj.id]?.mode ?? 'off') : 'off'}
          batchBarOpen={activeSection === 'terminals' && batchBarOpen}
          presets={workspacePresets}
          t={t}
          onSelectTab={(id) => {
            setActiveTabId(id);
            setActiveSection('terminals');
          }}
          onCloseTab={handleCloseTab}
          onCloseOtherTabs={handleCloseOtherTabs}
          onCloseTabsToRight={handleCloseTabsToRight}
          onDuplicateTab={(tid) => void handleDuplicateTab(tid)}
          onDetachTabToWindow={(tid) => void handleDetachTabToNewWindow(tid)}
          onTogglePinTab={handleTogglePinTab}
          onReopenClosedTab={() => void handleReopenClosedTab()}
          canReopenClosedTab={closedTabsCount > 0}
          onReorderTabs={handleReorderTabs}
          onRenameTab={handleRenameTab}
          onNewTab={() => void handleNewTab()}
          onSplitRight={(tid) => void handleSplitActivePane('horizontal', tid)}
          onSplitDown={(tid) => void handleSplitActivePane('vertical', tid)}
          onUnsplitTab={handleUnsplitTab}
          onRotateSplit={handleRotateSplit}
          onEqualizeSplit={handleEqualizeSplit}
          onToggleSidebar={handleToggleSidebar}
          onToggleZoom={() => handleToggleZoomPane()}
          onCycleBroadcast={() => handleCycleBroadcast()}
          onToggleBatchBar={() => {
            if (activeSection !== 'terminals') {
              setActiveSection('terminals');
              setBatchBarOpen(true);
            } else {
              setBatchBarOpen((v) => !v);
            }
          }}
          onSavePreset={() => {
            setSavePresetName('');
            setSavePresetOpen(true);
          }}
          onLaunchPreset={(p) => void handleLaunchPreset(p)}
          onDeletePreset={(id) => void deleteWorkspacePreset(id).then(refreshEntities)}
          onOpenSftpForTab={handleOpenSftpForTab}
          onOpenAiAssistant={handleOpenAiAssistant}
          aiEnabled={Boolean(settings.ai?.enabled)}
          parkedCount={parkedPanes.length}
          parkedUrgentCount={parkedUrgentCount}
          parkedDockOpen={parkedDockOpen}
          onToggleParkedDock={() => setParkedDockOpen((v) => !v)}
          pendingApprovalCount={!IS_SECONDARY_WINDOW ? mcpApprovalQueue.length : 0}
          pendingApprovalUrgent={
            !IS_SECONDARY_WINDOW && mcpApprovalQueue.some((r) => r.priority === 'high')
          }
          approvalDrawerOpen={!IS_SECONDARY_WINDOW && approvalDrawerOpen}
          onToggleApprovalDrawer={() => setApprovalDrawerOpen((v) => !v)}
          hasPip={Boolean(pipPane)}
          onTogglePipActive={handleTogglePipActive}
          onOpenPalette={() => setPaletteOpen(true)}
          onTabDragStart={(tid) => {
            tabDropHandledRef.current = false;
            draggingTabIdRef.current = tid;
            nativeFileDragRef.current = false;
            setIsDragOverTerminal(false);
            setTabDragHoverPane(null);
            setTabDragOutsideWindow(false);
            setDraggingTabId(tid);
          }}
          onTabDragHoverPane={setTabDragHoverPane}
          onTabDropToSplit={handleDropTabToSplit}
          onTabDragOutsideChange={setTabDragOutsideWindow}
          onTabDragEnd={(tid, handledByTabBar) => {
            const handledInternally = Boolean(handledByTabBar || tabDropHandledRef.current);
            tabDropHandledRef.current = false;
            draggingTabIdRef.current = null;
            setDraggingTabId(null);
            setTabDragHoverPane(null);
            setTabDragOutsideWindow(false);
            if (handledInternally || !tid) return;
            const targetTab = tabsRef.current.find((tb) => tb.id === tid);
            const canTearOff = Boolean(
              targetTab && (tabsRef.current.length > 1 || collectPanes(targetTab.root).length > 1),
            );
            if (!canTearOff) return;
            void checkCursorOutsideWindow(24)
              .then((chk) => {
                if (chk.outside) {
                  void handleDetachTabToNewWindow(tid, {
                    x: Math.round(chk.cursorX - 140),
                    y: Math.round(chk.cursorY - 22),
                  });
                }
              })
              .catch(() => {});
          }}
          armedClose={armedClose}
          onConfirmArmedClose={handleConfirmArmedClose}
          onCancelArmedClose={() => setArmedClose(null)}
          onBlockedPinnedClose={notifyBlockedPinnedTab}
        />

        <TerminalHostPoolProvider
          descriptors={pooledDescriptors}
          shared={pooledSharedCallbacks}
          onAfterReparent={handleAfterTerminalReparent}
        >
        <div className="workspace-stage">
          {activeSection === 'terminals' &&
            activeTabObj &&
            (broadcastByTab[activeTabObj.id]?.mode ?? 'off') !== 'off' &&
            (() => {
              const bc = broadcastByTab[activeTabObj.id];
              const panes = collectPanes(activeTabObj.root);
              const plan = resolveBroadcastTypingPlan({
                panes,
                sourcePaneId: activeTabObj.activePaneId,
                mode: bc.mode,
                selectedPaneIds: bc.selectedPaneIds,
                sessions,
                hosts,
              });
              const skippedTotal = plan.skippedReadonlyCount + plan.skippedPrivateCount;
              return (
                <div
                  className={`broadcast-safety-banner ${plan.hasProdTarget ? 'has-prod' : ''}`}
                  role="status"
                >
                  <strong>{t('broadcast.bannerTitle')}</strong>
                  <span className="pill">
                    {bc.mode === 'all' ? t('broadcast.modeAll') : t('broadcast.modeSelected')}
                  </span>
                  <span className="mono-xs">
                    {t('broadcast.syncedCount')}: {plan.liveTargetSessionIds.length}/{panes.length}
                  </span>
                  {skippedTotal > 0 && (
                    <span className="mini-tag">
                      {t('broadcast.skippedSafe')} ({skippedTotal})
                    </span>
                  )}
                  {plan.hasProdTarget && (
                    <span className="mini-tag text-danger">{t('broadcast.prodWarn')}</span>
                  )}
                  <div style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() =>
                        enableBroadcastForTab(
                          activeTabObj.id,
                          bc.mode === 'all' ? 'selected' : 'all',
                        )
                      }
                    >
                      {bc.mode === 'all' ? t('broadcast.modeSelected') : t('broadcast.modeAll')}
                    </button>
                    <button
                      type="button"
                      className="btn-danger-ghost btn-xs"
                      onClick={() => {
                        setBroadcastByTab((prev) => {
                          const next = { ...prev };
                          delete next[activeTabObj.id];
                          return next;
                        });
                      }}
                    >
                      {t('broadcast.stopSync')} (⇧⌘B)
                    </button>
                  </div>
                </div>
              );
            })()}
          {recoveryEvent && (
            <Suspense fallback={null}>
              <RecoveryStatusBar
                event={recoveryEvent}
                t={t}
                retryingAll={recoveryRetryBusy}
                pendingHosts={recoveryHostBusy}
                hostErrors={recoveryHostErrors}
                onRetryFailed={handleRetryFailedRecovery}
                onAuthHost={handleAuthRecoveryHost}
                onDismiss={handleDismissRecovery}
              />
            </Suspense>
          )}
          <div className="workspace-stage-row">
          <div className="viewport-frame">
          <Suspense fallback={<div className="page-shell" />}>
          {activeSection === 'hosts' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <HostsView
                hosts={hosts}
                groups={groups}
                identities={identities}
                sshKeys={sshKeys}
                snippets={snippets}
                hostChains={hostChains}
                sessions={sessions}
                lastQuickConnect={lastQuickConnect}
                t={t}
                onRefresh={refreshEntities}
                onConnectHost={(h) => void handleConnectHostEntry(h)}
                onConnectHostsLayout={(list, opts) => void handleConnectHostsLayout(list, opts)}
                onOpenHostInSplit={(h, dir) => void handleOpenHostInActiveSplit(h, dir)}
                onFocusSession={handleFocusExistingSession}
                onOpenInCluster={(draft) => {
                  setPendingClusterDraft(draft);
                  setActiveSection('cluster');
                }}
                onNotify={(msg, tone) => pushToast(msg, tone ?? 'info')}
                onConnectMoshHost={(h) => void openMoshTab(h)}
                onConnectContainer={(ct) => void openContainerTab(ct)}
                onConnectSerial={(req) => void openSerialTab(req)}
                onOpenSftpHost={(h) => {
                  setPendingSftpOpen({ hostId: h.id });
                  setActiveSection('sftp');
                }}
                onOpenTmuxHost={(h) => {
                  setTmuxModalTarget({
                    hostId: h.id,
                    hostLabel: h.label,
                  });
                }}
                onQuickConnect={(raw) => {
                  setLastQuickConnect(raw);
                  void openSshTab({ quickConnect: raw });
                }}
                onDismissQuickBanner={() => setLastQuickConnect(null)}
              />
            </div>
          )}

          {(clusterMounted || activeSection === 'cluster') && (
            <ClusterView
              isActive={activeSection === 'cluster'}
              hosts={hosts}
              groups={groups}
              sessions={sessions}
              initialDraft={pendingClusterDraft}
              t={t}
              onConsumeInitialDraft={() => setPendingClusterDraft(null)}
              onConnectHost={(h) => {
                setActiveSection('terminals');
                void openSshTab({ hostId: h.id });
              }}
              onFaultHandoff={handleOpenFaultHandoff}
              onNotify={(msg, tone) => pushToast(msg, tone ?? 'info')}
            />
          )}

          {(aiOpsMounted || activeSection === 'aiOps') && (
            <div
              className={activeSection === 'aiOps' ? 'anim-view-fade' : undefined}
              style={{
                display: activeSection === 'aiOps' ? 'flex' : 'none',
                flexDirection: 'column',
                height: '100%',
                minHeight: 0,
              }}
            >
              <AiOpsCenterView
                isActive={activeSection === 'aiOps'}
                pendingQueue={mcpApprovalQueue}
                hosts={hosts}
                t={t}
                onInspectApproval={handleInspectMcpApproval}
                onRespondApproval={handleRespondMcpApproval}
                onApproveBatch={handleApproveBatchMcpApprovals}
                onDenyAllApprovals={handleDenyAllMcpApprovals}
                onOpenMcpSettings={() => {
                  setSettingsTab('mcp');
                  setSettingsOpen(true);
                }}
                onToast={pushToast}
              />
            </div>
          )}

          {activeSection === 'sftp' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <SftpView
                hosts={hosts}
                sessions={sessions}
                activeSessionId={activeSessionId}
                transfers={sftpTransfers}
                settings={settings}
                pendingOpenRequest={pendingSftpOpen}
                t={t}
                onConsumePendingOpen={() => setPendingSftpOpen(null)}
                onSaveSettings={handleSaveSettings}
              />
            </div>
          )}

          {activeSection === 'portForwarding' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <PortForwardView
                hosts={hosts}
                pfStates={pfStates}
                sessions={sessions}
                t={t}
                onStatesLoaded={handlePfStatesLoaded}
              />
            </div>
          )}

          {activeSection === 'keychain' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <KeychainView
                sshKeys={sshKeys}
                identities={identities}
                t={t}
                onRefresh={refreshEntities}
              />
            </div>
          )}

          {activeSection === 'knownHosts' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <KnownHostsView
                records={knownHosts}
                t={t}
                onRefresh={refreshEntities}
              />
            </div>
          )}

          {activeSection === 'snippets' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <SnippetsView
                snippets={snippets}
                hasActiveTerminal={Boolean(activeSessionId)}
                activeContext={activeSnippetContext}
                t={t}
                onRefresh={refreshEntities}
                onSendSnippet={handleSendSnippet}
                onRunSnippetRecord={handleTriggerSnippet}
              />
            </div>
          )}

          {activeSection === 'logs' && (
            <div className="anim-view-fade" style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight: 0 }}>
              <SessionLogsView
                dataDir={bootstrap.dataDir}
                theme={activeTheme}
                t={t}
              />
            </div>
          )}
          </Suspense>

          {tabs.length === 0 && activeSection === 'terminals' && (
            <div className="placeholder-view">
              <div className="placeholder-card empty-stage-card">
                <img
                  className="empty-stage-logo"
                  src="/flip-logo.png"
                  alt="Flip"
                  width={44}
                  height={44}
                  draggable={false}
                />
                <h2>Flip</h2>
                <p className="muted-text" style={{ margin: '0 0 14px', fontSize: 12.5 }}>
                  Local-first terminal &amp; SSH instrument
                </p>
                <div className="pane-ended-actions">
                  <button className="btn-primary" onClick={() => void handleNewTab()}>
                    + {t('nav.newLocal')} (⌘T)
                  </button>
                  <button
                    className="btn-secondary"
                    onClick={() => setActiveSection('hosts')}
                  >
                    {t('nav.hosts')}
                  </button>
                  <button
                    className="btn-ghost"
                    onClick={() => setPaletteOpen(true)}
                  >
                    {t('tab.commandPalette')} (⌘K)
                  </button>
                  {closedTabsCount > 0 && (
                    <button
                      className="btn-ghost"
                      onClick={() => void handleReopenClosedTab()}
                    >
                      {t('tab.reopenClosed')} (⌘⇧T)
                    </button>
                  )}
                </div>
                <div className="empty-stage-kbs">
                  <span><kbd>⌘T</kbd> {t('tab.new')}</span>
                  <span><kbd>⌘K</kbd> {t('tab.commandPalette')}</span>
                  <span><kbd>⌘D</kbd> {t('tab.splitRight')}</span>
                  <span><kbd>⌘,</kbd> {t('nav.settings')}</span>
                </div>
              </div>
            </div>
          )}

          {tabs.map((tab) => {
            const visible = activeSection === 'terminals' && tab.id === activeTabId;
            return (
              <TabSplitViewport
                key={tab.id}
                tabId={tab.id}
                node={tab.root}
                activePaneId={tab.activePaneId}
                zoomedPaneId={zoomedPaneByTab[tab.id] ?? null}
                visible={visible}
                searchOpen={searchOpen}
                envTag={tab.envTag ?? null}
                hosts={hosts}
                mcpClientName={tab.mcpClientName ?? null}
                broadcastState={broadcastByTab[tab.id]}
                isDragOver={visible && isDragOverTerminal && !draggingTabId}
                draggingTabId={draggingTabId && draggingTabId !== tab.id ? draggingTabId : null}
                onDropTabToSplit={handleDropTabToSplit}
                settings={settings}
                theme={activeTheme}
                t={t}
                onFocusPane={handleFocusTabPane}
                onToggleZoomPane={handleToggleZoomPane}
                onToggleBroadcastPane={handleToggleBroadcastPane}
                onBroadcastInput={handleBroadcastInput}
                onResizeSplit={handleResizeTabSplit}
                onCloseSearch={handleCloseSearch}
                onRequestPasteConfirm={setPasteRequest}
                onReopenPane={handleReopenPaneVoid}
                onReconnectSsh={handleReconnectSshVoid}
                onClosePane={handleClosePane}
                onOpenSftp={handleOpenSftpFromPane}
                onConfirmPendingTmuxRestore={handleConfirmPendingTmuxRestoreVoid}
                onOpenTmuxAttach={handleOpenTmuxAttachVoid}
                onFocusExistingSession={handleFocusExistingSession}
                onToggleRecording={handleToggleRecordingVoid}
                onTogglePrivateMode={handleTogglePrivateModeVoid}
                onSplitRight={handleSplitRightTab}
                onSplitDown={handleSplitDownTab}
                onParkPane={handleParkPane}
                onFloatPipPane={handleFloatTabPaneAsPip}
                onOpenSearch={handleOpenSearch}
                onBell={handlePaneBell}
                onBackgroundOutput={handlePaneBackgroundOutput}
                onNotify={pushToast}
                onExplainError={handleExplainErrorFromPane}
                onFaultHandoff={handleOpenFaultHandoff}
                onSnippetSaved={handleSnippetSavedVoid}
                onRegisterHandle={registerHandle}
                onFirstOutput={handleFirstOutput}
              />
            );
          })}
          {((activeSection === 'terminals' && batchBarOpen) || batchBarMountedRef.current) && (
            <Suspense fallback={null}>
              <BatchCommandBar
                open={activeSection === 'terminals' && batchBarOpen}
                tabs={tabs}
                activeTabId={activeTabId}
                sessions={sessions}
                broadcastByTab={broadcastByTab}
                hosts={hosts}
                groups={groups}
                snippets={snippets}
                t={t}
                onSendBatch={handleSendBatchCommand}
                onOpenClusterWorkbench={(draft) => {
                  setPendingClusterDraft(draft);
                  setBatchBarOpen(false);
                  setActiveSection('cluster');
                }}
                onNotify={pushToast}
                onClose={() => {
                  setBatchBarOpen(false);
                  if (activeSessionId) {
                    requestAnimationFrame(() => paneHandlesRef.current.get(activeSessionId)?.focus());
                  }
                }}
              />
            </Suspense>
          )}
          </div>
          <ParkedPanesDock
            open={parkedDockOpen}
            parkedPanes={parkedPanes}
            sessions={sessions}
            commandBlocks={commandBlocks}
            authPrompts={promptQueue}
            t={t}
            onClose={() => setParkedDockOpen(false)}
            onRestorePane={handleRestoreParkedPane}
            onFloatPip={(sid) => handleFloatPaneAsPip({ sessionId: sid })}
            onCloseSession={handleCloseParkedOrPipSession}
            onPeekNextWaiting={handlePeekNextWaiting}
          />
          {pipPane && (
            <Suspense fallback={null}>
              <PipTerminalOverlay
                pipPane={pipPane}
                sessionInfo={sessions[pipPane.sessionId]}
                hosts={hosts}
                settings={settings}
                theme={activeTheme}
                t={t}
                onCollapsedChange={setPipCollapsed}
                onRestoreToTab={handleRestorePipToTab}
                onPark={handleParkPip}
                onCloseSession={() => handleCloseParkedOrPipSession(pipPane.sessionId)}
                onRequestPasteConfirm={setPasteRequest}
                onReconnectSsh={handleReconnectSshVoid}
                onOpenSftp={handleOpenSftpFromPane}
                onToggleRecording={handleToggleRecordingVoid}
                onTogglePrivateMode={handleTogglePrivateModeVoid}
                onNotify={pushToast}
                onExplainError={handleExplainErrorFromPane}
                onFaultHandoff={handleOpenFaultHandoff}
                onSnippetSaved={handleSnippetSavedVoid}
                onRegisterHandle={registerHandle}
              />
            </Suspense>
          )}
          {(notifDrawerOpen || notifDrawerMountedRef.current) && (
            <Suspense fallback={null}>
              <NotificationCenterDrawer
                open={notifDrawerOpen}
                entries={notifications}
                t={t}
                onClose={() => setNotifDrawerOpen(false)}
                onClearAll={clearNotifications}
              />
            </Suspense>
          )}
          </div>
        </div>
        </TerminalHostPoolProvider>
        {(() => {
          const activeSess = activeSessionId ? sessions[activeSessionId] : undefined;
          const activeHost = activeSess?.hostId
            ? hostsById.get(activeSess.hostId)
            : undefined;
          const connLabel = activeSess
            ? activeSess.kind === 'ssh'
              ? `SSH | ${activeHost ? `${activeHost.sshConfig?.username ? `${activeHost.sshConfig.username}@` : ''}${activeHost.address}:${activeHost.port}` : activeSess.title}`
              : `${activeSess.title}${activeSess.cwd ? ` | ${activeSess.cwd}` : ''}`
            : activeTabObj?.customTitle || activeTabObj?.title || t('app.name');
          const connOnline = Boolean(
            activeSess && activeSess.state !== 'exited' && activeSess.state !== 'closed' && activeSess.state !== 'failed',
          );
          return (
            <StatusBar
              connectionLabel={connLabel}
              connectionOnline={connOnline}
              activeSessionId={activeSessionId}
              unreadCount={countUnreadNotifications(notifications)}
              unreadErrorCount={countUnreadErrors(notifications)}
              drawerOpen={notifDrawerOpen}
              t={t}
              onToggleDrawer={handleToggleNotifDrawer}
            />
          );
        })()}
      </main>

      {(paletteOpen || paletteMountedRef.current) && (
        <Suspense fallback={null}>
          <CommandPalette
            open={paletteOpen}
            commands={paletteCommands}
            hostLabelsById={hostLabelsById}
            t={t}
            onQuickConnect={(raw) => {
              setLastQuickConnect(raw);
              void openSshTab({ quickConnect: raw });
            }}
            onSearchHistory={(q) => searchCommandHistory(q, null, 15)}
            onSearchLiveBlocks={(q) =>
              searchLiveCommandBlocks({ query: q, includePrivate: false, limit: 20 })
            }
            onSelectLiveBlock={(hit) => handleJumpToLiveBlock(hit)}
            onSelectHistory={(rec, copyOnly) => {
              const activeSess = activeSessionId ? sessions[activeSessionId] : undefined;
              const activeHost = activeSess?.hostId
                ? hosts.find((h) => h.id === activeSess.hostId)
                : undefined;
              const isStrictReadonly = activeHost?.effectiveProtectionMode === 'strict_readonly';
              const plan = planPaletteHistoryInsert(rec.command, {
                copyOnly,
                isStrictReadonly,
                hasActiveTerminal: Boolean(activeSessionId),
              });
              if (plan.action === 'noop') return;
              if (plan.action === 'copy_clipboard') {
                void clipboardWriteText(plan.text);
                pushToast(
                  plan.reason === 'strict_readonly'
                    ? t('palette.historyCopiedStrict')
                    : t('palette.historyCopied'),
                  plan.reason === 'strict_readonly' ? 'warn' : 'ok',
                );
                return;
              }
              if (plan.action === 'paste_confirm' && activeSessionId) {
                setActiveSection('terminals');
                setPasteRequest({
                  sessionId: activeSessionId,
                  text: plan.text,
                  byteLength: plan.byteLength,
                  lineCount: plan.lineCount,
                  bracketed: true,
                });
                return;
              }
              if (plan.action === 'insert_terminal' && activeSessionId) {
                setActiveSection('terminals');
                void sendTerminalInput(activeSessionId, plan.text)
                  .then(() => {
                    pushToast(t('palette.historyInserted'), 'info');
                  })
                  .catch((err) => {
                    const code = (err as { code?: string })?.code;
                    if (code === 'HOST_STRICT_READONLY_DENIED') {
                      void clipboardWriteText(plan.text);
                      pushToast(t('palette.historyCopiedStrict'), 'warn');
                    } else {
                      pushToast((err as { detail?: string })?.detail || String(err), 'warn');
                    }
                  });
                requestAnimationFrame(() => {
                  paneHandlesRef.current.get(activeSessionId)?.focus();
                });
              }
            }}
            onClose={() => setPaletteOpen(false)}
          />
        </Suspense>
      )}

      {(liveBlockSearchOpen || liveBlockSearchMountedRef.current) && (
        <Suspense fallback={null}>
          <LiveBlockSearchModal
            open={liveBlockSearchOpen}
            parkedSessionIds={new Set(parkedPanes.map((p) => p.sessionId))}
            pipSessionId={pipPane?.sessionId ?? null}
            t={t}
            onJumpToHit={handleJumpToLiveBlock}
            onClose={() => setLiveBlockSearchOpen(false)}
          />
        </Suspense>
      )}

      {tmuxModalTarget && (
        <Suspense fallback={null}>
          <TmuxDrawer
            mode="modal"
            hostId={tmuxModalTarget.hostId}
            hostLabel={tmuxModalTarget.hostLabel}
            sourceSessionId={tmuxModalTarget.sourceSessionId ?? null}
            sourcePrivateMode={Boolean(tmuxModalTarget.sourcePrivateMode)}
            initialOpenCreate={Boolean(tmuxModalTarget.initialOpenCreate)}
            t={t}
            isZh={settings.appearance.language !== 'en'}
            onAttachSession={handleOpenTmuxAttachVoid}
            onFocusExistingSession={handleFocusExistingSession}
            onNotify={pushToast}
            onClose={() => setTmuxModalTarget(null)}
          />
        </Suspense>
      )}

      {(settingsOpen || settingsMountedRef.current) && (
        <Suspense fallback={null}>
          <SettingsModal
            open={settingsOpen}
            initialTab={settingsTab}
            appVersion={bootstrap.version}
            settings={settings}
            themes={themes}
            hosts={hosts}
            vault={vault}
            dataDir={bootstrap.dataDir}
            defaultShell={bootstrap.defaultShell}
            availableShells={bootstrap.availableShells}
            t={t}
            onClose={() => setSettingsOpen(false)}
            onSaveSettings={handleSaveSettings}
            onVaultUpdated={setVault}
            onThemesReloaded={async () => {
              const nextThemes = await listThemes();
              setThemes(nextThemes);
            }}
            onDataImported={async () => {
              const [boot] = await Promise.all([getBootstrapState(), refreshEntities()]);
              setSettings(boot.settings);
              setThemes(boot.themes);
              setVault(boot.vault);
            }}
          />
        </Suspense>
      )}

      {pasteRequest && (
        <Suspense fallback={null}>
          <PasteConfirmModal
            request={pasteRequest}
            t={t}
            onCancel={() => {
              const sid = pasteRequest?.sessionId;
              setPasteRequest(null);
              if (sid) paneHandlesRef.current.get(sid)?.focus();
            }}
            onConfirm={() => {
              if (pasteRequest) {
                const handle = paneHandlesRef.current.get(pasteRequest.sessionId);
                handle?.pasteText(pasteRequest.text);
                handle?.focus();
              }
              setPasteRequest(null);
            }}
          />
        </Suspense>
      )}

      {promptQueue.length > 0 && (
        <Suspense fallback={null}>
          <AuthPromptModal
            prompt={promptQueue[0] ?? null}
            t={t}
            onRespond={handleRespondPrompt}
          />
        </Suspense>
      )}

      {((!IS_SECONDARY_WINDOW && approvalDrawerOpen) || approvalDrawerMountedRef.current) && (
        <Suspense fallback={null}>
          <ApprovalDrawer
            open={!IS_SECONDARY_WINDOW && approvalDrawerOpen}
            queue={mcpApprovalQueue}
            t={t}
            onClose={() => setApprovalDrawerOpen(false)}
            onInspect={handleInspectMcpApproval}
            onRespond={handleRespondMcpApproval}
            onApproveBatch={handleApproveBatchMcpApprovals}
            onDenyAll={handleDenyAllMcpApprovals}
            onOpenAiOpsCenter={() => setActiveSection('aiOps')}
          />
        </Suspense>
      )}

      {(() => {
        let surfacedApproval: McpApprovalRequest | null = null;
        if (inspectedApprovalId) {
          surfacedApproval =
            mcpApprovalQueue.find((r) => r.requestId === inspectedApprovalId) ?? null;
        }
        if (!surfacedApproval) {
          const presentation = settings?.mcp?.approvalPresentation ?? 'hybrid';
          surfacedApproval =
            mcpApprovalQueue.find(
              (r) =>
                !minimizedApprovalIds.has(r.requestId) &&
                shouldSurfaceApprovalModal(r, presentation),
            ) ?? null;
        }
        if (!surfacedApproval) return null;
        return (
          <Suspense fallback={null}>
            <McpApprovalModal
              request={surfacedApproval}
              queueLength={mcpApprovalQueue.length}
              hosts={hosts}
              groups={groups}
              t={t}
              onRespond={handleRespondMcpApproval}
              onDismissExpired={handleDismissExpiredMcpApproval}
              onMinimizeToQueue={handleMinimizeMcpApproval}
            />
          </Suspense>
        );
      })()}

      {historyOpen && (
        <Suspense fallback={null}>
          <HistoryModal
            open={historyOpen}
            hasActiveTerminal={Boolean(activeSessionId)}
            t={t}
            onClose={() => setHistoryOpen(false)}
            onRunCommand={handleRunSnippet}
          />
        </Suspense>
      )}

      {aiModalOpen && (
        <Suspense fallback={null}>
          <AiAssistantModal
            open={aiModalOpen}
            settings={settings}
            activeSession={activeSessionId ? (sessions[activeSessionId] ?? null) : null}
            activeHostLabel={activeSnippetContext.hostLabel}
            initialSelection={aiInitialSelection}
            initialHandoff={aiInitialHandoff}
            t={t}
            onClose={() => {
              setAiModalOpen(false);
              setAiInitialHandoff(null);
            }}
            onConsumeInitialHandoff={handleConsumeInitialHandoff}
            onOpenAiSettings={() => {
              setSettingsTab('ai');
              setSettingsOpen(true);
            }}
            onInsertCommand={handleInsertAiCommand}
            onGrabSelection={() =>
              activeSessionId
                ? (paneHandlesRef.current.get(activeSessionId)?.getSelectedText() ?? '')
                : ''
            }
            onGrabLastOutput={() =>
              activeSessionId
                ? (paneHandlesRef.current.get(activeSessionId)?.getLastBlockOutput() ?? '')
                : ''
            }
          />
        </Suspense>
      )}

      {snippetToRun && (() => {
        const targetInfo = resolveSnippetTargets(activeTabObj);
        return (
          <Suspense fallback={null}>
            <SnippetRunModal
              snippet={snippetToRun}
              context={activeSnippetContext}
              targetEnvTag={targetInfo.hasProd ? 'prod' : (activeTabObj?.envTag ?? null)}
              broadcastTargetCount={targetInfo.sessionIds.length}
              isPrivateTarget={targetInfo.sessionIds.some((sid) => Boolean(sessions[sid]?.privateMode))}
              t={t}
              onExecute={(expanded, enter) => handleSendSnippet(expanded, enter)}
              onClose={() => setSnippetToRun(null)}
            />
          </Suspense>
        );
      })()}

      {pendingSshUrl && (() => {
        const matchedHost = matchSavedHostForSshUrl(pendingSshUrl, hosts);
        const displayTarget = `${pendingSshUrl.username ? `${pendingSshUrl.username}@` : ''}${pendingSshUrl.hostname}:${pendingSshUrl.port}`;
        return (
          <Dialog
            open
            role="alertdialog"
            onClose={dismissPendingSshUrl}
            ariaLabelledBy="ssh-url-confirm-title"
            cardClassName="modal-card modal-sm"
          >
            <div className="modal-header">
              <h3 id="ssh-url-confirm-title">ssh://</h3>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <p className="muted-text" style={{ margin: 0, fontSize: 12.5 }}>
                {t('sshUrl.openConfirm')}
              </p>
              <code className="mono-xs" style={{ wordBreak: 'break-all' }}>
                {displayTarget}
              </code>
              {matchedHost && (
                <InlineBanner tone="info" className="info-box mono-xs">
                  {matchedHost.label} ({matchedHost.address}:{matchedHost.port})
                </InlineBanner>
              )}
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={dismissPendingSshUrl}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  const target = pendingSshUrl;
                  dismissPendingSshUrl();
                  if (matchedHost) {
                    void handleConnectHostEntry(matchedHost);
                  } else {
                    void openSshTab({
                      address: target.hostname,
                      port: target.port,
                      username: target.username ?? null,
                    });
                  }
                }}
              >
                {t('hosts.connect')}
              </button>
            </div>
          </Dialog>
        );
      })()}

      {privateStopRecSessionId && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setPrivateStopRecSessionId(null)}
          ariaLabelledBy="private-stop-rec-title"
          cardClassName="modal-card modal-sm"
        >
            <div className="modal-header">
              <h3 id="private-stop-rec-title">{t('pane.privateModeStopRecTitle')}</h3>
            </div>
            <div className="modal-body">
              <InlineBanner tone="warn" className="warn-box">{t('pane.privateModeStopRecBody')}</InlineBanner>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setPrivateStopRecSessionId(null)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  const sid = privateStopRecSessionId;
                  setPrivateStopRecSessionId(null);
                  void applyPrivateMode(sid, true, false);
                }}
              >
                {t('pane.privateModeKeepPrior')}
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={() => {
                  const sid = privateStopRecSessionId;
                  setPrivateStopRecSessionId(null);
                  void applyPrivateMode(sid, true, true);
                }}
              >
                {t('pane.privateModeDeletePrior')}
              </button>
            </div>
        </Dialog>
      )}

      {broadcastProdConfirmTabId && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setBroadcastProdConfirmTabId(null)}
          ariaLabelledBy="broadcast-prod-confirm-title"
          cardClassName="modal-card modal-sm"
        >
            <div className="modal-header">
              <h3 id="broadcast-prod-confirm-title" className="text-danger">{t('broadcast.prodWarnTitle')}</h3>
            </div>
            <div className="modal-body">
              <InlineBanner tone="warn" className="warn-box">{t('broadcast.prodWarnBody')}</InlineBanner>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setBroadcastProdConfirmTabId(null)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={() => {
                  const tid = broadcastProdConfirmTabId;
                  setBroadcastProdConfirmTabId(null);
                  enableBroadcastForTab(tid, 'all');
                  pushToast(t('broadcast.all'), 'warn');
                }}
              >
                {t('broadcast.confirmEnable')}
              </button>
            </div>
        </Dialog>
      )}

      {savePresetOpen && (
        <Dialog
          open
          onClose={() => setSavePresetOpen(false)}
          ariaLabelledBy="save-preset-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleSaveCurrentPreset();
              }}
            >
              <div className="modal-header">
                <h3 id="save-preset-modal-title">{t('presets.saveCurrent')}</h3>
              </div>
              <div className="modal-body form-grid">
                <label className="form-row">
                  <span>{t('hosts.label')}</span>
                  <input
                    required
                    autoFocus
                    value={savePresetName}
                    placeholder="Production Release 2x2"
                    onChange={(e) => setSavePresetName(e.target.value)}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => setSavePresetOpen(false)}
                >
                  {t('auth.cancel')}
                </button>
                <button
                  type="submit"
                  className="btn-primary"
                  disabled={!savePresetName.trim()}
                >
                  {t('settings.save')}
                </button>
              </div>
            </form>
        </Dialog>
      )}

      {dropConflict && (
        <SftpConflictDialog host={dropConflict.host} conflicts={dropConflict.conflicts} t={t}
          onChoose={(policy) => {
            dropConflict.resolve(policy);
            setDropConflict(null);
          }} />
      )}
      {confirmCloseReq && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setConfirmCloseReq(null)}
          ariaLabelledBy="confirm-close-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <div className="modal-header">
              <h3 id="confirm-close-modal-title">{t('closeGuard.title')}</h3>
            </div>
            <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <p className="muted-text" style={{ margin: 0, fontSize: 12.5 }}>
                {t('closeGuard.desc')}
              </p>
              <InlineBanner tone="warn" className="warn-box mono-xs">
                {confirmCloseReq.activeSshCount > 0 && (
                  <div>• {t('closeGuard.activeSsh')}: {confirmCloseReq.activeSshCount}</div>
                )}
                {confirmCloseReq.activeTunnelCount > 0 && (
                  <div>• {t('closeGuard.activeTunnels')}: {confirmCloseReq.activeTunnelCount}</div>
                )}
              </InlineBanner>
              <label className="check-row" style={{ fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={confirmCloseDontAsk}
                  onChange={(e) => setConfirmCloseDontAsk(e.target.checked)}
                />
                <span>{t('closeGuard.dontAsk')}</span>
              </label>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setConfirmCloseReq(null)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={() => {
                  const req = confirmCloseReq;
                  setConfirmCloseReq(null);
                  const persist = Promise.all([
                    persistWorkspaceNow(
                      tabsRef.current,
                      activeTabIdRef.current,
                      sessionsRef.current,
                      { suppressToast: true },
                    ),
                    confirmCloseDontAsk && settings
                      ? handleSaveSettings({
                          ...settings,
                          terminal: { ...settings.terminal, confirmOnClose: false },
                        })
                      : Promise.resolve(),
                  ]);
                  void persist.finally(() => {
                    void confirmAppExit(req.isQuit);
                  });
                }}
              >
                {confirmCloseReq.isQuit ? t('closeGuard.confirmQuit') : t('closeGuard.confirm')}
              </button>
            </div>
        </Dialog>
      )}

      {trzszProgress && (
        <div
          className="info-card"
          style={{
            position: 'fixed',
            right: 18,
            bottom: 44,
            zIndex: 920,
            minWidth: 280,
            maxWidth: 380,
            padding: '10px 12px',
            boxShadow: '0 8px 28px rgba(0, 0, 0, 0.35)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <strong style={{ fontSize: 12 }}>
              trzsz {trzszProgress.mode === 'download' ? '↓ Download' : '↑ Upload'}
              {trzszProgress.totalFiles > 0
                ? ` (${trzszProgress.fileIndex}/${trzszProgress.totalFiles})`
                : ''}
            </strong>
            {trzszProgress.state === 'picking' || trzszProgress.state === 'transferring' ? (
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => void cancelTrzsz(trzszProgress.sessionId)}
              >
                Cancel
              </button>
            ) : null}
          </div>
          <div className="mono-xs muted-text" style={{ marginTop: 4, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {trzszProgress.state === 'picking'
              ? 'Waiting for file selection…'
              : trzszProgress.fileName || trzszProgress.message || trzszProgress.state}
          </div>
          {trzszProgress.bytesTotal > 0 && (
            <div style={{ marginTop: 6 }}>
              <div
                style={{
                  height: 4,
                  borderRadius: 2,
                  background: 'var(--border)',
                  overflow: 'hidden',
                }}
              >
                <div
                  style={{
                    height: '100%',
                    width: `${Math.min(100, Math.round((trzszProgress.bytesDone / trzszProgress.bytesTotal) * 100))}%`,
                    background: 'var(--accent)',
                    transition: 'width 120ms linear',
                  }}
                />
              </div>
              <div className="mono-xs muted-text" style={{ marginTop: 3, textAlign: 'right' }}>
                {Math.min(100, Math.round((trzszProgress.bytesDone / trzszProgress.bytesTotal) * 100))}%
              </div>
            </div>
          )}
        </div>
      )}

      {tabDragOutsideWindow && (
        <div
          className="font-zoom-hud"
          role="status"
          style={{
            top: 54,
            transform: 'translateX(-50%)',
            pointerEvents: 'none',
            fontSize: 12,
            padding: '6px 14px',
          }}
        >
          {t('tab.dragDetachHint')}
        </div>
      )}

      {fontZoomHud && (
        <div className="font-zoom-hud tabular-nums" role="status">
          {fontZoomHud}
        </div>
      )}

      <ToastStack
        toasts={toasts}
        onDismiss={dismissToast}
        onPause={pauseToast}
        onResume={resumeToast}
        copyLabel={t('notif.copy')}
        copiedLabel={t('notif.copied')}
        dismissLabel={t('notif.dismiss')}
      />
    </div>
  );
};
