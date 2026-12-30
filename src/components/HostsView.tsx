import { VirtualizedFileList, type VirtualizedFileListHandle } from './VirtualizedFileList';
import { ignoreRowKey } from '../lib/inputHygiene';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  BookOpen,
  Box,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  Cloud,
  Columns2,
  Copy,
  Cpu,
  Download,
  Edit3,
  Ellipsis,
  FileSpreadsheet,
  Folder,
  FolderInput,
  FolderOpen,
  FolderPlus,
  GitBranch,
  Inbox,
  KeyRound,
  Layers,
  LayoutGrid,
  List,
  ListFilter,
  PanelRight,
  Play,
  Plus,
  RefreshCw,
  Rows2,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Star,
  Terminal,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { inferHostEnv } from './Sidebar';
import { OpsKnowledgeModal } from './OpsKnowledgeModal';
import { CloudImportModal } from './CloudImportModal';
import type { ClusterWorkbenchInitialDraft } from './ClusterView';
import type {
  BatchHostSshPatch,
  CloudProxyTemplate,
  ContainerDiscoveryResult,
  ContainerTarget,
  FlipErrorPayload,
  GroupInput,
  GroupRecord,
  HostChainRecord,
  HostEnvironment,
  HostEnvSuggestion,
  HostInput,
  HostProtectionMode,
  HostRecord,
  HostTcpProbeResult,
  HostTestConnectionResult,
  IdentityRecord,
  KeyStorageMode,
  KubeContextInfo,
  MergedHostConfig,
  MoshAvailability,
  ProxyType,
  SerialConnectRequest,
  SerialPortInfo,
  SessionInfo,
  SnippetRecord,
  SplitDirection,
  SshAgentOption,
  SshConfigImportPreview,
  SshConfigImportResult,
  SshImportDuplicateStrategy,
  SshKeyRecord,
  TailscaleDiscoveryResult,
  TermiusImportPreview,
  TermiusImportResult,
  TmuxAutoAttachMode,
} from '../types';
import {
  buildActiveSessionsByHost,
  buildGroupHostCounts,
  buildHostEndpointString,
  buildSshCliCommand,
  filterAndSortHosts,
  getGroupMemberHosts,
  isGroupSelfOrDescendant,
  selectHostRange,
  type GroupConnectLayout,
  type HostQuickFilter,
  type HostSortMode,
} from '../lib/hostUtils';
import {
  validateClientTmuxBinaryPath,
  validateClientTmuxSessionName,
  validateClientTmuxSocketName,
} from '../lib/tmuxHelpers';
import type { I18nKey } from '../lib/i18n';
import { Dialog, Drawer } from './ui/Dialog';
import { useAnimatedPresence, useRetainedValue } from '../lib/useAnimatedPresence';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { useAsyncAction, useDirtyFields } from '../lib/actionGuard';
import {
  applyGroupDefaultsToMembers,
  applySshConfigImport,
  applyTermiusCsvImport,
  batchDeleteHosts,
  batchMoveHostsToGroup,
  batchUpdateHostGovernance,
  batchUpdateHostSshConfig,
  batchUpdateHostTags,
  checkMoshAvailability,
  clipboardWriteText,
  cloneGroup,
  cloudListProxyTemplates,
  deleteGroup,
  deleteHost,
  deleteHostChain,
  discoverContainers,
  discoverTailscale,
  exportHostsList,
  importSshKey,
  listKubeContexts,
  listSerialPorts,
  listSshAgents,
  listUnclassifiedHosts,
  moveGroup,
  pickLocalPath,
  previewSshConfigImport,
  previewTermiusCsvImport,
  probeHostsTcp,
  renderHostsSshConfig,
  resolveHostConfig,
  saveGroup,
  saveHost,
  saveHostChain,
  testHostConnection,
  toggleHostFavorite,
} from '../lib/ipc';

function formatEnvLines(pairs?: Array<[string, string]>): string {
  if (!pairs || pairs.length === 0) return '';
  return pairs.map(([k, v]) => `${k}=${v}`).join('\n');
}

function parseEnvLines(raw: string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1);
    if (key) out.push([key, val]);
  }
  return out;
}
import { InlineBanner, Segmented, SettingRow, Switch } from './ui/Controls';

interface HostsViewProps {
  hosts: HostRecord[];
  groups: GroupRecord[];
  identities: IdentityRecord[];
  sshKeys: SshKeyRecord[];
  snippets: SnippetRecord[];
  hostChains: HostChainRecord[];
  sessions?: Record<string, SessionInfo>;
  lastQuickConnect: string | null;
  t: (key: I18nKey) => string;
  onRefresh: () => Promise<void>;
  onConnectHost: (host: HostRecord) => void;
  onConnectHostsLayout?: (
    targetHosts: HostRecord[],
    opts: { layout: GroupConnectLayout; title?: string },
  ) => void;
  onOpenHostInSplit?: (host: HostRecord, direction: SplitDirection) => void;
  onFocusSession?: (sessionId: string) => void;
  onOpenInCluster?: (draft: ClusterWorkbenchInitialDraft) => void;
  onNotify?: (message: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
  onConnectMoshHost?: (host: HostRecord) => void;
  onConnectContainer?: (target: ContainerTarget) => void;
  onConnectSerial?: (req: SerialConnectRequest) => void;
  onOpenSftpHost: (host: HostRecord) => void;
  onOpenTmuxHost?: (host: HostRecord) => void;
  onQuickConnect: (raw: string) => void;
  onDismissQuickBanner: () => void;
}

export const HostsView: React.FC<HostsViewProps> = ({
  hosts,
  groups,
  identities,
  sshKeys,
  snippets,
  hostChains,
  sessions,
  lastQuickConnect,
  t,
  onRefresh,
  onConnectHost,
  onConnectHostsLayout,
  onOpenHostInSplit,
  onFocusSession,
  onOpenInCluster,
  onNotify,
  onConnectMoshHost,
  onConnectContainer,
  onConnectSerial,
  onOpenSftpHost,
  onOpenTmuxHost,
  onQuickConnect,
  onDismissQuickBanner,
}) => {
  const [viewMode, setViewMode] = useState<'hosts' | 'containers' | 'tailscale' | 'serial'>('hosts');
  const [tool, setTool] = useState<'manage' | 'quick' | 'filters' | 'view' | null>(null);
  const layoutRef = useRef<HTMLDivElement>(null);
  const [compact, setCompact] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(true);
  useEffect(() => {
    const layout = layoutRef.current;
    if (!layout || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      const narrow = entry.contentRect.width < 890;
      if (narrow !== compact) {
        setCompact(narrow);
        setDetailsOpen(!narrow);
      }
    });
    observer.observe(layout);
    return () => observer.disconnect();
  }, [viewMode, compact]);
  const quickInputRef = useRef<HTMLInputElement>(null);
  const [quickInput, setQuickInput] = useState('');
  const [search, setSearch] = useState('');
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedGroupId, setSelectedGroupId] = useState<string>('ALL');
  const [includeSubgroups, setIncludeSubgroups] = useState<boolean>(true);
  const [collapsedGroupIds, setCollapsedGroupIds] = useState<Set<string>>(() => {
    try {
      const raw = window.localStorage.getItem('flip:hosts-collapsed-groups');
      if (raw) return new Set(JSON.parse(raw) as string[]);
    } catch {
      // ignore storage errors
    }
    return new Set();
  });
  const [selectedTag, setSelectedTag] = useState<string>('');
  const [quickFilter, setQuickFilter] = useState<HostQuickFilter>('all');
  const [sortMode, setSortMode] = useState<HostSortMode>(() => {
    try {
      const saved = window.localStorage.getItem('flip:hosts-sort-mode') as HostSortMode | null;
      if (saved && ['favorite_recent', 'recent', 'name', 'env', 'address'].includes(saved)) {
        return saved;
      }
    } catch {
      // ignore
    }
    return 'favorite_recent';
  });
  const [listDensity, setListDensity] = useState<'list' | 'cards'>(() => {
    try {
      const saved = window.localStorage.getItem('flip:hosts-density');
      if (saved === 'cards' || saved === 'list') return saved;
    } catch {
      // ignore
    }
    return 'list';
  });
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const lastClickedHostIdRef = useRef<string | null>(null);
  const [inspectorConfig, setInspectorConfig] = useState<MergedHostConfig | null>(null);
  const [probeResults, setProbeResults] = useState<Record<string, HostTcpProbeResult>>({});
  const [probingHosts, setProbingHosts] = useState(false);
  const [testingHostId, setTestingHostId] = useState<string | null>(null);
  const [inspectorTestResult, setInspectorTestResult] = useState<{
    hostId: string;
    result: HostTestConnectionResult;
  } | null>(null);
  const [hostModalTesting, setHostModalTesting] = useState(false);
  const [hostModalTestResult, setHostModalTestResult] = useState<HostTestConnectionResult | null>(
    null,
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);
  const [unclassifiedHosts, setUnclassifiedHosts] = useState<HostEnvSuggestion[]>([]);
  const [unclassifiedDraft, setUnclassifiedDraft] = useState<Record<string, HostEnvironment>>({});
  const [unclassifiedExpanded, setUnclassifiedExpanded] = useState(false);
  const [unclassifiedDismissed, setUnclassifiedDismissed] = useState(false);
  const [unclassifiedSaving, setUnclassifiedSaving] = useState(false);
  const [sshAgents, setSshAgents] = useState<SshAgentOption[]>([]);
  const [moshAvail, setMoshAvail] = useState<MoshAvailability | null>(null);

  // Containers / K8s state
  const [containers, setContainers] = useState<ContainerDiscoveryResult | null>(null);
  const [containersBusy, setContainersBusy] = useState(false);
  const [containerFilter, setContainerFilter] = useState('');
  const [kubeContexts, setKubeContexts] = useState<KubeContextInfo[]>([]);
  const [selectedKubeContext, setSelectedKubeContext] = useState<string>('');
  const [cloudImportOpen, setCloudImportOpen] = useState(false);
  const [proxyTemplates, setProxyTemplates] = useState<CloudProxyTemplate[]>([]);

  // Tailscale peer discovery state
  const [tailscale, setTailscale] = useState<TailscaleDiscoveryResult | null>(null);
  const [tailscaleBusy, setTailscaleBusy] = useState(false);
  const [tailscaleFilter, setTailscaleFilter] = useState('');
  const [tailscaleOnlineOnly, setTailscaleOnlineOnly] = useState(false);
  const [tailscaleUser, setTailscaleUser] = useState('');

  // Serial console state
  const [serialPorts, setSerialPorts] = useState<SerialPortInfo[]>([]);
  const [serialIncludeBt, setSerialIncludeBt] = useState(false);
  const [serialPortPath, setSerialPortPath] = useState('');
  const [serialBaud, setSerialBaud] = useState(115200);
  const [serialDataBits, setSerialDataBits] = useState(8);
  const [serialParity, setSerialParity] = useState<'none' | 'odd' | 'even'>('none');
  const [serialStopBits, setSerialStopBits] = useState(1);

  // Host modal state
  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [knowledgeTarget, setKnowledgeTarget] = useState<{
    scopeType: 'host' | 'group';
    scopeId: string;
    label: string;
  } | null>(null);
  const [editingHostId, setEditingHostId] = useState<string | null>(null);
  const [mergedPreview, setMergedPreview] = useState<MergedHostConfig | null>(null);
  const [hLabel, setHLabel] = useState('');
  const [hAddress, setHAddress] = useState('');
  const [hPort, setHPort] = useState(22);
  const [hGroupId, setHGroupId] = useState('');
  const [hEnvironment, setHEnvironment] = useState<'' | HostEnvironment>('');
  const [hProtectionMode, setHProtectionMode] = useState<'' | HostProtectionMode>('');
  const [hIsFavorite, setHIsFavorite] = useState(false);
  const [hOwner, setHOwner] = useState('');
  const [hPurpose, setHPurpose] = useState('');
  const [hNotes, setHNotes] = useState('');
  const [hUsername, setHUsername] = useState('');
  const [hPassword, setHPassword] = useState('');
  const [hHasPassword, setHHasPassword] = useState(false);
  const [hClearPassword, setHClearPassword] = useState(false);
  const [hIdentityId, setHIdentityId] = useState('');
  const [hKeyId, setHKeyId] = useState('');
  const [hIdentityAgent, setHIdentityAgent] = useState('');
  const [hMoshEnabled, setHMoshEnabled] = useState(false);
  const [hMoshPredict, setHMoshPredict] = useState<'adaptive' | 'always' | 'never'>('adaptive');
  const [hMoshPortRange, setHMoshPortRange] = useState('');
  const [hMoshServerBin, setHMoshServerBin] = useState('');
  const [hTmuxAutoAttach, setHTmuxAutoAttach] = useState<TmuxAutoAttachMode>('off');
  const [hTmuxDefaultSession, setHTmuxDefaultSession] = useState('');
  const [hTmuxSocketName, setHTmuxSocketName] = useState('');
  const [hTmuxBinaryPath, setHTmuxBinaryPath] = useState('');
  const [hIdentitiesOnly, setHIdentitiesOnly] = useState(true);
  const [hAgentForwarding, setHAgentForwarding] = useState(false);
  const [hStrictKh, setHStrictKh] = useState(true);
  const [hAutoReconnect, setHAutoReconnect] = useState(false);
  const [hMultiplexingEnabled, setHMultiplexingEnabled] = useState(true);
  const [hKeepalive, setHKeepalive] = useState(30);
  const [hProxyType, setHProxyType] = useState<'' | ProxyType>('');
  const [hProxyHost, setHProxyHost] = useState('');
  const [hProxyPort, setHProxyPort] = useState(1080);
  const [hProxyUser, setHProxyUser] = useState('');
  const [hProxyPass, setHProxyPass] = useState('');
  const [hProxyCommand, setHProxyCommand] = useState('');
  const [hStartupSnippetId, setHStartupSnippetId] = useState('');
  const [hChainId, setHChainId] = useState('');
  const [hTags, setHTags] = useState('');
  const [hHostKeyAlias, setHHostKeyAlias] = useState('');
  const [hCharset, setHCharset] = useState('');
  const [hEnvVarsText, setHEnvVarsText] = useState('');
  const [chainInitialSnapshot, setChainInitialSnapshot] = useState(
    JSON.stringify({ cEditId: null, cLabel: '', cHops: [] as string[] }),
  );
  const [deleteConfirmTarget, setDeleteConfirmTarget] = useState<
    | { kind: 'host'; host: HostRecord }
    | { kind: 'group'; group: GroupRecord }
    | null
  >(null);
  const saveHostAction = useAsyncAction({ key: 'save-host' });
  const saveGroupAction = useAsyncAction({ key: 'save-group' });

  // Multi-select batch actions, drag-to-group, & right-click context menu
  const [selectMode, setSelectMode] = useState(false);
  const [checkedHostIds, setCheckedHostIds] = useState<Set<string>>(new Set());
  const [batchDeleteConfirmOpen, setBatchDeleteConfirmOpen] = useState(false);
  const [batchTagsOpen, setBatchTagsOpen] = useState(false);
  const [batchAddTagsText, setBatchAddTagsText] = useState('');
  const [batchRemoveTagsText, setBatchRemoveTagsText] = useState('');
  const [batchGovOpen, setBatchGovOpen] = useState(false);
  const [batchGovEnv, setBatchGovEnv] = useState<'__KEEP__' | '' | HostEnvironment>('__KEEP__');
  const [batchGovProt, setBatchGovProt] = useState<'__KEEP__' | '' | HostProtectionMode>('__KEEP__');
  const [batchSshOpen, setBatchSshOpen] = useState(false);
  const [batchSshPort, setBatchSshPort] = useState('');
  const [batchSshUserMode, setBatchSshUserMode] = useState<'keep' | 'set' | 'clear'>('keep');
  const [batchSshUser, setBatchSshUser] = useState('');
  const [batchSshKeyMode, setBatchSshKeyMode] = useState<'keep' | 'set' | 'clear'>('keep');
  const [batchSshKeyId, setBatchSshKeyId] = useState('');
  const [batchSshIdentityMode, setBatchSshIdentityMode] = useState<'keep' | 'set' | 'clear'>('keep');
  const [batchSshIdentityId, setBatchSshIdentityId] = useState('');
  const [batchSshChainMode, setBatchSshChainMode] = useState<'keep' | 'set' | 'clear'>('keep');
  const [batchSshChainId, setBatchSshChainId] = useState('');
  const [batchSshKeepaliveMode, setBatchSshKeepaliveMode] = useState<'keep' | 'set' | 'clear'>('keep');
  const [batchSshKeepalive, setBatchSshKeepalive] = useState('30');
  const [dragOverGroupId, setDragOverGroupId] = useState<string | null>(null);
  const [pointerDragGhost, setPointerDragGhost] = useState<{
    label: string;
    x: number;
    y: number;
  } | null>(null);
  const suppressNextRowClickRef = useRef<number>(0);
  const activePointerDragCleanupRef = useRef<(() => void) | null>(null);
  const [contextMenu, setContextMenu] = useState<{
    host: HostRecord;
    x: number;
    y: number;
    keyboard: boolean;
  } | null>(null);
  const [groupContextMenu, setGroupContextMenu] = useState<{
    group: GroupRecord;
    x: number;
    y: number;
    keyboard: boolean;
    subpanel: 'none' | 'move' | 'copy';
  } | null>(null);
  const [cloneIncludeHosts, setCloneIncludeHosts] = useState(true);
  const [cloneIncludeSubgroups, setCloneIncludeSubgroups] = useState(true);

  // Export Hosts modal state (JSON / CSV / ~/.ssh/config)
  const [exportOpen, setExportOpen] = useState(false);
  const [exportFormat, setExportFormat] = useState<'ssh_config' | 'json' | 'csv'>('ssh_config');
  const [exportDestPath, setExportDestPath] = useState('~/Downloads/flip-hosts.sshconfig');
  const [exportBusy, setExportBusy] = useState(false);
  const [exportSshPreview, setExportSshPreview] = useState<string | null>(null);

  // Termius CSV Import modal state
  const [termiusOpen, setTermiusOpen] = useState(false);
  const [termiusPath, setTermiusPath] = useState('');
  const [termiusPreview, setTermiusPreview] = useState<TermiusImportPreview | null>(null);
  const [termiusSelected, setTermiusSelected] = useState<Record<number, boolean>>({});
  const [termiusSkipExisting, setTermiusSkipExisting] = useState(true);
  const [termiusResult, setTermiusResult] = useState<TermiusImportResult | null>(null);
  const [termiusBusy, setTermiusBusy] = useState(false);

  // Jump Chains Manager modal state
  const [chainsOpen, setChainsOpen] = useState(false);
  const [cEditId, setCEditId] = useState<string | null>(null);
  const [cLabel, setCLabel] = useState('');
  const [cHops, setCHops] = useState<string[]>([]);
  const [cNextHop, setCNextHop] = useState('');

  // Group modal state (create & edit with unified credentials)
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [editingGroupId, setEditingGroupId] = useState<string | null>(null);
  const [gLabel, setGLabel] = useState('');
  const [gParentId, setGParentId] = useState('');
  const [gEnvironment, setGEnvironment] = useState<'' | HostEnvironment>('');
  const [gProtectionMode, setGProtectionMode] = useState<'' | HostProtectionMode>('');
  const [gUsername, setGUsername] = useState('');
  const [gPassword, setGPassword] = useState('');
  const [gHasPassword, setGHasPassword] = useState(false);
  const [gClearPassword, setGClearPassword] = useState(false);
  const [gIdentityId, setGIdentityId] = useState('');
  const [gKeyId, setGKeyId] = useState('');
  const [gIdentityAgent, setGIdentityAgent] = useState('');
  const [gKeepalive, setGKeepalive] = useState('');
  const [gProxyCommand, setGProxyCommand] = useState('');
  const [gCharset, setGCharset] = useState('');
  const [gEnvVarsText, setGEnvVarsText] = useState('');
  const [gTmuxAutoAttach, setGTmuxAutoAttach] = useState<TmuxAutoAttachMode>('off');
  const [gTmuxDefaultSession, setGTmuxDefaultSession] = useState('');
  const [gTmuxSocketName, setGTmuxSocketName] = useState('');
  const [gTmuxBinaryPath, setGTmuxBinaryPath] = useState('');
  const [gApplyToMembers, setGApplyToMembers] = useState(false);

  // Quick-pick encrypted key passphrase inline state (used inside Group/Host modals)
  const [pendingKeyPick, setPendingKeyPick] = useState<{
    path: string;
    target: 'group' | 'host';
  } | null>(null);
  const [pendingKeyPass, setPendingKeyPass] = useState('');
  const [keyPickErr, setKeyPickErr] = useState<string | null>(null);

  const isHostDirty = useDirtyFields(hostModalOpen, [
    hLabel,
    hAddress,
    hPort,
    hGroupId,
    hEnvironment,
    hProtectionMode,
    hIsFavorite,
    hOwner,
    hPurpose,
    hNotes,
    hUsername,
    !!hPassword,
    hClearPassword,
    hIdentityId,
    hKeyId,
    hIdentityAgent,
    hMoshEnabled,
    hMoshPredict,
    hMoshPortRange,
    hMoshServerBin,
    hTmuxAutoAttach,
    hTmuxDefaultSession,
    hTmuxSocketName,
    hTmuxBinaryPath,
    hIdentitiesOnly,
    hAgentForwarding,
    hStrictKh,
    hAutoReconnect,
    hMultiplexingEnabled,
    hKeepalive,
    hProxyType,
    hProxyHost,
    hProxyPort,
    hProxyUser,
    !!hProxyPass,
    hProxyCommand,
    hStartupSnippetId,
    hChainId,
    hTags,
    hHostKeyAlias,
    hCharset,
    hEnvVarsText,
    pendingKeyPick?.target === 'host',
  ]);

  const isGroupDirty = useDirtyFields(groupModalOpen, [
    gLabel,
    gParentId,
    gEnvironment,
    gProtectionMode,
    gUsername,
    !!gPassword,
    gClearPassword,
    gIdentityId,
    gKeyId,
    gIdentityAgent,
    gKeepalive,
    gProxyCommand,
    gCharset,
    gEnvVarsText,
    gTmuxAutoAttach,
    gTmuxDefaultSession,
    gTmuxSocketName,
    gTmuxBinaryPath,
    gApplyToMembers,
    pendingKeyPick?.target === 'group',
  ]);

  const isChainDirty =
    chainsOpen &&
    JSON.stringify({ cEditId, cLabel, cHops }) !== chainInitialSnapshot;

  // ~/.ssh/config Import wizard state
  const [importOpen, setImportOpen] = useState(false);
  const [importPath, setImportPath] = useState('');
  const [importPreview, setImportPreview] = useState<SshConfigImportPreview | null>(null);
  const [importSelected, setImportSelected] = useState<Record<string, boolean>>({});
  const [importKeyMode, setImportKeyMode] = useState<KeyStorageMode>('file_ref');
  const [importDupStrategy, setImportDupStrategy] = useState<SshImportDuplicateStrategy>('skip');
  const [importPerAliasStrategy, setImportPerAliasStrategy] = useState<
    Record<string, SshImportDuplicateStrategy>
  >({});
  const [importResult, setImportResult] = useState<SshConfigImportResult | null>(null);
  const [importBusy, setImportBusy] = useState(false);

  const allTags = useMemo(() => {
    const s = new Set<string>();
    for (const h of hosts) {
      for (const tg of h.tags) s.add(tg);
    }
    return Array.from(s).sort();
  }, [hosts]);

  const activeSessionsByHost = useMemo(
    () => buildActiveSessionsByHost(sessions ?? {}),
    [sessions],
  );
  const activeHostIdSet = useMemo(
    () => new Set(activeSessionsByHost.keys()),
    [activeSessionsByHost],
  );
  const groupHostCounts = useMemo(
    () => buildGroupHostCounts(groups, hosts),
    [groups, hosts],
  );
  const favoriteHostCount = useMemo(
    () => hosts.filter((h) => h.isFavorite).length,
    [hosts],
  );

  const filteredHosts = useMemo(
    () =>
      filterAndSortHosts(hosts, groups, {
        selectedGroupId,
        includeSubgroups,
        selectedTag,
        quickFilter,
        search,
        sortMode,
        activeHostIds: activeHostIdSet,
      }),
    [
      hosts,
      groups,
      selectedGroupId,
      includeSubgroups,
      selectedTag,
      quickFilter,
      search,
      sortMode,
      activeHostIdSet,
    ],
  );

  useEffect(() => {
    try {
      window.localStorage.setItem('flip:hosts-sort-mode', sortMode);
    } catch {
      // ignore
    }
  }, [sortMode]);

  useEffect(() => {
    try {
      window.localStorage.setItem('flip:hosts-density', listDensity);
    } catch {
      // ignore
    }
  }, [listDensity]);

  useEffect(() => {
    try {
      window.localStorage.setItem(
        'flip:hosts-collapsed-groups',
        JSON.stringify(Array.from(collapsedGroupIds)),
      );
    } catch {
      // ignore
    }
  }, [collapsedGroupIds]);

  useEffect(() => {
    return () => {
      activePointerDragCleanupRef.current?.();
      activePointerDragCleanupRef.current = null;
    };
  }, []);

  const refreshContainers = useCallback(
    async (ctxOverride?: string) => {
      setContainersBusy(true);
      setErrorMsg(null);
      const effectiveCtx = ctxOverride !== undefined ? ctxOverride : selectedKubeContext;
      try {
        const [disc, ctxRes] = await Promise.all([
          discoverContainers(effectiveCtx || null),
          listKubeContexts().catch(() => null),
        ]);
        setContainers(disc);
        if (ctxRes) {
          setKubeContexts(ctxRes.contexts);
          if (!effectiveCtx && ctxRes.currentContext) {
            setSelectedKubeContext(ctxRes.currentContext);
          }
        }
      } catch (err) {
        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      } finally {
        setContainersBusy(false);
      }
    },
    [selectedKubeContext],
  );

  const refreshTailscale = useCallback(async () => {
    setTailscaleBusy(true);
    setErrorMsg(null);
    try {
      setTailscale(await discoverTailscale());
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setTailscaleBusy(false);
    }
  }, []);

  const refreshSerial = useCallback(
    async (inclBt = serialIncludeBt) => {
      try {
        const list = await listSerialPorts(inclBt);
        setSerialPorts(list);
        if (!serialPortPath && list.length > 0) setSerialPortPath(list[0].path);
      } catch (err) {
        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      }
    },
    [serialIncludeBt, serialPortPath],
  );

  useEffect(() => {
    void listSshAgents().then(setSshAgents).catch(() => {});
    void checkMoshAvailability().then(setMoshAvail).catch(() => {});
  }, []);

  useEffect(() => {
    let alive = true;
    void listUnclassifiedHosts()
      .then((items) => {
        if (!alive) return;
        setUnclassifiedHosts(items);
        setUnclassifiedDraft((prev) => {
          const next: Record<string, HostEnvironment> = {};
          for (const item of items) {
            next[item.hostId] = prev[item.hostId] ?? item.suggestedEnvironment;
          }
          return next;
        });
      })
      .catch(() => {
        if (alive) setUnclassifiedHosts([]);
      });
    return () => {
      alive = false;
    };
  }, [hosts, groups]);

  const handleConfirmUnclassified = async () => {
    if (unclassifiedHosts.length === 0 || unclassifiedSaving) return;
    setErrorMsg(null);
    setInfoMsg(null);
    setUnclassifiedSaving(true);
    try {
      const updates = unclassifiedHosts.map((item) => ({
        hostId: item.hostId,
        environment: unclassifiedDraft[item.hostId] ?? item.suggestedEnvironment,
        protectionMode: null,
      }));
      const count = await batchUpdateHostGovernance(updates);
      setUnclassifiedExpanded(false);
      setInfoMsg(`${t('hosts.unclassifiedSaved')} (${count})`);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setUnclassifiedSaving(false);
    }
  };

  useEffect(() => {
    if (viewMode === 'containers' && !containers) void refreshContainers();
    if (viewMode === 'tailscale' && !tailscale) void refreshTailscale();
    if (viewMode === 'serial') void refreshSerial(serialIncludeBt);
  }, [viewMode, containers, tailscale, refreshContainers, refreshTailscale, refreshSerial, serialIncludeBt]);

  useEffect(() => {
    if (!hostModalOpen || proxyTemplates.length > 0) return;
    let active = true;
    void cloudListProxyTemplates()
      .then((list) => {
        if (active) setProxyTemplates(list);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [hostModalOpen, proxyTemplates.length]);

  const openNewHostModal = (prefill?: { label?: string; address?: string; port?: number; username?: string }) => {
    const nextLabel = prefill?.label ?? '';
    const nextAddress = prefill?.address ?? '';
    const nextPort = prefill?.port ?? 22;
    const nextGroupId =
      selectedGroupId !== 'ALL' && selectedGroupId !== 'UNGROUPED' ? selectedGroupId : '';
    const nextUsername = prefill?.username ?? '';
    setErrorMsg(null);
    saveHostAction.clearError();
    setHostModalTestResult(null);
    setHostModalTesting(false);
    setEditingHostId(null);
    setMergedPreview(null);
    setHLabel(nextLabel);
    setHAddress(nextAddress);
    setHPort(nextPort);
    setHGroupId(nextGroupId);
    setHEnvironment('');
    setHProtectionMode('');
    setHIsFavorite(false);
    setHOwner('');
    setHPurpose('');
    setHNotes('');
    setHUsername(nextUsername);
    setHPassword('');
    setHHasPassword(false);
    setHClearPassword(false);
    setHIdentityId('');
    setHKeyId('');
    setPendingKeyPick(null);
    setPendingKeyPass('');
    setKeyPickErr(null);
    setHIdentityAgent('');
    setHMoshEnabled(false);
    setHMoshPredict('adaptive');
    setHMoshPortRange('');
    setHMoshServerBin('');
    setHTmuxAutoAttach('off');
    setHTmuxDefaultSession('');
    setHTmuxSocketName('');
    setHTmuxBinaryPath('');
    setHIdentitiesOnly(true);
    setHAgentForwarding(false);
    setHStrictKh(true);
    setHAutoReconnect(false);
    setHMultiplexingEnabled(true);
    setHKeepalive(30);
    setHProxyType('');
    setHProxyHost('');
    setHProxyPort(1080);
    setHProxyUser('');
    setHProxyPass('');
    setHProxyCommand('');
    setHStartupSnippetId('');
    setHChainId('');
    setHTags('');
    setHHostKeyAlias('');
    setHCharset('');
    setHEnvVarsText('');
    setHostModalOpen(true);
  };

  const openEditHostModal = async (host: HostRecord, duplicate = false) => {
    const nextLabel = duplicate ? `${host.label} (copy)` : host.label;
    const nextGroupId = host.groupId ?? '';
    const nextEnv = host.environment ?? '';
    const nextProt = host.protectionMode ?? '';
    const nextFav = !duplicate && Boolean(host.isFavorite);
    const nextOwner = host.owner ?? '';
    const nextPurpose = host.purpose ?? '';
    const nextNotes = host.notes ?? '';
    const nextUsername = host.sshConfig.username ?? '';
    const nextIdentityId = host.sshConfig.identityId ?? '';
    const nextKeyId = host.sshConfig.sshKeyId ?? '';
    const nextAgent = host.sshConfig.identityAgent ?? '';
    const nextMoshEnabled = Boolean(host.sshConfig.mosh?.enabled);
    const nextMoshPredict = host.sshConfig.mosh?.predictMode ?? 'adaptive';
    const nextMoshPortRange = host.sshConfig.mosh?.portRange ?? '';
    const nextMoshServerBin = host.sshConfig.mosh?.serverBinary ?? '';
    const nextTmuxAuto = host.sshConfig.tmux?.autoAttachMode ?? 'off';
    const nextTmuxSession = host.sshConfig.tmux?.defaultSessionName ?? '';
    const nextTmuxSocket = host.sshConfig.tmux?.socketName ?? '';
    const nextTmuxBin = host.sshConfig.tmux?.binaryPath ?? '';
    const nextIdentitiesOnly = host.sshConfig.identitiesOnly ?? true;
    const nextAgentFwd = host.sshConfig.agentForwarding ?? false;
    const nextStrictKh = host.sshConfig.strictHostKeyChecking ?? true;
    const nextAutoReconnect = host.sshConfig.autoReconnect ?? false;
    const nextMultiplexingEnabled = host.sshConfig.multiplexingEnabled ?? true;
    const nextKeepalive = host.sshConfig.keepaliveIntervalSecs ?? 30;
    const nextProxyType = host.sshConfig.proxy?.proxyType ?? '';
    const nextProxyHost = host.sshConfig.proxy?.host ?? '';
    const nextProxyPort = host.sshConfig.proxy?.port ?? 1080;
    const nextProxyUser = host.sshConfig.proxy?.username ?? '';
    const nextProxyCmd = host.sshConfig.proxyCommand ?? '';
    const nextStartupSnippet = host.sshConfig.startupSnippetId ?? '';
    const nextChainId = host.sshConfig.hostChainId ?? '';
    const nextTags = host.tags.join(', ');
    const nextHostKeyAlias = host.sshConfig.hostKeyAlias ?? '';
    const nextCharset = host.sshConfig.charset ?? '';
    const nextEnvVars = formatEnvLines(host.sshConfig.envVariables);

    setErrorMsg(null);
    saveHostAction.clearError();
    setHostModalTestResult(null);
    setHostModalTesting(false);
    setEditingHostId(duplicate ? null : host.id);
    setHLabel(nextLabel);
    setHAddress(host.address);
    setHPort(host.port);
    setHGroupId(nextGroupId);
    setHEnvironment(nextEnv);
    setHProtectionMode(nextProt);
    setHIsFavorite(nextFav);
    setHOwner(nextOwner);
    setHPurpose(nextPurpose);
    setHNotes(nextNotes);
    setHUsername(nextUsername);
    setHPassword('');
    setHHasPassword(Boolean(!duplicate && host.hasPassword));
    setHClearPassword(false);
    setHIdentityId(nextIdentityId);
    setHKeyId(nextKeyId);
    setPendingKeyPick(null);
    setPendingKeyPass('');
    setKeyPickErr(null);
    setHIdentityAgent(nextAgent);
    setHMoshEnabled(nextMoshEnabled);
    setHMoshPredict(nextMoshPredict);
    setHMoshPortRange(nextMoshPortRange);
    setHMoshServerBin(nextMoshServerBin);
    setHTmuxAutoAttach(nextTmuxAuto);
    setHTmuxDefaultSession(nextTmuxSession);
    setHTmuxSocketName(nextTmuxSocket);
    setHTmuxBinaryPath(nextTmuxBin);
    setHIdentitiesOnly(nextIdentitiesOnly);
    setHAgentForwarding(nextAgentFwd);
    setHStrictKh(nextStrictKh);
    setHAutoReconnect(nextAutoReconnect);
    setHMultiplexingEnabled(nextMultiplexingEnabled);
    setHKeepalive(nextKeepalive);
    setHProxyType(nextProxyType);
    setHProxyHost(nextProxyHost);
    setHProxyPort(nextProxyPort);
    setHProxyUser(nextProxyUser);
    setHProxyPass('');
    setHProxyCommand(nextProxyCmd);
    setHStartupSnippetId(nextStartupSnippet);
    setHChainId(nextChainId);
    setHTags(nextTags);
    setHHostKeyAlias(nextHostKeyAlias);
    setHCharset(nextCharset);
    setHEnvVarsText(nextEnvVars);
    setHostModalOpen(true);
    if (!duplicate) {
      try {
        setMergedPreview(await resolveHostConfig(host.id));
      } catch {
        setMergedPreview(null);
      }
    } else {
      setMergedPreview(null);
    }
  };

  const handleSaveHost = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (hTmuxDefaultSession.trim() && validateClientTmuxSessionName(hTmuxDefaultSession)) {
      setErrorMsg(t('tmux.invalidName'));
      return;
    }
    if (hTmuxSocketName.trim() && validateClientTmuxSocketName(hTmuxSocketName)) {
      setErrorMsg(t('tmux.invalidSocket'));
      return;
    }
    if (hTmuxBinaryPath.trim() && validateClientTmuxBinaryPath(hTmuxBinaryPath)) {
      setErrorMsg(t('tmux.invalidBinary'));
      return;
    }
    const hasTmuxCfg =
      hTmuxAutoAttach !== 'off' ||
      Boolean(hTmuxDefaultSession.trim()) ||
      Boolean(hTmuxSocketName.trim()) ||
      Boolean(hTmuxBinaryPath.trim());
    const input: HostInput = {
      id: editingHostId,
      label: hLabel.trim(),
      address: hAddress.trim(),
      port: Number(hPort) || 22,
      groupId: hGroupId || null,
      environment: hEnvironment || null,
      protectionMode: hProtectionMode || null,
      isFavorite: hIsFavorite,
      owner: hOwner.trim() || null,
      purpose: hPurpose.trim() || null,
      notes: hNotes.trim() || null,
      sshConfig: {
        username: hUsername.trim() || null,
        identityId: hIdentityId || null,
        sshKeyId: hKeyId || null,
        identitiesOnly: hIdentitiesOnly,
        agentForwarding: hAgentForwarding,
        strictHostKeyChecking: hStrictKh,
        autoReconnect: hAutoReconnect,
        multiplexingEnabled: hMultiplexingEnabled,
        keepaliveIntervalSecs: Number(hKeepalive) || 0,
        startupSnippetId: hStartupSnippetId || null,
        hostChainId: hChainId || null,
        hostKeyAlias: hHostKeyAlias.trim() || null,
        charset: hCharset.trim() || null,
        envVariables: parseEnvLines(hEnvVarsText),
        identityAgent: hIdentityAgent.trim() || null,
        mosh: hMoshEnabled
          ? {
              enabled: true,
              predictMode: hMoshPredict,
              portRange: hMoshPortRange.trim() || null,
              serverBinary: hMoshServerBin.trim() || null,
            }
          : null,
        tmux: hasTmuxCfg
          ? {
              autoAttachMode: hTmuxAutoAttach,
              defaultSessionName: hTmuxDefaultSession.trim() || null,
              socketName: hTmuxSocketName.trim() || null,
              binaryPath: hTmuxBinaryPath.trim() || null,
            }
          : null,
        proxy: hProxyType
          ? {
              proxyType: hProxyType,
              host: hProxyHost.trim(),
              port: Number(hProxyPort) || 1080,
              username: hProxyUser.trim() || null,
            }
          : null,
        proxyCommand: hProxyCommand.trim() || null,
      },
      password: hPassword ? hPassword : null,
      clearPassword: hClearPassword,
      proxyPassword: hProxyPass ? hProxyPass : null,
      tags: hTags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    };
    await saveHostAction.run(
      async () => {
        await saveHost(input);
        setHostModalOpen(false);
        await onRefresh();
      },
      {
        onError: (msg) => setErrorMsg(msg),
      },
    );
  };

  const openNewGroupModal = (parentId = '') => {
    setErrorMsg(null);
    saveGroupAction.clearError();
    setKeyPickErr(null);
    setPendingKeyPick(null);
    setPendingKeyPass('');
    setEditingGroupId(null);
    setGLabel('');
    setGParentId(parentId);
    setGEnvironment('');
    setGProtectionMode('');
    setGUsername('');
    setGPassword('');
    setGHasPassword(false);
    setGClearPassword(false);
    setGIdentityId('');
    setGKeyId('');
    setGIdentityAgent('');
    setGKeepalive('');
    setGProxyCommand('');
    setGCharset('');
    setGEnvVarsText('');
    setGTmuxAutoAttach('off');
    setGTmuxDefaultSession('');
    setGTmuxSocketName('');
    setGTmuxBinaryPath('');
    setGApplyToMembers(false);
    setGroupModalOpen(true);
  };

  const openEditGroupModal = (g: GroupRecord) => {
    const nextParentId = g.parentGroupId ?? '';
    const nextEnv = g.environment ?? '';
    const nextProt = g.protectionMode ?? '';
    const nextUser = g.sshConfig.username ?? '';
    const nextIdentityId = g.sshConfig.identityId ?? '';
    const nextKeyId = g.sshConfig.sshKeyId ?? '';
    const nextAgent = g.sshConfig.identityAgent ?? '';
    const nextKeepalive =
      g.sshConfig.keepaliveIntervalSecs != null ? String(g.sshConfig.keepaliveIntervalSecs) : '';
    const nextProxyCmd = g.sshConfig.proxyCommand ?? '';
    const nextCharset = g.sshConfig.charset ?? '';
    const nextEnvVars = formatEnvLines(g.sshConfig.envVariables);
    const nextTmuxAuto = g.sshConfig.tmux?.autoAttachMode ?? 'off';
    const nextTmuxSession = g.sshConfig.tmux?.defaultSessionName ?? '';
    const nextTmuxSocket = g.sshConfig.tmux?.socketName ?? '';
    const nextTmuxBin = g.sshConfig.tmux?.binaryPath ?? '';

    setErrorMsg(null);
    saveGroupAction.clearError();
    setKeyPickErr(null);
    setPendingKeyPick(null);
    setPendingKeyPass('');
    setEditingGroupId(g.id);
    setGLabel(g.label);
    setGParentId(nextParentId);
    setGEnvironment(nextEnv);
    setGProtectionMode(nextProt);
    setGUsername(nextUser);
    setGPassword('');
    setGHasPassword(Boolean(g.hasPassword));
    setGClearPassword(false);
    setGIdentityId(nextIdentityId);
    setGKeyId(nextKeyId);
    setGIdentityAgent(nextAgent);
    setGKeepalive(nextKeepalive);
    setGProxyCommand(nextProxyCmd);
    setGCharset(nextCharset);
    setGEnvVarsText(nextEnvVars);
    setGTmuxAutoAttach(nextTmuxAuto);
    setGTmuxDefaultSession(nextTmuxSession);
    setGTmuxSocketName(nextTmuxSocket);
    setGTmuxBinaryPath(nextTmuxBin);
    setGApplyToMembers(false);
    setGroupModalOpen(true);
  };

  const importAndBindPickedKey = async (
    filePath: string,
    target: 'group' | 'host',
    passphrase: string | null,
  ) => {
    setKeyPickErr(null);
    const existing = sshKeys.find((k) => k.privateKeyPath === filePath);
    if (existing) {
      if (target === 'group') setGKeyId(existing.id);
      else setHKeyId(existing.id);
      setPendingKeyPick(null);
      setPendingKeyPass('');
      return;
    }
    const baseName = filePath.split('/').filter(Boolean).pop() ?? 'ssh-key';
    const label = baseName.replace(/\.(pem|key)$/i, '') || baseName;
    try {
      const created = await importSshKey({
        label,
        storageMode: 'file_ref',
        privateKeyPath: filePath,
        privateKeyPem: null,
        passphrase,
      });
      await onRefresh();
      if (target === 'group') setGKeyId(created.id);
      else setHKeyId(created.id);
      setPendingKeyPick(null);
      setPendingKeyPass('');
    } catch (err) {
      const msg = (err as FlipErrorPayload)?.detail || String(err);
      if (!passphrase && /passphrase|encrypt|decrypt|locked/i.test(msg)) {
        setPendingKeyPick({ path: filePath, target });
        setPendingKeyPass('');
        setKeyPickErr(t('hosts.keyPassphrasePrompt'));
      } else {
        setKeyPickErr(msg);
      }
    }
  };

  const handleQuickPickKeyFile = async (target: 'group' | 'host') => {
    setKeyPickErr(null);
    try {
      const picked = await pickLocalPath({
        title: t('keychain.importKey'),
        defaultDir: '~/.ssh',
        directoryOnly: false,
        showHidden: true,
      });
      if (!picked) return;
      await importAndBindPickedKey(picked, target, null);
    } catch (err) {
      setKeyPickErr((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (gTmuxDefaultSession.trim() && validateClientTmuxSessionName(gTmuxDefaultSession)) {
      setErrorMsg(t('tmux.invalidName'));
      return;
    }
    if (gTmuxSocketName.trim() && validateClientTmuxSocketName(gTmuxSocketName)) {
      setErrorMsg(t('tmux.invalidSocket'));
      return;
    }
    if (gTmuxBinaryPath.trim() && validateClientTmuxBinaryPath(gTmuxBinaryPath)) {
      setErrorMsg(t('tmux.invalidBinary'));
      return;
    }
    const hasGTmux =
      gTmuxAutoAttach !== 'off' ||
      Boolean(gTmuxDefaultSession.trim()) ||
      Boolean(gTmuxSocketName.trim()) ||
      Boolean(gTmuxBinaryPath.trim());
    const input: GroupInput = {
      id: editingGroupId,
      label: gLabel.trim(),
      parentGroupId: gParentId || null,
      environment: gEnvironment || null,
      protectionMode: gProtectionMode || null,
      sshConfig: {
        username: gUsername.trim() || null,
        identityId: gIdentityId || null,
        sshKeyId: gKeyId || null,
        identityAgent: gIdentityAgent.trim() || null,
        keepaliveIntervalSecs: gKeepalive ? Number(gKeepalive) : null,
        proxyCommand: gProxyCommand.trim() || null,
        charset: gCharset.trim() || null,
        envVariables: parseEnvLines(gEnvVarsText),
        tmux: hasGTmux
          ? {
              autoAttachMode: gTmuxAutoAttach,
              defaultSessionName: gTmuxDefaultSession.trim() || null,
              socketName: gTmuxSocketName.trim() || null,
              binaryPath: gTmuxBinaryPath.trim() || null,
            }
          : null,
      },
      password: gPassword ? gPassword : null,
      clearPassword: gClearPassword,
    };
    await saveGroupAction.run(
      async () => {
        const saved = await saveGroup(input);
        if (editingGroupId && gApplyToMembers) {
          await applyGroupDefaultsToMembers(saved.id, {
            includeSubgroups: true,
            clearUsername: Boolean(gUsername.trim()),
            clearSshKey: Boolean(gKeyId),
            clearIdentity: Boolean(gIdentityId),
            clearPassword: Boolean(gPassword) || (gHasPassword && !gClearPassword),
          });
        }
        setGroupModalOpen(false);
        setEditingGroupId(null);
        setGLabel('');
        setGParentId('');
        setGUsername('');
        setGPassword('');
        setGHasPassword(false);
        setGClearPassword(false);
        setGIdentityId('');
        setGKeyId('');
        setGIdentityAgent('');
        setGKeepalive('');
        setGApplyToMembers(false);
        await onRefresh();
      },
      {
        onError: (msg) => setErrorMsg(msg),
      },
    );
  };

  const toggleHostChecked = (hostId: string) => {
    setCheckedHostIds((prev) => {
      const next = new Set(prev);
      if (next.has(hostId)) next.delete(hostId);
      else next.add(hostId);
      return next;
    });
  };

  const handleMoveHostsToGroup = async (hostIds: string[], targetGroupId: string | null) => {
    if (hostIds.length === 0) return;
    setErrorMsg(null);
    try {
      await batchMoveHostsToGroup(hostIds, targetGroupId);
      setCheckedHostIds(new Set());
      setContextMenu(null);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleConfirmBatchDelete = async () => {
    const ids = Array.from(checkedHostIds);
    if (ids.length === 0) return;
    setErrorMsg(null);
    await batchDeleteHosts(ids);
    setBatchDeleteConfirmOpen(false);
    if (selectedHostId && checkedHostIds.has(selectedHostId)) {
      setSelectedHostId(null);
    }
    setCheckedHostIds(new Set());
    setSelectMode(false);
    await onRefresh();
  };

  const handleToggleFavorite = async (host: HostRecord) => {
    setErrorMsg(null);
    try {
      await toggleHostFavorite(host.id, !host.isFavorite);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleApplyBatchTags = async () => {
    const ids = Array.from(checkedHostIds);
    if (ids.length === 0) return;
    const addTags = batchAddTagsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const removeTags = batchRemoveTagsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (addTags.length === 0 && removeTags.length === 0) return;
    setErrorMsg(null);
    try {
      await batchUpdateHostTags(ids, addTags, removeTags);
      setBatchAddTagsText('');
      setBatchRemoveTagsText('');
      setBatchTagsOpen(false);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleApplyBatchGovernance = async () => {
    const ids = Array.from(checkedHostIds);
    if (ids.length === 0 || (batchGovEnv === '__KEEP__' && batchGovProt === '__KEEP__')) return;
    setErrorMsg(null);
    try {
      const updates = ids.map((id) => {
        const cur = hosts.find((x) => x.id === id);
        return {
          hostId: id,
          environment:
            batchGovEnv === '__KEEP__'
              ? (cur?.environment ?? null)
              : batchGovEnv === ''
                ? null
                : batchGovEnv,
          protectionMode:
            batchGovProt === '__KEEP__'
              ? (cur?.protectionMode ?? null)
              : batchGovProt === ''
                ? null
                : batchGovProt,
        };
      });
      await batchUpdateHostGovernance(updates);
      setBatchGovOpen(false);
      setBatchGovEnv('__KEEP__');
      setBatchGovProt('__KEEP__');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  // Prune stale checked IDs when hosts change, and clear selection when switching groups
  useEffect(() => {
    setCheckedHostIds((prev) => {
      if (prev.size === 0) return prev;
      const valid = new Set(hosts.map((h) => h.id));
      const next = new Set<string>();
      for (const id of prev) {
        if (valid.has(id)) next.add(id);
      }
      return next.size === prev.size ? prev : next;
    });
  }, [hosts]);

  useEffect(() => {
    setCheckedHostIds(new Set());
  }, [selectedGroupId]);

  const handlePreviewTermiusCsv = async (pathOverride?: string) => {
    const targetPath = (pathOverride ?? termiusPath).trim();
    if (!targetPath) return;
    setTermiusBusy(true);
    setErrorMsg(null);
    setTermiusResult(null);
    try {
      const prev = await previewTermiusCsvImport(targetPath);
      setTermiusPreview(prev);
      const sel: Record<number, boolean> = {};
      for (const h of prev.hosts) {
        sel[h.rowIndex] = h.supported && (!termiusSkipExisting || !h.alreadyExists);
      }
      setTermiusSelected(sel);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setTermiusBusy(false);
    }
  };

  const handleApplyTermiusCsv = async () => {
    if (!termiusPreview || !termiusPath.trim()) return;
    setTermiusBusy(true);
    setErrorMsg(null);
    try {
      const indices = Object.entries(termiusSelected)
        .filter(([, checked]) => checked)
        .map(([idx]) => Number(idx));
      const res = await applyTermiusCsvImport({
        csvPath: termiusPath.trim(),
        skipExisting: termiusSkipExisting,
        selectedIndices: indices,
      });
      setTermiusResult(res);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setTermiusBusy(false);
    }
  };

  const rowMenuPosition = (e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    const keyboard = e.type === 'click' && e.detail === 0;
    const anchor = e.type === 'click' ? e.currentTarget.getBoundingClientRect() : null;
    return {
      x: Math.max(8, Math.min(anchor?.left ?? e.clientX, window.innerWidth - 256)),
      y: Math.max(8, Math.min(anchor?.bottom ?? e.clientY, window.innerHeight - 560)),
      keyboard,
    };
  };

  const openHostMenu = (host: HostRecord, e: React.MouseEvent) => {
    setGroupContextMenu(null);
    setSelectedHostId(host.id);
    setContextMenu({ host, ...rowMenuPosition(e) });
  };

  const openGroupMenu = (group: GroupRecord, e: React.MouseEvent) => {
    setContextMenu(null);
    setSelectedGroupId(group.id);
    setGroupContextMenu({ group, subpanel: 'none', ...rowMenuPosition(e) });
  };

  const hostCtxMenuPresence = useAnimatedPresence(Boolean(contextMenu), { exitMs: 140 });
  const retainedContextMenu = useRetainedValue(contextMenu, hostCtxMenuPresence.mounted);
  const groupCtxMenuPresence = useAnimatedPresence(Boolean(groupContextMenu), { exitMs: 140 });
  const retainedGroupContextMenu = useRetainedValue(
    groupContextMenu,
    groupCtxMenuPresence.mounted,
  );

  // Close floating context menus on window blur (Escape and click-outside handled by overlayStack)
  useEffect(() => {
    if (!contextMenu && !groupContextMenu) return;
    const onBlur = () => {
      setContextMenu(null);
      setGroupContextMenu(null);
    };
    window.addEventListener('blur', onBlur);
    return () => {
      window.removeEventListener('blur', onBlur);
    };
  }, [contextMenu, groupContextMenu]);

  const notify = useCallback(
    (msg: string, tone: 'info' | 'ok' | 'warn' | 'danger' = 'info') => {
      if (onNotify) {
        onNotify(msg, tone);
      } else if (tone === 'danger') {
        setErrorMsg(msg);
      } else {
        setInfoMsg(msg);
      }
    },
    [onNotify],
  );

  const handleToggleGroupCollapsed = useCallback((groupId: string) => {
    setCollapsedGroupIds((prev) => {
      const next = new Set(prev);
      if (next.has(groupId)) next.delete(groupId);
      else next.add(groupId);
      return next;
    });
  }, []);

  const handleConnectGroup = useCallback(
    (group: GroupRecord, layout: GroupConnectLayout = 'grid', inclSub = includeSubgroups) => {
      const members = getGroupMemberHosts(hosts, groups, group.id, inclSub);
      if (members.length === 0) {
        notify(t('hosts.groupEmptyToast'), 'info');
        return;
      }
      if (onConnectHostsLayout) {
        onConnectHostsLayout(members, { layout, title: group.label });
      } else {
        onConnectHost(members[0]);
      }
    },
    [hosts, groups, includeSubgroups, onConnectHostsLayout, onConnectHost, notify, t],
  );

  const handleMoveGroup = useCallback(
    async (groupId: string, targetParentId: string | null) => {
      if (targetParentId && isGroupSelfOrDescendant(groups, targetParentId, groupId)) return;
      setErrorMsg(null);
      try {
        await moveGroup(groupId, targetParentId);
        setGroupContextMenu(null);
        notify(t('hosts.groupMovedToast'), 'ok');
        await onRefresh();
      } catch (err) {
        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      }
    },
    [groups, notify, onRefresh, t],
  );

  const handleCloneGroup = useCallback(
    async (group: GroupRecord, targetParentId: string | null) => {
      setErrorMsg(null);
      try {
        const res = await cloneGroup(
          group.id,
          targetParentId,
          cloneIncludeHosts,
          cloneIncludeSubgroups,
        );
        setGroupContextMenu(null);
        notify(
          `${t('hosts.groupClonedToast')}: ${res.rootGroup.label} (${res.groupsCreated}G / ${res.hostsCreated}H)`,
          'ok',
        );
        await onRefresh();
      } catch (err) {
        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      }
    },
    [cloneIncludeHosts, cloneIncludeSubgroups, notify, onRefresh, t],
  );

  const handleProbeVisibleHosts = useCallback(async () => {
    if (probingHosts || filteredHosts.length === 0) return;
    setProbingHosts(true);
    setErrorMsg(null);
    try {
      const ids = filteredHosts.map((h) => h.id);
      const results = await probeHostsTcp(ids, 2500);
      setProbeResults((prev) => {
        const next = { ...prev };
        for (const r of results) next[r.hostId] = r;
        return next;
      });
      const okCount = results.filter((r) => r.reachable).length;
      notify(`${t('hosts.probeReachability')}: ${okCount}/${results.length} OK`, 'info');
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setProbingHosts(false);
    }
  }, [probingHosts, filteredHosts, notify, t]);

  const handleTestInspectorHost = useCallback(
    async (host: HostRecord) => {
      if (testingHostId) return;
      setDetailsOpen(true);
      setTestingHostId(host.id);
      setInspectorTestResult(null);
      try {
        const res = await testHostConnection({
          hostId: host.id,
          verifyAuth: true,
        });
        setInspectorTestResult({ hostId: host.id, result: res });
        setProbeResults((prev) => ({
          ...prev,
          [host.id]: {
            hostId: host.id,
            reachable: res.tcpOk,
            latencyMs: res.tcpLatencyMs,
            sshBanner: res.sshBanner,
            via: res.via,
            error: res.ok ? null : res.detail,
          },
        }));
      } catch (err) {
        const detail = (err as FlipErrorPayload)?.detail || String(err);
        setInspectorTestResult({
          hostId: host.id,
          result: {
            ok: false,
            tcpOk: false,
            tcpLatencyMs: null,
            sshBanner: null,
            authChecked: false,
            authOk: false,
            totalLatencyMs: 0,
            via: null,
            stage: 'tcp',
            detail,
          },
        });
      } finally {
        setTestingHostId(null);
      }
    },
    [testingHostId],
  );

  const handleTestModalHost = useCallback(async () => {
    if (hostModalTesting) return;
    const addr = hAddress.trim();
    if (!addr) {
      setHostModalTestResult({
        ok: false,
        tcpOk: false,
        tcpLatencyMs: null,
        sshBanner: null,
        authChecked: false,
        authOk: false,
        totalLatencyMs: 0,
        via: null,
        stage: 'tcp',
        detail: 'HostName / address is required',
      });
      return;
    }
    setHostModalTesting(true);
    setHostModalTestResult(null);
    try {
      // If editing an unmodified saved host, run full auth test; otherwise test draft TCP + banner
      const useSaved = Boolean(editingHostId && !isHostDirty);
      const res = await testHostConnection(
        useSaved
          ? { hostId: editingHostId, verifyAuth: true }
          : {
              address: addr,
              port: Number(hPort) || 22,
              groupId: hGroupId || null,
              hostChainId: hChainId || null,
              proxyCommand: hProxyCommand.trim() || null,
              verifyAuth: false,
            },
      );
      setHostModalTestResult(res);
    } catch (err) {
      setHostModalTestResult({
        ok: false,
        tcpOk: false,
        tcpLatencyMs: null,
        sshBanner: null,
        authChecked: false,
        authOk: false,
        totalLatencyMs: 0,
        via: null,
        stage: 'tcp',
        detail: (err as FlipErrorPayload)?.detail || String(err),
      });
    } finally {
      setHostModalTesting(false);
    }
  }, [hostModalTesting, hAddress, hPort, hGroupId, hChainId, hProxyCommand, editingHostId, isHostDirty]);

  const handleApplyBatchSsh = async () => {
    const ids = Array.from(checkedHostIds);
    if (ids.length === 0) return;
    const patch: BatchHostSshPatch = {};
    if (batchSshPort.trim()) {
      const p = Number(batchSshPort.trim());
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        setErrorMsg('Port must be 1..65535');
        return;
      }
      patch.port = p;
    }
    if (batchSshUserMode === 'clear') patch.clearUsername = true;
    else if (batchSshUserMode === 'set' && batchSshUser.trim()) patch.username = batchSshUser.trim();
    if (batchSshKeyMode === 'clear') patch.clearSshKey = true;
    else if (batchSshKeyMode === 'set' && batchSshKeyId) patch.sshKeyId = batchSshKeyId;
    if (batchSshIdentityMode === 'clear') patch.clearIdentity = true;
    else if (batchSshIdentityMode === 'set' && batchSshIdentityId)
      patch.identityId = batchSshIdentityId;
    if (batchSshChainMode === 'clear') patch.clearHostChain = true;
    else if (batchSshChainMode === 'set' && batchSshChainId) patch.hostChainId = batchSshChainId;
    if (batchSshKeepaliveMode === 'clear') patch.clearKeepalive = true;
    else if (batchSshKeepaliveMode === 'set') {
      patch.keepaliveIntervalSecs = Math.max(0, Number(batchSshKeepalive) || 0);
    }

    const hasChange = Object.keys(patch).length > 0;
    if (!hasChange) return;
    setErrorMsg(null);
    try {
      const n = await batchUpdateHostSshConfig(ids, patch);
      setBatchSshOpen(false);
      setBatchSshPort('');
      setBatchSshUserMode('keep');
      setBatchSshKeyMode('keep');
      setBatchSshIdentityMode('keep');
      setBatchSshChainMode('keep');
      setBatchSshKeepaliveMode('keep');
      notify(`${t('hosts.batchSshUpdatedToast')} (${n})`, 'ok');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleCopyHostEndpoint = useCallback(
    async (host: HostRecord) => {
      let resolved: MergedHostConfig | null = null;
      if (inspectorConfig?.hostId === host.id) {
        resolved = inspectorConfig;
      } else {
        try {
          resolved = await resolveHostConfig(host.id);
        } catch {
          resolved = null;
        }
      }
      const text = buildHostEndpointString(host, resolved);
      await clipboardWriteText(text);
      notify(`${t('hosts.copiedToast')}: ${text}`, 'ok');
    },
    [inspectorConfig, notify, t],
  );

  const handleCopyHostSshCommand = useCallback(
    async (host: HostRecord) => {
      let resolved: MergedHostConfig | null = null;
      if (inspectorConfig?.hostId === host.id) {
        resolved = inspectorConfig;
      } else {
        try {
          resolved = await resolveHostConfig(host.id);
        } catch {
          resolved = null;
        }
      }
      const cmd = buildSshCliCommand(
        host,
        resolved,
        new Map(hosts.map((h) => [h.id, h])),
        new Map(hostChains.map((c) => [c.id, c])),
      );
      await clipboardWriteText(cmd);
      notify(`${t('hosts.copiedToast')}: ${cmd}`, 'ok');
    },
    [inspectorConfig, hosts, hostChains, notify, t],
  );

  const handleOpenExportModal = async () => {
    setErrorMsg(null);
    setExportFormat('ssh_config');
    setExportDestPath('~/Downloads/flip-hosts.sshconfig');
    setExportOpen(true);
    try {
      const scopeIds =
        checkedHostIds.size > 0
          ? Array.from(checkedHostIds)
          : selectedGroupId !== 'ALL'
            ? filteredHosts.map((h) => h.id)
            : null;
      const rendered = await renderHostsSshConfig(scopeIds);
      setExportSshPreview(rendered);
    } catch {
      setExportSshPreview(null);
    }
  };

  const handleCopyExportSshConfig = async () => {
    try {
      const scopeIds =
        checkedHostIds.size > 0
          ? Array.from(checkedHostIds)
          : selectedGroupId !== 'ALL'
            ? filteredHosts.map((h) => h.id)
            : null;
      const text = exportSshPreview ?? (await renderHostsSshConfig(scopeIds));
      await clipboardWriteText(text);
      notify(`${t('hosts.copiedToast')} (~/.ssh/config)`, 'ok');
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleRunExportFile = async () => {
    const dest = exportDestPath.trim();
    if (!dest) return;
    setExportBusy(true);
    setErrorMsg(null);
    try {
      const bytes = await exportHostsList(dest, exportFormat);
      setExportOpen(false);
      notify(`${t('hosts.exportSuccessToast')}: ${dest} (${bytes} B)`, 'ok');
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setExportBusy(false);
    }
  };

  // Pointer-event drag engine (WKWebView-safe, replaces blocked HTML5 DnD on macOS)
  const startHostPointerDrag = (e: React.PointerEvent<HTMLDivElement>, host: HostRecord) => {
    if (e.button !== 0) return;
    const targetEl = e.target as HTMLElement | null;
    if (targetEl?.closest('button, input, select, a, label')) return;
    const startX = e.clientX;
    const startY = e.clientY;
    const dragIds =
      checkedHostIds.has(host.id) && checkedHostIds.size > 0
        ? Array.from(checkedHostIds)
        : [host.id];
    const ghostLabel =
      dragIds.length > 1 ? `${dragIds.length} hosts` : host.label;
    let active = false;
    let hoveredDropId: string | null = null;

    const cleanup = () => {
      window.removeEventListener('pointermove', onMove, true);
      window.removeEventListener('pointerup', onUp, true);
      window.removeEventListener('pointercancel', onCancel, true);
      window.removeEventListener('keydown', onKey, true);
      window.removeEventListener('blur', onCancel);
      document.body.classList.remove('is-flip-dragging');
      setPointerDragGhost(null);
      setDragOverGroupId(null);
      activePointerDragCleanupRef.current = null;
    };

    const resolveDropGroup = (x: number, y: number): string | null => {
      const els = document.elementsFromPoint(x, y);
      for (const el of els) {
        const hit = (el as HTMLElement).closest?.('[data-host-drop-group-id]') as HTMLElement | null;
        if (hit) return hit.dataset.hostDropGroupId ?? null;
      }
      return null;
    };

    const onMove = (ev: PointerEvent) => {
      if (!active) {
        if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 6) return;
        active = true;
        suppressNextRowClickRef.current = Date.now() + 260;
        document.body.classList.add('is-flip-dragging');
        window.getSelection()?.removeAllRanges();
      }
      setPointerDragGhost({ label: ghostLabel, x: ev.clientX, y: ev.clientY });
      const dropId = resolveDropGroup(ev.clientX, ev.clientY);
      if (dropId !== hoveredDropId) {
        hoveredDropId = dropId;
        setDragOverGroupId(dropId);
      }
    };

    const onUp = (ev: PointerEvent) => {
      const wasActive = active;
      const finalDrop = wasActive ? resolveDropGroup(ev.clientX, ev.clientY) ?? hoveredDropId : null;
      cleanup();
      if (!wasActive || !finalDrop) return;
      void handleMoveHostsToGroup(dragIds, finalDrop === 'UNGROUPED' ? null : finalDrop);
    };

    const onCancel = () => cleanup();
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        cleanup();
      }
    };

    activePointerDragCleanupRef.current?.();
    activePointerDragCleanupRef.current = cleanup;
    window.addEventListener('pointermove', onMove, true);
    window.addEventListener('pointerup', onUp, true);
    window.addEventListener('pointercancel', onCancel, true);
    window.addEventListener('keydown', onKey, true);
    window.addEventListener('blur', onCancel);
  };

  const startGroupPointerDrag = (e: React.PointerEvent<HTMLDivElement>, group: GroupRecord) => {
    if (e.button !== 0) return;
    const targetEl = e.target as HTMLElement | null;
    if (targetEl?.closest('.tree-row-actions, .tree-collapse-btn, input')) return;
    const startX = e.clientX;
    const startY = e.clientY;
    let active = false;
    let hoveredTarget: string | null = null;

    const cleanup = () => {
      window.removeEventListener('pointermove', onMove, true);
      window.removeEventListener('pointerup', onUp, true);
      window.removeEventListener('pointercancel', onCancel, true);
      window.removeEventListener('keydown', onKey, true);
      window.removeEventListener('blur', onCancel);
      document.body.classList.remove('is-flip-dragging');
      setPointerDragGhost(null);
      setDragOverGroupId(null);
      activePointerDragCleanupRef.current = null;
    };

    const resolveGroupDrop = (x: number, y: number): string | null => {
      const els = document.elementsFromPoint(x, y);
      for (const el of els) {
        const hit = (el as HTMLElement).closest?.('[data-group-drop-parent-id]') as HTMLElement | null;
        if (hit) {
          const cand = hit.dataset.groupDropParentId ?? null;
          if (!cand) return null;
          if (cand === 'ROOT') return group.parentGroupId ? 'ROOT' : null;
          if (isGroupSelfOrDescendant(groups, cand, group.id)) return null;
          if (cand === group.parentGroupId) return null;
          return cand;
        }
      }
      return null;
    };

    const onMove = (ev: PointerEvent) => {
      if (!active) {
        if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 7) return;
        active = true;
        suppressNextRowClickRef.current = Date.now() + 260;
        document.body.classList.add('is-flip-dragging');
        window.getSelection()?.removeAllRanges();
      }
      setPointerDragGhost({ label: group.label, x: ev.clientX, y: ev.clientY });
      const dropId = resolveGroupDrop(ev.clientX, ev.clientY);
      if (dropId !== hoveredTarget) {
        hoveredTarget = dropId;
        setDragOverGroupId(dropId);
      }
    };

    const onUp = (ev: PointerEvent) => {
      const wasActive = active;
      const finalDrop = wasActive ? resolveGroupDrop(ev.clientX, ev.clientY) ?? hoveredTarget : null;
      cleanup();
      if (!wasActive || !finalDrop) return;
      void handleMoveGroup(group.id, finalDrop === 'ROOT' ? null : finalDrop);
    };

    const onCancel = () => cleanup();
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        cleanup();
      }
    };

    activePointerDragCleanupRef.current?.();
    activePointerDragCleanupRef.current = cleanup;
    window.addEventListener('pointermove', onMove, true);
    window.addEventListener('pointerup', onUp, true);
    window.addEventListener('pointercancel', onCancel, true);
    window.addEventListener('keydown', onKey, true);
    window.addEventListener('blur', onCancel);
  };

  const handleScanConfig = async () => {
    setImportBusy(true);
    setErrorMsg(null);
    setImportResult(null);
    try {
      const prev = await previewSshConfigImport(importPath.trim() || null);
      setImportPreview(prev);
      const sel: Record<string, boolean> = {};
      for (const h of prev.hosts) sel[h.alias] = true;
      setImportSelected(sel);
      setImportPerAliasStrategy({});
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setImportBusy(false);
    }
  };

  const handleApplyImport = async () => {
    if (!importPreview) return;
    setImportBusy(true);
    setErrorMsg(null);
    try {
      const aliases = Object.entries(importSelected)
        .filter(([, v]) => v)
        .map(([k]) => k);
      const res = await applySshConfigImport({
        path: importPath.trim() || null,
        selectedAliases: aliases,
        keyStorageMode: importKeyMode,
        duplicateStrategy: importDupStrategy,
        perAliasStrategy:
          Object.keys(importPerAliasStrategy).length > 0 ? importPerAliasStrategy : null,
      });
      setImportResult(res);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setImportBusy(false);
    }
  };

  const parseQuickForSave = (raw: string): { label: string; address: string; port: number; username: string } => {
    const cleaned = raw.trim().replace(/^ssh:\/\//, '');
    const at = cleaned.lastIndexOf('@');
    const username = at >= 0 ? cleaned.slice(0, at) : '';
    const hp = at >= 0 ? cleaned.slice(at + 1) : cleaned;
    const colon = hp.lastIndexOf(':');
    const address = colon >= 0 ? hp.slice(0, colon) : hp;
    const port = colon >= 0 ? Number(hp.slice(colon + 1)) || 22 : 22;
    return { label: address, address, port, username };
  };

  const groupMap = useMemo(
    () => new Map(groups.map((g) => [g.id, g.label])),
    [groups],
  );
  const orderedGroups = useMemo(() => {
    const byParent = new Map<string | null, GroupRecord[]>();
    for (const g of groups) {
      const key = g.parentGroupId && groups.some((x) => x.id === g.parentGroupId) ? g.parentGroupId : null;
      const list = byParent.get(key) ?? [];
      list.push(g);
      byParent.set(key, list);
    }
    const result: Array<{ group: GroupRecord; depth: number }> = [];
    const visited = new Set<string>();
    const walk = (parentId: string | null, depth: number) => {
      const children = (byParent.get(parentId) ?? []).sort((a, b) => a.label.localeCompare(b.label));
      for (const child of children) {
        if (visited.has(child.id)) continue;
        visited.add(child.id);
        result.push({ group: child, depth });
        walk(child.id, depth + 1);
      }
    };
    walk(null, 0);
    for (const g of groups) {
      if (!visited.has(g.id)) result.push({ group: g, depth: 0 });
    }
    return result;
  }, [groups]);

  const groupChildrenSet = useMemo(() => {
    const parents = new Set<string>();
    for (const g of groups) {
      if (g.parentGroupId) parents.add(g.parentGroupId);
    }
    return parents;
  }, [groups]);

  const visibleTreeGroups = useMemo(() => {
    const out: Array<{ group: GroupRecord; depth: number; hasChildren: boolean }> = [];
    const byId = new Map(groups.map((g) => [g.id, g]));
    for (const entry of orderedGroups) {
      let hidden = false;
      let cur = entry.group.parentGroupId;
      let guard = 0;
      while (cur && guard < 20) {
        if (collapsedGroupIds.has(cur)) {
          hidden = true;
          break;
        }
        cur = byId.get(cur)?.parentGroupId ?? null;
        guard += 1;
      }
      if (!hidden) {
        out.push({
          ...entry,
          hasChildren: groupChildrenSet.has(entry.group.id),
        });
      }
    }
    return out;
  }, [orderedGroups, groups, collapsedGroupIds, groupChildrenSet]);

  const selectedGroupObj = useMemo(
    () => groups.find((g) => g.id === selectedGroupId) ?? null,
    [groups, selectedGroupId],
  );
  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const chainMap = useMemo(() => new Map(hostChains.map((c) => [c.id, c])), [hostChains]);
  const keyMap = useMemo(() => new Map(sshKeys.map((k) => [k.id, k])), [sshKeys]);
  const identMap = useMemo(() => new Map(identities.map((i) => [i.id, i])), [identities]);

  const selectedHost = useMemo(
    () => filteredHosts.find((h) => h.id === selectedHostId) ?? filteredHosts[0] ?? null,
    [filteredHosts, selectedHostId],
  );
  const detailConfig = inspectorConfig?.hostId === selectedHost?.id ? inspectorConfig : null;
  const detailUser = detailConfig?.username ?? selectedHost?.sshConfig.username;
  const detailEnv = selectedHost ? inferHostEnv(selectedHost) : 'unknown';
  const detailProtection = selectedHost?.effectiveProtectionMode ?? selectedHost?.protectionMode;
  const detailProtectionLabel = detailProtection === 'strict_readonly'
    ? t('protect.badgeStrict')
    : detailProtection === 'guarded' ? t('hosts.detailGuarded') : t('hosts.detailStandard');
  const detailSessions = selectedHost ? activeSessionsByHost.get(selectedHost.id) : undefined;
  const detailChainId = detailConfig ? detailConfig.hostChainId : selectedHost?.sshConfig.hostChainId;
  const detailChain = detailChainId ? chainMap.get(detailChainId) : undefined;
  const detailProxy = detailConfig ? detailConfig.proxy : selectedHost?.sshConfig.proxy;
  const agent = detailConfig?.identityAgent?.trim();
  const detailAuth = detailConfig && [
    detailConfig.sshKeyId && t('keychain.keysTab'),
    detailConfig.hasPassword && t('hosts.detailPassword'),
    agent && agent.toLowerCase() !== 'none' && 'SSH Agent',
  ].filter(Boolean).join(' + ');

  useEffect(() => {
    if (!selectedHost) {
      setInspectorConfig(null);
      return;
    }
    let cancelled = false;
    void resolveHostConfig(selectedHost.id)
      .then((cfg) => {
        if (!cancelled) setInspectorConfig(cfg);
      })
      .catch(() => {
        if (!cancelled) setInspectorConfig(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedHost, groups, hosts, sshKeys, identities]);

  const hostRowRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const hostListRef = useRef<VirtualizedFileListHandle>(null);
  const pendingFocusId = useRef<string | null>(null);
  const virtualizeHosts = listDensity === 'list' && filteredHosts.length > 80;
  const modalOpenersRef = useRef({ openEditGroupModal, openEditHostModal });
  modalOpenersRef.current = { openEditGroupModal, openEditHostModal };

  // Keyboard navigation inside Hosts list (↑↓ navigate, Enter connect, E edit, / or ⌘F search, ⌘C copy endpoint)
  useEffect(() => {
    if (
      viewMode !== 'hosts' ||
      hostModalOpen ||
      groupModalOpen ||
      chainsOpen ||
      importOpen ||
      termiusOpen ||
      exportOpen ||
      batchDeleteConfirmOpen
    ) {
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (document.querySelector('.modal-backdrop, .hosts-page [role="dialog"]')) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      const inTextInput =
        tag === 'INPUT' ||
        tag === 'TEXTAREA' ||
        tag === 'SELECT' ||
        Boolean(target?.isContentEditable);

      // ⌘F / Ctrl+F focuses host search box directly
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
        return;
      }

      // ⌘C copies selected host endpoint when user has no active DOM text selection
      if (
        (e.metaKey || e.ctrlKey) &&
        !e.shiftKey &&
        !e.altKey &&
        e.key.toLowerCase() === 'c' &&
        !inTextInput &&
        selectedHost
      ) {
        const domSel = window.getSelection()?.toString();
        if (!domSel || domSel.length === 0) {
          e.preventDefault();
          void handleCopyHostEndpoint(selectedHost);
        }
        return;
      }

      if (ignoreRowKey(e)) return;
      if (inTextInput || tag === 'BUTTON' || tag === 'A' || tag === 'SUMMARY') return;

      if (e.key === '/') {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
        return;
      }

      if ((e.key === 'e' || e.key === 'E') && !e.metaKey && !e.ctrlKey && !e.altKey) {
        if (e.shiftKey && selectedGroupObj) {
          e.preventDefault();
          modalOpenersRef.current.openEditGroupModal(selectedGroupObj);
          return;
        }
        if (selectedHost) {
          e.preventDefault();
          void modalOpenersRef.current.openEditHostModal(selectedHost);
          return;
        }
      }

      if (target?.closest?.('[role="listitem"], [role="tab"]')) {
        return;
      }
      if (filteredHosts.length === 0) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const curIdx = filteredHosts.findIndex((h) => h.id === selectedHost?.id);
        const delta = e.key === 'ArrowDown' ? 1 : -1;
        const nextIdx =
          curIdx < 0
            ? 0
            : (curIdx + delta + filteredHosts.length) % filteredHosts.length;
        const nextHost = filteredHosts[nextIdx];
        setSelectedHostId(nextHost.id);
        if (virtualizeHosts) hostListRef.current?.scrollToIndex(nextIdx);
        else hostRowRefs.current.get(nextHost.id)?.scrollIntoView({ block: 'nearest' });
      } else if (e.key === 'Enter' && selectedHost) {
        e.preventDefault();
        onConnectHost(selectedHost);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [
    viewMode,
    virtualizeHosts,
    filteredHosts,
    selectedHost,
    selectedGroupObj,
    hostModalOpen,
    groupModalOpen,
    chainsOpen,
    importOpen,
    termiusOpen,
    exportOpen,
    batchDeleteConfirmOpen,
    onConnectHost,
    handleCopyHostEndpoint,
  ]);

  const filterOptions: [HostQuickFilter, string][] = [
    ['all', t('hosts.filterAll')],
    ['favorite', `${t('hosts.filterFavorite')} (${favoriteHostCount})`],
    ['connected', `${t('hosts.filterConnected')} (${activeHostIdSet.size})`],
    ['prod', 'PROD'],
    ['staging', 'STAGING'],
    ['dev', 'DEV'],
  ];
  const selecting = selectMode || checkedHostIds.size > 0;
  const clearSelection = () => {
    setSelectMode(false);
    setCheckedHostIds(new Set());
    setBatchTagsOpen(false);
    setBatchGovOpen(false);
    setBatchSshOpen(false);
  };
  const filtering = quickFilter !== 'all' || selectedTag !== '';
  const closeTool = () => setTool(null);
  const toolButton = (name: NonNullable<typeof tool>) => ({
    'aria-haspopup': 'dialog' as const,
    'aria-expanded': tool === name,
    onMouseDown: (e: React.MouseEvent) => {
      if (tool === name) e.stopPropagation();
    },
    onClick: (e: React.MouseEvent<HTMLButtonElement>) => {
      e.currentTarget.focus();
      setTool(tool === name ? null : name);
    },
  });

  const inspector = viewMode === 'hosts' && detailsOpen && (
    <aside
      key={selectedHost?.id}
      className="hosts-inspector"
      aria-label={t('hosts.toggleDetails')}
      onMouseDownCapture={compact && contextMenu ? () => setContextMenu(null) : undefined}
    >
      {compact && (
        <button className="icon-btn inspector-close" aria-label={t('settings.close')} onClick={() => setDetailsOpen(false)}>
          <X size={15} />
        </button>
      )}
      {!selectedHost ? (
        <div className="muted-text">{t('hosts.detailEmpty')}</div>
      ) : (
        <>
          <header className="inspector-identity">
            <h3>{selectedHost.label}</h3>
            <span className={`host-env-label is-${detailEnv}`}>
              {detailEnv === 'unknown' ? t('hosts.rowUnknown') : detailEnv.toUpperCase()}
            </span>
            <code>
              {detailUser ? `${detailUser}@` : ''}
              {selectedHost.address}:{detailConfig?.port ?? selectedHost.port}
            </code>
          </header>
          <div className="inspector-protection">
            <ShieldCheck size={15} />
            {t('hosts.detailProtection')} · {detailProtectionLabel}
          </div>
          <div className="inspector-primary-actions">
            <button
              type="button"
              className="btn-primary"
              onClick={() => onConnectHost(selectedHost)}
            >
              <Terminal size={14} />
              {t('hosts.connect')}
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => onOpenSftpHost(selectedHost)}
            >
              SFTP
            </button>
            {onOpenTmuxHost && (
              <button
                type="button"
                className="btn-secondary"
                title={t('tmux.drawerTooltip')}
                onClick={() => onOpenTmuxHost(selectedHost)}
              >
                tmux
              </button>
            )}
            {onConnectMoshHost && (selectedHost.sshConfig.mosh?.enabled || moshAvail?.available) && (
              <button
                type="button"
                className="btn-secondary"
                title={moshAvail?.available ? `Mosh (${moshAvail.binaryPath})` : t('mosh.notInstalled')}
                onClick={() => onConnectMoshHost(selectedHost)}
              >
                Mosh
              </button>
            )}
            <button
              type="button"
              className="btn-secondary inspector-more"
              title={t('hosts.detailMore')}
              aria-label={t('hosts.detailMore')}
              aria-haspopup="dialog"
              aria-expanded={contextMenu?.host.id === selectedHost.id}
              onClick={(e) => openHostMenu(selectedHost, e)}
            >
              <Ellipsis size={16} />
            </button>
          </div>
          {testingHostId === selectedHost.id && <span role="status">{t('hosts.testingConnection')}</span>}
          {inspectorTestResult && inspectorTestResult.hostId === selectedHost.id && (
            <div
              role="status"
              className={inspectorTestResult.result.ok ? 'ok-box mono-xs' : 'err-box mono-xs'}
            >
              {inspectorTestResult.result.ok ? '✓ ' : '✕ '}
              {inspectorTestResult.result.detail}
            </div>
          )}
          <dl className="inspector-overview">
            <dt>{t('hosts.group')}</dt>
            <dd>{(selectedHost.groupId && groupMap.get(selectedHost.groupId)) || t('hosts.ungrouped')}</dd>
            <dt>{t('hosts.detailPath')}</dt>
            <dd>
              {detailChain?.label ?? detailChainId ?? detailProxy?.host ??
                (detailConfig?.proxyCommand
                  ? t('hosts.detailProxy')
                  : detailConfig ? t('hosts.detailDirect') : '—')}
            </dd>
            <dt>{t('hosts.detailAuth')}</dt>
            <dd>{detailConfig ? detailAuth || t('hosts.detailDefault') : '—'}</dd>
            <dt>{t('hosts.detailSession')}</dt>
            <dd>
              {detailSessions?.length ? (
                <button
                  type="button"
                  className="inspector-session"
                  title={t('hosts.focusActiveSession')}
                  onClick={() => onFocusSession?.(detailSessions[0].sessionId)}
                >
                  {t('hosts.filterConnected')} ({detailSessions.length})
                </button>
              ) : t('hosts.detailInactive')}
            </dd>
          </dl>
          <details>
            <summary>{t('hosts.detailConfig')}</summary>
            <div className="info-kv">
              <span className="muted-text">{t('env.label')}</span>
              <code className={detailEnv === 'prod' ? 'text-danger' : ''}>
                {detailEnv.toUpperCase()}
                {detailConfig?.fieldSources.environment
                  ? ` (${detailConfig.fieldSources.environment})`
                  : ''}
              </code>
            </div>
            <div className="info-kv">
              <span className="muted-text">{t('protect.label')}</span>
              <code className={detailProtection === 'strict_readonly' ? 'text-danger' : ''}>
                {detailProtectionLabel}
                {detailConfig?.fieldSources.protectionMode
                  ? ` (${detailConfig.fieldSources.protectionMode})`
                  : ''}
              </code>
            </div>
            {detailConfig && (
              <>
                {detailConfig.hasPassword && (
                  <div className="info-kv">
                    <span className="muted-text">{t('hosts.detailPassword')}</span>
                    <code
                      className="text-ok"
                      title={`${t('hosts.detailPassword')} (${detailConfig.fieldSources.password ?? 'set'})`}
                    >
                      ••••••
                      {detailConfig.fieldSources.password
                        ? ` (${detailConfig.fieldSources.password})`
                        : ''}
                    </code>
                  </div>
                )}
                {detailConfig.sshKeyId && (
                  <div className="info-kv">
                    <span className="muted-text">{t('keychain.keysTab')}</span>
                    <code
                      title={`${keyMap.get(detailConfig.sshKeyId)?.label ?? detailConfig.sshKeyId}${detailConfig.fieldSources.sshKeyId ? ` (${detailConfig.fieldSources.sshKeyId})` : ''}`}
                    >
                      {keyMap.get(detailConfig.sshKeyId)?.label ?? detailConfig.sshKeyId.slice(0, 8)}
                      {detailConfig.fieldSources.sshKeyId
                        ? ` (${detailConfig.fieldSources.sshKeyId})`
                        : ''}
                    </code>
                  </div>
                )}
                {detailConfig.identityId && (
                  <div className="info-kv">
                    <span className="muted-text">{t('hosts.identity')}</span>
                    <code>
                      {identMap.get(detailConfig.identityId)?.label ?? detailConfig.identityId.slice(0, 8)}
                    </code>
                  </div>
                )}
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.detailHostKey')}</span>
                  <code className={detailConfig.strictHostKeyChecking ? 'text-ok' : ''}>
                    {detailConfig.strictHostKeyChecking ? t('hosts.detailStrict') : t('hosts.detailAsk')}
                  </code>
                </div>
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.detailKeepalive')}</span>
                  <code>{detailConfig.keepaliveIntervalSecs}s</code>
                </div>
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.detailReconnect')}</span>
                  <code>{detailConfig.autoReconnect ? t('hosts.detailOn') : t('hosts.detailOff')}</code>
                </div>
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.detailMultiplex')}</span>
                  <code>{detailConfig.multiplexingEnabled === false ? t('hosts.detailOff') : t('hosts.detailOn')}</code>
                </div>
                {detailConfig.identityAgent && (
                  <div className="info-kv">
                    <span className="muted-text">SSH Agent</span>
                    <code>{detailConfig.identityAgent}</code>
                  </div>
                )}
                {detailConfig.mosh?.enabled && (
                  <div className="info-kv">
                    <span className="muted-text">Mosh</span>
                    <code className="text-ok">
                      {detailConfig.mosh.predictMode ?? 'adaptive'}
                      {detailConfig.mosh.portRange ? ` (${detailConfig.mosh.portRange})` : ''}
                    </code>
                  </div>
                )}
                {detailConfig.tmux &&
                  (detailConfig.tmux.autoAttachMode !== 'off' ||
                    detailConfig.tmux.defaultSessionName ||
                    detailConfig.tmux.socketName ||
                    detailConfig.tmux.binaryPath) && (
                    <div className="info-kv">
                      <span className="muted-text">tmux</span>
                      <code>
                        {detailConfig.tmux.autoAttachMode ?? 'off'}
                        {detailConfig.tmux.defaultSessionName
                          ? ` · ${detailConfig.tmux.defaultSessionName}`
                          : ''}
                        {detailConfig.tmux.socketName
                          ? ` (-L ${detailConfig.tmux.socketName})`
                          : ''}
                      </code>
                    </div>
                  )}
                {detailConfig.proxyCommand && (
                  <div className="info-kv">
                    <span className="muted-text">ProxyCommand</span>
                    <code title={detailConfig.proxyCommand}>{detailConfig.proxyCommand}</code>
                  </div>
                )}
                {detailConfig.hostKeyAlias && (
                  <div className="info-kv">
                    <span className="muted-text">{t('hosts.detailHostAlias')}</span>
                    <code title={detailConfig.hostKeyAlias}>{detailConfig.hostKeyAlias}</code>
                  </div>
                )}
                {detailConfig.charset && (
                  <div className="info-kv">
                    <span className="muted-text">{t('hosts.charset')}</span>
                    <code>{detailConfig.charset}</code>
                  </div>
                )}
                {detailConfig.envVariables && detailConfig.envVariables.length > 0 && (
                  <div className="info-kv">
                    <span className="muted-text">{t('hosts.detailVars')}</span>
                    <code
                      title={detailConfig.envVariables.map(([k, v]) => `${k}=${v}`).join('\n')}
                    >
                      {detailConfig.envVariables.map(([k]) => k).join(', ')}
                    </code>
                  </div>
                )}
              </>
            )}
            {selectedHost.tags.length > 0 && (
              <div className="entity-tags">
                {selectedHost.tags.map((tg) => (
                  <span key={tg} className="mini-tag">
                    #{tg}
                  </span>
                ))}
              </div>
            )}
          </details>

          <details>
            <summary>{t('hosts.detailTopology')}</summary>
            <div className="hop-topology">
              <GitBranch size={13} />
              {t('hosts.detailLocal')}
              {detailProxy && <span>→ {detailProxy.host}:{detailProxy.port}</span>}
              {detailConfig?.proxyCommand && <span>→ ProxyCommand</span>}
              {detailChain?.hopHostIds.map((id, index) => (
                <span key={`${id}-${index}`}>→ {hostMap.get(id)?.label ?? id.slice(0, 8)}</span>
              ))}
              <span>→ {selectedHost.label}</span>
            </div>
          </details>
          {(selectedHost.owner || selectedHost.purpose || selectedHost.notes) && (
            <details>
              <summary>{t('hosts.detailMetadata')}</summary>
              {selectedHost.owner && (
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.owner')}</span>
                  <span>{selectedHost.owner}</span>
                </div>
              )}
              {selectedHost.purpose && (
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.purpose')}</span>
                  <span>{selectedHost.purpose}</span>
                </div>
              )}
              {selectedHost.notes && <div className="inspector-notes">{selectedHost.notes}</div>}
            </details>
          )}
          <div className="inspector-secondary-actions">
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() =>
                setKnowledgeTarget({
                  scopeType: 'host',
                  scopeId: selectedHost.id,
                  label: selectedHost.label,
                })
              }
            >
              <BookOpen size={12} />
              {t('knowledge.btn')}
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => void openEditHostModal(selectedHost)}
            >
              <Edit3 size={12} />
              {t('hosts.edit')}
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs text-danger"
              onClick={() => setDeleteConfirmTarget({ kind: 'host', host: selectedHost })}
            >
              <Trash2 size={12} />
              {t('hosts.delete')}
            </button>
          </div>
        </>
      )}
    </aside>
  );

  return (
    <div className={`page-shell hosts-page ${viewMode === 'hosts' ? 'is-ssh' : ''}`}>
      <div className="hosts-heading">
        <div className="page-header">
          <h2>{t('hosts.title')}</h2>
          <Segmented<'hosts' | 'containers' | 'tailscale' | 'serial'>
            ariaLabel={t('hosts.title')}
            value={viewMode}
            options={[
              { value: 'hosts', label: t('runtime.hostsTab') },
              { value: 'containers', label: t('runtime.containers') },
              { value: 'tailscale', label: t('runtime.tailscale') },
              { value: 'serial', label: t('runtime.serial') },
            ]}
            onChange={(mode) => { closeTool(); setViewMode(mode); }}
          />
          {viewMode === 'hosts' ? (
            <div className="page-header-actions">
              <button type="button" className="btn-ghost" {...toolButton('quick')}>
                <Zap size={14} /> {t('nav.quickConnect')}
              </button>
              <button type="button" className="btn-secondary" onClick={() => openNewHostModal()}>
                + {t('hosts.newHost')}
              </button>
              <button
                type="button"
                className="icon-btn"
                aria-label={t('hosts.manageMore')}
                title={t('hosts.manageMore')}
                {...toolButton('manage')}
              >
                <Ellipsis size={17} />
              </button>
              <Drawer
                open={tool === 'manage'}
                onClose={closeTool}
                closeOnClickOutside
                animated={false}
                ariaLabel={t('hosts.manageMore')}
                className="hosts-popover"
              >
                <button
                  className="context-menu-item"
                  onClick={() => {
                    closeTool();
                    setImportPreview(null);
                    setImportResult(null);
                    setImportOpen(true);
                    void handleScanConfig();
                  }}
                >
                  <Terminal size={14} /> {t('hosts.importConfig')}
                </button>
                <button
                  className="context-menu-item"
                  onClick={() => {
                    closeTool();
                    setErrorMsg(null);
                    setTermiusPreview(null);
                    setTermiusResult(null);
                    setTermiusOpen(true);
                  }}
                >
                  <FileSpreadsheet size={14} /> {t('hosts.importTermiusCsv')}
                </button>
                <button className="context-menu-item" onClick={() => { closeTool(); setCloudImportOpen(true); }}>
                  <Cloud size={14} /> {t('cloud.importBtn')}
                </button>
                <button className="context-menu-item" onClick={() => { closeTool(); void handleOpenExportModal(); }}>
                  <Download size={14} /> {t('hosts.exportHosts')}
                </button>
                <div className="context-menu-sep" />
                <button
                  className="context-menu-item"
                  onClick={() => {
                    closeTool();
                    setCEditId(null);
                    setCLabel('');
                    setCHops([]);
                    setCNextHop('');
                    setChainInitialSnapshot(
                      JSON.stringify({ cEditId: null, cLabel: '', cHops: [] as string[] }),
                    );
                    setChainsOpen(true);
                  }}
                >
                  <GitBranch size={14} /> {t('hosts.manageChains')} ({hostChains.length})
                </button>
              </Drawer>
            </div>
          ) : (
            <div className="page-header-actions">
              <button
                type="button"
                className="btn-secondary"
                onClick={() =>
                  viewMode === 'containers'
                    ? void refreshContainers()
                    : viewMode === 'tailscale'
                      ? void refreshTailscale()
                      : void refreshSerial(serialIncludeBt)
                }
              >
                <RefreshCw size={12} style={{ verticalAlign: -2, marginRight: 5 }} />
                {t('runtime.refresh')}
              </button>
            </div>
          )}
        </div>
      </div>

      {viewMode === 'containers' && (
        <div className="form-grid" style={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <div className="hosts-runtime-tools">
            <div className="tag-filter-row">
              <span className="mini-tag">
                <span className={`status-dot ${containers?.dockerAvailable ? 'status-running' : 'dot-stopped'}`} style={{ marginRight: 5 }} />
                Docker {containers?.dockerAvailable ? t('runtime.ready') : t('runtime.notFound')}
              </span>
              <span className="mini-tag">
                <span className={`status-dot ${containers?.kubectlAvailable ? 'status-running' : 'dot-stopped'}`} style={{ marginRight: 5 }} />
                Kubernetes (kubectl) {containers?.kubectlAvailable ? t('runtime.ready') : t('runtime.notFound')}
              </span>
              {containers?.kubectlAvailable && kubeContexts.length > 0 && (
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                  <span className="muted-text">{t('k8s.contextLabel')}:</span>
                  <select
                    aria-label={t('k8s.contextLabel')}
                    className="ui-select ui-select-sm"
                    value={selectedKubeContext}
                    disabled={containersBusy}
                    onChange={(e) => {
                      const nextCtx = e.target.value;
                      setSelectedKubeContext(nextCtx);
                      void refreshContainers(nextCtx);
                    }}
                  >
                    <option value="">{t('k8s.contextDefault')}</option>
                    {kubeContexts.map((c) => (
                      <option key={c.name} value={c.name}>
                        {c.name}
                        {c.isCurrent ? ' *' : ''}
                      </option>
                    ))}
                  </select>
                </label>
              )}
            </div>
            <input
              className="filter-input"
              style={{ maxWidth: 260, padding: '5px 10px' }}
              aria-label={t('runtime.findContainers')}
              placeholder={t('runtime.findContainers')}
              value={containerFilter}
              onChange={(e) => setContainerFilter(e.target.value)}
            />
          </div>
          {containers?.warnings.map((w, i) => (
            <InlineBanner key={i} tone="warn" className="warn-box mono-xs">
              {w}
            </InlineBanner>
          ))}
          {containersBusy ? (
            <div className="empty-state muted-text">{t('runtime.loadingContainers')}</div>
          ) : !containers || containers.targets.length === 0 ? (
            <div className="empty-state muted-text">
              {t('runtime.emptyContainers')}
            </div>
          ) : (
            <div className="entity-grid">
              {containers.targets
                .filter((ct) => {
                  const q = containerFilter.trim().toLowerCase();
                  if (!q) return true;
                  return (
                    ct.name.toLowerCase().includes(q) ||
                    ct.image.toLowerCase().includes(q) ||
                    (ct.namespace ?? '').toLowerCase().includes(q)
                  );
                })
                .map((ct) => (
                  <div key={ct.id} className="entity-card">
                    <div className="entity-card-main">
                      <div className="entity-card-title">
                        {ct.runtime === 'docker' ? <Box size={14} /> : <Server size={14} />}
                        <span className="pill-badge">{ct.runtime.toUpperCase()}</span>
                        <strong>{ct.name}</strong>
                        {ct.namespace && <span className="mini-tag">ns: {ct.namespace}</span>}
                        {ct.context && <span className="mini-tag">ctx: {ct.context}</span>}
                        {ct.ports && ct.ports.length > 0 && (
                          <span className="mini-tag mono-xs">
                            ports: {ct.ports.slice(0, 4).join(', ')}
                          </span>
                        )}
                      </div>
                      <div className="mono-xs muted-text">
                        {ct.image} · {ct.status}
                      </div>
                    </div>
                    <div className="entity-card-actions">
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={() => onConnectContainer?.(ct)}
                      >
                        <Terminal size={12} style={{ verticalAlign: -2, marginRight: 4 }} />
                        {t('runtime.attachShell')}
                      </button>
                    </div>
                  </div>
                ))}
            </div>
          )}
        </div>
      )}

      {viewMode === 'tailscale' && (
        <div className="form-grid" style={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <div className="hosts-runtime-tools">
            <div className="tag-filter-row">
              <span className="mini-tag">
                <span
                  className={`status-dot ${tailscale?.tailscaleAvailable && tailscale.backendState === 'Running' ? 'status-running' : 'dot-stopped'}`}
                  style={{ marginRight: 5 }}
                />
                Tailscale{' '}
                {!tailscale?.tailscaleAvailable
                  ? t('runtime.notFound')
                  : (tailscale.backendState ?? t('runtime.detected'))}
              </span>
              {tailscale?.selfHost && <span className="mini-tag">{t('runtime.self')} · {tailscale.selfHost}</span>}
              {tailscale?.magicDnsSuffix && (
                <span className="mini-tag mono-xs">{tailscale.magicDnsSuffix}</span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <input
                className="filter-input"
                style={{ maxWidth: 140, padding: '5px 8px' }}
                aria-label={t('runtime.peerUser')}
                placeholder={t('runtime.peerUser')}
                value={tailscaleUser}
                onChange={(e) => setTailscaleUser(e.target.value)}
              />
              <input
                className="filter-input"
                style={{ maxWidth: 220, padding: '5px 10px' }}
                aria-label={t('runtime.findPeers')}
                placeholder={t('runtime.findPeers')}
                value={tailscaleFilter}
                onChange={(e) => setTailscaleFilter(e.target.value)}
              />
              <label className="checkbox-row" style={{ fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={tailscaleOnlineOnly}
                  onChange={(e) => setTailscaleOnlineOnly(e.target.checked)}
                />
                <span>{t('runtime.online')}</span>
              </label>
            </div>
          </div>

          {tailscale?.warnings.map((w, i) => (
            <InlineBanner key={i} tone="warn" className="warn-box mono-xs">
              {w}
            </InlineBanner>
          ))}

          {tailscaleBusy ? (
            <div className="empty-state muted-text">{t('runtime.loadingPeers')}</div>
          ) : !tailscale || !tailscale.tailscaleAvailable ? (
            <div className="empty-state muted-text">
              {t('runtime.missingTailscale')}
            </div>
          ) : tailscale.peers.length === 0 ? (
            <div className="empty-state muted-text">{t('runtime.emptyPeers')}</div>
          ) : (
            <div className="entity-grid">
              {tailscale.peers
                .filter((p) => {
                  if (tailscaleOnlineOnly && !p.online) return false;
                  const q = tailscaleFilter.trim().toLowerCase();
                  if (!q) return true;
                  return (
                    p.hostName.toLowerCase().includes(q) ||
                    p.dnsName.toLowerCase().includes(q) ||
                    p.os.toLowerCase().includes(q) ||
                    p.tailscaleIps.some((ip) => ip.toLowerCase().includes(q)) ||
                    p.tags.some((tg) => tg.toLowerCase().includes(q))
                  );
                })
                .map((peer) => {
                  const ipv4 = peer.tailscaleIps.find((ip) => !ip.includes(':'));
                  const targetAddr = ipv4 || peer.tailscaleIps[0] || peer.dnsName;
                  const qcHost =
                    targetAddr.includes(':') && !targetAddr.startsWith('[')
                      ? `[${targetAddr}]`
                      : targetAddr;
                  const userPrefix = tailscaleUser.trim() ? `${tailscaleUser.trim()}@` : '';
                  return (
                    <div key={peer.id} className="entity-card">
                      <div className="entity-card-main">
                        <div className="entity-card-title">
                          <span
                            className={`status-dot ${peer.online ? 'status-running' : 'dot-stopped'}`}
                          />
                          <strong>{peer.hostName}</strong>
                          <span className="mini-tag">{peer.os}</span>
                          {peer.sshHostKeysPresent && (
                            <span className="pill-badge">Tailscale SSH</span>
                          )}
                          {peer.exitNode && <span className="mini-tag">{t('runtime.exitNode')}</span>}
                          {peer.tags.map((tg) => (
                            <span key={tg} className="mini-tag">
                              #{tg}
                            </span>
                          ))}
                        </div>
                        <div className="mono-xs muted-text">
                          {peer.tailscaleIps.join(', ')}
                          {peer.dnsName ? ` · ${peer.dnsName}` : ''}
                        </div>
                      </div>
                      <div className="entity-card-actions">
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          onClick={() => {
                            setViewMode('hosts');
                            openNewHostModal({
                              label: peer.hostName,
                              address: targetAddr,
                              port: 22,
                              username: tailscaleUser.trim() || undefined,
                            });
                          }}
                        >
                          + {t('hosts.saveAsHost')}
                        </button>
                        <button
                          type="button"
                          className="btn-primary btn-xs"
                          disabled={!targetAddr}
                          onClick={() => onQuickConnect(`${userPrefix}${qcHost}`)}
                        >
                          <Terminal size={12} style={{ verticalAlign: -2, marginRight: 4 }} />
                          SSH
                        </button>
                      </div>
                    </div>
                  );
                })}
            </div>
          )}
        </div>
      )}

      {viewMode === 'serial' && (
        <div className="form-grid hosts-serial">
          <div className="form-grid">
            <div className="info-kv">
              <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Cpu size={14} />
                <span>{t('runtime.serial')}</span>
              </strong>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                <span className="muted-text">{t('runtime.bluetooth')}</span>
                <Switch
                  checked={serialIncludeBt}
                  ariaLabel={t('runtime.bluetooth')}
                  onChange={(v) => {
                    setSerialIncludeBt(v);
                    void refreshSerial(v);
                  }}
                />
              </span>
            </div>

            <div className="form-split-2">
              <label className="form-row">
                <span>{t('runtime.device')}</span>
                <select
                  value={serialPortPath}
                  onChange={(e) => setSerialPortPath(e.target.value)}
                >
                  <option value="">— {t('runtime.selectDevice')} —</option>
                  {serialPorts.map((sp) => (
                    <option key={sp.path} value={sp.path}>
                      {sp.name} [{sp.kind}]
                    </option>
                  ))}
                </select>
              </label>
              <label className="form-row">
                <span>{t('runtime.path')}</span>
                <input
                  value={serialPortPath}
                  placeholder="/dev/cu.usbserial-0001"
                  onChange={(e) => setSerialPortPath(e.target.value)}
                />
              </label>
            </div>

            <div className="form-split-2">
              <label className="form-row">
                <span>{t('runtime.baud')}</span>
                <select
                  value={serialBaud}
                  onChange={(e) => setSerialBaud(Number(e.target.value))}
                >
                  {[9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600].map((b) => (
                    <option key={b} value={b}>
                      {b}
                    </option>
                  ))}
                </select>
              </label>
              <div className="form-row">
                <span>{t('runtime.dataBits')} / {t('runtime.parity')} / {t('runtime.stopBits')}</span>
                <div className="hosts-serial-format">
                  <select
                    aria-label={t('runtime.dataBits')}
                    value={serialDataBits}
                    onChange={(e) => setSerialDataBits(Number(e.target.value))}
                  >
                    <option value={8}>8</option>
                    <option value={7}>7</option>
                  </select>
                  <select
                    aria-label={t('runtime.parity')}
                    value={serialParity}
                    onChange={(e) => setSerialParity(e.target.value as 'none' | 'odd' | 'even')}
                  >
                    <option value="none">N</option>
                    <option value="even">E</option>
                    <option value="odd">O</option>
                  </select>
                  <select
                    aria-label={t('runtime.stopBits')}
                    value={serialStopBits}
                    onChange={(e) => setSerialStopBits(Number(e.target.value))}
                  >
                    <option value={1}>1</option>
                    <option value={2}>2</option>
                  </select>
                </div>
              </div>
            </div>

            <div>
              <button
                type="button"
                className="btn-primary"
                disabled={!serialPortPath.trim()}
                onClick={() =>
                  onConnectSerial?.({
                    portPath: serialPortPath.trim(),
                    baudRate: serialBaud,
                    dataBits: serialDataBits,
                    parity: serialParity,
                    stopBits: serialStopBits,
                  })
                }
              >
                <Terminal size={13} style={{ verticalAlign: -2, marginRight: 6 }} />
                {t('runtime.openSerial')}
              </button>
            </div>
          </div>
        </div>
      )}

      {viewMode === 'hosts' && (
        <>

      <Dialog
        open={tool === 'quick'}
        onClose={closeTool}
        initialFocusRef={quickInputRef}
        ariaLabelledBy="hosts-quick-title"
        cardClassName="modal-card hosts-quick-dialog"
      >
        <div className="modal-header">
          <h3 id="hosts-quick-title">{t('nav.quickConnect')}</h3>
          <button className="icon-btn" aria-label={t('settings.close')} onClick={closeTool}>
            <X size={15} />
          </button>
        </div>
        <form
          className="quick-connect-bar"
          onSubmit={(e) => {
            e.preventDefault();
            if (!quickInput.trim()) return;
            onQuickConnect(quickInput.trim());
            setQuickInput('');
            closeTool();
          }}
        >
          <input
            ref={quickInputRef}
            className="quick-connect-input"
            aria-label={t('nav.quickConnect')}
            value={quickInput}
            placeholder={t('hosts.quickPlaceholder')}
            onChange={(e) => setQuickInput(e.target.value)}
          />
          <button type="submit" className="btn-primary" disabled={!quickInput.trim()}>
            {t('hosts.connect')}
          </button>
        </form>
      </Dialog>

      {lastQuickConnect && (
        <div className="quick-save-banner">
          <span>
            {t('hosts.saveQuickBanner')} (<code>{lastQuickConnect}</code>)
          </span>
          <div className="pane-ended-actions">
            <button
              className="btn-primary btn-xs"
              onClick={() => {
                openNewHostModal(parseQuickForSave(lastQuickConnect));
                onDismissQuickBanner();
              }}
            >
              {t('hosts.saveAsHost')}
            </button>
            <button className="btn-ghost btn-xs" onClick={onDismissQuickBanner}>
              {t('hosts.dismiss')}
            </button>
          </div>
        </div>
      )}

      {errorMsg && <div className="err-box">{errorMsg}</div>}
      {infoMsg && <div className="ok-box">{infoMsg}</div>}

      {!unclassifiedDismissed && unclassifiedHosts.length > 0 && (
        <div className="unclassified-banner">
          <div className="info-kv" style={{ gap: 8 }}>
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <ShieldAlert size={14} style={{ color: 'var(--ui-warn)', flexShrink: 0 }} />
              <strong>
                {t('hosts.unclassifiedBanner')} ({unclassifiedHosts.length})
              </strong>
            </div>
            <div className="pane-ended-actions">
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => setUnclassifiedExpanded((v) => !v)}
              >
                {unclassifiedExpanded ? t('hosts.unclassifiedHide') : t('hosts.unclassifiedReview')}
              </button>
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={unclassifiedSaving}
                onClick={() => void handleConfirmUnclassified()}
              >
                {t('hosts.unclassifiedConfirmAll')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setUnclassifiedDismissed(true)}
              >
                {t('hosts.dismiss')}
              </button>
            </div>
          </div>
          <div className="muted-text" style={{ fontSize: 11.5, marginTop: 4 }}>
            {t('hosts.unclassifiedDesc')}
          </div>
          {unclassifiedExpanded && (
            <div className="unclassified-table">
              {unclassifiedHosts.map((item) => {
                const chosen = unclassifiedDraft[item.hostId] ?? item.suggestedEnvironment;
                return (
                  <div key={item.hostId} className="unclassified-row">
                    <div className="unclassified-host-info">
                      <span className={`env-dot env-dot-${chosen}`} />
                      <strong className="truncate">{item.label}</strong>
                      <span className="mono-xs muted-text">{item.address}</span>
                      {item.groupPath && <span className="mini-tag">{item.groupPath}</span>}
                      {item.reason && (
                        <span className="muted-text" style={{ fontSize: 11 }}>
                          {item.reason}
                        </span>
                      )}
                    </div>
                    <select
                      className="ui-select"
                      style={{ height: 26, fontSize: 12 }}
                      value={chosen}
                      onChange={(e) =>
                        setUnclassifiedDraft((prev) => ({
                          ...prev,
                          [item.hostId]: e.target.value as HostEnvironment,
                        }))
                      }
                    >
                      <option value="prod">{t('env.prod')}</option>
                      <option value="staging">{t('env.staging')}</option>
                      <option value="dev">{t('env.dev')}</option>
                      <option value="unknown">{t('env.unknown')}</option>
                    </select>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div ref={layoutRef} className="hosts-layout hosts-master-detail">
        <div className="hosts-group-tree">
          <div className="tree-section-head">
            <span>{t('hosts.rowGroups')}</span>
            <button
              type="button"
              className="icon-btn btn-compact"
              title={t('hosts.newGroup')}
              aria-label={t('hosts.newGroup')}
              onClick={() => openNewGroupModal()}
            >
              <Plus size={15} />
            </button>
          </div>
          <button
            className={`tree-item ${selectedGroupId === 'ALL' ? 'active' : ''} ${dragOverGroupId === 'ROOT' ? 'is-drop-target' : ''}`}
            aria-pressed={selectedGroupId === 'ALL'}
            data-group-drop-parent-id="ROOT"
            onClick={() => setSelectedGroupId('ALL')}
          >
            <Server size={14} />
            <span className="truncate">{t('hosts.allGroups')}</span>
            <span className="count-pill">{hosts.length}</span>
          </button>
          <button
            className={`tree-item ${selectedGroupId === 'UNGROUPED' ? 'active' : ''} ${dragOverGroupId === 'UNGROUPED' ? 'is-drop-target' : ''}`}
            aria-pressed={selectedGroupId === 'UNGROUPED'}
            data-host-drop-group-id="UNGROUPED"
            onClick={() => setSelectedGroupId('UNGROUPED')}
          >
            <Inbox size={14} />
            <span className="truncate">{t('hosts.ungrouped')}</span>
            <span className="count-pill">{hosts.filter((h) => !h.groupId).length}</span>
          </button>

          <div className="tree-divider" />
          {visibleTreeGroups.map(({ group: g, depth, hasChildren }) => {
            const hasAuth = Boolean(
              g.sshConfig.username || g.hasPassword || g.sshConfig.sshKeyId || g.sshConfig.identityId,
            );
            const isActiveGroup = selectedGroupId === g.id;
            const isCollapsed = collapsedGroupIds.has(g.id);
            const counts = groupHostCounts.get(g.id) ?? { direct: 0, total: 0 };
            return (
              <div
                key={g.id}
                className={`tree-item-row ${isActiveGroup ? 'is-active' : ''} ${dragOverGroupId === g.id ? 'is-drop-target' : ''}`}
                data-host-drop-group-id={g.id}
                data-group-drop-parent-id={g.id}
                onPointerDown={(e) => startGroupPointerDrag(e, g)}
                onContextMenu={(e) => openGroupMenu(g, e)}
                style={{ paddingLeft: Math.min(depth, 3) * 12 }}
              >
                {hasChildren && (
                  <button
                    type="button"
                    className="tree-collapse-btn"
                    aria-label={`${t(isCollapsed ? 'hosts.rowExpand' : 'hosts.rowCollapse')} ${g.label}`}
                    aria-expanded={!isCollapsed}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      handleToggleGroupCollapsed(g.id);
                    }}
                  >
                    {isCollapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
                  </button>
                )}
                <button
                  className={`tree-item ${isActiveGroup ? 'active' : ''}`}
                  aria-pressed={isActiveGroup}
                  title={g.label}
                  onClick={() => {
                    if (Date.now() < suppressNextRowClickRef.current) return;
                    setSelectedGroupId(g.id);
                  }}
                  onDoubleClick={() => openEditGroupModal(g)}
                >
                  {!hasChildren && <Folder size={14} />}
                  <span className="tree-group-name">
                    <span className="truncate">{g.label}</span>
                    {g.effectiveEnvironment && g.effectiveEnvironment !== 'unknown' && (
                      <span className={`host-env-label is-${g.effectiveEnvironment}`}>
                        {g.effectiveEnvironment.toUpperCase()}
                      </span>
                    )}
                    {g.effectiveProtectionMode && g.effectiveProtectionMode !== 'standard' && (
                      <span
                        className={`mini-tag ${g.effectiveProtectionMode === 'strict_readonly' ? 'text-danger' : ''}`}
                      >
                        {g.effectiveProtectionMode === 'strict_readonly' ? 'RO' : 'GD'}
                      </span>
                    )}
                    {hasAuth && (
                      <span
                        className="tree-group-key"
                        title={[
                          g.sshConfig.username ? `user=${g.sshConfig.username}` : '',
                          g.hasPassword ? 'password' : '',
                          g.sshConfig.sshKeyId ? 'key' : '',
                          g.sshConfig.identityId ? 'identity' : '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      >
                        <KeyRound size={12} />
                      </span>
                    )}
                  </span>
                  <span
                    className="count-pill"
                    title={
                      counts.total !== counts.direct
                        ? `${counts.direct} direct / ${counts.total} total`
                        : undefined
                    }
                  >
                    {counts.total}
                  </span>
                </button>
                <div className="tree-row-actions">
                  <button
                    type="button"
                    className="icon-btn"
                    title={t('hosts.rowMore')}
                    aria-label={`${t('hosts.rowMore')} · ${g.label}`}
                    aria-haspopup="dialog"
                    aria-expanded={groupContextMenu?.group.id === g.id}
                    onClick={(e) => openGroupMenu(g, e)}
                  >
                    <Ellipsis size={15} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        <div className="hosts-list-panel">
          <div className="hosts-list-tools">
            <div className="settings-search-box">
              <Search size={14} strokeWidth={1.7} />
              <input
                type="search"
                ref={searchInputRef}
                value={search}
                aria-label={t('hosts.searchPlaceholder')}
                placeholder={t('hosts.searchPlaceholder')}
                onChange={(e) => setSearch(e.target.value)}
              />
              {!search && <kbd className="ctx-kbd">⌘F</kbd>}
            </div>
            <button
              className={`btn-ghost hosts-filter-toggle ${filtering ? 'is-active' : ''}`}
              aria-label={t('hosts.filters')}
              title={t('hosts.filters')}
              {...toolButton('filters')}
            >
              <ListFilter size={15} />
              <span>{t('hosts.filters')}</span>
            </button>
            <button
              className="icon-btn"
              aria-label={t('hosts.viewOptions')}
              title={t('hosts.viewOptions')}
              {...toolButton('view')}
            >
              <SlidersHorizontal size={15} />
            </button>
            <button
              className="icon-btn"
              title={t('hosts.toggleDetails')}
              aria-label={t('hosts.toggleDetails')}
              aria-expanded={detailsOpen}
              onClick={() => setDetailsOpen(!detailsOpen)}
            >
              <PanelRight size={16} />
            </button>
            <Drawer
              open={tool === 'filters'}
              onClose={closeTool}
              ariaLabel={t('hosts.filters')}
              className="hosts-popover hosts-filters"
              animated={false}
              closeOnClickOutside
            >
              <div className="tag-filter-row">
                {filterOptions.map(([key, label]) => (
                  <button
                    key={key}
                    className={`tag-chip ${quickFilter === key ? 'active' : ''}`}
                    aria-pressed={quickFilter === key}
                    onClick={() => setQuickFilter(quickFilter === key ? 'all' : key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {(allTags.length > 0 || selectedTag) && (
                <label>
                  {t('hosts.filterTags')}
                  <select className="ui-select" value={selectedTag} onChange={(e) => setSelectedTag(e.target.value)}>
                    <option value="">{t('hosts.allTags')}</option>
                    {allTags.map((tg) => <option key={tg} value={tg}>#{tg}</option>)}
                  </select>
                </label>
              )}
            </Drawer>
            <Drawer
              open={tool === 'view'}
              onClose={closeTool}
              ariaLabel={t('hosts.viewOptions')}
              className="hosts-popover"
              animated={false}
              closeOnClickOutside
            >
              <label>
                {t('hosts.sortBy')}
                <select className="ui-select" value={sortMode} onChange={(e) => setSortMode(e.target.value as HostSortMode)}>
                  <option value="favorite_recent">{t('hosts.sortFavoriteRecent')}</option>
                  <option value="recent">{t('hosts.sortRecent')}</option>
                  <option value="name">{t('hosts.sortName')}</option>
                  <option value="env">{t('hosts.sortEnv')}</option>
                  <option value="address">{t('hosts.sortAddress')}</option>
                </select>
              </label>
              <div className="hosts-density-toggle" role="group" aria-label={t('hosts.viewOptions')}>
                <button
                  className="btn-ghost"
                  aria-pressed={listDensity === 'list'}
                  onClick={() => setListDensity('list')}
                >
                  <List size={14} /> {t('hosts.viewList')}
                </button>
                <button
                  className="btn-ghost"
                  aria-pressed={listDensity === 'cards'}
                  onClick={() => setListDensity('cards')}
                >
                  <LayoutGrid size={14} /> {t('hosts.viewCards')}
                </button>
              </div>
              <div className="context-menu-sep" />
              <button
                className="context-menu-item"
                disabled={probingHosts || filteredHosts.length === 0}
                onClick={() => { closeTool(); void handleProbeVisibleHosts(); }}
              >
                <Activity size={14} /> {probingHosts ? t('hosts.probing') : t('hosts.probeReachability')}
              </button>
              <button
                className="context-menu-item"
                aria-pressed={selecting}
                onClick={() => {
                  closeTool();
                  if (selecting) clearSelection();
                  else setSelectMode(true);
                }}
              >
                <CheckSquare size={14} /> {t('hosts.selectMode')}
              </button>
            </Drawer>
          </div>

          <div className="hosts-list-content">
            <div className="filter-bar">
            {selectedGroupObj && groupChildrenSet.has(selectedGroupObj.id) && (
              <label className="checkbox-inline hosts-subgroups-toggle">
                <input
                  type="checkbox"
                  checked={includeSubgroups}
                  onChange={(e) => setIncludeSubgroups(e.target.checked)}
                />
                <span>{t('hosts.includeSubgroups')}</span>
              </label>
            )}
            {filtering && (
              <div className="tag-filter-row">
                {quickFilter !== 'all' && (
                  <button className="tag-chip active" onClick={() => setQuickFilter('all')}>
                    {filterOptions.find(([key]) => key === quickFilter)?.[1]} <X size={12} />
                  </button>
                )}
                {selectedTag && (
                  <button className="tag-chip active" onClick={() => setSelectedTag('')}>
                    <span className="truncate">#{selectedTag}</span> <X size={12} />
                  </button>
                )}
              </div>
            )}
            {selecting && (
              <div className="hosts-batch-bar">
                <label className="checkbox-inline" style={{ fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={
                      filteredHosts.length > 0 &&
                      filteredHosts.every((h) => checkedHostIds.has(h.id))
                    }
                    onChange={(e) => {
                      if (e.target.checked) {
                        setCheckedHostIds(new Set(filteredHosts.map((h) => h.id)));
                      } else {
                        setCheckedHostIds(new Set());
                      }
                    }}
                  />
                  <span>
                    {t('sftp.selectedCount')} {checkedHostIds.size}
                  </span>
                </label>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  {onConnectHostsLayout && (
                    <>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={checkedHostIds.size === 0}
                        onClick={() => {
                          const selectedList = filteredHosts.filter((h) =>
                            checkedHostIds.has(h.id),
                          );
                          const allSelected =
                            selectedList.length > 0
                              ? selectedList
                              : hosts.filter((h) => checkedHostIds.has(h.id));
                          onConnectHostsLayout(allSelected, {
                            layout: 'grid',
                            title: `${allSelected.length} hosts`,
                          });
                        }}
                      >
                        <Zap size={11} style={{ verticalAlign: -2, marginRight: 3 }} />
                        {t('hosts.batchConnectSplit')}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={checkedHostIds.size === 0}
                        onClick={() => {
                          const selectedList = hosts.filter((h) => checkedHostIds.has(h.id));
                          onConnectHostsLayout(selectedList, {
                            layout: 'tabs',
                            title: `${selectedList.length} hosts`,
                          });
                        }}
                      >
                        {t('hosts.batchConnectTabs')}
                      </button>
                    </>
                  )}
                  {onOpenInCluster && (
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={checkedHostIds.size === 0}
                      onClick={() =>
                        onOpenInCluster({ hostIds: Array.from(checkedHostIds) })
                      }
                    >
                      <Play size={11} style={{ verticalAlign: -2, marginRight: 3 }} />
                      {t('hosts.openInCluster')}
                    </button>
                  )}
                  <select
                    className="ui-select"
                    style={{ height: 26, fontSize: 12 }}
                    disabled={checkedHostIds.size === 0}
                    aria-label={t('hosts.moveToGroup')}
                    value=""
                    onChange={(e) => {
                      const val = e.target.value;
                      if (!val) return;
                      void handleMoveHostsToGroup(
                        Array.from(checkedHostIds),
                        val === '__UNGROUPED__' ? null : val,
                      );
                    }}
                  >
                    <option value="">{t('hosts.moveToGroup')}…</option>
                    <option value="__UNGROUPED__">{t('hosts.ungrouped')}</option>
                    {orderedGroups.map(({ group: g, depth }) => (
                      <option key={g.id} value={g.id}>
                        {'  '.repeat(depth)}
                        {depth > 0 ? '↳ ' : ''}
                        {g.label}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className={`btn-secondary btn-xs ${batchSshOpen ? 'active' : ''}`}
                    disabled={checkedHostIds.size === 0}
                    onClick={() => {
                      setBatchSshOpen((v) => !v);
                      setBatchTagsOpen(false);
                      setBatchGovOpen(false);
                    }}
                  >
                    {t('hosts.batchSsh')}
                  </button>
                  <button
                    type="button"
                    className={`btn-secondary btn-xs ${batchTagsOpen ? 'active' : ''}`}
                    disabled={checkedHostIds.size === 0}
                    onClick={() => {
                      setBatchTagsOpen((v) => !v);
                      setBatchGovOpen(false);
                      setBatchSshOpen(false);
                    }}
                  >
                    {t('hosts.batchTags')}
                  </button>
                  <button
                    type="button"
                    className={`btn-secondary btn-xs ${batchGovOpen ? 'active' : ''}`}
                    disabled={checkedHostIds.size === 0}
                    onClick={() => {
                      setBatchGovOpen((v) => !v);
                      setBatchTagsOpen(false);
                      setBatchSshOpen(false);
                    }}
                  >
                    {t('hosts.batchGov')}
                  </button>
                  <button
                    type="button"
                    className="btn-danger-ghost btn-xs"
                    disabled={checkedHostIds.size === 0}
                    onClick={() => setBatchDeleteConfirmOpen(true)}
                  >
                    <Trash2 size={11} style={{ verticalAlign: -2, marginRight: 3 }} />
                    {t('hosts.delete')} ({checkedHostIds.size})
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={clearSelection}
                  >
                    {t('sftp.clearSelection')}
                  </button>
                </div>
              </div>
            )}
            {batchSshOpen && checkedHostIds.size > 0 && (
              <div className="hosts-batch-bar hosts-batch-ssh-grid">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  style={{ height: 26, fontSize: 12, width: 92 }}
                  placeholder={`${t('hosts.port')} (keep)`}
                  value={batchSshPort}
                  onChange={(e) => setBatchSshPort(e.target.value)}
                />
                <div className="batch-ssh-field">
                  <select
                    className="ui-select"
                    style={{ height: 26, fontSize: 12 }}
                    value={batchSshUserMode}
                    onChange={(e) =>
                      setBatchSshUserMode(e.target.value as 'keep' | 'set' | 'clear')
                    }
                  >
                    <option value="keep">
                      {t('hosts.username')}: {t('hosts.batchSshKeep')}
                    </option>
                    <option value="set">{t('hosts.username')}: Set…</option>
                    <option value="clear">
                      {t('hosts.username')}: {t('hosts.batchSshClear')}
                    </option>
                  </select>
                  {batchSshUserMode === 'set' && (
                    <input
                      style={{ height: 26, fontSize: 12, width: 110 }}
                      placeholder="root"
                      value={batchSshUser}
                      onChange={(e) => setBatchSshUser(e.target.value)}
                    />
                  )}
                </div>
                <div className="batch-ssh-field">
                  <select
                    className="ui-select"
                    style={{ height: 26, fontSize: 12 }}
                    value={batchSshKeyMode}
                    onChange={(e) =>
                      setBatchSshKeyMode(e.target.value as 'keep' | 'set' | 'clear')
                    }
                  >
                    <option value="keep">
                      {t('hosts.sshKey')}: {t('hosts.batchSshKeep')}
                    </option>
                    <option value="set">{t('hosts.sshKey')}: Set…</option>
                    <option value="clear">
                      {t('hosts.sshKey')}: {t('hosts.batchSshClear')}
                    </option>
                  </select>
                  {batchSshKeyMode === 'set' && (
                    <select
                      className="ui-select"
                      style={{ height: 26, fontSize: 12 }}
                      value={batchSshKeyId}
                      onChange={(e) => setBatchSshKeyId(e.target.value)}
                    >
                      <option value="">—</option>
                      {sshKeys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.label}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
                <div className="batch-ssh-field">
                  <select
                    className="ui-select"
                    style={{ height: 26, fontSize: 12 }}
                    value={batchSshIdentityMode}
                    onChange={(e) =>
                      setBatchSshIdentityMode(e.target.value as 'keep' | 'set' | 'clear')
                    }
                  >
                    <option value="keep">
                      {t('hosts.identity')}: {t('hosts.batchSshKeep')}
                    </option>
                    <option value="set">{t('hosts.identity')}: Set…</option>
                    <option value="clear">
                      {t('hosts.identity')}: {t('hosts.batchSshClear')}
                    </option>
                  </select>
                  {batchSshIdentityMode === 'set' && (
                    <select
                      className="ui-select"
                      style={{ height: 26, fontSize: 12 }}
                      value={batchSshIdentityId}
                      onChange={(e) => setBatchSshIdentityId(e.target.value)}
                    >
                      <option value="">—</option>
                      {identities.map((id) => (
                        <option key={id.id} value={id.id}>
                          {id.label}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
                <div className="batch-ssh-field">
                  <select
                    className="ui-select"
                    style={{ height: 26, fontSize: 12 }}
                    value={batchSshChainMode}
                    onChange={(e) =>
                      setBatchSshChainMode(e.target.value as 'keep' | 'set' | 'clear')
                    }
                  >
                    <option value="keep">
                      {t('hosts.jumpChain')}: {t('hosts.batchSshKeep')}
                    </option>
                    <option value="set">{t('hosts.jumpChain')}: Set…</option>
                    <option value="clear">
                      {t('hosts.jumpChain')}: {t('hosts.batchSshClear')}
                    </option>
                  </select>
                  {batchSshChainMode === 'set' && (
                    <select
                      className="ui-select"
                      style={{ height: 26, fontSize: 12 }}
                      value={batchSshChainId}
                      onChange={(e) => setBatchSshChainId(e.target.value)}
                    >
                      <option value="">—</option>
                      {hostChains.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.label}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
                <div className="batch-ssh-field">
                  <select
                    className="ui-select"
                    style={{ height: 26, fontSize: 12 }}
                    value={batchSshKeepaliveMode}
                    onChange={(e) =>
                      setBatchSshKeepaliveMode(e.target.value as 'keep' | 'set' | 'clear')
                    }
                  >
                    <option value="keep">Keepalive: {t('hosts.batchSshKeep')}</option>
                    <option value="set">Keepalive: Set…</option>
                    <option value="clear">Keepalive: {t('hosts.batchSshClear')}</option>
                  </select>
                  {batchSshKeepaliveMode === 'set' && (
                    <input
                      type="number"
                      min={0}
                      max={600}
                      style={{ height: 26, fontSize: 12, width: 68 }}
                      value={batchSshKeepalive}
                      onChange={(e) => setBatchSshKeepalive(e.target.value)}
                    />
                  )}
                </div>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => void handleApplyBatchSsh()}
                >
                  {t('hosts.batchApply')}
                </button>
              </div>
            )}
            {batchTagsOpen && checkedHostIds.size > 0 && (
              <div className="hosts-batch-bar" style={{ flexWrap: 'wrap', gap: 8 }}>
                <input
                  style={{ height: 26, fontSize: 12, flex: 1, minWidth: 140 }}
                  placeholder={t('hosts.batchAddTags')}
                  value={batchAddTagsText}
                  onChange={(e) => setBatchAddTagsText(e.target.value)}
                />
                <input
                  style={{ height: 26, fontSize: 12, flex: 1, minWidth: 140 }}
                  placeholder={t('hosts.batchRemoveTags')}
                  value={batchRemoveTagsText}
                  onChange={(e) => setBatchRemoveTagsText(e.target.value)}
                />
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => void handleApplyBatchTags()}
                >
                  {t('hosts.batchApply')}
                </button>
              </div>
            )}
            {batchGovOpen && checkedHostIds.size > 0 && (
              <div className="hosts-batch-bar" style={{ flexWrap: 'wrap', gap: 8 }}>
                <select
                  className="ui-select"
                  style={{ height: 26, fontSize: 12 }}
                  value={batchGovEnv}
                  onChange={(e) =>
                    setBatchGovEnv(e.target.value as '__KEEP__' | '' | HostEnvironment)
                  }
                >
                  <option value="__KEEP__">{t('env.label')}: —</option>
                  <option value="">{t('env.inherit')}</option>
                  <option value="prod">{t('env.prod')}</option>
                  <option value="staging">{t('env.staging')}</option>
                  <option value="dev">{t('env.dev')}</option>
                  <option value="unknown">{t('env.unknown')}</option>
                </select>
                <select
                  className="ui-select"
                  style={{ height: 26, fontSize: 12 }}
                  value={batchGovProt}
                  onChange={(e) =>
                    setBatchGovProt(e.target.value as '__KEEP__' | '' | HostProtectionMode)
                  }
                >
                  <option value="__KEEP__">{t('protect.label')}: —</option>
                  <option value="">{t('protect.inherit')}</option>
                  <option value="standard">{t('protect.standard')}</option>
                  <option value="guarded">{t('protect.guarded')}</option>
                  <option value="strict_readonly">{t('protect.strictReadonly')}</option>
                </select>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => void handleApplyBatchGovernance()}
                >
                  {t('hosts.batchApply')}
                </button>
              </div>
            )}
          </div>

          {filteredHosts.length === 0 ? (
            <div className="empty-state muted-text">
              {hosts.length === 0 ? t('hosts.empty') : t('hosts.noMatches')}
              {(filtering || search) && (
                <button className="btn-ghost" onClick={() => {
                  setSearch('');
                  setQuickFilter('all');
                  setSelectedTag('');
                }}>
                  {t('hosts.resetSearch')}
                </button>
              )}
            </div>
          ) : (
            <VirtualizedFileList
              ref={hostListRef}
              className={`host-rows-list ${listDensity === 'cards' ? 'is-cards' : ''}`}
              items={filteredHosts}
              virtualizeThreshold={listDensity === 'cards' ? Infinity : 80}
              rowHeight={56}
              fallbackViewportHeight={560}
              getKey={(h) => h.id}
              renderRow={(h, hostIdx) => {
                const env = inferHostEnv(h);
                const isSel = selectedHost?.id === h.id;
                const isChecked = checkedHostIds.has(h.id);
                const chain = h.sshConfig.hostChainId
                  ? chainMap.get(h.sshConfig.hostChainId)
                  : undefined;
                const liveSessions = activeSessionsByHost.get(h.id) ?? [];
                const probe = probeResults[h.id];
                return (
                  <div
                    key={h.id}
                    ref={(el) => {
                      if (el) {
                        hostRowRefs.current.set(h.id, el);
                        if (pendingFocusId.current === h.id) {
                          pendingFocusId.current = null;
                          el.focus({preventScroll: true});
                        }
                      } else hostRowRefs.current.delete(h.id);
                    }}
                    role="listitem"
                    aria-posinset={hostIdx + 1}
                    aria-setsize={filteredHosts.length}
                    tabIndex={isSel || (!selectedHost && hostIdx === 0) ? 0 : -1}
                    className={`host-row-item ${isSel ? 'is-selected' : ''} ${isChecked ? 'is-checked' : ''}`}
                    onPointerDown={(e) => startHostPointerDrag(e, h)}
                    onClick={(e) => {
                      if (Date.now() < suppressNextRowClickRef.current) return;
                      if (e.shiftKey) {
                        const rangeIds = selectHostRange(
                          filteredHosts.map((item) => item.id),
                          lastClickedHostIdRef.current ?? selectedHostId,
                          h.id,
                        );
                        setCheckedHostIds((prev) => {
                          const next = new Set(prev);
                          for (const rid of rangeIds) next.add(rid);
                          return next;
                        });
                        setSelectedHostId(h.id);
                        lastClickedHostIdRef.current = h.id;
                      } else if (e.metaKey || e.ctrlKey || selectMode) {
                        toggleHostChecked(h.id);
                        setSelectedHostId(h.id);
                        lastClickedHostIdRef.current = h.id;
                      } else {
                        setSelectedHostId(h.id);
                        lastClickedHostIdRef.current = h.id;
                      }
                    }}
                    onDoubleClick={(e) => {
                      if (!selectMode && !(e.target as Element).closest('button, input')) onConnectHost(h);
                    }}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                      if (document.querySelector('.modal-backdrop, .hosts-page [role="dialog"]')) return;
                      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
                        e.preventDefault();
                        if (filteredHosts.length === 0) return;
                        let nextIdx = hostIdx;
                        if (e.key === 'ArrowDown') nextIdx = (hostIdx + 1) % filteredHosts.length;
                        else if (e.key === 'ArrowUp') nextIdx = (hostIdx - 1 + filteredHosts.length) % filteredHosts.length;
                        else if (e.key === 'Home') nextIdx = 0;
                        else if (e.key === 'End') nextIdx = filteredHosts.length - 1;
                        const nextHost = filteredHosts[nextIdx];
                        setSelectedHostId(nextHost.id);
                        const nextEl = hostRowRefs.current.get(nextHost.id);
                        pendingFocusId.current = nextEl ? null : nextHost.id;
                        if (virtualizeHosts) hostListRef.current?.scrollToIndex(nextIdx);
                        nextEl?.focus({preventScroll: true});
                        if (!virtualizeHosts) nextEl?.scrollIntoView({ block: 'nearest' });
                      } else if (e.key === 'Enter') {
                        e.preventDefault();
                        if (selectMode) {
                          toggleHostChecked(h.id);
                        } else {
                          onConnectHost(h);
                        }
                      } else if (e.key === ' ') {
                        e.preventDefault();
                        if (selectMode) {
                          toggleHostChecked(h.id);
                        } else {
                          setSelectedHostId(h.id);
                        }
                      } else if ((e.key === 'e' || e.key === 'E') && !e.shiftKey) {
                        e.preventDefault();
                        void openEditHostModal(h);
                      }
                    }}
                    onContextMenu={(e) => openHostMenu(h, e)}
                  >
                    <div className="host-row-main">
                      {(selectMode || checkedHostIds.size > 0) && (
                        <input
                          type="checkbox"
                          aria-label={h.label}
                          checked={isChecked}
                          onClick={(e) => e.stopPropagation()}
                          onChange={() => toggleHostChecked(h.id)}
                          style={{ marginRight: 2, flexShrink: 0 }}
                        />
                      )}
                      <button
                        type="button"
                        className="icon-btn btn-compact"
                        aria-pressed={h.isFavorite}
                        title={h.isFavorite ? t('hosts.unfavorite') : t('hosts.favoritePin')}
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleToggleFavorite(h);
                        }}
                      >
                        <Star
                          size={14}
                          fill={h.isFavorite ? 'currentColor' : 'none'}
                          style={{ color: h.isFavorite ? 'var(--ui-warn)' : 'var(--ui-text-muted)' }}
                        />
                      </button>
                      <div className="host-row-text">
                        <div className="host-row-title">
                          <strong className="truncate" title={h.label}>{h.label}</strong>
                          {h.effectiveProtectionMode === 'strict_readonly' && (
                            <span className="protection-pill is-strict">
                              {t('protect.badgeStrict')}
                            </span>
                          )}
                          {h.effectiveProtectionMode === 'guarded' && (
                            <span className="protection-pill is-guarded">
                              {t('protect.badgeGuarded')}
                            </span>
                          )}
                          {h.owner && <span className="mini-tag">{h.owner}</span>}
                          {(selectedGroupId === 'ALL' || includeSubgroups) &&
                            h.groupId &&
                            h.groupId !== selectedGroupId &&
                            groupMap.get(h.groupId) && (
                              <span className="mini-tag">{groupMap.get(h.groupId)}</span>
                            )}
                          {chain && (
                            <span className="mini-tag">{t('hosts.rowJump')} ×{chain.hopHostIds.length}</span>
                          )}
                          {h.sshConfig.proxy && (
                            <span className="mini-tag">{h.sshConfig.proxy.proxyType}</span>
                          )}
                        </div>
                        <div
                          className="mono-xs muted-text host-row-addr"
                          title={`${h.sshConfig.username ? `${h.sshConfig.username}@` : ''}${h.address}:${h.port}`}
                        >
                          {h.sshConfig.username ? `${h.sshConfig.username}@` : ''}
                          {h.address}:{h.port}
                        </div>
                      </div>
                    </div>
                    {liveSessions.length > 0 && (
                      <button
                        type="button"
                        className="host-live-pill"
                        aria-label={t('hosts.focusActiveSession')}
                        title={t('hosts.focusActiveSession')}
                        onClick={(e) => {
                          e.stopPropagation();
                          onFocusSession?.(liveSessions[0].sessionId);
                        }}
                      >
                        <span className="status-dot status-running" />
                        <span className="host-live-text">{t('hosts.activeSessionsBadge')}</span>
                        {liveSessions.length > 1 ? ` ×${liveSessions.length}` : ''}
                      </button>
                    )}
                    {probe && (
                      <span
                        className={`host-probe-pill ${
                          probe.reachable
                            ? (probe.latencyMs ?? 0) > 150
                              ? 'is-slow'
                              : 'is-ok'
                            : 'is-fail'
                        }`}
                        title={[
                          probe.via ? `via ${probe.via}` : '',
                          probe.sshBanner ?? '',
                          probe.error ?? '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      >
                        {probe.reachable ? `${probe.latencyMs ?? 1}ms` : '✕'}
                      </span>
                    )}
                    <span className={`host-env-label is-${env}`}>
                      {env === 'unknown' ? t('hosts.rowUnknown') : env.toUpperCase()}
                    </span>
                    <div className="host-row-hover-actions">
                      <button
                        type="button"
                        className="btn-ghost btn-xs host-row-connect"
                        title={t('hosts.connect')}
                        aria-label={`${t('hosts.connect')} · ${h.label}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onConnectHost(h);
                        }}
                      >
                        <Terminal size={14} />
                        <span>{t('hosts.connect')}</span>
                      </button>
                      <button
                        type="button"
                        className="icon-btn btn-compact"
                        title={t('hosts.rowMore')}
                        aria-label={`${t('hosts.rowMore')} · ${h.label}`}
                        aria-haspopup="dialog"
                        aria-expanded={contextMenu?.host.id === h.id}
                        onClick={(e) => openHostMenu(h, e)}
                      >
                        <Ellipsis size={15} />
                      </button>
                    </div>
                  </div>
                );
              }}
            />
          )}
          </div>
        </div>

        {compact ? (
          <Dialog
            open={detailsOpen}
            onClose={() => { setContextMenu(null); setDetailsOpen(false); }}
            animated={false}
            ariaLabel={t('hosts.toggleDetails')}
            backdropClassName="hosts-details-backdrop"
            cardClassName="hosts-details-card"
          >
            {inspector}
          </Dialog>
        ) : inspector}
      </div>
        </>
      )}

      {/* Host Create / Edit Modal */}
      {hostModalOpen && (
        <Dialog
          open
          dirty={isHostDirty}
          closeOnBackdrop={!saveHostAction.pending}
          closeOnEscape={!saveHostAction.pending}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setHostModalOpen(false)}
          ariaLabelledBy="hosts-edit-modal-title"
          cardClassName="modal-card modal-lg"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleSaveHost(e)}>
              <div className="modal-header">
                <h3 id="hosts-edit-modal-title">{editingHostId ? t('hosts.edit') : t('hosts.newHost')}</h3>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={t('auth.cancel')}
                  disabled={saveHostAction.pending}
                  onClick={requestClose}
                >
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.label')}</span>
                    <input
                      required
                      value={hLabel}
                      onChange={(e) => setHLabel(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.group')}</span>
                    <select value={hGroupId} onChange={(e) => setHGroupId(e.target.value)}>
                      <option value="">{t('hosts.noneOption')}</option>
                      {groups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.address')}</span>
                    <input
                      required
                      value={hAddress}
                      onChange={(e) => setHAddress(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.port')}</span>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={hPort}
                      onChange={(e) => setHPort(Number(e.target.value) || 22)}
                    />
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>
                      {t('env.label')}
                      {mergedPreview?.fieldSources.environment && (
                        <small className="provenance-badge">
                          {mergedPreview.fieldSources.environment}
                        </small>
                      )}
                    </span>
                    <select
                      value={hEnvironment}
                      onChange={(e) => setHEnvironment(e.target.value as '' | HostEnvironment)}
                    >
                      <option value="">{t('env.inherit')}</option>
                      <option value="prod">{t('env.prod')}</option>
                      <option value="staging">{t('env.staging')}</option>
                      <option value="dev">{t('env.dev')}</option>
                      <option value="unknown">{t('env.unknown')}</option>
                    </select>
                  </label>
                  <label className="form-row">
                    <span>
                      {t('protect.label')}
                      {mergedPreview?.fieldSources.protectionMode && (
                        <small className="provenance-badge">
                          {mergedPreview.fieldSources.protectionMode}
                        </small>
                      )}
                    </span>
                    <select
                      value={hProtectionMode}
                      onChange={(e) =>
                        setHProtectionMode(e.target.value as '' | HostProtectionMode)
                      }
                    >
                      <option value="">{t('protect.inherit')}</option>
                      <option value="standard">{t('protect.standard')}</option>
                      <option value="guarded">{t('protect.guarded')}</option>
                      <option value="strict_readonly">{t('protect.strictReadonly')}</option>
                    </select>
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.owner')}</span>
                    <input
                      placeholder={t('hosts.ownerPlaceholder')}
                      value={hOwner}
                      onChange={(e) => setHOwner(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.purpose')}</span>
                    <input
                      placeholder={t('hosts.purposePlaceholder')}
                      value={hPurpose}
                      onChange={(e) => setHPurpose(e.target.value)}
                    />
                  </label>
                </div>
                <label className="form-row">
                  <span>{t('hosts.notes')}</span>
                  <textarea
                    rows={2}
                    placeholder={t('hosts.notesPlaceholder')}
                    value={hNotes}
                    onChange={(e) => setHNotes(e.target.value)}
                  />
                </label>
                <label className="checkbox-inline" style={{ fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={hIsFavorite}
                    onChange={(e) => setHIsFavorite(e.target.checked)}
                  />
                  <span>{t('hosts.favoritePin')}</span>
                </label>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>
                      {t('hosts.username')}
                      {mergedPreview?.fieldSources.username && (
                        <small className="provenance-badge">
                          {mergedPreview.fieldSources.username}
                        </small>
                      )}
                    </span>
                    <input
                      value={hUsername}
                      placeholder={mergedPreview?.username ?? ''}
                      onChange={(e) => setHUsername(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.identity')}</span>
                    <select
                      value={hIdentityId}
                      onChange={(e) => setHIdentityId(e.target.value)}
                    >
                      <option value="">{t('hosts.noneOption')}</option>
                      {identities.map((id) => (
                        <option key={id.id} value={id.id}>
                          {id.label} ({id.username})
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>
                      {t('hosts.password')}
                      {mergedPreview?.fieldSources.password && (
                        <small className="provenance-badge">
                          {mergedPreview.fieldSources.password}
                        </small>
                      )}
                    </span>
                    <input
                      type="password"
                      value={hPassword}
                      placeholder={
                        hHasPassword && !hClearPassword
                          ? t('hosts.passwordSet')
                          : mergedPreview?.hasPassword
                            ? `Inherited (${mergedPreview.fieldSources.password ?? 'group'})`
                            : ''
                      }
                      onChange={(e) => {
                        setHPassword(e.target.value);
                        if (e.target.value) setHClearPassword(false);
                      }}
                    />
                    {hHasPassword && (
                      <label className="checkbox-row" style={{ marginTop: 4 }}>
                        <input
                          type="checkbox"
                          checked={hClearPassword}
                          onChange={(e) => {
                            setHClearPassword(e.target.checked);
                            if (e.target.checked) setHPassword('');
                          }}
                        />
                        <span className="muted-text" style={{ fontSize: 11.5 }}>
                          {t('hosts.clearPassword')}
                        </span>
                      </label>
                    )}
                  </label>
                  <label className="form-row">
                    <span>
                      {t('hosts.sshKey')}
                      {mergedPreview?.fieldSources.sshKeyId && (
                        <small className="provenance-badge">
                          {mergedPreview.fieldSources.sshKeyId}
                        </small>
                      )}
                    </span>
                    <div className="vault-form-row">
                      <select
                        style={{ flex: 1 }}
                        value={hKeyId}
                        onChange={(e) => setHKeyId(e.target.value)}
                      >
                        <option value="">{t('hosts.noneOption')}</option>
                        {sshKeys.map((k) => (
                          <option key={k.id} value={k.id}>
                            {k.label} ({k.keyType})
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        onClick={() => void handleQuickPickKeyFile('host')}
                      >
                        <FolderOpen size={12} />
                        <span>{t('common.pickKeyFile')}</span>
                      </button>
                    </div>
                  </label>
                </div>

                {pendingKeyPick?.target === 'host' && (
                  <div className="info-card form-grid">
                    <div className="mono-xs muted-text">{pendingKeyPick.path}</div>
                    {keyPickErr && <InlineBanner tone="error" className="warn-box">{keyPickErr}</InlineBanner>}
                    <div className="vault-form-row">
                      <input
                        type="password"
                        value={pendingKeyPass}
                        placeholder={t('keychain.passphrase')}
                        onChange={(e) => setPendingKeyPass(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={() =>
                          void importAndBindPickedKey(
                            pendingKeyPick.path,
                            'host',
                            pendingKeyPass || null,
                          )
                        }
                      >
                        OK
                      </button>
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        onClick={() => {
                          setPendingKeyPick(null);
                          setKeyPickErr(null);
                        }}
                      >
                        {t('auth.cancel')}
                      </button>
                    </div>
                  </div>
                )}
                {!pendingKeyPick && keyPickErr && hostModalOpen && (
                  <div className="err-box">{keyPickErr}</div>
                )}

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.keepalive')}</span>
                    <input
                      type="number"
                      min={0}
                      max={600}
                      value={hKeepalive}
                      onChange={(e) => setHKeepalive(Number(e.target.value) || 0)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.tags')}</span>
                    <input
                      value={hTags}
                      placeholder="prod, web"
                      onChange={(e) => setHTags(e.target.value)}
                    />
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.proxyType')}</span>
                    <select
                      value={hProxyType}
                      onChange={(e) => setHProxyType(e.target.value as '' | ProxyType)}
                    >
                      <option value="">{t('hosts.proxyNone')}</option>
                      <option value="http">HTTP CONNECT</option>
                      <option value="socks5">SOCKS5</option>
                      <option value="socks4">SOCKS4</option>
                    </select>
                  </label>
                  <div />
                </div>

                {hProxyType && (
                  <div className="info-card">
                    <div className="form-split-2">
                      <label className="form-row">
                        <span>{t('hosts.proxyHost')}</span>
                        <input
                          required
                          value={hProxyHost}
                          onChange={(e) => setHProxyHost(e.target.value)}
                        />
                      </label>
                      <label className="form-row">
                        <span>{t('hosts.proxyPort')}</span>
                        <input
                          type="number"
                          value={hProxyPort}
                          onChange={(e) => setHProxyPort(Number(e.target.value) || 1080)}
                        />
                      </label>
                    </div>
                    {hProxyType !== 'socks4' && (
                      <div className="form-split-2">
                        <label className="form-row">
                          <span>{t('hosts.proxyUser')}</span>
                          <input
                            value={hProxyUser}
                            onChange={(e) => setHProxyUser(e.target.value)}
                          />
                        </label>
                        <label className="form-row">
                          <span>{t('hosts.proxyPass')}</span>
                          <input
                            type="password"
                            value={hProxyPass}
                            onChange={(e) => setHProxyPass(e.target.value)}
                          />
                        </label>
                      </div>
                    )}
                  </div>
                )}

                <label className="form-row">
                  <span>
                    {t('hosts.proxyCommand')}
                    {mergedPreview?.fieldSources.proxyCommand && (
                      <em className="source-badge">{mergedPreview.fieldSources.proxyCommand}</em>
                    )}
                  </span>
                  <input
                    className="mono-xs"
                    value={hProxyCommand}
                    placeholder="e.g. cloudflared access ssh --hostname %h  /  nc %h %p"
                    onChange={(e) => setHProxyCommand(e.target.value)}
                  />
                </label>

                {proxyTemplates.length > 0 && (
                  <label className="form-row">
                    <span>{t('cloud.proxyTemplatesLabel')}</span>
                    <select
                      aria-label={t('cloud.proxyTemplatesLabel')}
                      value=""
                      onChange={(e) => {
                        const tpl = proxyTemplates.find((item) => item.id === e.target.value);
                        if (!tpl) return;
                        setHProxyCommand(tpl.proxyCommand);
                        if (!hAddress.trim()) {
                          setHAddress(tpl.addressHint);
                        }
                        setInfoMsg(t('cloud.proxyTemplateApplied'));
                      }}
                    >
                      <option value="">{t('cloud.proxyTemplatePlaceholder')}</option>
                      {proxyTemplates.map((tpl) => (
                        <option key={tpl.id} value={tpl.id}>
                          {tpl.label} {tpl.cliAvailable ? '✓' : `(${tpl.cliBinary})`}
                        </option>
                      ))}
                    </select>
                  </label>
                )}

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.startupSnippet')}</span>
                    <select
                      value={hStartupSnippetId}
                      onChange={(e) => setHStartupSnippetId(e.target.value)}
                    >
                      <option value="">{t('hosts.noneOption')}</option>
                      {snippets.map((sn) => (
                        <option key={sn.id} value={sn.id}>
                          {sn.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.jumpChain')}</span>
                    <select
                      value={hChainId}
                      onChange={(e) => setHChainId(e.target.value)}
                    >
                      <option value="">{t('hosts.noneOption')}</option>
                      {hostChains.map((ch) => (
                        <option key={ch.id} value={ch.id}>
                          {ch.label} ({ch.hopHostIds.length} hops)
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <label className="form-row">
                  <span>{t('auth.identityAgent')}</span>
                  <select
                    value={hIdentityAgent}
                    onChange={(e) => setHIdentityAgent(e.target.value)}
                  >
                    <option value="">Inherit / System Default</option>
                    {sshAgents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.label} {a.available ? '✓' : '(not running)'}
                      </option>
                    ))}
                  </select>
                </label>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.hostKeyAlias')}</span>
                    <input
                      value={hHostKeyAlias}
                      placeholder="optional alias for known_hosts"
                      onChange={(e) => setHHostKeyAlias(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.charset')}</span>
                    <input
                      list="flip-charset-presets"
                      value={hCharset}
                      placeholder="UTF-8"
                      onChange={(e) => setHCharset(e.target.value)}
                    />
                    <datalist id="flip-charset-presets">
                      <option value="UTF-8" />
                      <option value="GBK" />
                      <option value="GB18030" />
                      <option value="ISO-8859-1" />
                      <option value="EUC-JP" />
                    </datalist>
                  </label>
                </div>

                <label className="form-row">
                  <span>{t('hosts.proxyCommand')}</span>
                  <input
                    className="mono-xs"
                    value={gProxyCommand}
                    placeholder="e.g. cloudflared access ssh --hostname %h  /  nc %h %p"
                    onChange={(e) => setGProxyCommand(e.target.value)}
                  />
                </label>

                <label className="form-row">
                  <span>{t('hosts.envVariables')}</span>
                  <textarea
                    rows={3}
                    className="mono-xs"
                    value={hEnvVarsText}
                    placeholder={'LANG=en_US.UTF-8\nAPP_ENV=prod'}
                    onChange={(e) => setHEnvVarsText(e.target.value)}
                  />
                </label>

                <div className="info-card form-grid">
                  <SettingRow label={t('mosh.enable')}>
                    {(labelId) => (
                      <Switch
                        checked={hMoshEnabled}
                        ariaLabelledBy={labelId}
                        onChange={setHMoshEnabled}
                      />
                    )}
                  </SettingRow>
                  {hMoshEnabled && (
                    <>
                      {moshAvail && !moshAvail.available && (
                        <InlineBanner tone="warn" className="warn-box mono-xs">{t('mosh.notInstalled')}</InlineBanner>
                      )}
                      <div className="form-split-2">
                        <label className="form-row">
                          <span>{t('mosh.predict')}</span>
                          <select
                            value={hMoshPredict}
                            onChange={(e) =>
                              setHMoshPredict(e.target.value as 'adaptive' | 'always' | 'never')
                            }
                          >
                            <option value="adaptive">Adaptive</option>
                            <option value="always">Always</option>
                            <option value="never">Never</option>
                          </select>
                        </label>
                        <label className="form-row">
                          <span>{t('mosh.portRange')}</span>
                          <input
                            value={hMoshPortRange}
                            placeholder="60000:61000"
                            onChange={(e) => setHMoshPortRange(e.target.value)}
                          />
                        </label>
                      </div>
                      <label className="form-row">
                        <span>{t('mosh.serverBin')}</span>
                        <input
                          value={hMoshServerBin}
                          placeholder="/usr/local/bin/mosh-server"
                          onChange={(e) => setHMoshServerBin(e.target.value)}
                        />
                      </label>
                    </>
                  )}
                </div>

                <div className="info-card form-grid">
                  <strong style={{ fontSize: 12 }}>{t('tmux.hostConfigTitle')}</strong>
                  <div className="form-split-2">
                    <label className="form-row">
                      <span>{t('tmux.autoAttachMode')}</span>
                      <select
                        value={hTmuxAutoAttach}
                        onChange={(e) => setHTmuxAutoAttach(e.target.value as TmuxAutoAttachMode)}
                      >
                        <option value="off">{t('tmux.autoAttachOff')}</option>
                        <option value="prompt">{t('tmux.autoAttachPrompt')}</option>
                        <option value="attach_or_create">{t('tmux.autoAttachOrCreate')}</option>
                      </select>
                    </label>
                    <label className="form-row">
                      <span>{t('tmux.defaultSessionName')}</span>
                      <input
                        value={hTmuxDefaultSession}
                        placeholder="ops"
                        onChange={(e) => setHTmuxDefaultSession(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="form-split-2">
                    <label className="form-row">
                      <span>{t('tmux.socketName')}</span>
                      <input
                        value={hTmuxSocketName}
                        placeholder="default"
                        onChange={(e) => setHTmuxSocketName(e.target.value)}
                      />
                    </label>
                    <label className="form-row">
                      <span>{t('tmux.binaryPath')}</span>
                      <input
                        value={hTmuxBinaryPath}
                        placeholder="/opt/homebrew/bin/tmux"
                        onChange={(e) => setHTmuxBinaryPath(e.target.value)}
                      />
                    </label>
                  </div>
                </div>

                <div className="checkbox-group">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={hIdentitiesOnly}
                      onChange={(e) => setHIdentitiesOnly(e.target.checked)}
                    />
                    <span>{t('hosts.identitiesOnly')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={hStrictKh}
                      onChange={(e) => setHStrictKh(e.target.checked)}
                    />
                    <span>{t('hosts.strictHostKey')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={hAutoReconnect}
                      onChange={(e) => setHAutoReconnect(e.target.checked)}
                    />
                    <span>{t('hosts.autoReconnect')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={hMultiplexingEnabled}
                      onChange={(e) => setHMultiplexingEnabled(e.target.checked)}
                    />
                    <span>{t('hosts.multiplexing')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={hAgentForwarding}
                      onChange={(e) => setHAgentForwarding(e.target.checked)}
                    />
                    <span className={hAgentForwarding ? 'text-danger' : ''}>
                      {t('hosts.agentForwarding')}
                    </span>
                  </label>
                </div>
                {hostModalTestResult && (
                  <div
                    className={hostModalTestResult.ok ? 'ok-box mono-xs' : 'err-box mono-xs'}
                    style={{ marginTop: 8, padding: '7px 10px', wordBreak: 'break-word' }}
                  >
                    {hostModalTestResult.ok ? '✓ ' : '✕ '}
                    {hostModalTestResult.detail}
                  </div>
                )}
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ marginRight: 'auto', display: 'inline-flex', alignItems: 'center', gap: 5 }}
                  disabled={hostModalTesting || !hAddress.trim()}
                  onClick={() => void handleTestModalHost()}
                >
                  <Activity size={13} />
                  <span>
                    {hostModalTesting
                      ? t('hosts.testingConnection')
                      : editingHostId && !isHostDirty
                        ? t('hosts.testConnectionAuth')
                        : t('hosts.testConnection')}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={saveHostAction.pending}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={saveHostAction.pending}>
                  {saveHostAction.pending ? t('common.saving') : t('settings.save')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}

      {/* Group Create / Edit Modal with Unified Auth (Username / Password / SSH Key / Agent) */}
      {groupModalOpen && (
        <Dialog
          open
          dirty={isGroupDirty}
          closeOnBackdrop={!saveGroupAction.pending}
          closeOnEscape={!saveGroupAction.pending}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setGroupModalOpen(false)}
          ariaLabelledBy="hosts-group-modal-title"
          cardClassName="modal-card modal-md"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleSaveGroup(e)}>
              <div className="modal-header">
                <h3 id="hosts-group-modal-title">{editingGroupId ? `${t('hosts.editGroup')} — ${gLabel}` : t('hosts.newGroup')}</h3>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={t('auth.cancel')}
                  disabled={saveGroupAction.pending}
                  onClick={requestClose}
                >
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <div className="muted-text" style={{ fontSize: 12 }}>
                  {t('hosts.groupAuthHint')}
                </div>
                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.label')}</span>
                    <input
                      required
                      autoFocus
                      value={gLabel}
                      onChange={(e) => setGLabel(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.parentGroup')}</span>
                    <select value={gParentId} onChange={(e) => setGParentId(e.target.value)}>
                      <option value="">{t('hosts.noneOption')}</option>
                      {orderedGroups
                        .filter(({ group: g }) => g.id !== editingGroupId)
                        .map(({ group: g, depth }) => (
                          <option key={g.id} value={g.id}>
                            {'  '.repeat(depth)}
                            {depth > 0 ? '↳ ' : ''}
                            {g.label}
                          </option>
                        ))}
                    </select>
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('env.label')}</span>
                    <select
                      value={gEnvironment}
                      onChange={(e) => setGEnvironment(e.target.value as '' | HostEnvironment)}
                    >
                      <option value="">{t('env.inherit')}</option>
                      <option value="prod">{t('env.prod')}</option>
                      <option value="staging">{t('env.staging')}</option>
                      <option value="dev">{t('env.dev')}</option>
                      <option value="unknown">{t('env.unknown')}</option>
                    </select>
                  </label>
                  <label className="form-row">
                    <span>{t('protect.label')}</span>
                    <select
                      value={gProtectionMode}
                      onChange={(e) =>
                        setGProtectionMode(e.target.value as '' | HostProtectionMode)
                      }
                    >
                      <option value="">{t('protect.inherit')}</option>
                      <option value="standard">{t('protect.standard')}</option>
                      <option value="guarded">{t('protect.guarded')}</option>
                      <option value="strict_readonly">{t('protect.strictReadonly')}</option>
                    </select>
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.username')}</span>
                    <input
                      value={gUsername}
                      placeholder="root / ubuntu / deploy"
                      onChange={(e) => setGUsername(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.password')}</span>
                    <input
                      type="password"
                      value={gPassword}
                      placeholder={gHasPassword && !gClearPassword ? t('hosts.passwordSet') : ''}
                      onChange={(e) => {
                        setGPassword(e.target.value);
                        if (e.target.value) setGClearPassword(false);
                      }}
                    />
                    {gHasPassword && (
                      <label className="checkbox-row" style={{ marginTop: 4 }}>
                        <input
                          type="checkbox"
                          checked={gClearPassword}
                          onChange={(e) => {
                            setGClearPassword(e.target.checked);
                            if (e.target.checked) setGPassword('');
                          }}
                        />
                        <span className="muted-text" style={{ fontSize: 11.5 }}>
                          {t('hosts.clearPassword')}
                        </span>
                      </label>
                    )}
                  </label>
                </div>

                <label className="form-row">
                  <span>{t('hosts.sshKey')}</span>
                  <div className="vault-form-row">
                    <select
                      style={{ flex: 1 }}
                      value={gKeyId}
                      onChange={(e) => setGKeyId(e.target.value)}
                    >
                      <option value="">{t('hosts.noneOption')}</option>
                      {sshKeys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.label} ({k.keyType})
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => void handleQuickPickKeyFile('group')}
                    >
                      <FolderOpen size={12} />
                      <span>{t('common.pickKeyFile')}</span>
                    </button>
                  </div>
                </label>

                {pendingKeyPick?.target === 'group' && (
                  <div className="info-card form-grid">
                    <div className="mono-xs muted-text">{pendingKeyPick.path}</div>
                    {keyPickErr && <InlineBanner tone="error" className="warn-box">{keyPickErr}</InlineBanner>}
                    <div className="vault-form-row">
                      <input
                        type="password"
                        value={pendingKeyPass}
                        placeholder={t('keychain.passphrase')}
                        onChange={(e) => setPendingKeyPass(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={() =>
                          void importAndBindPickedKey(
                            pendingKeyPick.path,
                            'group',
                            pendingKeyPass || null,
                          )
                        }
                      >
                        OK
                      </button>
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        onClick={() => {
                          setPendingKeyPick(null);
                          setKeyPickErr(null);
                        }}
                      >
                        {t('auth.cancel')}
                      </button>
                    </div>
                  </div>
                )}
                {!pendingKeyPick && keyPickErr && (
                  <div className="err-box">{keyPickErr}</div>
                )}

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.identity')}</span>
                    <select
                      value={gIdentityId}
                      onChange={(e) => setGIdentityId(e.target.value)}
                    >
                      <option value="">{t('hosts.noneOption')}</option>
                      {identities.map((id) => (
                        <option key={id.id} value={id.id}>
                          {id.label} ({id.username})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="form-row">
                    <span>{t('auth.identityAgent')}</span>
                    <select
                      value={gIdentityAgent}
                      onChange={(e) => setGIdentityAgent(e.target.value)}
                    >
                      <option value="">Auto (Inherit / System)</option>
                      {sshAgents.map((a) => (
                        <option key={a.id} value={a.id === 'auto' ? '' : a.id}>
                          {a.label}
                          {a.available ? '' : ' (not detected)'}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.keepalive')}</span>
                    <input
                      type="number"
                      min={0}
                      max={600}
                      value={gKeepalive}
                      onChange={(e) => setGKeepalive(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('hosts.charset')}</span>
                    <input
                      list="flip-charset-presets"
                      value={gCharset}
                      placeholder="UTF-8"
                      onChange={(e) => setGCharset(e.target.value)}
                    />
                  </label>
                </div>

                <label className="form-row">
                  <span>{t('hosts.proxyCommand')}</span>
                  <input
                    className="mono-xs"
                    value={gProxyCommand}
                    placeholder="e.g. cloudflared access ssh --hostname %h  /  nc %h %p"
                    onChange={(e) => setGProxyCommand(e.target.value)}
                  />
                </label>

                <label className="form-row">
                  <span>{t('hosts.envVariables')}</span>
                  <textarea
                    rows={2}
                    className="mono-xs"
                    value={gEnvVarsText}
                    placeholder={'LANG=en_US.UTF-8\nTZ=Asia/Shanghai'}
                    onChange={(e) => setGEnvVarsText(e.target.value)}
                  />
                </label>

                <div className="info-card form-grid">
                  <strong style={{ fontSize: 12 }}>{t('tmux.hostConfigTitle')}</strong>
                  <div className="form-split-2">
                    <label className="form-row">
                      <span>{t('tmux.autoAttachMode')}</span>
                      <select
                        value={gTmuxAutoAttach}
                        onChange={(e) => setGTmuxAutoAttach(e.target.value as TmuxAutoAttachMode)}
                      >
                        <option value="off">{t('tmux.autoAttachOff')}</option>
                        <option value="prompt">{t('tmux.autoAttachPrompt')}</option>
                        <option value="attach_or_create">{t('tmux.autoAttachOrCreate')}</option>
                      </select>
                    </label>
                    <label className="form-row">
                      <span>{t('tmux.defaultSessionName')}</span>
                      <input
                        value={gTmuxDefaultSession}
                        placeholder="ops"
                        onChange={(e) => setGTmuxDefaultSession(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="form-split-2">
                    <label className="form-row">
                      <span>{t('tmux.socketName')}</span>
                      <input
                        value={gTmuxSocketName}
                        placeholder="default"
                        onChange={(e) => setGTmuxSocketName(e.target.value)}
                      />
                    </label>
                    <label className="form-row">
                      <span>{t('tmux.binaryPath')}</span>
                      <input
                        value={gTmuxBinaryPath}
                        placeholder="/opt/homebrew/bin/tmux"
                        onChange={(e) => setGTmuxBinaryPath(e.target.value)}
                      />
                    </label>
                  </div>
                </div>

                {editingGroupId && (
                  <label className="checkbox-row info-card" style={{ padding: '8px 10px' }}>
                    <input
                      type="checkbox"
                      checked={gApplyToMembers}
                      onChange={(e) => setGApplyToMembers(e.target.checked)}
                    />
                    <span style={{ fontSize: 12 }}>{t('hosts.groupApplyMembers')}</span>
                  </label>
                )}
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={saveGroupAction.pending}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={saveGroupAction.pending}>
                  {saveGroupAction.pending ? t('common.saving') : t('settings.save')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}

      {/* Jump Chains Manager Modal (§6.8) */}
      {chainsOpen && (
        <Dialog
          open
          dirty={isChainDirty}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setChainsOpen(false)}
          ariaLabelledBy="hosts-chains-modal-title"
          cardClassName="modal-card modal-lg"
        >
          {(_phase, requestClose) => (
            <>
            <div className="modal-header">
              <h3 id="hosts-chains-modal-title">{t('chains.title')}</h3>
              <button
                type="button"
                className="icon-btn"
                aria-label={t('auth.cancel')}
                onClick={requestClose}
              >
                <X size={14} />
              </button>
            </div>
            <div className="modal-body form-grid">
              {hostChains.length === 0 ? (
                <div className="muted-text">{t('chains.empty')}</div>
              ) : (
                <div className="entity-list">
                  {hostChains.map((ch) => {
                    const hopNames = ch.hopHostIds.map(
                      (id) => hosts.find((h) => h.id === id)?.label ?? id.slice(0, 8),
                    );
                    return (
                      <div key={ch.id} className="history-row">
                        <div className="history-row-main">
                          <strong>{ch.label}</strong>
                          <div className="muted-text mono">{hopNames.join(' → ')} → [Target]</div>
                        </div>
                        <div className="sftp-row-actions">
                          <button
                            className="btn-ghost btn-xs"
                            onClick={() => {
                              const nextHops = [...ch.hopHostIds];
                              setCEditId(ch.id);
                              setCLabel(ch.label);
                              setCHops(nextHops);
                              setChainInitialSnapshot(
                                JSON.stringify({
                                  cEditId: ch.id,
                                  cLabel: ch.label,
                                  cHops: nextHops,
                                }),
                              );
                            }}
                          >
                            {t('hosts.edit')}
                          </button>
                          <button
                            className="btn-danger-ghost btn-xs"
                            onClick={() =>
                              void deleteHostChain(ch.id)
                                .then(onRefresh)
                                .catch((err) =>
                                  setErrorMsg((err as FlipErrorPayload)?.detail || String(err)),
                                )
                            }
                          >
                            {t('hosts.delete')}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              <form
                className="form-grid"
                style={{ borderTop: '1px solid var(--ui-border)', paddingTop: 12 }}
                onSubmit={async (e) => {
                  e.preventDefault();
                  setErrorMsg(null);
                  try {
                    await saveHostChain(cEditId, cLabel, cHops);
                    setCEditId(null);
                    setCLabel('');
                    setCHops([]);
                    setChainInitialSnapshot(
                      JSON.stringify({ cEditId: null, cLabel: '', cHops: [] as string[] }),
                    );
                    await onRefresh();
                  } catch (err) {
                    setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
                  }
                }}
              >
                <label className="form-row">
                  <span>{t('chains.name')}</span>
                  <input
                    required
                    value={cLabel}
                    placeholder="Prod Bastion Chain"
                    onChange={(e) => setCLabel(e.target.value)}
                  />
                </label>

                <div className="sftp-path-bar">
                  <select
                    className="ui-select"
                    style={{ flex: 1 }}
                    value={cNextHop}
                    onChange={(e) => setCNextHop(e.target.value)}
                  >
                    <option value="">{t('chains.addHop')}</option>
                    {hosts
                      .filter((h) => !cHops.includes(h.id))
                      .map((h) => (
                        <option key={h.id} value={h.id}>
                          {h.label} ({h.address}:{h.port})
                        </option>
                      ))}
                  </select>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={!cNextHop || cHops.length >= 8}
                    onClick={() => {
                      if (cNextHop && !cHops.includes(cNextHop) && cHops.length < 8) {
                        setCHops([...cHops, cNextHop]);
                        setCNextHop('');
                      }
                    }}
                  >
                    + Hop
                  </button>
                </div>

                {cHops.length > 0 && (
                  <div className="tag-filter-row">
                    {cHops.map((hid, idx) => (
                      <span key={hid} className="sftp-session-pill">
                        <span>
                          {idx + 1}. {hosts.find((h) => h.id === hid)?.label ?? hid.slice(0, 8)}
                        </span>
                        {idx > 0 && (
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            title="Move left"
                            onClick={() => {
                              const next = [...cHops];
                              [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
                              setCHops(next);
                            }}
                          >
                            ←
                          </button>
                        )}
                        {idx < cHops.length - 1 && (
                          <button
                            type="button"
                            className="btn-ghost btn-xs"
                            title="Move right"
                            onClick={() => {
                              const next = [...cHops];
                              [next[idx], next[idx + 1]] = [next[idx + 1], next[idx]];
                              setCHops(next);
                            }}
                          >
                            →
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-ghost btn-xs"
                          onClick={() => setCHops(cHops.filter((x) => x !== hid))}
                        >
                          <X size={12} />
                        </button>
                      </span>
                    ))}
                  </div>
                )}

                <div className="modal-footer" style={{ padding: 0 }}>
                  {cEditId && (
                    <button
                      type="button"
                      className="btn-ghost"
                      onClick={() => {
                        setCEditId(null);
                        setCLabel('');
                        setCHops([]);
                        setChainInitialSnapshot(
                          JSON.stringify({ cEditId: null, cLabel: '', cHops: [] as string[] }),
                        );
                      }}
                    >
                      {t('auth.cancel')}
                    </button>
                  )}
                  <button
                    type="submit"
                    className="btn-primary"
                    disabled={!cLabel.trim() || cHops.length === 0}
                  >
                    {t('settings.save')}
                  </button>
                </div>
              </form>
            </div>
            </>
          )}
        </Dialog>
      )}

      {/* ~/.ssh/config Import Wizard Modal */}
      {importOpen && (
        <Dialog
          open
          onClose={() => setImportOpen(false)}
          ariaLabelledBy="hosts-import-modal-title"
          cardClassName="modal-card modal-lg"
        >
            <div className="modal-header">
              <h3 id="hosts-import-modal-title">{t('import.title')}</h3>
              <button className="icon-btn" onClick={() => setImportOpen(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="modal-body form-grid">
              <div className="vault-form-row">
                <input
                  value={importPath}
                  placeholder={t('import.pathPlaceholder')}
                  onChange={(e) => setImportPath(e.target.value)}
                />
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    void pickLocalPath({
                      title: t('import.title'),
                      defaultDir: importPath.trim() || '~/.ssh',
                      directoryOnly: false,
                      showHidden: true,
                    })
                      .then((picked) => {
                        if (picked) setImportPath(picked);
                      })
                      .catch(() => {});
                  }}
                >
                  <FolderOpen size={12} />
                  <span>{t('common.browse')}</span>
                </button>
                <button
                  className="btn-secondary"
                  disabled={importBusy}
                  onClick={() => void handleScanConfig()}
                >
                  {t('import.scan')}
                </button>
              </div>

              {importPreview && (
                <>
                  <div className="muted-text mono-xs">{importPreview.sourcePath}</div>

                  {importPreview.warnings.length > 0 && (
                    <InlineBanner tone="warn" className="warn-box">
                      <strong>
                        {t('import.warnings')} ({importPreview.warnings.length})
                      </strong>
                      <ul className="warn-list">
                        {importPreview.warnings.map((w, idx) => (
                          <li key={idx}>
                            [{w.directive}
                            {w.host ? ` · ${w.host}` : ''}] {w.message}
                          </li>
                        ))}
                      </ul>
                    </InlineBanner>
                  )}

                  {importPreview.detectedKeyPaths.length > 0 && (
                    <div className="info-card">
                      <strong>{t('import.keyMode')}</strong>
                      <label className="checkbox-row">
                        <input
                          type="radio"
                          name="key-mode"
                          checked={importKeyMode === 'file_ref'}
                          onChange={() => setImportKeyMode('file_ref')}
                        />
                        <span>{t('import.keyFileRef')}</span>
                      </label>
                      <label className="checkbox-row">
                        <input
                          type="radio"
                          name="key-mode"
                          checked={importKeyMode === 'embedded'}
                          onChange={() => setImportKeyMode('embedded')}
                        />
                        <span>{t('import.keyEmbedded')}</span>
                      </label>
                    </div>
                  )}

                  {importPreview.hosts.some((h) => Boolean(h.duplicateMatch)) && (
                    <label className="form-row" style={{ marginBottom: 8 }}>
                      <span>{t('hosts.sshDupStrategy')}</span>
                      <select
                        value={importDupStrategy}
                        onChange={(e) =>
                          setImportDupStrategy(e.target.value as SshImportDuplicateStrategy)
                        }
                      >
                        <option value="skip">{t('hosts.sshDupSkip')}</option>
                        <option value="merge">{t('hosts.sshDupMerge')}</option>
                        <option value="overwrite">{t('hosts.sshDupOverwrite')}</option>
                      </select>
                    </label>
                  )}

                  <div className="import-host-list">
                    {importPreview.hosts.map((h) => (
                      <div key={h.alias} className="import-host-row" style={{ alignItems: 'flex-start' }}>
                        <input
                          type="checkbox"
                          checked={Boolean(importSelected[h.alias])}
                          onChange={(e) =>
                            setImportSelected((prev) => ({
                              ...prev,
                              [h.alias]: e.target.checked,
                            }))
                          }
                        />
                        <div className="import-host-meta" style={{ flex: 1 }}>
                          <strong>{h.alias}</strong>
                          <span className="mono-xs muted-text">
                            {h.username ? `${h.username}@` : ''}
                            {h.address}:{h.port}
                          </span>
                          {h.duplicateMatch && (
                            <span
                              className="tag-pill"
                              style={{ color: 'var(--ui-warn)', borderColor: 'var(--ui-warn)' }}
                              title={`Matches existing host "${h.duplicateMatch.existingLabel}" (${h.duplicateMatch.existingAddress}:${h.duplicateMatch.existingPort})${h.duplicateMatch.diffFields.length ? ` · Diff: ${h.duplicateMatch.diffFields.join(', ')}` : ''}`}
                            >
                              {h.duplicateMatch.matchKind === 'label'
                                ? t('hosts.sshDupBadgeLabel')
                                : t('hosts.sshDupBadgeEndpoint')}
                              {h.duplicateMatch.diffFields.length > 0
                                ? ` (${h.duplicateMatch.diffFields.join(', ')})`
                                : ''}
                            </span>
                          )}
                          {h.duplicateMatch && (
                            <select
                              className="ui-select"
                              style={{ height: 22, fontSize: 11 }}
                              value={importPerAliasStrategy[h.alias] ?? importDupStrategy}
                              onChange={(e) =>
                                setImportPerAliasStrategy((prev) => ({
                                  ...prev,
                                  [h.alias]: e.target.value as SshImportDuplicateStrategy,
                                }))
                              }
                            >
                              <option value="skip">{t('hosts.sshDupShortSkip')}</option>
                              <option value="merge">{t('hosts.sshDupShortMerge')}</option>
                              <option value="overwrite">{t('hosts.sshDupShortOverwrite')}</option>
                            </select>
                          )}
                          {h.proxyJump.length > 0 && (
                            <span className="tag-pill">
                              ProxyJump: {h.proxyJump.join(' → ')}
                            </span>
                          )}
                          {h.proxyCommand && (
                            <span className="tag-pill" title={h.proxyCommand}>
                              ProxyCommand
                            </span>
                          )}
                          {h.forwards.length > 0 && (
                            <span className="tag-pill">
                              {h.forwards.length} forward(s)
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}

              {importResult && (
                <div className="ok-box">
                  {t('import.done')}: +{importResult.hostsImported} new
                  {importResult.hostsMerged ? `, ${importResult.hostsMerged} merged` : ''}
                  {importResult.hostsOverwritten
                    ? `, ${importResult.hostsOverwritten} overwritten`
                    : ''}
                  {importResult.hostsSkipped ? `, ${importResult.hostsSkipped} skipped` : ''},{' '}
                  {importResult.keysImported} keys, {importResult.chainsCreated} chains,{' '}
                  {importResult.forwardsCreated} forwards.
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button className="btn-ghost" onClick={() => setImportOpen(false)}>
                {t('settings.close')}
              </button>
              <button
                className="btn-primary"
                disabled={importBusy || !importPreview || importPreview.hosts.length === 0}
                onClick={() => void handleApplyImport()}
              >
                {t('import.apply')}
              </button>
            </div>
        </Dialog>
      )}

      {/* Termius CSV One-Click Import Modal */}
      {termiusOpen && (
        <Dialog
          open
          onClose={() => setTermiusOpen(false)}
          ariaLabelledBy="hosts-termius-modal-title"
          cardClassName="modal-card modal-lg"
        >
            <div className="modal-header">
              <h3 id="hosts-termius-modal-title">{t('data.termiusTitle')}</h3>
              <button className="icon-btn" onClick={() => setTermiusOpen(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="modal-body form-grid">
              {errorMsg && <div className="err-box">{errorMsg}</div>}
              <div className="vault-form-row">
                <input
                  value={termiusPath}
                  placeholder="~/Downloads/termius_export.csv"
                  onChange={(e) => {
                    setTermiusPath(e.target.value);
                    setTermiusPreview(null);
                  }}
                />
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    void pickLocalPath({
                      title: t('data.termiusTitle'),
                      defaultDir: '~/Downloads',
                      directoryOnly: false,
                      showHidden: true,
                    })
                      .then((picked) => {
                        if (picked) {
                          setTermiusPath(picked);
                          void handlePreviewTermiusCsv(picked);
                        }
                      })
                      .catch(() => {});
                  }}
                >
                  <FolderOpen size={12} />
                  <span>{t('common.browse')}</span>
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={termiusBusy || !termiusPath.trim()}
                  onClick={() => void handlePreviewTermiusCsv()}
                >
                  {t('data.termiusPreview')}
                </button>
              </div>

              {termiusPreview && (
                <>
                  <div className="muted-text" style={{ fontSize: 12 }}>
                    {termiusPreview.totalRows} host row(s) · {termiusPreview.newGroups.length} new group(s)
                    {termiusPreview.unsupportedRows > 0
                      ? ` · ${termiusPreview.unsupportedRows} unsupported protocol skipped`
                      : ''}
                  </div>
                  {termiusPreview.newGroups.length > 0 && (
                    <div className="tag-filter-row">
                      {termiusPreview.newGroups.map((gp) => (
                        <span key={gp} className="mini-tag">
                          + {gp}
                        </span>
                      ))}
                    </div>
                  )}
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={termiusSkipExisting}
                      onChange={(e) => {
                        const skip = e.target.checked;
                        setTermiusSkipExisting(skip);
                        const nextSel: Record<number, boolean> = {};
                        for (const h of termiusPreview.hosts) {
                          nextSel[h.rowIndex] = h.supported && (!skip || !h.alreadyExists);
                        }
                        setTermiusSelected(nextSel);
                      }}
                    />
                    <span>{t('data.termiusSkipExisting')}</span>
                  </label>
                  <div className="import-list">
                    {termiusPreview.hosts.map((h) => (
                      <label key={h.rowIndex} className="import-row">
                        <input
                          type="checkbox"
                          disabled={!h.supported}
                          checked={Boolean(termiusSelected[h.rowIndex])}
                          onChange={(e) =>
                            setTermiusSelected((prev) => ({
                              ...prev,
                              [h.rowIndex]: e.target.checked,
                            }))
                          }
                        />
                        <div className="import-row-info">
                          <strong>{h.label}</strong>
                          {h.groupPath && <span className="mini-tag">{h.groupPath}</span>}
                          <span className="mono-xs">
                            {h.username ? `${h.username}@` : ''}
                            {h.address}:{h.port}
                          </span>
                          {!h.supported && (
                            <span className="tag-pill text-danger">{h.protocol}</span>
                          )}
                          {h.alreadyExists && <span className="mini-tag">exists</span>}
                          {h.hasPassword && <span className="mini-tag">password</span>}
                        </div>
                      </label>
                    ))}
                  </div>
                </>
              )}

              {termiusResult && (
                <div className="ok-box">
                  {t('import.done')}: +{termiusResult.createdGroups} groups, +
                  {termiusResult.importedHosts} hosts, ~{termiusResult.updatedHosts} updated,{' '}
                  {termiusResult.skippedHosts} skipped.
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button className="btn-ghost" onClick={() => setTermiusOpen(false)}>
                {t('settings.close')}
              </button>
              <button
                className="btn-primary"
                disabled={
                  termiusBusy ||
                  !termiusPreview ||
                  Object.values(termiusSelected).every((v) => !v)
                }
                onClick={() => void handleApplyTermiusCsv()}
              >
                {t('data.termiusApply')} (
                {Object.values(termiusSelected).filter(Boolean).length})
              </button>
            </div>
        </Dialog>
      )}

      {/* Batch Delete Confirmation Modal */}
      <ConfirmDialog
        open={batchDeleteConfirmOpen}
        title={`${t('hosts.delete')} (${checkedHostIds.size})`}
        message={t('hosts.batchDeleteConfirm')}
        targetSummary={
          <div className="diff-list" style={{ maxHeight: 160 }}>
            {Array.from(checkedHostIds).map((id) => {
              const h = hostMap.get(id);
              return (
                <div key={id} className="diff-row mono-xs">
                  <strong>{h?.label ?? id}</strong>
                  <span className="muted-text">{h?.address}</span>
                </div>
              );
            })}
          </div>
        }
        confirmLabel={`${t('hosts.delete')} (${checkedHostIds.size})`}
        pendingLabel={t('confirm.deleting')}
        cancelLabel={t('auth.cancel')}
        onCancel={() => setBatchDeleteConfirmOpen(false)}
        onConfirm={handleConfirmBatchDelete}
      />

      {/* Single Host / Group Delete Confirmation Modal */}
      <ConfirmDialog
        open={deleteConfirmTarget !== null}
        title={t('confirm.deleteTitle')}
        message={t('confirm.deleteIrreversible')}
        targetSummary={
          deleteConfirmTarget ? (
            deleteConfirmTarget.kind === 'host' ? (
              <div className="diff-row mono-xs">
                <strong>{deleteConfirmTarget.host.label}</strong>
                <span className="muted-text">
                  {deleteConfirmTarget.host.address}:{deleteConfirmTarget.host.port}
                </span>
              </div>
            ) : (
              <div className="diff-row mono-xs">
                <strong>{deleteConfirmTarget.group.label}</strong>
              </div>
            )
          ) : null
        }
        confirmLabel={t('hosts.delete')}
        pendingLabel={t('confirm.deleting')}
        cancelLabel={t('auth.cancel')}
        onCancel={() => setDeleteConfirmTarget(null)}
        onConfirm={async () => {
          if (!deleteConfirmTarget) return;
          setErrorMsg(null);
          if (deleteConfirmTarget.kind === 'host') {
            await deleteHost(deleteConfirmTarget.host.id);
          } else {
            const { id } = deleteConfirmTarget.group;
            await deleteGroup(id);
            if (selectedGroupId === id) setSelectedGroupId('ALL');
          }
          setDeleteConfirmTarget(null);
          await onRefresh();
        }}
      />

      {/* Floating Right-Click Context Menu on Host Rows */}
      {hostCtxMenuPresence.mounted && retainedContextMenu && (
        <Drawer
          open={Boolean(contextMenu)}
          externalPhase={hostCtxMenuPresence.phase}
          onClose={() => setContextMenu(null)}
          modal={false}
          closeOnClickOutside
          autoFocus={retainedContextMenu.keyboard}
          restoreFocus={retainedContextMenu.keyboard}
          ariaLabel={retainedContextMenu.host.label}
          className="context-menu-popover anim-popover"
          style={{
            left: retainedContextMenu.x,
            top: retainedContextMenu.y,
            maxHeight: `calc(100vh - ${retainedContextMenu.y + 8}px)`,
          }}
        >
          {(activeSessionsByHost.get(retainedContextMenu.host.id)?.length ?? 0) > 0 && (
            <button
              type="button"
              className="context-menu-item"
              style={{ color: 'var(--ui-ok, #3fb950)' }}
              onClick={() => {
                const live = activeSessionsByHost.get(retainedContextMenu.host.id)?.[0];
                setContextMenu(null);
                if (live) onFocusSession?.(live.sessionId);
              }}
            >
              <Zap size={13} />
              <span>{t('hosts.focusActiveSession')}</span>
            </button>
          )}
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              onConnectHost(target);
            }}
          >
            <Terminal size={13} />
            <span>{t('hosts.connect')}</span>
          </button>
          {onOpenHostInSplit && (
            <>
              <button
                type="button"
                className="context-menu-item"
                onClick={() => {
                  const target = retainedContextMenu.host;
                  setContextMenu(null);
                  onOpenHostInSplit(target, 'horizontal');
                }}
              >
                <Columns2 size={13} />
                <span>{t('hosts.openInSplitRight')}</span>
              </button>
              <button
                type="button"
                className="context-menu-item"
                onClick={() => {
                  const target = retainedContextMenu.host;
                  setContextMenu(null);
                  onOpenHostInSplit(target, 'vertical');
                }}
              >
                <Rows2 size={13} />
                <span>{t('hosts.openInSplitDown')}</span>
              </button>
            </>
          )}
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              onOpenSftpHost(target);
            }}
          >
            <FolderOpen size={13} />
            <span>{t('hosts.openSftp')}</span>
          </button>
          {onOpenTmuxHost && (
            <button
              type="button"
              className="context-menu-item"
              onClick={() => {
                const target = retainedContextMenu.host;
                setContextMenu(null);
                onOpenTmuxHost(target);
              }}
            >
              <Layers size={13} />
              <span>{t('tmux.title')}</span>
            </button>
          )}
          <div className="context-menu-sep" />
          <button
            type="button"
            className="context-menu-item"
            disabled={testingHostId !== null}
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              void handleTestInspectorHost(target);
            }}
          >
            <Activity size={13} />
            <span>{testingHostId ? t('hosts.testingConnection') : t('hosts.testConnection')}</span>
          </button>
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              void handleCopyHostEndpoint(target);
            }}
          >
            <Copy size={13} />
            <span>{t('hosts.copyEndpoint')}</span>
          </button>
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              void handleCopyHostSshCommand(target);
            }}
          >
            <Terminal size={13} />
            <span>{t('hosts.copySshCommand')}</span>
          </button>
          <div className="context-menu-sep" />
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              void openEditHostModal(target);
            }}
          >
            <Edit3 size={13} />
            <span>{t('hosts.edit')}</span>
            <kbd className="ctx-kbd">E</kbd>
          </button>
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = retainedContextMenu.host;
              setContextMenu(null);
              void openEditHostModal(target, true);
            }}
          >
            <Copy size={13} />
            <span>{t('hosts.duplicate')}</span>
          </button>
          <div className="context-menu-sep" />
          <div className="context-menu-section-label">
            <FolderInput size={11} />
            <span>{t('hosts.moveToGroup')}</span>
          </div>
          <div className="context-menu-group-scroll">
            <button
              type="button"
              className={`context-menu-item ${!retainedContextMenu.host.groupId ? 'is-current' : ''}`}
              onClick={() => void handleMoveHostsToGroup([retainedContextMenu.host.id], null)}
            >
              <span>{t('hosts.ungrouped')}</span>
            </button>
            {orderedGroups.map(({ group: g, depth }) => (
              <button
                key={g.id}
                type="button"
                className={`context-menu-item ${retainedContextMenu.host.groupId === g.id ? 'is-current' : ''}`}
                style={{ paddingLeft: 12 + depth * 10 }}
                onClick={() => void handleMoveHostsToGroup([retainedContextMenu.host.id], g.id)}
              >
                <span className="truncate">
                  {depth > 0 ? '↳ ' : ''}
                  {g.label}
                </span>
              </button>
            ))}
          </div>
          <div className="context-menu-sep" />
          <button
            type="button"
            className="context-menu-item is-danger"
            onClick={() => {
              const targetHost = retainedContextMenu.host;
              setContextMenu(null);
              setDeleteConfirmTarget({ kind: 'host', host: targetHost });
            }}
          >
            <Trash2 size={13} />
            <span>{t('hosts.delete')}</span>
          </button>
        </Drawer>
      )}

      {/* Floating Right-Click Context Menu on Group Tree Items (Termius-style + Split Layouts) */}
      {groupCtxMenuPresence.mounted && retainedGroupContextMenu && (() => {
        const g = retainedGroupContextMenu.group;
        const memberCount = getGroupMemberHosts(hosts, groups, g.id, includeSubgroups).length;
        return (
          <Drawer
            open={Boolean(groupContextMenu)}
            externalPhase={groupCtxMenuPresence.phase}
            onClose={() => setGroupContextMenu(null)}
            modal={false}
            closeOnClickOutside
            autoFocus={retainedGroupContextMenu.keyboard}
            restoreFocus={retainedGroupContextMenu.keyboard}
            ariaLabel={g.label}
            className="context-menu-popover context-menu-group-popover anim-popover"
            style={{
              left: retainedGroupContextMenu.x,
              top: retainedGroupContextMenu.y,
              maxHeight: `calc(100vh - ${retainedGroupContextMenu.y + 8}px)`,
            }}
          >
            <button
              type="button"
              className="context-menu-item is-primary-item"
              disabled={memberCount === 0}
              onClick={() => {
                setGroupContextMenu(null);
                handleConnectGroup(g, 'grid', includeSubgroups);
              }}
            >
              <Zap size={13} />
              <span>
                {t('hosts.quickConnectGroup')} ({memberCount})
              </span>
            </button>
            <div className="group-ctx-layout-row">
              <button
                type="button"
                className="btn-ghost btn-xs"
                disabled={memberCount === 0}
                onClick={() => {
                  setGroupContextMenu(null);
                  handleConnectGroup(g, 'grid', includeSubgroups);
                }}
              >
                <LayoutGrid size={11} />
                <span>{t('hosts.connectGrid')}</span>
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                disabled={memberCount === 0}
                onClick={() => {
                  setGroupContextMenu(null);
                  handleConnectGroup(g, 'horizontal', includeSubgroups);
                }}
              >
                <Columns2 size={11} />
                <span>{t('hosts.connectHorizontal')}</span>
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                disabled={memberCount === 0}
                onClick={() => {
                  setGroupContextMenu(null);
                  handleConnectGroup(g, 'vertical', includeSubgroups);
                }}
              >
                <Rows2 size={11} />
                <span>{t('hosts.connectVertical')}</span>
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                disabled={memberCount === 0}
                onClick={() => {
                  setGroupContextMenu(null);
                  handleConnectGroup(g, 'tabs', includeSubgroups);
                }}
              >
                <Terminal size={11} />
                <span>{t('hosts.connectTabs')}</span>
              </button>
            </div>
            <div className="context-menu-sep" />
            <button
              type="button"
              className="context-menu-item"
              onClick={() => {
                setGroupContextMenu(null);
                openEditGroupModal(g);
              }}
            >
              <Edit3 size={13} />
              <span>{t('hosts.editGroup')}</span>
              <kbd className="ctx-kbd">⇧E</kbd>
            </button>
            <button
              type="button"
              className="context-menu-item"
              onClick={() => {
                setGroupContextMenu(null);
                openNewGroupModal(g.id);
              }}
            >
              <FolderPlus size={13} />
              <span>{t('hosts.newSubgroup')}</span>
            </button>
            {onOpenInCluster && (
              <button
                type="button"
                className="context-menu-item"
                onClick={() => {
                  setGroupContextMenu(null);
                  onOpenInCluster({ groupId: g.id });
                }}
              >
                <Play size={13} />
                <span>{t('hosts.openInCluster')}</span>
              </button>
            )}
            <button
              type="button"
              className="context-menu-item"
              onClick={() => {
                setGroupContextMenu(null);
                setKnowledgeTarget({ scopeType: 'group', scopeId: g.id, label: g.label });
              }}
            >
              <BookOpen size={13} />
              <span>{t('knowledge.btn')}</span>
            </button>
            <div className="context-menu-sep" />
            <button
              type="button"
              className="context-menu-item"
              onClick={() =>
                setGroupContextMenu((cur) =>
                  cur
                    ? { ...cur, subpanel: cur.subpanel === 'move' ? 'none' : 'move' }
                    : null,
                )
              }
            >
              <FolderInput size={13} />
              <span style={{ flex: 1 }}>{t('hosts.moveGroupTo')}</span>
              <ChevronRight size={12} />
            </button>
            {retainedGroupContextMenu.subpanel === 'move' && (
              <div className="context-menu-group-scroll">
                <button
                  type="button"
                  className={`context-menu-item ${!g.parentGroupId ? 'is-current' : ''}`}
                  onClick={() => void handleMoveGroup(g.id, null)}
                >
                  <span>{t('hosts.rootLevel')}</span>
                </button>
                {orderedGroups
                  .filter(({ group: target }) => !isGroupSelfOrDescendant(groups, target.id, g.id))
                  .map(({ group: target, depth }) => (
                    <button
                      key={target.id}
                      type="button"
                      className={`context-menu-item ${g.parentGroupId === target.id ? 'is-current' : ''}`}
                      style={{ paddingLeft: 14 + depth * 10 }}
                      onClick={() => void handleMoveGroup(g.id, target.id)}
                    >
                      <span className="truncate">
                        {depth > 0 ? '↳ ' : ''}
                        {target.label}
                      </span>
                    </button>
                  ))}
              </div>
            )}
            <button
              type="button"
              className="context-menu-item"
              onClick={() =>
                setGroupContextMenu((cur) =>
                  cur
                    ? { ...cur, subpanel: cur.subpanel === 'copy' ? 'none' : 'copy' }
                    : null,
                )
              }
            >
              <Copy size={13} />
              <span style={{ flex: 1 }}>{t('hosts.copyGroupTo')}</span>
              <ChevronRight size={12} />
            </button>
            {retainedGroupContextMenu.subpanel === 'copy' && (
              <div className="group-ctx-copy-box">
                <label className="checkbox-inline" style={{ fontSize: 11.5 }}>
                  <input
                    type="checkbox"
                    checked={cloneIncludeHosts}
                    onChange={(e) => setCloneIncludeHosts(e.target.checked)}
                  />
                  <span>{t('hosts.copyGroupWithHosts')}</span>
                </label>
                <label className="checkbox-inline" style={{ fontSize: 11.5 }}>
                  <input
                    type="checkbox"
                    checked={cloneIncludeSubgroups}
                    onChange={(e) => setCloneIncludeSubgroups(e.target.checked)}
                  />
                  <span>{t('hosts.includeSubgroups')}</span>
                </label>
                <div className="context-menu-group-scroll">
                  <button
                    type="button"
                    className="context-menu-item"
                    onClick={() => void handleCloneGroup(g, null)}
                  >
                    <span>{t('hosts.rootLevel')}</span>
                  </button>
                  {orderedGroups.map(({ group: target, depth }) => (
                    <button
                      key={target.id}
                      type="button"
                      className="context-menu-item"
                      style={{ paddingLeft: 14 + depth * 10 }}
                      onClick={() => void handleCloneGroup(g, target.id)}
                    >
                      <span className="truncate">
                        {depth > 0 ? '↳ ' : ''}
                        {target.label}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}
            <div className="context-menu-sep" />
            <button
              type="button"
              className="context-menu-item is-danger"
              onClick={() => {
                setGroupContextMenu(null);
                setDeleteConfirmTarget({ kind: 'group', group: g });
              }}
            >
              <Trash2 size={13} />
              <span>{t('hosts.delete')}</span>
            </button>
          </Drawer>
        );
      })()}

      {/* Export Hosts Modal (~/.ssh/config, JSON, CSV) */}
      {exportOpen && (
        <Dialog
          open
          onClose={() => setExportOpen(false)}
          ariaLabelledBy="hosts-export-modal-title"
          cardClassName="modal-card modal-md"
        >
          <div className="modal-header">
            <h3 id="hosts-export-modal-title">{t('hosts.exportHosts')}</h3>
            <button
              type="button"
              className="icon-btn"
              onClick={() => setExportOpen(false)}
            >
              <X size={14} />
            </button>
          </div>
          <div className="modal-body form-grid">
            <div className="tag-filter-row">
              {(
                [
                  ['ssh_config', t('hosts.exportSshConfig'), '~/Downloads/flip-hosts.sshconfig'],
                  ['json', t('hosts.exportJson'), '~/Downloads/flip-hosts.json'],
                  ['csv', t('hosts.exportCsv'), '~/Downloads/flip-hosts.csv'],
                ] as const
              ).map(([fmt, lbl, defPath]) => (
                <button
                  key={fmt}
                  type="button"
                  className={`tag-chip ${exportFormat === fmt ? 'active' : ''}`}
                  onClick={() => {
                    setExportFormat(fmt);
                    setExportDestPath(defPath);
                  }}
                >
                  {lbl}
                </button>
              ))}
            </div>
            <label className="form-row">
              <span>Destination Path (0600, sanitized, zero secrets)</span>
              <div className="vault-form-row">
                <input
                  value={exportDestPath}
                  onChange={(e) => setExportDestPath(e.target.value)}
                />
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() =>
                    void pickLocalPath({ title: t('hosts.exportHosts'), directoryOnly: true }).then(
                      (dir) => {
                        if (!dir) return;
                        const ext =
                          exportFormat === 'ssh_config'
                            ? 'sshconfig'
                            : exportFormat;
                        setExportDestPath(`${dir.replace(/\/$/, '')}/flip-hosts.${ext}`);
                      },
                    )
                  }
                >
                  <FolderOpen size={12} />
                </button>
              </div>
            </label>
            {exportFormat === 'ssh_config' && exportSshPreview && (
              <pre
                className="snippet-preview mono-xs selectable"
                style={{ maxHeight: 220, overflow: 'auto', margin: 0 }}
              >
                {exportSshPreview}
              </pre>
            )}
          </div>
          <div className="modal-footer">
            {exportFormat === 'ssh_config' && (
              <button
                type="button"
                className="btn-secondary"
                style={{ marginRight: 'auto' }}
                onClick={() => void handleCopyExportSshConfig()}
              >
                <Copy size={12} style={{ verticalAlign: -2, marginRight: 5 }} />
                {t('hosts.copySshConfig')}
              </button>
            )}
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setExportOpen(false)}
            >
              {t('auth.cancel')}
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={exportBusy || !exportDestPath.trim()}
              onClick={() => void handleRunExportFile()}
            >
              <Download size={12} style={{ verticalAlign: -2, marginRight: 5 }} />
              {t('hosts.exportHosts')}
            </button>
          </div>
        </Dialog>
      )}

      {pointerDragGhost && (
        <div
          className="tab-drag-floating-ghost"
          style={{ left: pointerDragGhost.x, top: pointerDragGhost.y }}
        >
          <FolderInput size={12} />
          <span>{pointerDragGhost.label}</span>
        </div>
      )}

      <OpsKnowledgeModal
        target={knowledgeTarget}
        t={t}
        onClose={() => setKnowledgeTarget(null)}
      />

      <CloudImportModal
        open={cloudImportOpen}
        onClose={() => setCloudImportOpen(false)}
        onImported={(res) => {
          setInfoMsg(
            `${t('cloud.importDoneToast')}: +${res.hostsAdded} / ↻${res.hostsUpdated} (${res.groupName})`,
          );
          void onRefresh();
        }}
        t={t}
      />
    </div>
  );
};
