import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BookOpen,
  Box,
  CheckSquare,
  Copy,
  Cpu,
  Edit3,
  FileSpreadsheet,
  FolderInput,
  FolderOpen,
  GitBranch,
  Layers,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Star,
  Terminal,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import { inferHostEnv } from './Sidebar';
import { OpsKnowledgeModal } from './OpsKnowledgeModal';
import type {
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
  IdentityRecord,
  KeyStorageMode,
  MergedHostConfig,
  MoshAvailability,
  ProxyType,
  SerialConnectRequest,
  SerialPortInfo,
  SnippetRecord,
  SshAgentOption,
  SshConfigImportPreview,
  SshConfigImportResult,
  SshConnectRequest,
  SshImportDuplicateStrategy,
  SshKeyRecord,
  TailscaleDiscoveryResult,
  TermiusImportPreview,
  TermiusImportResult,
  TmuxAutoAttachMode,
} from '../types';
import {
  validateClientTmuxBinaryPath,
  validateClientTmuxSessionName,
  validateClientTmuxSocketName,
} from '../lib/tmuxHelpers';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { useAsyncAction } from '../lib/actionGuard';
import {
  applyGroupDefaultsToMembers,
  applySshConfigImport,
  applyTermiusCsvImport,
  batchDeleteHosts,
  batchMoveHostsToGroup,
  batchUpdateHostGovernance,
  batchUpdateHostTags,
  checkMoshAvailability,
  deleteGroup,
  deleteHost,
  deleteHostChain,
  discoverContainers,
  discoverTailscale,
  importSshKey,
  listSerialPorts,
  listSshAgents,
  listUnclassifiedHosts,
  pickLocalPath,
  previewSshConfigImport,
  previewTermiusCsvImport,
  resolveHostConfig,
  saveGroup,
  saveHost,
  saveHostChain,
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
import { Segmented, SettingRow, Switch } from './ui/Controls';

interface HostsViewProps {
  hosts: HostRecord[];
  groups: GroupRecord[];
  identities: IdentityRecord[];
  sshKeys: SshKeyRecord[];
  snippets: SnippetRecord[];
  hostChains: HostChainRecord[];
  lastQuickConnect: string | null;
  t: (key: I18nKey) => string;
  onRefresh: () => Promise<void>;
  onConnectHost: (host: HostRecord) => void;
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
  lastQuickConnect,
  t,
  onRefresh,
  onConnectHost,
  onConnectMoshHost,
  onConnectContainer,
  onConnectSerial,
  onOpenSftpHost,
  onOpenTmuxHost,
  onQuickConnect,
  onDismissQuickBanner,
}) => {
  const [viewMode, setViewMode] = useState<'hosts' | 'containers' | 'tailscale' | 'serial'>('hosts');
  const [quickInput, setQuickInput] = useState('');
  const [search, setSearch] = useState('');
  const [selectedGroupId, setSelectedGroupId] = useState<string>('ALL');
  const [selectedTag, setSelectedTag] = useState<string>('');
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const [inspectorConfig, setInspectorConfig] = useState<MergedHostConfig | null>(null);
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
  const [hostInitialSnapshot, setHostInitialSnapshot] = useState('');
  const [groupInitialSnapshot, setGroupInitialSnapshot] = useState('');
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
  const [dragOverGroupId, setDragOverGroupId] = useState<string | null>(null);
  const [contextMenu, setContextMenu] = useState<{
    host: HostRecord;
    x: number;
    y: number;
  } | null>(null);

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

  const isHostDirty =
    hostModalOpen &&
    JSON.stringify({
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
      hPassword,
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
      hKeepalive,
      hProxyType,
      hProxyHost,
      hProxyPort,
      hProxyUser,
      hProxyPass,
      hProxyCommand,
      hStartupSnippetId,
      hChainId,
      hTags,
      hHostKeyAlias,
      hCharset,
      hEnvVarsText,
    }) !== hostInitialSnapshot;

  const isGroupDirty =
    groupModalOpen &&
    JSON.stringify({
      gLabel,
      gParentId,
      gEnvironment,
      gProtectionMode,
      gUsername,
      gPassword,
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
    }) !== groupInitialSnapshot;

  const isChainDirty =
    chainsOpen &&
    JSON.stringify({ cEditId, cLabel, cHops }) !== chainInitialSnapshot;

  // Quick-pick encrypted key passphrase inline state (used inside Group/Host modals)
  const [pendingKeyPick, setPendingKeyPick] = useState<{
    path: string;
    target: 'group' | 'host';
  } | null>(null);
  const [pendingKeyPass, setPendingKeyPass] = useState('');
  const [keyPickErr, setKeyPickErr] = useState<string | null>(null);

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

  const filteredHosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return hosts.filter((h) => {
      if (selectedGroupId === 'UNGROUPED' && h.groupId) return false;
      if (selectedGroupId !== 'ALL' && selectedGroupId !== 'UNGROUPED' && h.groupId !== selectedGroupId) {
        return false;
      }
      if (selectedTag && !h.tags.includes(selectedTag)) return false;
      if (!q) return true;
      return (
        h.label.toLowerCase().includes(q) ||
        h.address.toLowerCase().includes(q) ||
        h.tags.some((tg) => tg.toLowerCase().includes(q)) ||
        (h.owner?.toLowerCase().includes(q) ?? false) ||
        (h.purpose?.toLowerCase().includes(q) ?? false) ||
        (h.notes?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [hosts, selectedGroupId, selectedTag, search]);

  const refreshContainers = useCallback(async () => {
    setContainersBusy(true);
    setErrorMsg(null);
    try {
      setContainers(await discoverContainers());
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setContainersBusy(false);
    }
  }, []);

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

  const openNewHostModal = (prefill?: { label?: string; address?: string; port?: number; username?: string }) => {
    const nextLabel = prefill?.label ?? '';
    const nextAddress = prefill?.address ?? '';
    const nextPort = prefill?.port ?? 22;
    const nextGroupId =
      selectedGroupId !== 'ALL' && selectedGroupId !== 'UNGROUPED' ? selectedGroupId : '';
    const nextUsername = prefill?.username ?? '';
    setErrorMsg(null);
    saveHostAction.clearError();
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
    setHostInitialSnapshot(
      JSON.stringify({
        hLabel: nextLabel,
        hAddress: nextAddress,
        hPort: nextPort,
        hGroupId: nextGroupId,
        hEnvironment: '',
        hProtectionMode: '',
        hIsFavorite: false,
        hOwner: '',
        hPurpose: '',
        hNotes: '',
        hUsername: nextUsername,
        hPassword: '',
        hClearPassword: false,
        hIdentityId: '',
        hKeyId: '',
        hIdentityAgent: '',
        hMoshEnabled: false,
        hMoshPredict: 'adaptive',
        hMoshPortRange: '',
        hMoshServerBin: '',
        hTmuxAutoAttach: 'off',
        hTmuxDefaultSession: '',
        hTmuxSocketName: '',
        hTmuxBinaryPath: '',
        hIdentitiesOnly: true,
        hAgentForwarding: false,
        hStrictKh: true,
        hAutoReconnect: false,
        hKeepalive: 30,
        hProxyType: '',
        hProxyHost: '',
        hProxyPort: 1080,
        hProxyUser: '',
        hProxyPass: '',
        hProxyCommand: '',
        hStartupSnippetId: '',
        hChainId: '',
        hTags: '',
        hHostKeyAlias: '',
        hCharset: '',
        hEnvVarsText: '',
      }),
    );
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
    setHostInitialSnapshot(
      JSON.stringify({
        hLabel: nextLabel,
        hAddress: host.address,
        hPort: host.port,
        hGroupId: nextGroupId,
        hEnvironment: nextEnv,
        hProtectionMode: nextProt,
        hIsFavorite: nextFav,
        hOwner: nextOwner,
        hPurpose: nextPurpose,
        hNotes: nextNotes,
        hUsername: nextUsername,
        hPassword: '',
        hClearPassword: false,
        hIdentityId: nextIdentityId,
        hKeyId: nextKeyId,
        hIdentityAgent: nextAgent,
        hMoshEnabled: nextMoshEnabled,
        hMoshPredict: nextMoshPredict,
        hMoshPortRange: nextMoshPortRange,
        hMoshServerBin: nextMoshServerBin,
        hTmuxAutoAttach: nextTmuxAuto,
        hTmuxDefaultSession: nextTmuxSession,
        hTmuxSocketName: nextTmuxSocket,
        hTmuxBinaryPath: nextTmuxBin,
        hIdentitiesOnly: nextIdentitiesOnly,
        hAgentForwarding: nextAgentFwd,
        hStrictKh: nextStrictKh,
        hAutoReconnect: nextAutoReconnect,
        hKeepalive: nextKeepalive,
        hProxyType: nextProxyType,
        hProxyHost: nextProxyHost,
        hProxyPort: nextProxyPort,
        hProxyUser: nextProxyUser,
        hProxyPass: '',
        hProxyCommand: nextProxyCmd,
        hStartupSnippetId: nextStartupSnippet,
        hChainId: nextChainId,
        hTags: nextTags,
        hHostKeyAlias: nextHostKeyAlias,
        hCharset: nextCharset,
        hEnvVarsText: nextEnvVars,
      }),
    );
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
    setGroupInitialSnapshot(
      JSON.stringify({
        gLabel: '',
        gParentId: parentId,
        gEnvironment: '',
        gProtectionMode: '',
        gUsername: '',
        gPassword: '',
        gClearPassword: false,
        gIdentityId: '',
        gKeyId: '',
        gIdentityAgent: '',
        gKeepalive: '',
        gProxyCommand: '',
        gCharset: '',
        gEnvVarsText: '',
        gTmuxAutoAttach: 'off',
        gTmuxDefaultSession: '',
        gTmuxSocketName: '',
        gTmuxBinaryPath: '',
        gApplyToMembers: false,
      }),
    );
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
    setGroupInitialSnapshot(
      JSON.stringify({
        gLabel: g.label,
        gParentId: nextParentId,
        gEnvironment: nextEnv,
        gProtectionMode: nextProt,
        gUsername: nextUser,
        gPassword: '',
        gClearPassword: false,
        gIdentityId: nextIdentityId,
        gKeyId: nextKeyId,
        gIdentityAgent: nextAgent,
        gKeepalive: nextKeepalive,
        gProxyCommand: nextProxyCmd,
        gCharset: nextCharset,
        gEnvVarsText: nextEnvVars,
        gTmuxAutoAttach: nextTmuxAuto,
        gTmuxDefaultSession: nextTmuxSession,
        gTmuxSocketName: nextTmuxSocket,
        gTmuxBinaryPath: nextTmuxBin,
        gApplyToMembers: false,
      }),
    );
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

  const handleDeleteHost = async (id: string) => {
    setErrorMsg(null);
    try {
      await deleteHost(id);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDeleteGroup = async (id: string) => {
    setErrorMsg(null);
    try {
      await deleteGroup(id);
      if (selectedGroupId === id) setSelectedGroupId('ALL');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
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
    try {
      await batchDeleteHosts(ids);
      setBatchDeleteConfirmOpen(false);
      if (selectedHostId && checkedHostIds.has(selectedHostId)) {
        setSelectedHostId(null);
      }
      setCheckedHostIds(new Set());
      setSelectMode(false);
      await onRefresh();
    } catch (err) {
      setBatchDeleteConfirmOpen(false);
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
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

  // Close floating host context menu on outside click / Escape
  useEffect(() => {
    if (!contextMenu) return;
    const onClose = () => setContextMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setContextMenu(null);
    };
    window.addEventListener('mousedown', onClose);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onClose);
      window.removeEventListener('keydown', onKey);
    };
  }, [contextMenu]);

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

  useEffect(() => {
    if (importOpen && !importPreview) {
      void handleScanConfig();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [importOpen]);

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
  }, [selectedHost?.id, groups, hosts, sshKeys, identities]);

  // Keyboard navigation inside Hosts list (ArrowUp / ArrowDown / Enter to connect)
  useEffect(() => {
    if (viewMode !== 'hosts' || hostModalOpen || groupModalOpen || chainsOpen || importOpen || termiusOpen || batchDeleteConfirmOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (document.querySelector('.modal-backdrop')) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (
        tag === 'INPUT' ||
        tag === 'TEXTAREA' ||
        tag === 'SELECT' ||
        tag === 'BUTTON' ||
        tag === 'A' ||
        target?.isContentEditable
      ) {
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
        setSelectedHostId(filteredHosts[nextIdx].id);
      } else if (e.key === 'Enter' && selectedHost) {
        e.preventDefault();
        onConnectHost(selectedHost);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [
    viewMode,
    filteredHosts,
    selectedHost,
    hostModalOpen,
    groupModalOpen,
    chainsOpen,
    importOpen,
    onConnectHost,
  ]);

  // Suppress unused import warning on SshConnectRequest if needed
  const _unused: SshConnectRequest | null = null;
  void _unused;

  return (
    <div className="page-shell">
      <div className="page-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <h2>{t('hosts.title')}</h2>
          <Segmented<'hosts' | 'containers' | 'tailscale' | 'serial'>
            value={viewMode}
            options={[
              { value: 'hosts', label: t('runtime.hostsTab') },
              { value: 'containers', label: t('runtime.containers') },
              { value: 'tailscale', label: t('runtime.tailscale') },
              { value: 'serial', label: t('runtime.serial') },
            ]}
            onChange={setViewMode}
          />
        </div>
        {viewMode === 'hosts' ? (
          <div className="page-header-actions">
            <button
              className="btn-secondary"
              onClick={() => {
                setImportPreview(null);
                setImportResult(null);
                setImportOpen(true);
              }}
            >
              {t('hosts.importConfig')}
            </button>
            <button
              className="btn-secondary"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
              onClick={() => {
                setErrorMsg(null);
                setTermiusPreview(null);
                setTermiusResult(null);
                setTermiusOpen(true);
              }}
            >
              <FileSpreadsheet size={13} />
              <span>{t('hosts.importTermiusCsv')}</span>
            </button>
            <button
              className="btn-secondary"
              onClick={() => {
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
              ⇄ {t('hosts.manageChains')} ({hostChains.length})
            </button>
            <button className="btn-secondary" onClick={() => openNewGroupModal()}>
              + {t('hosts.newGroup')}
            </button>
            <button className="btn-primary" onClick={() => openNewHostModal()}>
              + {t('hosts.newHost')}
            </button>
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

      {viewMode === 'containers' && (
        <div className="form-grid" style={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <div className="info-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
            <div className="tag-filter-row">
              <span className="mini-tag">
                <span className={`status-dot ${containers?.dockerAvailable ? 'status-running' : 'dot-stopped'}`} style={{ marginRight: 5 }} />
                Docker {containers?.dockerAvailable ? 'Ready' : 'Not found'}
              </span>
              <span className="mini-tag">
                <span className={`status-dot ${containers?.kubectlAvailable ? 'status-running' : 'dot-stopped'}`} style={{ marginRight: 5 }} />
                Kubernetes (kubectl) {containers?.kubectlAvailable ? 'Ready' : 'Not found'}
              </span>
            </div>
            <input
              className="filter-input"
              style={{ maxWidth: 260, padding: '5px 10px' }}
              placeholder="Filter containers / pods…"
              value={containerFilter}
              onChange={(e) => setContainerFilter(e.target.value)}
            />
          </div>
          {containers?.warnings.map((w, i) => (
            <div key={i} className="warn-box mono-xs">
              {w}
            </div>
          ))}
          {containersBusy ? (
            <div className="empty-state muted-text">Discovering Docker containers & Kubernetes pods…</div>
          ) : !containers || containers.targets.length === 0 ? (
            <div className="empty-state muted-text">
              No running Docker containers or Kubernetes pods discovered.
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
          <div
            className="info-card"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              flexWrap: 'wrap',
            }}
          >
            <div className="tag-filter-row">
              <span className="mini-tag">
                <span
                  className={`status-dot ${tailscale?.tailscaleAvailable && tailscale.backendState === 'Running' ? 'status-running' : 'dot-stopped'}`}
                  style={{ marginRight: 5 }}
                />
                Tailscale{' '}
                {!tailscale?.tailscaleAvailable
                  ? 'Not found'
                  : (tailscale.backendState ?? 'Detected')}
              </span>
              {tailscale?.selfHost && <span className="mini-tag">Self: {tailscale.selfHost}</span>}
              {tailscale?.magicDnsSuffix && (
                <span className="mini-tag mono-xs">{tailscale.magicDnsSuffix}</span>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <input
                className="filter-input"
                style={{ maxWidth: 140, padding: '5px 8px' }}
                placeholder="SSH user (opt)"
                value={tailscaleUser}
                onChange={(e) => setTailscaleUser(e.target.value)}
              />
              <input
                className="filter-input"
                style={{ maxWidth: 220, padding: '5px 10px' }}
                placeholder="Filter Tailscale peers…"
                value={tailscaleFilter}
                onChange={(e) => setTailscaleFilter(e.target.value)}
              />
              <label className="checkbox-row" style={{ fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={tailscaleOnlineOnly}
                  onChange={(e) => setTailscaleOnlineOnly(e.target.checked)}
                />
                <span>Online only</span>
              </label>
            </div>
          </div>

          {tailscale?.warnings.map((w, i) => (
            <div key={i} className="warn-box mono-xs">
              {w}
            </div>
          ))}

          {tailscaleBusy ? (
            <div className="empty-state muted-text">Discovering Tailscale peers…</div>
          ) : !tailscale || !tailscale.tailscaleAvailable ? (
            <div className="empty-state muted-text">
              Tailscale CLI not found. Install Tailscale (macOS app or Homebrew) and sign in to discover peers.
            </div>
          ) : tailscale.peers.length === 0 ? (
            <div className="empty-state muted-text">No Tailscale peers discovered in current tailnet.</div>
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
                          {peer.exitNode && <span className="mini-tag">exit-node</span>}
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
                          + Save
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
        <div className="form-grid" style={{ maxWidth: 680 }}>
          <div className="info-card form-grid">
            <div className="info-kv">
              <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <Cpu size={14} />
                <span>{t('runtime.serial')} (/dev/cu.*)</span>
              </strong>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                <span className="muted-text">Include Bluetooth</span>
                <Switch
                  checked={serialIncludeBt}
                  ariaLabel="Include Bluetooth"
                  onChange={(v) => {
                    setSerialIncludeBt(v);
                    void refreshSerial(v);
                  }}
                />
              </span>
            </div>

            <div className="form-split-2">
              <label className="form-row">
                <span>Detected Device</span>
                <select
                  value={serialPortPath}
                  onChange={(e) => setSerialPortPath(e.target.value)}
                >
                  <option value="">— Select or enter path —</option>
                  {serialPorts.map((sp) => (
                    <option key={sp.path} value={sp.path}>
                      {sp.name} [{sp.kind}]
                    </option>
                  ))}
                </select>
              </label>
              <label className="form-row">
                <span>Device Path</span>
                <input
                  value={serialPortPath}
                  placeholder="/dev/cu.usbserial-0001"
                  onChange={(e) => setSerialPortPath(e.target.value)}
                />
              </label>
            </div>

            <div className="form-split-2">
              <label className="form-row">
                <span>Baud Rate</span>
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
                <span>Data / Parity / Stop</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <select
                    aria-label="Data bits"
                    value={serialDataBits}
                    onChange={(e) => setSerialDataBits(Number(e.target.value))}
                  >
                    <option value={8}>8</option>
                    <option value={7}>7</option>
                  </select>
                  <select
                    aria-label="Parity"
                    value={serialParity}
                    onChange={(e) => setSerialParity(e.target.value as 'none' | 'odd' | 'even')}
                  >
                    <option value="none">N</option>
                    <option value="even">E</option>
                    <option value="odd">O</option>
                  </select>
                  <select
                    aria-label="Stop bits"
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

      {/* Quick Connect Bar */}
      <form
        className="quick-connect-bar"
        onSubmit={(e) => {
          e.preventDefault();
          if (quickInput.trim()) {
            onQuickConnect(quickInput.trim());
            setQuickInput('');
          }
        }}
      >
        <input
          className="quick-connect-input"
          value={quickInput}
          placeholder={t('hosts.quickPlaceholder')}
          onChange={(e) => setQuickInput(e.target.value)}
        />
        <button type="submit" className="btn-primary" disabled={!quickInput.trim()}>
          {t('hosts.connect')}
        </button>
      </form>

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
                      className="inline-select"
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

      <div className="hosts-layout hosts-master-detail">
        <div className="hosts-group-tree">
          <button
            className={`tree-item ${selectedGroupId === 'ALL' ? 'active' : ''}`}
            onClick={() => setSelectedGroupId('ALL')}
          >
            <span className="truncate">{t('hosts.allGroups')}</span>
            <span className="count-pill">{hosts.length}</span>
          </button>
          <button
            className={`tree-item ${selectedGroupId === 'UNGROUPED' ? 'active' : ''} ${dragOverGroupId === 'UNGROUPED' ? 'is-drop-target' : ''}`}
            onClick={() => setSelectedGroupId('UNGROUPED')}
            onDragOver={(e) => {
              e.preventDefault();
              setDragOverGroupId('UNGROUPED');
            }}
            onDragLeave={() => setDragOverGroupId((cur) => (cur === 'UNGROUPED' ? null : cur))}
            onDrop={(e) => {
              e.preventDefault();
              setDragOverGroupId(null);
              const raw = e.dataTransfer.getData('application/x-flip-host-ids');
              if (!raw) return;
              try {
                const ids = JSON.parse(raw) as string[];
                void handleMoveHostsToGroup(ids, null);
              } catch {
                // ignore
              }
            }}
          >
            <span className="truncate">{t('hosts.ungrouped')}</span>
            <span className="count-pill">{hosts.filter((h) => !h.groupId).length}</span>
          </button>

          <div className="tree-divider" />
          <div className="tree-section-head">
            <span>{t('hosts.group')}</span>
            <button
              type="button"
              className="icon-btn"
              style={{ width: 20, height: 20, fontSize: 13 }}
              title={t('hosts.newGroup')}
              onClick={() => openNewGroupModal()}
            >
              +
            </button>
          </div>

          {orderedGroups.map(({ group: g, depth }) => {
            const hasAuth = Boolean(
              g.sshConfig.username || g.hasPassword || g.sshConfig.sshKeyId || g.sshConfig.identityId,
            );
            const isActiveGroup = selectedGroupId === g.id;
            return (
              <div
                key={g.id}
                className={`tree-item-row ${isActiveGroup ? 'is-active' : ''} ${dragOverGroupId === g.id ? 'is-drop-target' : ''}`}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOverGroupId(g.id);
                }}
                onDragLeave={() => setDragOverGroupId((cur) => (cur === g.id ? null : cur))}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragOverGroupId(null);
                  const raw = e.dataTransfer.getData('application/x-flip-host-ids');
                  if (!raw) return;
                  try {
                    const ids = JSON.parse(raw) as string[];
                    void handleMoveHostsToGroup(ids, g.id);
                  } catch {
                    // ignore
                  }
                }}
              >
                <button
                  className={`tree-item ${isActiveGroup ? 'active' : ''}`}
                  style={{ paddingLeft: 9 + depth * 12 }}
                  onClick={() => setSelectedGroupId(g.id)}
                  onDoubleClick={() => openEditGroupModal(g)}
                >
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5, minWidth: 0 }}>
                    {g.effectiveEnvironment && g.effectiveEnvironment !== 'unknown' && (
                      <span
                        className={`env-dot env-dot-${g.effectiveEnvironment}`}
                        title={g.effectiveEnvironment.toUpperCase()}
                      />
                    )}
                    <span className="truncate">
                      {depth > 0 ? '↳ ' : ''}
                      {g.label}
                    </span>
                    {g.effectiveProtectionMode && g.effectiveProtectionMode !== 'standard' && (
                      <span
                        className={`mini-tag ${g.effectiveProtectionMode === 'strict_readonly' ? 'text-danger' : ''}`}
                      >
                        {g.effectiveProtectionMode === 'strict_readonly' ? 'RO' : 'GD'}
                      </span>
                    )}
                    {hasAuth && (
                      <span
                        className="status-dot status-running"
                        title={[
                          g.sshConfig.username ? `user=${g.sshConfig.username}` : '',
                          g.hasPassword ? 'password' : '',
                          g.sshConfig.sshKeyId ? 'key' : '',
                          g.sshConfig.identityId ? 'identity' : '',
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      />
                    )}
                  </span>
                  <span className="count-pill">
                    {hosts.filter((h) => h.groupId === g.id).length}
                  </span>
                </button>
                <div className="tree-row-actions">
                  <button
                    className="icon-btn"
                    title={t('knowledge.btn')}
                    onClick={() =>
                      setKnowledgeTarget({ scopeType: 'group', scopeId: g.id, label: g.label })
                    }
                  >
                    <BookOpen size={11} />
                  </button>
                  <button
                    className="icon-btn"
                    title={t('hosts.editGroup')}
                    onClick={() => openEditGroupModal(g)}
                  >
                    <Edit3 size={11} />
                  </button>
                  <button
                    className="icon-btn"
                    title={t('hosts.delete')}
                    aria-label={`${t('hosts.delete')} ${g.label}`}
                    onClick={() => setDeleteConfirmTarget({ kind: 'group', group: g })}
                  >
                    <X size={12} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        <div className="hosts-list-panel">
          <div className="filter-bar">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <div className="settings-search-box" style={{ height: 34, flex: 1 }}>
                <Search size={13} strokeWidth={1.7} />
                <input
                  value={search}
                  placeholder={t('hosts.searchPlaceholder')}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <button
                type="button"
                className={`btn-secondary btn-xs ${selectMode || checkedHostIds.size > 0 ? 'active' : ''}`}
                style={{ height: 34, whiteSpace: 'nowrap', display: 'inline-flex', alignItems: 'center', gap: 5 }}
                onClick={() => {
                  if (selectMode || checkedHostIds.size > 0) {
                    setSelectMode(false);
                    setCheckedHostIds(new Set());
                  } else {
                    setSelectMode(true);
                  }
                }}
              >
                <CheckSquare size={12} />
                <span>{t('hosts.selectMode')}</span>
              </button>
              {selectedGroupObj && (
                <>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    style={{ height: 34, whiteSpace: 'nowrap', display: 'inline-flex', alignItems: 'center', gap: 5 }}
                    onClick={() =>
                      setKnowledgeTarget({
                        scopeType: 'group',
                        scopeId: selectedGroupObj.id,
                        label: selectedGroupObj.label,
                      })
                    }
                  >
                    <BookOpen size={12} />
                    <span>{t('knowledge.btn')}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    style={{ height: 34, whiteSpace: 'nowrap', display: 'inline-flex', alignItems: 'center', gap: 5 }}
                    onClick={() => openEditGroupModal(selectedGroupObj)}
                  >
                    <Edit3 size={12} />
                    <span>
                      {t('hosts.editGroup')}: {selectedGroupObj.label}
                    </span>
                  </button>
                </>
              )}
            </div>
            {allTags.length > 0 && (
              <div className="tag-filter-row">
                <button
                  className={`tag-chip ${selectedTag === '' ? 'active' : ''}`}
                  onClick={() => setSelectedTag('')}
                >
                  All
                </button>
                {allTags.map((tg) => (
                  <button
                    key={tg}
                    className={`tag-chip ${selectedTag === tg ? 'active' : ''}`}
                    onClick={() => setSelectedTag(selectedTag === tg ? '' : tg)}
                  >
                    #{tg}
                  </button>
                ))}
              </div>
            )}
            {(selectMode || checkedHostIds.size > 0) && (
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
                  <select
                    className="inline-select"
                    style={{ height: 26, fontSize: 12 }}
                    disabled={checkedHostIds.size === 0}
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
                    className="btn-secondary btn-xs"
                    disabled={checkedHostIds.size === 0}
                    onClick={() => {
                      setBatchTagsOpen((v) => !v);
                      setBatchGovOpen(false);
                    }}
                  >
                    {t('hosts.batchTags')}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={checkedHostIds.size === 0}
                    onClick={() => {
                      setBatchGovOpen((v) => !v);
                      setBatchTagsOpen(false);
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
                    onClick={() => {
                      setSelectMode(false);
                      setCheckedHostIds(new Set());
                      setBatchTagsOpen(false);
                      setBatchGovOpen(false);
                    }}
                  >
                    {t('sftp.clearSelection')}
                  </button>
                </div>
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
                  className="inline-select"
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
                  className="inline-select"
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
            <div className="empty-state muted-text">{t('hosts.empty')}</div>
          ) : (
            <div className="host-rows-list">
              {filteredHosts.map((h) => {
                const env = inferHostEnv(h);
                const isSel = selectedHost?.id === h.id;
                const isChecked = checkedHostIds.has(h.id);
                const chain = h.sshConfig.hostChainId
                  ? chainMap.get(h.sshConfig.hostChainId)
                  : undefined;
                return (
                  <div
                    key={h.id}
                    draggable
                    className={`host-row-item ${isSel ? 'is-selected' : ''} ${isChecked ? 'is-checked' : ''}`}
                    onDragStart={(e) => {
                      const ids =
                        isChecked && checkedHostIds.size > 0
                          ? Array.from(checkedHostIds)
                          : [h.id];
                      e.dataTransfer.setData('application/x-flip-host-ids', JSON.stringify(ids));
                      e.dataTransfer.effectAllowed = 'move';
                    }}
                    onClick={(e) => {
                      if (e.metaKey || e.ctrlKey || selectMode) {
                        toggleHostChecked(h.id);
                      } else {
                        setSelectedHostId(h.id);
                      }
                    }}
                    onDoubleClick={() => {
                      if (!selectMode) onConnectHost(h);
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      setSelectedHostId(h.id);
                      const menuW = 210;
                      const menuH = 260;
                      const x = Math.min(e.clientX, window.innerWidth - menuW - 8);
                      const y = Math.min(e.clientY, window.innerHeight - menuH - 8);
                      setContextMenu({ host: h, x: Math.max(8, x), y: Math.max(8, y) });
                    }}
                  >
                    <div className="host-row-main">
                      {(selectMode || checkedHostIds.size > 0) && (
                        <input
                          type="checkbox"
                          checked={isChecked}
                          onClick={(e) => e.stopPropagation()}
                          onChange={() => toggleHostChecked(h.id)}
                          style={{ marginRight: 2, flexShrink: 0 }}
                        />
                      )}
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ width: 20, height: 20, flexShrink: 0 }}
                        title={h.isFavorite ? t('hosts.unfavorite') : t('hosts.favoritePin')}
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleToggleFavorite(h);
                        }}
                      >
                        <Star
                          size={12}
                          fill={h.isFavorite ? 'currentColor' : 'none'}
                          style={{ color: h.isFavorite ? 'var(--ui-warn)' : 'var(--ui-text-muted)' }}
                        />
                      </button>
                      <span className={`env-dot env-dot-${env}`} />
                      <div className="host-row-text">
                        <div className="host-row-title">
                          <strong className="truncate">{h.label}</strong>
                          {env === 'prod' && <span className="tab-prod-badge">PROD</span>}
                          {h.owner && <span className="mini-tag">{h.owner}</span>}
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
                          {selectedGroupId === 'ALL' && h.groupId && groupMap.get(h.groupId) && (
                            <span className="mini-tag">{groupMap.get(h.groupId)}</span>
                          )}
                          {chain && (
                            <span className="mini-tag">Jump ×{chain.hopHostIds.length}</span>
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
                    <div className="host-row-hover-actions">
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={(e) => {
                          e.stopPropagation();
                          onConnectHost(h);
                        }}
                      >
                        {t('hosts.connect')}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenSftpHost(h);
                        }}
                      >
                        {t('hosts.openSftp')}
                      </button>
                      {onOpenTmuxHost && (
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          title={t('tmux.drawerTooltip')}
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenTmuxHost(h);
                          }}
                        >
                          tmux
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <aside className="hosts-inspector">
          {!selectedHost ? (
            <div className="muted-text" style={{ padding: 12 }}>
              {t('hosts.empty')}
            </div>
          ) : (
            <>
              <div className="info-kv">
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  <span className={`env-dot env-dot-${inferHostEnv(selectedHost)}`} />
                  <strong style={{ fontSize: 14 }}>{selectedHost.label}</strong>
                </div>
                {selectedHost.groupId && groupMap.get(selectedHost.groupId) && (
                  <span className="mini-tag">{groupMap.get(selectedHost.groupId)}</span>
                )}
              </div>

              <div className="inspector-primary-actions">
                <button
                  type="button"
                  className="btn-primary"
                  style={{ flex: 1, display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}
                  onClick={() => onConnectHost(selectedHost)}
                >
                  <Terminal size={13} />
                  <span>{t('hosts.connect')}</span>
                </button>
                {onConnectMoshHost && (selectedHost.sshConfig.mosh?.enabled || moshAvail?.available) && (
                  <button
                    type="button"
                    className="btn-secondary"
                    title={moshAvail?.available ? `Mosh (${moshAvail.binaryPath})` : t('mosh.notInstalled')}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
                    onClick={() => onConnectMoshHost(selectedHost)}
                  >
                    <Wifi size={13} />
                    <span>Mosh</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
                  onClick={() => onOpenSftpHost(selectedHost)}
                >
                  <FolderOpen size={13} />
                  <span>SFTP</span>
                </button>
                {onOpenTmuxHost && (
                  <button
                    type="button"
                    className="btn-secondary"
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
                    title={t('tmux.drawerTooltip')}
                    onClick={() => onOpenTmuxHost(selectedHost)}
                  >
                    <Layers size={13} />
                    <span>tmux</span>
                  </button>
                )}
              </div>

              {(() => {
                const chainId = inspectorConfig?.hostChainId ?? selectedHost.sshConfig.hostChainId;
                const chain = chainId ? chainMap.get(chainId) : undefined;
                const hops = chain
                  ? chain.hopHostIds.map((id) => hostMap.get(id)?.label ?? id.slice(0, 8))
                  : [];
                const nodes = ['Local', ...hops, selectedHost.label];
                return (
                  <div className="info-card">
                    <div className="sidebar-group-title" style={{ padding: 0 }}>
                      <GitBranch size={11} style={{ verticalAlign: -1, marginRight: 4 }} />
                      Topology
                    </div>
                    <div className="hop-topology">
                      {nodes.map((node, idx) => (
                        <React.Fragment key={`${node}-${idx}`}>
                          {idx > 0 && <span className="muted-text">→</span>}
                          <span className="hop-pill">{node}</span>
                        </React.Fragment>
                      ))}
                    </div>
                  </div>
                );
              })()}

                {(selectedHost.owner || selectedHost.purpose || selectedHost.notes) && (
                  <div className="info-card">
                    <div className="sidebar-group-title" style={{ padding: 0 }}>
                      {t('hosts.assetSection')}
                    </div>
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
                    {selectedHost.notes && (
                      <div
                        className="mono-xs"
                        style={{
                          whiteSpace: 'pre-wrap',
                          marginTop: 6,
                          padding: '6px 8px',
                          background: 'var(--ui-surface)',
                          borderRadius: 6,
                          border: '1px solid var(--ui-border)',
                        }}
                      >
                        {selectedHost.notes}
                      </div>
                    )}
                  </div>
                )}

              <div className="info-card">
                <div className="sidebar-group-title" style={{ padding: 0 }}>
                  Resolved Config
                </div>
                <div className="info-kv">
                  <span className="muted-text">{t('env.label')}</span>
                  <code className={inferHostEnv(selectedHost) === 'prod' ? 'text-danger' : ''}>
                    {inferHostEnv(selectedHost).toUpperCase()}
                    {inspectorConfig?.fieldSources.environment
                      ? ` (${inspectorConfig.fieldSources.environment})`
                      : ''}
                  </code>
                </div>
                <div className="info-kv">
                  <span className="muted-text">{t('protect.label')}</span>
                  <code
                    className={
                      (selectedHost.effectiveProtectionMode ?? 'standard') === 'strict_readonly'
                        ? 'text-danger'
                        : ''
                    }
                  >
                    {(selectedHost.effectiveProtectionMode ?? 'standard') === 'strict_readonly'
                      ? t('protect.badgeStrict')
                      : (selectedHost.effectiveProtectionMode ?? 'standard') === 'guarded'
                        ? t('protect.badgeGuarded')
                        : t('protect.standard')}
                    {inspectorConfig?.fieldSources.protectionMode
                      ? ` (${inspectorConfig.fieldSources.protectionMode})`
                      : ''}
                  </code>
                </div>
                <div className="info-kv">
                  <span className="muted-text">Address</span>
                  <code
                    title={`${(inspectorConfig?.username ?? selectedHost.sshConfig.username) ? `${inspectorConfig?.username ?? selectedHost.sshConfig.username}@` : ''}${selectedHost.address}:${selectedHost.port}`}
                  >
                    {(inspectorConfig?.username ?? selectedHost.sshConfig.username)
                      ? `${inspectorConfig?.username ?? selectedHost.sshConfig.username}@`
                      : ''}
                    {selectedHost.address}:{selectedHost.port}
                  </code>
                </div>
                {inspectorConfig && (
                  <>
                    {inspectorConfig.hasPassword && (
                      <div className="info-kv">
                        <span className="muted-text">{t('keychain.password')}</span>
                        <code
                          className="text-ok"
                          title={`Password (${inspectorConfig.fieldSources.password ?? 'set'})`}
                        >
                          ••••••
                          {inspectorConfig.fieldSources.password
                            ? ` (${inspectorConfig.fieldSources.password})`
                            : ''}
                        </code>
                      </div>
                    )}
                    {inspectorConfig.sshKeyId && (
                      <div className="info-kv">
                        <span className="muted-text">{t('hosts.sshKey')}</span>
                        <code
                          title={`${keyMap.get(inspectorConfig.sshKeyId)?.label ?? inspectorConfig.sshKeyId}${inspectorConfig.fieldSources.sshKeyId ? ` (${inspectorConfig.fieldSources.sshKeyId})` : ''}`}
                        >
                          {keyMap.get(inspectorConfig.sshKeyId)?.label ?? inspectorConfig.sshKeyId.slice(0, 8)}
                          {inspectorConfig.fieldSources.sshKeyId
                            ? ` (${inspectorConfig.fieldSources.sshKeyId})`
                            : ''}
                        </code>
                      </div>
                    )}
                    {inspectorConfig.identityId && (
                      <div className="info-kv">
                        <span className="muted-text">{t('hosts.identity')}</span>
                        <code>
                          {identMap.get(inspectorConfig.identityId)?.label ?? inspectorConfig.identityId.slice(0, 8)}
                        </code>
                      </div>
                    )}
                    <div className="info-kv">
                      <span className="muted-text">Strict HostKey</span>
                      <code className={inspectorConfig.strictHostKeyChecking ? 'text-ok' : ''}>
                        {inspectorConfig.strictHostKeyChecking ? 'Strict' : 'Ask'}
                      </code>
                    </div>
                    <div className="info-kv">
                      <span className="muted-text">Keepalive</span>
                      <code>{inspectorConfig.keepaliveIntervalSecs}s</code>
                    </div>
                    <div className="info-kv">
                      <span className="muted-text">Auto Reconnect</span>
                      <code>{inspectorConfig.autoReconnect ? 'ON' : 'OFF'}</code>
                    </div>
                    {inspectorConfig.identityAgent && (
                      <div className="info-kv">
                        <span className="muted-text">SSH Agent</span>
                        <code>{inspectorConfig.identityAgent}</code>
                      </div>
                    )}
                    {inspectorConfig.mosh?.enabled && (
                      <div className="info-kv">
                        <span className="muted-text">Mosh</span>
                        <code className="text-ok">
                          {inspectorConfig.mosh.predictMode ?? 'adaptive'}
                          {inspectorConfig.mosh.portRange ? ` (${inspectorConfig.mosh.portRange})` : ''}
                        </code>
                      </div>
                    )}
                    {inspectorConfig.tmux &&
                      (inspectorConfig.tmux.autoAttachMode !== 'off' ||
                        inspectorConfig.tmux.defaultSessionName ||
                        inspectorConfig.tmux.socketName ||
                        inspectorConfig.tmux.binaryPath) && (
                        <div className="info-kv">
                          <span className="muted-text">tmux</span>
                          <code>
                            {inspectorConfig.tmux.autoAttachMode ?? 'off'}
                            {inspectorConfig.tmux.defaultSessionName
                              ? ` · ${inspectorConfig.tmux.defaultSessionName}`
                              : ''}
                            {inspectorConfig.tmux.socketName
                              ? ` (-L ${inspectorConfig.tmux.socketName})`
                              : ''}
                          </code>
                        </div>
                      )}
                    {inspectorConfig.proxyCommand && (
                      <div className="info-kv">
                        <span className="muted-text">ProxyCommand</span>
                        <code title={inspectorConfig.proxyCommand}>{inspectorConfig.proxyCommand}</code>
                      </div>
                    )}
                    {inspectorConfig.hostKeyAlias && (
                      <div className="info-kv">
                        <span className="muted-text">HostKey Alias</span>
                        <code title={inspectorConfig.hostKeyAlias}>{inspectorConfig.hostKeyAlias}</code>
                      </div>
                    )}
                    {inspectorConfig.charset && (
                      <div className="info-kv">
                        <span className="muted-text">{t('hosts.charset')}</span>
                        <code>{inspectorConfig.charset}</code>
                      </div>
                    )}
                    {inspectorConfig.envVariables && inspectorConfig.envVariables.length > 0 && (
                      <div className="info-kv">
                        <span className="muted-text">Env Vars</span>
                        <code
                          title={inspectorConfig.envVariables.map(([k, v]) => `${k}=${v}`).join('\n')}
                        >
                          {inspectorConfig.envVariables.map(([k]) => k).join(', ')}
                        </code>
                      </div>
                    )}
                  </>
                )}
                {selectedHost.tags.length > 0 && (
                  <div className="entity-tags" style={{ marginTop: 4 }}>
                    {selectedHost.tags.map((tg) => (
                      <span key={tg} className="mini-tag">
                        #{tg}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="inspector-secondary-actions">
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() =>
                    setKnowledgeTarget({
                      scopeType: 'host',
                      scopeId: selectedHost.id,
                      label: selectedHost.label,
                    })
                  }
                >
                  <BookOpen size={12} style={{ verticalAlign: -2, marginRight: 4 }} />
                  {t('knowledge.btn')}
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => void openEditHostModal(selectedHost)}
                >
                  <Edit3 size={12} style={{ verticalAlign: -2, marginRight: 4 }} />
                  {t('hosts.edit')}
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => void openEditHostModal(selectedHost, true)}
                >
                  <Copy size={12} style={{ verticalAlign: -2, marginRight: 4 }} />
                  {t('hosts.duplicate')}
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs text-danger"
                  onClick={() => setDeleteConfirmTarget({ kind: 'host', host: selectedHost })}
                >
                  <Trash2 size={12} style={{ verticalAlign: -2, marginRight: 4 }} />
                  {t('hosts.delete')}
                </button>
              </div>
            </>
          )}
        </aside>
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
                    {keyPickErr && <div className="warn-box">{keyPickErr}</div>}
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
                        <div className="warn-box mono-xs">{t('mosh.notInstalled')}</div>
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
                      checked={hAgentForwarding}
                      onChange={(e) => setHAgentForwarding(e.target.checked)}
                    />
                    <span className={hAgentForwarding ? 'text-danger' : ''}>
                      {t('hosts.agentForwarding')}
                    </span>
                  </label>
                </div>
              </div>
              <div className="modal-footer">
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
                    {keyPickErr && <div className="warn-box">{keyPickErr}</div>}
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
                    className="inline-select"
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
                    <div className="warn-box">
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
                    </div>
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
                              className="inline-select"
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
          if (deleteConfirmTarget.kind === 'host') {
            await handleDeleteHost(deleteConfirmTarget.host.id);
          } else {
            await handleDeleteGroup(deleteConfirmTarget.group.id);
          }
          setDeleteConfirmTarget(null);
        }}
      />

      {/* Floating Right-Click Context Menu on Host Rows */}
      {contextMenu && (
        <div
          className="context-menu-popover"
          style={{ left: contextMenu.x, top: contextMenu.y }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = contextMenu.host;
              setContextMenu(null);
              onConnectHost(target);
            }}
          >
            <Terminal size={13} />
            <span>{t('hosts.connect')}</span>
          </button>
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = contextMenu.host;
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
                const target = contextMenu.host;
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
            onClick={() => {
              const target = contextMenu.host;
              setContextMenu(null);
              void openEditHostModal(target);
            }}
          >
            <Edit3 size={13} />
            <span>{t('hosts.edit')}</span>
          </button>
          <button
            type="button"
            className="context-menu-item"
            onClick={() => {
              const target = contextMenu.host;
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
              className={`context-menu-item ${!contextMenu.host.groupId ? 'is-current' : ''}`}
              onClick={() => void handleMoveHostsToGroup([contextMenu.host.id], null)}
            >
              <span>{t('hosts.ungrouped')}</span>
            </button>
            {orderedGroups.map(({ group: g, depth }) => (
              <button
                key={g.id}
                type="button"
                className={`context-menu-item ${contextMenu.host.groupId === g.id ? 'is-current' : ''}`}
                style={{ paddingLeft: 12 + depth * 10 }}
                onClick={() => void handleMoveHostsToGroup([contextMenu.host.id], g.id)}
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
              const targetHost = contextMenu.host;
              setContextMenu(null);
              setDeleteConfirmTarget({ kind: 'host', host: targetHost });
            }}
          >
            <Trash2 size={13} />
            <span>{t('hosts.delete')}</span>
          </button>
        </div>
      )}
      <OpsKnowledgeModal
        target={knowledgeTarget}
        t={t}
        onClose={() => setKnowledgeTarget(null)}
      />
    </div>
  );
};
