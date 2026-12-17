import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Box,
  Copy,
  Cpu,
  Edit3,
  FolderOpen,
  GitBranch,
  RefreshCw,
  Search,
  Server,
  Terminal,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import { inferHostEnv } from './Sidebar';
import type {
  ContainerDiscoveryResult,
  ContainerTarget,
  FlipErrorPayload,
  GroupInput,
  GroupRecord,
  HostChainRecord,
  HostInput,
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
  SshKeyRecord,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  applySshConfigImport,
  checkMoshAvailability,
  deleteGroup,
  deleteHost,
  deleteHostChain,
  discoverContainers,
  listSerialPorts,
  listSshAgents,
  previewSshConfigImport,
  resolveHostConfig,
  saveGroup,
  saveHost,
  saveHostChain,
} from '../lib/ipc';
import { Segmented, Switch } from './ui/Controls';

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
  onQuickConnect,
  onDismissQuickBanner,
}) => {
  const [viewMode, setViewMode] = useState<'hosts' | 'containers' | 'serial'>('hosts');
  const [quickInput, setQuickInput] = useState('');
  const [search, setSearch] = useState('');
  const [selectedGroupId, setSelectedGroupId] = useState<string>('ALL');
  const [selectedTag, setSelectedTag] = useState<string>('');
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const [inspectorConfig, setInspectorConfig] = useState<MergedHostConfig | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [sshAgents, setSshAgents] = useState<SshAgentOption[]>([]);
  const [moshAvail, setMoshAvail] = useState<MoshAvailability | null>(null);

  // Containers / K8s state
  const [containers, setContainers] = useState<ContainerDiscoveryResult | null>(null);
  const [containersBusy, setContainersBusy] = useState(false);
  const [containerFilter, setContainerFilter] = useState('');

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
  const [editingHostId, setEditingHostId] = useState<string | null>(null);
  const [mergedPreview, setMergedPreview] = useState<MergedHostConfig | null>(null);
  const [hLabel, setHLabel] = useState('');
  const [hAddress, setHAddress] = useState('');
  const [hPort, setHPort] = useState(22);
  const [hGroupId, setHGroupId] = useState('');
  const [hUsername, setHUsername] = useState('');
  const [hIdentityId, setHIdentityId] = useState('');
  const [hKeyId, setHKeyId] = useState('');
  const [hIdentityAgent, setHIdentityAgent] = useState('');
  const [hMoshEnabled, setHMoshEnabled] = useState(false);
  const [hMoshPredict, setHMoshPredict] = useState<'adaptive' | 'always' | 'never'>('adaptive');
  const [hMoshPortRange, setHMoshPortRange] = useState('');
  const [hMoshServerBin, setHMoshServerBin] = useState('');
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
  const [hStartupSnippetId, setHStartupSnippetId] = useState('');
  const [hChainId, setHChainId] = useState('');
  const [hTags, setHTags] = useState('');

  // Jump Chains Manager modal state
  const [chainsOpen, setChainsOpen] = useState(false);
  const [cEditId, setCEditId] = useState<string | null>(null);
  const [cLabel, setCLabel] = useState('');
  const [cHops, setCHops] = useState<string[]>([]);
  const [cNextHop, setCNextHop] = useState('');

  // Group modal state
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [gLabel, setGLabel] = useState('');
  const [gParentId, setGParentId] = useState('');
  const [gUsername, setGUsername] = useState('');
  const [gIdentityId, setGIdentityId] = useState('');
  const [gKeepalive, setGKeepalive] = useState('');

  // ~/.ssh/config Import wizard state
  const [importOpen, setImportOpen] = useState(false);
  const [importPath, setImportPath] = useState('');
  const [importPreview, setImportPreview] = useState<SshConfigImportPreview | null>(null);
  const [importSelected, setImportSelected] = useState<Record<string, boolean>>({});
  const [importKeyMode, setImportKeyMode] = useState<KeyStorageMode>('file_ref');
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
        h.tags.some((tg) => tg.toLowerCase().includes(q))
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
    if (viewMode === 'containers' && !containers) void refreshContainers();
    if (viewMode === 'serial') void refreshSerial(serialIncludeBt);
  }, [viewMode, containers, refreshContainers, refreshSerial, serialIncludeBt]);

  const openNewHostModal = (prefill?: { label?: string; address?: string; port?: number; username?: string }) => {
    setErrorMsg(null);
    setEditingHostId(null);
    setMergedPreview(null);
    setHLabel(prefill?.label ?? '');
    setHAddress(prefill?.address ?? '');
    setHPort(prefill?.port ?? 22);
    setHGroupId(selectedGroupId !== 'ALL' && selectedGroupId !== 'UNGROUPED' ? selectedGroupId : '');
    setHUsername(prefill?.username ?? '');
    setHIdentityId('');
    setHKeyId('');
    setHIdentityAgent('');
    setHMoshEnabled(false);
    setHMoshPredict('adaptive');
    setHMoshPortRange('');
    setHMoshServerBin('');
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
    setHStartupSnippetId('');
    setHChainId('');
    setHTags('');
    setHostModalOpen(true);
  };

  const openEditHostModal = async (host: HostRecord, duplicate = false) => {
    setErrorMsg(null);
    setEditingHostId(duplicate ? null : host.id);
    setHLabel(duplicate ? `${host.label} (copy)` : host.label);
    setHAddress(host.address);
    setHPort(host.port);
    setHGroupId(host.groupId ?? '');
    setHUsername(host.sshConfig.username ?? '');
    setHIdentityId(host.sshConfig.identityId ?? '');
    setHKeyId(host.sshConfig.sshKeyId ?? '');
    setHIdentityAgent(host.sshConfig.identityAgent ?? '');
    setHMoshEnabled(Boolean(host.sshConfig.mosh?.enabled));
    setHMoshPredict(host.sshConfig.mosh?.predictMode ?? 'adaptive');
    setHMoshPortRange(host.sshConfig.mosh?.portRange ?? '');
    setHMoshServerBin(host.sshConfig.mosh?.serverBinary ?? '');
    setHIdentitiesOnly(host.sshConfig.identitiesOnly ?? true);
    setHAgentForwarding(host.sshConfig.agentForwarding ?? false);
    setHStrictKh(host.sshConfig.strictHostKeyChecking ?? true);
    setHAutoReconnect(host.sshConfig.autoReconnect ?? false);
    setHKeepalive(host.sshConfig.keepaliveIntervalSecs ?? 30);
    setHProxyType(host.sshConfig.proxy?.proxyType ?? '');
    setHProxyHost(host.sshConfig.proxy?.host ?? '');
    setHProxyPort(host.sshConfig.proxy?.port ?? 1080);
    setHProxyUser(host.sshConfig.proxy?.username ?? '');
    setHProxyPass('');
    setHStartupSnippetId(host.sshConfig.startupSnippetId ?? '');
    setHChainId(host.sshConfig.hostChainId ?? '');
    setHTags(host.tags.join(', '));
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
    const input: HostInput = {
      id: editingHostId,
      label: hLabel.trim(),
      address: hAddress.trim(),
      port: Number(hPort) || 22,
      groupId: hGroupId || null,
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
        identityAgent: hIdentityAgent.trim() || null,
        mosh: hMoshEnabled
          ? {
              enabled: true,
              predictMode: hMoshPredict,
              portRange: hMoshPortRange.trim() || null,
              serverBinary: hMoshServerBin.trim() || null,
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
      },
      proxyPassword: hProxyPass ? hProxyPass : null,
      tags: hTags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    };
    try {
      await saveHost(input);
      setHostModalOpen(false);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleSaveGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const input: GroupInput = {
      label: gLabel.trim(),
      parentGroupId: gParentId || null,
      sshConfig: {
        username: gUsername.trim() || null,
        identityId: gIdentityId || null,
        keepaliveIntervalSecs: gKeepalive ? Number(gKeepalive) : null,
      },
    };
    try {
      await saveGroup(input);
      setGroupModalOpen(false);
      setGLabel('');
      setGParentId('');
      setGUsername('');
      setGIdentityId('');
      setGKeepalive('');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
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
  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const chainMap = useMemo(() => new Map(hostChains.map((c) => [c.id, c])), [hostChains]);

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
  }, [selectedHost?.id]);

  // Keyboard navigation inside Hosts list (ArrowUp / ArrowDown / Enter to connect)
  useEffect(() => {
    if (viewMode !== 'hosts' || hostModalOpen || groupModalOpen || chainsOpen || importOpen) return;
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
          <Segmented<'hosts' | 'containers' | 'serial'>
            value={viewMode}
            options={[
              { value: 'hosts', label: t('runtime.hostsTab') },
              { value: 'containers', label: t('runtime.containers') },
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
            <button className="btn-secondary" onClick={() => setChainsOpen(true)}>
              ⇄ {t('hosts.manageChains')} ({hostChains.length})
            </button>
            <button className="btn-secondary" onClick={() => setGroupModalOpen(true)}>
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
              <label className="form-row">
                <span>Data / Parity / Stop</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <select
                    value={serialDataBits}
                    onChange={(e) => setSerialDataBits(Number(e.target.value))}
                  >
                    <option value={8}>8</option>
                    <option value={7}>7</option>
                  </select>
                  <select
                    value={serialParity}
                    onChange={(e) => setSerialParity(e.target.value as 'none' | 'odd' | 'even')}
                  >
                    <option value="none">N</option>
                    <option value="even">E</option>
                    <option value="odd">O</option>
                  </select>
                  <select
                    value={serialStopBits}
                    onChange={(e) => setSerialStopBits(Number(e.target.value))}
                  >
                    <option value={1}>1</option>
                    <option value={2}>2</option>
                  </select>
                </div>
              </label>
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

      <div className="hosts-layout hosts-master-detail">
        <div className="hosts-group-tree">
          <button
            className={`tree-item ${selectedGroupId === 'ALL' ? 'active' : ''}`}
            onClick={() => setSelectedGroupId('ALL')}
          >
            <span>{t('hosts.allGroups')}</span>
            <span className="count-pill">{hosts.length}</span>
          </button>
          <button
            className={`tree-item ${selectedGroupId === 'UNGROUPED' ? 'active' : ''}`}
            onClick={() => setSelectedGroupId('UNGROUPED')}
          >
            <span>{t('hosts.ungrouped')}</span>
            <span className="count-pill">{hosts.filter((h) => !h.groupId).length}</span>
          </button>
          {groups.map((g) => (
            <div key={g.id} className="tree-item-row">
              <button
                className={`tree-item ${selectedGroupId === g.id ? 'active' : ''}`}
                onClick={() => setSelectedGroupId(g.id)}
              >
                <span>
                  {g.parentGroupId ? '↳ ' : ''}
                  {g.label}
                </span>
                <span className="count-pill">
                  {hosts.filter((h) => h.groupId === g.id).length}
                </span>
              </button>
              <button
                className="icon-btn"
                title={t('hosts.delete')}
                onClick={() => void handleDeleteGroup(g.id)}
              >
                <X size={12} />
              </button>
            </div>
          ))}
        </div>

        <div className="hosts-list-panel">
          <div className="filter-bar">
            <div className="settings-search-box" style={{ height: 34 }}>
              <Search size={13} strokeWidth={1.7} />
              <input
                value={search}
                placeholder={t('hosts.searchPlaceholder')}
                onChange={(e) => setSearch(e.target.value)}
              />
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
          </div>

          {filteredHosts.length === 0 ? (
            <div className="empty-state muted-text">{t('hosts.empty')}</div>
          ) : (
            <div className="host-rows-list">
              {filteredHosts.map((h) => {
                const env = inferHostEnv(h);
                const isSel = selectedHost?.id === h.id;
                const chain = h.sshConfig.hostChainId
                  ? chainMap.get(h.sshConfig.hostChainId)
                  : undefined;
                return (
                  <div
                    key={h.id}
                    className={`host-row-item ${isSel ? 'is-selected' : ''}`}
                    onClick={() => setSelectedHostId(h.id)}
                    onDoubleClick={() => onConnectHost(h)}
                  >
                    <div className="host-row-main">
                      <span className={`env-dot env-dot-${env}`} />
                      <div style={{ minWidth: 0 }}>
                        <div className="host-row-title">
                          <strong>{h.label}</strong>
                          {chain && (
                            <span className="mini-tag">Jump ×{chain.hopHostIds.length}</span>
                          )}
                          {h.sshConfig.proxy && (
                            <span className="mini-tag">{h.sshConfig.proxy.proxyType}</span>
                          )}
                        </div>
                        <div className="mono-xs muted-text">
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

              <div className="info-card">
                <div className="sidebar-group-title" style={{ padding: 0 }}>
                  Resolved Config
                </div>
                <div className="info-kv">
                  <span className="muted-text">{t('hosts.address')}</span>
                  <code>
                    {(inspectorConfig?.username ?? selectedHost.sshConfig.username)
                      ? `${inspectorConfig?.username ?? selectedHost.sshConfig.username}@`
                      : ''}
                    {selectedHost.address}:{selectedHost.port}
                  </code>
                </div>
                {inspectorConfig && (
                  <>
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
                  onClick={() => void handleDeleteHost(selectedHost.id)}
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
        <div className="modal-backdrop" onMouseDown={() => setHostModalOpen(false)}>
          <div className="modal-card modal-lg" onMouseDown={(e) => e.stopPropagation()}>
            <form onSubmit={(e) => void handleSaveHost(e)}>
              <div className="modal-header">
                <h3>{editingHostId ? t('hosts.edit') : t('hosts.newHost')}</h3>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setHostModalOpen(false)}
                >
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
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
                    <span>{t('hosts.sshKey')}</span>
                    <select value={hKeyId} onChange={(e) => setHKeyId(e.target.value)}>
                      <option value="">{t('hosts.noneOption')}</option>
                      {sshKeys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.label} ({k.keyType})
                        </option>
                      ))}
                    </select>
                  </label>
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
                  <label className="form-row">
                    <span>{t('hosts.tags')}</span>
                    <input
                      value={hTags}
                      placeholder="prod, web"
                      onChange={(e) => setHTags(e.target.value)}
                    />
                  </label>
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

                <div className="info-card form-grid">
                  <div className="info-kv">
                    <span>{t('mosh.enable')}</span>
                    <Switch checked={hMoshEnabled} onChange={setHMoshEnabled} />
                  </div>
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
                  onClick={() => setHostModalOpen(false)}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary">
                  {t('settings.save')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Group Create Modal */}
      {groupModalOpen && (
        <div className="modal-backdrop" onMouseDown={() => setGroupModalOpen(false)}>
          <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
            <form onSubmit={(e) => void handleSaveGroup(e)}>
              <div className="modal-header">
                <h3>{t('hosts.newGroup')}</h3>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setGroupModalOpen(false)}
                >
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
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
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="form-row">
                  <span>{t('hosts.username')}</span>
                  <input
                    value={gUsername}
                    onChange={(e) => setGUsername(e.target.value)}
                  />
                </label>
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
                  <span>{t('hosts.keepalive')}</span>
                  <input
                    type="number"
                    value={gKeepalive}
                    onChange={(e) => setGKeepalive(e.target.value)}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => setGroupModalOpen(false)}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary">
                  {t('settings.save')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Jump Chains Manager Modal (§6.8) */}
      {chainsOpen && (
        <div className="modal-backdrop" onMouseDown={() => setChainsOpen(false)}>
          <div className="modal-card modal-lg" onMouseDown={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('chains.title')}</h3>
              <button className="icon-btn" onClick={() => setChainsOpen(false)}>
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
                              setCEditId(ch.id);
                              setCLabel(ch.label);
                              setCHops([...ch.hopHostIds]);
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
          </div>
        </div>
      )}

      {/* ~/.ssh/config Import Wizard Modal */}
      {importOpen && (
        <div className="modal-backdrop" onMouseDown={() => setImportOpen(false)}>
          <div className="modal-card modal-lg" onMouseDown={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('import.title')}</h3>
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

                  <div className="import-host-list">
                    {importPreview.hosts.map((h) => (
                      <label key={h.alias} className="import-host-row">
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
                        <div className="import-host-meta">
                          <strong>{h.alias}</strong>
                          <span className="mono-xs muted-text">
                            {h.username ? `${h.username}@` : ''}
                            {h.address}:{h.port}
                          </span>
                          {h.proxyJump.length > 0 && (
                            <span className="tag-pill">
                              ProxyJump: {h.proxyJump.join(' → ')}
                            </span>
                          )}
                          {h.forwards.length > 0 && (
                            <span className="tag-pill">
                              {h.forwards.length} forward(s)
                            </span>
                          )}
                        </div>
                      </label>
                    ))}
                  </div>
                </>
              )}

              {importResult && (
                <div className="ok-box">
                  {t('import.done')}: {importResult.hostsImported} hosts,{' '}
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
          </div>
        </div>
      )}
    </div>
  );
};
