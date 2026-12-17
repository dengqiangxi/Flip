import React, { useEffect, useMemo, useState } from 'react';
import type {
  FlipErrorPayload,
  GroupInput,
  GroupRecord,
  HostChainRecord,
  HostInput,
  HostRecord,
  IdentityRecord,
  KeyStorageMode,
  MergedHostConfig,
  ProxyType,
  SnippetRecord,
  SshConfigImportPreview,
  SshConfigImportResult,
  SshConnectRequest,
  SshKeyRecord,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  applySshConfigImport,
  deleteGroup,
  deleteHost,
  deleteHostChain,
  previewSshConfigImport,
  resolveHostConfig,
  saveGroup,
  saveHost,
  saveHostChain,
} from '../lib/ipc';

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
  onOpenSftpHost,
  onQuickConnect,
  onDismissQuickBanner,
}) => {
  const [quickInput, setQuickInput] = useState('');
  const [search, setSearch] = useState('');
  const [selectedGroupId, setSelectedGroupId] = useState<string>('ALL');
  const [selectedTag, setSelectedTag] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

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

  // Suppress unused import warning on SshConnectRequest if needed
  const _unused: SshConnectRequest | null = null;
  void _unused;

  return (
    <div className="page-shell">
      <div className="page-header">
        <h2>{t('hosts.title')}</h2>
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
      </div>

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

      <div className="hosts-layout">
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
                ✕
              </button>
            </div>
          ))}
        </div>

        <div className="hosts-list-panel">
          <div className="filter-bar">
            <input
              className="filter-input"
              value={search}
              placeholder={t('hosts.searchPlaceholder')}
              onChange={(e) => setSearch(e.target.value)}
            />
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
            <div className="entity-grid">
              {filteredHosts.map((h) => (
                <div key={h.id} className="entity-card">
                  <div className="entity-card-main">
                    <div className="entity-card-title">
                      <strong>{h.label}</strong>
                      {h.groupId && groupMap.get(h.groupId) && (
                        <span className="tag-pill">{groupMap.get(h.groupId)}</span>
                      )}
                      {h.sshConfig.proxy && (
                        <span className="tag-pill">{h.sshConfig.proxy.proxyType}</span>
                      )}
                    </div>
                    <div className="mono-xs muted-text">
                      {h.sshConfig.username ? `${h.sshConfig.username}@` : ''}
                      {h.address}:{h.port}
                    </div>
                    {h.tags.length > 0 && (
                      <div className="entity-tags">
                        {h.tags.map((tg) => (
                          <span key={tg} className="mini-tag">
                            #{tg}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="entity-card-actions">
                    <button
                      className="btn-primary btn-xs"
                      onClick={() => onConnectHost(h)}
                    >
                      {t('hosts.connect')}
                    </button>
                    <button
                      className="btn-secondary btn-xs"
                      onClick={() => onOpenSftpHost(h)}
                    >
                      {t('hosts.openSftp')}
                    </button>
                    <button
                      className="btn-ghost btn-xs"
                      onClick={() => void openEditHostModal(h)}
                    >
                      {t('hosts.edit')}
                    </button>
                    <button
                      className="btn-ghost btn-xs"
                      onClick={() => void openEditHostModal(h, true)}
                    >
                      {t('hosts.duplicate')}
                    </button>
                    <button
                      className="btn-ghost btn-xs text-danger"
                      onClick={() => void handleDeleteHost(h.id)}
                    >
                      {t('hosts.delete')}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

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
                  ✕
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
                  ✕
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
                ✕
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
                          ✕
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
                ✕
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
