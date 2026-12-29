import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FolderOpen,
  GitBranch,
  KeyRound,
  PlugZap,
  Plus,
  RefreshCw,
  Trash2,
  Users,
  XCircle,
} from 'lucide-react';
import type {
  AppSettings,
  FlipErrorPayload,
  GitSyncConfig,
  GroupRecord,
  IcloudSyncReport,
  IcloudSyncSettings,
  IcloudSyncStatus,
  S3SyncConfig,
  SyncTransportKind,
  SyncTransportTestResult,
  TeamCatalogExportResult,
  TeamCatalogSourceRecord,
  TeamCatalogSyncPreview,
  WebDavSyncConfig,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { FormField, IconButton, InlineBanner, Segmented, SettingRow, Switch } from './ui/Controls';
import {
  clipboardWriteText,
  icloudSyncClearPassphrase,
  icloudSyncNow,
  icloudSyncPull,
  icloudSyncPush,
  icloudSyncSetPassphrase,
  icloudSyncStatus,
  listGroups,
  pickLocalPath,
  syncClearTransportSecret,
  syncSetTransportSecret,
  syncTestTransport,
  teamCatalogApplySync,
  teamCatalogDeleteSource,
  teamCatalogExportSnapshot,
  teamCatalogListSources,
  teamCatalogPreviewSync,
  teamCatalogSaveSource,
} from '../lib/ipc';

export const DEFAULT_GIT_SYNC_CONFIG: GitSyncConfig = {
  repoUrl: '',
  branch: 'main',
  filePath: 'flip-sync.flip',
  sshKeyPath: null,
  username: null,
};

export const DEFAULT_WEBDAV_SYNC_CONFIG: WebDavSyncConfig = {
  endpointUrl: '',
  remotePath: 'flip-sync.flip',
  username: null,
  authMode: 'basic',
};

export const DEFAULT_S3_SYNC_CONFIG: S3SyncConfig = {
  endpointUrl: '',
  region: 'auto',
  bucket: '',
  objectKey: 'flip-sync.flip',
  accessKeyId: '',
  forcePathStyle: true,
};

export const DEFAULT_ICLOUD_SYNC_SETTINGS: IcloudSyncSettings = {
  enabled: false,
  transport: 'folder',
  folderPath: '~/FlipSync',
  git: DEFAULT_GIT_SYNC_CONFIG,
  webdav: DEFAULT_WEBDAV_SYNC_CONFIG,
  s3: DEFAULT_S3_SYNC_CONFIG,
  autoSync: false,
  includeSecrets: true,
  includeHistory: false,
  lastSyncAt: null,
  lastSyncStatus: null,
  lastBundleSha256: null,
};

export function normalizeSyncSettings(raw?: IcloudSyncSettings): IcloudSyncSettings {
  return {
    ...DEFAULT_ICLOUD_SYNC_SETTINGS,
    ...(raw ?? {}),
    transport: raw?.transport ?? 'folder',
    git: { ...DEFAULT_GIT_SYNC_CONFIG, ...(raw?.git ?? {}) },
    webdav: { ...DEFAULT_WEBDAV_SYNC_CONFIG, ...(raw?.webdav ?? {}) },
    s3: { ...DEFAULT_S3_SYNC_CONFIG, ...(raw?.s3 ?? {}) },
  };
}

function errorMessage(err: unknown): string {
  const payload = err as FlipErrorPayload | undefined;
  return payload?.detail || String(err);
}

function formatSyncTimestamp(raw: string | null | undefined): string {
  if (!raw) return '';
  const asNum = Number(raw);
  if (Number.isFinite(asNum) && asNum > 1_000_000_000) {
    return new Date(asNum * 1000).toLocaleString();
  }
  const parsed = Date.parse(raw);
  if (Number.isFinite(parsed)) {
    return new Date(parsed).toLocaleString();
  }
  return raw;
}

export interface SyncSettingsPanelProps {
  draft: AppSettings;
  settings: AppSettings;
  setDraft: React.Dispatch<React.SetStateAction<AppSettings>>;
  onCommitSettings: (next: AppSettings) => Promise<void>;
  onDataImported: () => Promise<void>;
  t: (key: I18nKey) => string;
}

export const SyncSettingsPanel: React.FC<SyncSettingsPanelProps> = ({
  draft,
  settings,
  setDraft,
  onCommitSettings,
  onDataImported,
  t,
}) => {
  const syncCfg = normalizeSyncSettings(draft.icloudSync);
  const transport: SyncTransportKind = syncCfg.transport ?? 'folder';
  const gitCfg = syncCfg.git ?? DEFAULT_GIT_SYNC_CONFIG;
  const webdavCfg = syncCfg.webdav ?? DEFAULT_WEBDAV_SYNC_CONFIG;
  const s3Cfg = syncCfg.s3 ?? DEFAULT_S3_SYNC_CONFIG;

  const mountedRef = useRef(true);
  const copyTimerRef = useRef<number | null>(null);
  const transportLabelId = useId();
  const webdavAuthLabelId = useId();

  // Sync status & operations state
  const [syncInfo, setSyncInfo] = useState<IcloudSyncStatus | null>(null);
  const [syncPassInput, setSyncPassInput] = useState('');
  const [transportSecretInput, setTransportSecretInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<SyncTransportTestResult | null>(null);
  const [syncMsg, setSyncMsg] = useState<string | null>(null);
  const [syncErr, setSyncErr] = useState<string | null>(null);
  const [syncReport, setSyncReport] = useState<IcloudSyncReport | null>(null);

  // Team Catalog state
  const [catalogSources, setCatalogSources] = useState<TeamCatalogSourceRecord[]>([]);
  const [groups, setGroups] = useState<GroupRecord[]>([]);
  const [catalogBusy, setCatalogBusy] = useState(false);
  const [catalogMsg, setCatalogMsg] = useState<string | null>(null);
  const [catalogErr, setCatalogErr] = useState<string | null>(null);
  const [preview, setPreview] = useState<TeamCatalogSyncPreview | null>(null);
  const [pruneRemoved, setPruneRemoved] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deleteRemoveEntries, setDeleteRemoveEntries] = useState(false);

  // Add subscription form state
  const [newName, setNewName] = useState('');
  const [newRepoUrl, setNewRepoUrl] = useState('');
  const [newBranch, setNewBranch] = useState('main');
  const [newFilePath, setNewFilePath] = useState('flip-team-catalog.json');
  const [newSshKeyPath, setNewSshKeyPath] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newToken, setNewToken] = useState('');

  // Zero-secret export state
  const [exportGroupId, setExportGroupId] = useState('');
  const [exportCatalogName, setExportCatalogName] = useState('Team Infrastructure Catalog');
  const [exportResult, setExportResult] = useState<TeamCatalogExportResult | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const refreshSyncStatus = useCallback(async () => {
    try {
      const next = await icloudSyncStatus();
      if (mountedRef.current) setSyncInfo(next);
    } catch (err) {
      if (mountedRef.current) setSyncErr(errorMessage(err));
    }
  }, []);

  const refreshCatalogData = useCallback(async () => {
    try {
      const [sources, groupList] = await Promise.all([
        teamCatalogListSources(),
        listGroups().catch(() => [] as GroupRecord[]),
      ]);
      if (mountedRef.current) {
        setCatalogSources(sources);
        setGroups(groupList);
      }
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void refreshSyncStatus();
    void refreshCatalogData();
  }, [refreshSyncStatus, refreshCatalogData]);

  const updateSyncDraft = useCallback(
    (patch: Partial<IcloudSyncSettings>): AppSettings => {
      const nextSync = normalizeSyncSettings({ ...syncCfg, ...patch });
      const next: AppSettings = { ...draft, icloudSync: nextSync };
      setDraft(next);
      return next;
    },
    [draft, setDraft, syncCfg],
  );

  const persistIfDirty = useCallback(
    async (candidate?: AppSettings) => {
      const target = candidate ?? draft;
      const cur = JSON.stringify(normalizeSyncSettings(target.icloudSync));
      const saved = JSON.stringify(normalizeSyncSettings(settings.icloudSync));
      if (cur !== saved) {
        await onCommitSettings(target);
      }
    },
    [draft, settings.icloudSync, onCommitSettings],
  );

  const commitSyncPatch = useCallback(
    async (patch: Partial<IcloudSyncSettings>) => {
      const next = updateSyncDraft(patch);
      await onCommitSettings(next);
      await refreshSyncStatus();
    },
    [updateSyncDraft, onCommitSettings, refreshSyncStatus],
  );

  const handleTransportChange = (nextTransport: SyncTransportKind) => {
    setTestResult(null);
    setTransportSecretInput('');
    setSyncErr(null);
    void commitSyncPatch({ transport: nextTransport }).catch((err) => {
      if (mountedRef.current) setSyncErr(errorMessage(err));
    });
  };

  const handleSaveTransportSecret = async () => {
    const trimmed = transportSecretInput.trim();
    if (!trimmed) return;
    setSyncErr(null);
    setSyncMsg(null);
    setBusy(true);
    try {
      await persistIfDirty();
      await syncSetTransportSecret(transport, trimmed);
      if (!mountedRef.current) return;
      setTransportSecretInput('');
      setSyncMsg(t('sync.secretSaved'));
      await refreshSyncStatus();
    } catch (err) {
      if (mountedRef.current) setSyncErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleClearTransportSecret = async () => {
    setSyncErr(null);
    setSyncMsg(null);
    setBusy(true);
    try {
      await syncClearTransportSecret(transport);
      if (!mountedRef.current) return;
      setSyncMsg(t('sync.secretMissing'));
      await refreshSyncStatus();
    } catch (err) {
      if (mountedRef.current) setSyncErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleTestConnection = async () => {
    setSyncErr(null);
    setSyncMsg(null);
    setTestResult(null);
    setTesting(true);
    try {
      await persistIfDirty();
      const res = await syncTestTransport();
      if (!mountedRef.current) return;
      setTestResult(res);
      await refreshSyncStatus();
    } catch (err) {
      if (mountedRef.current) setSyncErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setTesting(false);
    }
  };

  const handleRunSync = async (mode: 'now' | 'push' | 'pull') => {
    setSyncErr(null);
    setSyncMsg(null);
    setBusy(true);
    try {
      await persistIfDirty();
      const rep =
        mode === 'now'
          ? await icloudSyncNow()
          : mode === 'push'
            ? await icloudSyncPush()
            : await icloudSyncPull();
      if (!mountedRef.current) return;
      setSyncReport(rep);
      setSyncMsg(`Sync complete (${rep.direction} · ${rep.transport}) — ${rep.bytes} bytes`);
      await refreshSyncStatus();
      if (mode !== 'push') {
        await onDataImported();
        await refreshCatalogData();
      }
    } catch (err) {
      if (mountedRef.current) setSyncErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleAddCatalogSource = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newRepoUrl.trim()) return;
    setCatalogErr(null);
    setCatalogMsg(null);
    setCatalogBusy(true);
    try {
      const saved = await teamCatalogSaveSource({
        name: newName.trim(),
        repoUrl: newRepoUrl.trim(),
        branch: newBranch.trim() || 'main',
        filePath: newFilePath.trim() || 'flip-team-catalog.json',
        sshKeyPath: newSshKeyPath.trim() || null,
        username: newUsername.trim() || null,
        token: newToken.trim() || null,
      });
      if (!mountedRef.current) return;
      setNewName('');
      setNewRepoUrl('');
      setNewBranch('main');
      setNewFilePath('flip-team-catalog.json');
      setNewSshKeyPath('');
      setNewUsername('');
      setNewToken('');
      setCatalogMsg(`${saved.name} saved.`);
      await refreshCatalogData();
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setCatalogBusy(false);
    }
  };

  const handlePreviewCatalog = async (sourceId: string) => {
    setCatalogErr(null);
    setCatalogMsg(null);
    setCatalogBusy(true);
    try {
      const nextPreview = await teamCatalogPreviewSync(sourceId);
      if (!mountedRef.current) return;
      setPreview(nextPreview);
      setPruneRemoved(false);
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setCatalogBusy(false);
    }
  };

  const handleApplyCatalog = async (sourceId: string) => {
    setCatalogErr(null);
    setCatalogMsg(null);
    setCatalogBusy(true);
    try {
      const res = await teamCatalogApplySync(sourceId, pruneRemoved);
      if (!mountedRef.current) return;
      setPreview(null);
      setCatalogMsg(
        `${res.catalogName}: +${res.groupsAdded}/~${res.groupsUpdated} groups, +${res.hostsAdded}/~${res.hostsUpdated}/-${res.hostsRemoved} hosts, ${res.knowledgeUpserted} knowledge`,
      );
      await refreshCatalogData();
      await onDataImported();
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setCatalogBusy(false);
    }
  };

  const handleDeleteCatalog = async (sourceId: string) => {
    setCatalogErr(null);
    setCatalogMsg(null);
    setCatalogBusy(true);
    try {
      await teamCatalogDeleteSource(sourceId, deleteRemoveEntries);
      if (!mountedRef.current) return;
      setConfirmDeleteId(null);
      setDeleteRemoveEntries(false);
      if (preview?.sourceId === sourceId) setPreview(null);
      await refreshCatalogData();
      if (deleteRemoveEntries) {
        await onDataImported();
      }
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setCatalogBusy(false);
    }
  };

  const handleExportCatalog = async () => {
    setCatalogErr(null);
    setCatalogMsg(null);
    setCatalogBusy(true);
    try {
      const res = await teamCatalogExportSnapshot(
        exportCatalogName.trim() || 'Team Infrastructure Catalog',
        exportGroupId || null,
      );
      if (!mountedRef.current) return;
      setExportResult(res);
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    } finally {
      if (mountedRef.current) setCatalogBusy(false);
    }
  };

  const handleCopyExportJson = async () => {
    if (!exportResult?.json) return;
    try {
      await clipboardWriteText(exportResult.json);
      if (!mountedRef.current) return;
      setCopiedJson(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopiedJson(false);
      }, 1800);
    } catch (err) {
      if (mountedRef.current) setCatalogErr(errorMessage(err));
    }
  };

  const vaultLocked = syncInfo !== null && !syncInfo.vaultUnlocked;
  const pullDisabled =
    busy ||
    !syncInfo?.hasSyncPassphrase ||
    vaultLocked ||
    (transport === 'folder' && !syncInfo?.remoteBundleExists);

  const transportDescKey: Record<SyncTransportKind, I18nKey> = {
    folder: 'sync.transport.folderDesc',
    git: 'sync.transport.gitDesc',
    webdav: 'sync.transport.webdavDesc',
    s3: 'sync.transport.s3Desc',
  };

  const transportSecretLabelKey: Record<Exclude<SyncTransportKind, 'folder'>, I18nKey> = {
    git: 'sync.git.token',
    webdav: 'sync.webdav.secret',
    s3: 'sync.s3.secretKey',
  };

  return (
    <div className="form-grid">
      {syncMsg && (
        <div role="status" aria-live="polite" className="ok-box">
          {syncMsg}
        </div>
      )}
      {syncErr && <InlineBanner tone="error">{syncErr}</InlineBanner>}
      {vaultLocked && <InlineBanner tone="warn">{t('sync.statusVaultLocked')}</InlineBanner>}

      {/* Section 1: E2EE Multi-Transport Sync Status */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <strong>{t('sync.title')}</strong>
          <IconButton
            className="btn-ghost btn-xs"
            label={t('sftp.refresh')}
            onClick={() => void refreshSyncStatus()}
          >
            <RefreshCw size={12} />
          </IconButton>
        </div>
        <p className="muted-text" style={{ margin: 0 }}>
          {t('sync.subtitle')}
        </p>
        {syncInfo && (
          <>
            <div className="info-kv">
              <span className="muted-text">{t('sync.statusLocation')}</span>
              <code className="mono-xs">{syncInfo.locationLabel || syncInfo.folderPath}</code>
            </div>
            <div className="info-kv">
              <span className="muted-text">{t('sync.statusRemoteBundle')}</span>
              <code className="mono-xs">
                {syncInfo.remoteBundleExists
                  ? `${t('sync.statusExists')} (${syncInfo.remoteBundleBytes} B${syncInfo.remoteBundleSha256 ? ` · ${syncInfo.remoteBundleSha256.slice(0, 10)}` : ''})`
                  : t('sync.statusMissing')}
              </code>
            </div>
            <div className="info-kv">
              <span className="muted-text">{t('sync.statusLastSync')}</span>
              <code className="mono-xs">
                {syncInfo.lastSyncStatus ?? t('sync.statusNever')}
                {syncInfo.lastSyncAt ? ` · ${formatSyncTimestamp(syncInfo.lastSyncAt)}` : ''}
              </code>
            </div>
          </>
        )}
      </div>

      {/* Transport selector & contextual settings */}
      <div className="info-card form-grid">
        <div className="form-row">
          <span id={transportLabelId}>{t('sync.transportLegend')}</span>
          <Segmented<SyncTransportKind>
            ariaLabelledBy={transportLabelId}
            value={transport}
            disabled={busy || testing}
            onChange={handleTransportChange}
            options={[
              { value: 'folder', label: t('sync.transport.folder') },
              { value: 'git', label: t('sync.transport.git') },
              { value: 'webdav', label: t('sync.transport.webdav') },
              { value: 's3', label: t('sync.transport.s3') },
            ]}
          />
          <span className="muted-text mono-xs">{t(transportDescKey[transport])}</span>
        </div>

        {transport === 'folder' && (
          <FormField label={t('sync.folder')}>
            {(id) => (
              <div className="vault-form-row">
                <input
                  id={id}
                  value={syncCfg.folderPath}
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => {
                    updateSyncDraft({ folderPath: e.target.value });
                  }}
                  onBlur={() =>
                    void persistIfDirty()
                      .then(refreshSyncStatus)
                      .catch((err) => setSyncErr(errorMessage(err)))
                  }
                />
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    void pickLocalPath({
                      title: t('sync.folder'),
                      defaultDir: syncCfg.folderPath || '~',
                      directoryOnly: true,
                      showHidden: true,
                    })
                      .then((picked) => {
                        if (!picked) return;
                        void commitSyncPatch({ folderPath: picked }).catch((err) =>
                          setSyncErr(errorMessage(err)),
                        );
                      })
                      .catch((err) => setSyncErr(errorMessage(err)));
                  }}
                >
                  <FolderOpen size={12} aria-hidden="true" />
                  <span>{t('sync.browse')}</span>
                </button>
              </div>
            )}
          </FormField>
        )}

        {transport === 'git' && (
          <div className="form-grid">
            <FormField label={t('sync.git.repoUrl')}>
              {(id) => (
                <input
                  id={id}
                  value={gitCfg.repoUrl}
                  placeholder="git@github.com:org/flip-vault.git or https://github.com/org/flip-vault.git"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => {
                    updateSyncDraft({ git: { ...gitCfg, repoUrl: e.target.value } });
                  }}
                  onBlur={() =>
                    void persistIfDirty()
                      .then(refreshSyncStatus)
                      .catch((err) => setSyncErr(errorMessage(err)))
                  }
                />
              )}
            </FormField>
            <div className="vault-form-row">
              <FormField label={t('sync.git.branch')} style={{ flex: 1 }}>
                {(id) => (
                  <input
                    id={id}
                    value={gitCfg.branch}
                    placeholder="main"
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({ git: { ...gitCfg, branch: e.target.value } });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
              <FormField label={t('sync.git.filePath')} style={{ flex: 1 }}>
                {(id) => (
                  <input
                    id={id}
                    value={gitCfg.filePath}
                    placeholder="flip-sync.flip"
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({ git: { ...gitCfg, filePath: e.target.value } });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
            </div>
            <FormField label={t('sync.git.sshKeyPath')}>
              {(id) => (
                <div className="vault-form-row">
                  <input
                    id={id}
                    value={gitCfg.sshKeyPath ?? ''}
                    placeholder="~/.ssh/id_ed25519"
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({
                        git: { ...gitCfg, sshKeyPath: e.target.value || null },
                      });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => {
                      void pickLocalPath({
                        title: t('sync.git.sshKeyPath'),
                        defaultDir: '~/.ssh',
                        directoryOnly: false,
                        showHidden: true,
                      })
                        .then((picked) => {
                          if (!picked) return;
                          void commitSyncPatch({
                            git: { ...gitCfg, sshKeyPath: picked },
                          }).catch((err) => setSyncErr(errorMessage(err)));
                        })
                        .catch((err) => setSyncErr(errorMessage(err)));
                    }}
                  >
                    <FolderOpen size={12} aria-hidden="true" />
                    <span>{t('sync.browseFile')}</span>
                  </button>
                </div>
              )}
            </FormField>
            <FormField label={t('sync.git.username')}>
              {(id) => (
                <input
                  id={id}
                  value={gitCfg.username ?? ''}
                  placeholder="git"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => {
                    updateSyncDraft({
                      git: { ...gitCfg, username: e.target.value || null },
                    });
                  }}
                  onBlur={() =>
                    void persistIfDirty()
                      .then(refreshSyncStatus)
                      .catch((err) => setSyncErr(errorMessage(err)))
                  }
                />
              )}
            </FormField>
          </div>
        )}

        {transport === 'webdav' && (
          <div className="form-grid">
            <FormField label={t('sync.webdav.endpointUrl')}>
              {(id) => (
                <input
                  id={id}
                  value={webdavCfg.endpointUrl}
                  placeholder="https://nas.example.com/dav/FlipSync"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => {
                    updateSyncDraft({
                      webdav: { ...webdavCfg, endpointUrl: e.target.value },
                    });
                  }}
                  onBlur={() =>
                    void persistIfDirty()
                      .then(refreshSyncStatus)
                      .catch((err) => setSyncErr(errorMessage(err)))
                  }
                />
              )}
            </FormField>
            <FormField label={t('sync.webdav.remotePath')}>
              {(id) => (
                <input
                  id={id}
                  value={webdavCfg.remotePath}
                  placeholder="flip-sync.flip"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => {
                    updateSyncDraft({
                      webdav: { ...webdavCfg, remotePath: e.target.value },
                    });
                  }}
                  onBlur={() =>
                    void persistIfDirty()
                      .then(refreshSyncStatus)
                      .catch((err) => setSyncErr(errorMessage(err)))
                  }
                />
              )}
            </FormField>
            <div className="form-row">
              <span id={webdavAuthLabelId}>{t('sync.webdav.authMode')}</span>
              <Segmented<'basic' | 'bearer'>
                ariaLabelledBy={webdavAuthLabelId}
                value={webdavCfg.authMode === 'bearer' ? 'bearer' : 'basic'}
                onChange={(authMode) =>
                  void commitSyncPatch({ webdav: { ...webdavCfg, authMode } }).catch((err) =>
                    setSyncErr(errorMessage(err)),
                  )
                }
                options={[
                  { value: 'basic', label: t('sync.webdav.authBasic') },
                  { value: 'bearer', label: t('sync.webdav.authBearer') },
                ]}
              />
            </div>
            {webdavCfg.authMode !== 'bearer' && (
              <FormField label={t('sync.webdav.username')}>
                {(id) => (
                  <input
                    id={id}
                    value={webdavCfg.username ?? ''}
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({
                        webdav: { ...webdavCfg, username: e.target.value || null },
                      });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
            )}
          </div>
        )}

        {transport === 's3' && (
          <div className="form-grid">
            <FormField label={t('sync.s3.endpointUrl')}>
              {(id) => (
                <input
                  id={id}
                  value={s3Cfg.endpointUrl}
                  placeholder="https://<account>.r2.cloudflarestorage.com"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => {
                    updateSyncDraft({ s3: { ...s3Cfg, endpointUrl: e.target.value } });
                  }}
                  onBlur={() =>
                    void persistIfDirty()
                      .then(refreshSyncStatus)
                      .catch((err) => setSyncErr(errorMessage(err)))
                  }
                />
              )}
            </FormField>
            <div className="vault-form-row">
              <FormField label={t('sync.s3.region')} style={{ flex: 1 }}>
                {(id) => (
                  <input
                    id={id}
                    value={s3Cfg.region}
                    placeholder="auto"
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({ s3: { ...s3Cfg, region: e.target.value } });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
              <FormField label={t('sync.s3.bucket')} style={{ flex: 1 }}>
                {(id) => (
                  <input
                    id={id}
                    value={s3Cfg.bucket}
                    placeholder="flip-sync-vault"
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({ s3: { ...s3Cfg, bucket: e.target.value } });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
            </div>
            <div className="vault-form-row">
              <FormField label={t('sync.s3.objectKey')} style={{ flex: 1 }}>
                {(id) => (
                  <input
                    id={id}
                    value={s3Cfg.objectKey}
                    placeholder="flip-sync.flip"
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({ s3: { ...s3Cfg, objectKey: e.target.value } });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
              <FormField label={t('sync.s3.accessKeyId')} style={{ flex: 1 }}>
                {(id) => (
                  <input
                    id={id}
                    value={s3Cfg.accessKeyId}
                    autoCorrect="off"
                    spellCheck={false}
                    onChange={(e) => {
                      updateSyncDraft({ s3: { ...s3Cfg, accessKeyId: e.target.value } });
                    }}
                    onBlur={() =>
                      void persistIfDirty()
                        .then(refreshSyncStatus)
                        .catch((err) => setSyncErr(errorMessage(err)))
                    }
                  />
                )}
              </FormField>
            </div>
            <SettingRow label={t('sync.s3.forcePathStyle')}>
              {(labelId) => (
                <Switch
                  checked={s3Cfg.forcePathStyle}
                  ariaLabelledBy={labelId}
                  onChange={(forcePathStyle) =>
                    void commitSyncPatch({ s3: { ...s3Cfg, forcePathStyle } }).catch((err) =>
                      setSyncErr(errorMessage(err)),
                    )
                  }
                />
              )}
            </SettingRow>
          </div>
        )}

        {/* Vault-backed credential row for Git / WebDAV / S3 */}
        {transport !== 'folder' && (
          <div className="form-row">
            <div className="info-kv">
              <span>{t(transportSecretLabelKey[transport])}</span>
              <span className={syncInfo?.hasTransportSecret ? 'text-ok' : 'muted-text'}>
                {syncInfo?.hasTransportSecret ? t('sync.secretSaved') : t('sync.secretMissing')}
              </span>
            </div>
            <div className="vault-form-row">
              <input
                type="password"
                autoComplete="new-password"
                aria-label={t(transportSecretLabelKey[transport])}
                value={transportSecretInput}
                placeholder={t('sync.secretPlaceholder')}
                disabled={busy || vaultLocked}
                onChange={(e) => setTransportSecretInput(e.target.value)}
              />
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={busy || vaultLocked || transportSecretInput.trim().length === 0}
                onClick={() => void handleSaveTransportSecret()}
              >
                <KeyRound size={12} aria-hidden="true" />
                <span>{t('sync.secretSave')}</span>
              </button>
              {syncInfo?.hasTransportSecret && (
                <button
                  type="button"
                  className="btn-ghost btn-xs text-danger"
                  disabled={busy || vaultLocked}
                  onClick={() => void handleClearTransportSecret()}
                >
                  {t('sync.secretClear')}
                </button>
              )}
            </div>
          </div>
        )}

        <div className="page-header-actions">
          <button
            type="button"
            className="btn-secondary btn-xs"
            disabled={busy || testing}
            onClick={() => void handleTestConnection()}
          >
            <PlugZap size={12} aria-hidden="true" />
            <span>{testing ? t('sync.testing') : t('sync.testConnection')}</span>
          </button>
        </div>

        {testResult && (
          <div
            role="status"
            aria-live="polite"
            className={testResult.ok ? 'ok-box' : 'err-box'}
            style={{ display: 'flex', alignItems: 'center', gap: 6 }}
          >
            {testResult.ok ? (
              <CheckCircle2 size={14} aria-hidden="true" />
            ) : (
              <XCircle size={14} aria-hidden="true" />
            )}
            <span>
              {testResult.message} ({testResult.latencyMs} ms)
              {testResult.remoteBundleExists
                ? ` · ${testResult.remoteBundleBytes} B`
                : ''}
            </span>
          </div>
        )}

        <SettingRow label={t('sync.enable')}>
          {(labelId) => (
            <Switch
              checked={syncCfg.enabled}
              ariaLabelledBy={labelId}
              onChange={(enabled) =>
                void commitSyncPatch({ enabled }).catch((err) => setSyncErr(errorMessage(err)))
              }
            />
          )}
        </SettingRow>
        <SettingRow label={t('sync.autoSync')}>
          {(labelId) => (
            <Switch
              checked={syncCfg.autoSync}
              ariaLabelledBy={labelId}
              onChange={(autoSync) =>
                void commitSyncPatch({ autoSync }).catch((err) => setSyncErr(errorMessage(err)))
              }
            />
          )}
        </SettingRow>
        <SettingRow label={t('sync.includeSecrets')}>
          {(labelId) => (
            <Switch
              checked={syncCfg.includeSecrets}
              ariaLabelledBy={labelId}
              onChange={(includeSecrets) =>
                void commitSyncPatch({ includeSecrets }).catch((err) =>
                  setSyncErr(errorMessage(err)),
                )
              }
            />
          )}
        </SettingRow>
        <SettingRow label={t('sync.includeHistory')}>
          {(labelId) => (
            <Switch
              checked={syncCfg.includeHistory}
              ariaLabelledBy={labelId}
              onChange={(includeHistory) =>
                void commitSyncPatch({ includeHistory }).catch((err) =>
                  setSyncErr(errorMessage(err)),
                )
              }
            />
          )}
        </SettingRow>
      </div>

      {/* Sync Passphrase Card */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <span>{t('sync.passphrase')}</span>
          <span className={syncInfo?.hasSyncPassphrase ? 'text-ok' : 'muted-text'}>
            {syncInfo?.hasSyncPassphrase ? t('sync.passphraseSaved') : t('sync.passphraseMissing')}
          </span>
        </div>
        <div className="vault-form-row">
          <input
            type="password"
            autoComplete="new-password"
            aria-label={t('sync.passphrase')}
            value={syncPassInput}
            placeholder={t('sync.passphrasePlaceholder')}
            disabled={busy || vaultLocked}
            onChange={(e) => setSyncPassInput(e.target.value)}
          />
          <button
            type="button"
            className="btn-secondary btn-xs"
            disabled={busy || vaultLocked || syncPassInput.trim().length < 8}
            onClick={() => {
              setSyncErr(null);
              setSyncMsg(null);
              setBusy(true);
              void icloudSyncSetPassphrase(syncPassInput.trim())
                .then(async () => {
                  if (!mountedRef.current) return;
                  setSyncPassInput('');
                  setSyncMsg(t('sync.passphraseSaved'));
                  await refreshSyncStatus();
                })
                .catch((err) => {
                  if (mountedRef.current) setSyncErr(errorMessage(err));
                })
                .finally(() => {
                  if (mountedRef.current) setBusy(false);
                });
            }}
          >
            {t('sync.passphraseSave')}
          </button>
          {syncInfo?.hasSyncPassphrase && (
            <button
              type="button"
              className="btn-ghost btn-xs text-danger"
              disabled={busy || vaultLocked}
              onClick={() => {
                setSyncErr(null);
                void icloudSyncClearPassphrase()
                  .then(refreshSyncStatus)
                  .catch((err) => {
                    if (mountedRef.current) setSyncErr(errorMessage(err));
                  });
              }}
            >
              {t('sync.passphraseClear')}
            </button>
          )}
        </div>
      </div>

      {/* Sync Action Buttons */}
      <div className="page-header-actions">
        <button
          type="button"
          className="btn-primary"
          disabled={busy || vaultLocked || !syncInfo?.hasSyncPassphrase}
          onClick={() => void handleRunSync('now')}
        >
          {t('sync.now')}
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={busy || vaultLocked || !syncInfo?.hasSyncPassphrase}
          onClick={() => void handleRunSync('push')}
        >
          {t('sync.push')}
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={pullDisabled}
          onClick={() => void handleRunSync('pull')}
        >
          {t('sync.pull')}
        </button>
      </div>

      {syncReport && (
        <div className="info-card mono-xs muted-text">
          <div>Target: {syncReport.bundlePath}</div>
          <div>SHA-256: {syncReport.bundleSha256}</div>
          {syncReport.conflictBackupPath && (
            <div className="text-danger">Conflict backup: {syncReport.conflictBackupPath}</div>
          )}
        </div>
      )}

      {/* Section 2: Read-Only Git Team Catalog */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Users size={14} aria-hidden="true" />
            <span>{t('sync.teamCatalog.title')}</span>
          </strong>
          <IconButton
            className="btn-ghost btn-xs"
            label={t('sftp.refresh')}
            onClick={() => void refreshCatalogData()}
          >
            <RefreshCw size={12} />
          </IconButton>
        </div>
        <p className="muted-text" style={{ margin: 0 }}>
          {t('sync.teamCatalog.subtitle')}
        </p>

        {catalogMsg && (
          <div role="status" aria-live="polite" className="ok-box">
            {catalogMsg}
          </div>
        )}
        {catalogErr && <InlineBanner tone="error">{catalogErr}</InlineBanner>}

        {/* Subscribed Catalog List */}
        {catalogSources.length === 0 ? (
          <div className="muted-text mono-xs">{t('sync.teamCatalog.empty')}</div>
        ) : (
          <div className="form-grid">
            {catalogSources.map((src) => (
              <div key={src.id} className="info-card form-grid">
                <div className="info-kv">
                  <div>
                    <strong>{src.name}</strong>
                    <div className="muted-text mono-xs">
                      {src.repoUrl} · <GitBranch size={11} aria-hidden="true" /> {src.branch} ·{' '}
                      {src.filePath}
                    </div>
                  </div>
                  <div className="page-header-actions">
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={catalogBusy}
                      onClick={() => void handlePreviewCatalog(src.id)}
                    >
                      {t('sync.teamCatalog.previewBtn')}
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs text-danger"
                      disabled={catalogBusy}
                      onClick={() => {
                        setConfirmDeleteId(confirmDeleteId === src.id ? null : src.id);
                        setDeleteRemoveEntries(false);
                      }}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                      <span>{t('sync.teamCatalog.deleteBtn')}</span>
                    </button>
                  </div>
                </div>
                <div className="muted-text mono-xs">
                  {t('sync.teamCatalog.syncedStats')}: {src.syncedGroupCount}{' '}
                  {t('sync.teamCatalog.groupsUnit')}, {src.syncedHostCount}{' '}
                  {t('sync.teamCatalog.hostsUnit')}
                  {src.lastCommitSha ? ` · ${src.lastCommitSha.slice(0, 8)}` : ''}
                  {src.lastStatus ? ` · ${src.lastStatus}` : ''}
                </div>

                {confirmDeleteId === src.id && (
                  <div className="warn-box form-grid">
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <input
                        type="checkbox"
                        checked={deleteRemoveEntries}
                        onChange={(e) => setDeleteRemoveEntries(e.target.checked)}
                      />
                      <span>{t('sync.teamCatalog.deleteRemoveEntries')}</span>
                    </label>
                    <div className="page-header-actions">
                      <button
                        type="button"
                        className="btn-danger btn-xs"
                        disabled={catalogBusy}
                        onClick={() => void handleDeleteCatalog(src.id)}
                      >
                        {t('sync.teamCatalog.confirmDelete')}
                      </button>
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        onClick={() => setConfirmDeleteId(null)}
                      >
                        {t('sync.teamCatalog.cancel')}
                      </button>
                    </div>
                  </div>
                )}

                {preview && preview.sourceId === src.id && (
                  <div className="info-card form-grid">
                    <div className="info-kv">
                      <strong>
                        {t('sync.teamCatalog.previewTitle')}: {preview.catalogName}
                      </strong>
                      {preview.commitSha && (
                        <code className="mono-xs">{preview.commitSha.slice(0, 10)}</code>
                      )}
                    </div>
                    <div className="mono-xs">
                      {t('sync.teamCatalog.groupsAdd')}: {preview.groupsToAdd.length} ·{' '}
                      {t('sync.teamCatalog.groupsUpdate')}: {preview.groupsToUpdate.length} ·{' '}
                      {t('sync.teamCatalog.hostsAdd')}: {preview.hostsToAdd.length} ·{' '}
                      {t('sync.teamCatalog.hostsUpdate')}: {preview.hostsToUpdate.length} ·{' '}
                      {t('sync.teamCatalog.hostsRemove')}: {preview.hostsToRemove.length} ·{' '}
                      {t('sync.teamCatalog.knowledgeUpsert')}: {preview.knowledgeToUpsert}
                    </div>
                    {preview.hostsToAdd.length > 0 && (
                      <div className="mono-xs text-ok">+ {preview.hostsToAdd.join(', ')}</div>
                    )}
                    {preview.hostsToUpdate.length > 0 && (
                      <div className="mono-xs muted-text">
                        ~ {preview.hostsToUpdate.join(', ')}
                      </div>
                    )}
                    {preview.hostsToRemove.length > 0 && (
                      <div className="mono-xs text-danger">
                        - {preview.hostsToRemove.join(', ')}
                      </div>
                    )}
                    {preview.warnings.map((w, idx) => (
                      <InlineBanner key={idx} tone="warn">
                        {w}
                      </InlineBanner>
                    ))}
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <input
                        type="checkbox"
                        checked={pruneRemoved}
                        onChange={(e) => setPruneRemoved(e.target.checked)}
                      />
                      <span>{t('sync.teamCatalog.pruneRemoved')}</span>
                    </label>
                    <div className="page-header-actions">
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={catalogBusy}
                        onClick={() => void handleApplyCatalog(src.id)}
                      >
                        {t('sync.teamCatalog.applyBtn')}
                      </button>
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        onClick={() => setPreview(null)}
                      >
                        {t('sync.teamCatalog.cancel')}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Add Subscription Form */}
        <form className="info-card form-grid" onSubmit={(e) => void handleAddCatalogSource(e)}>
          <strong>{t('sync.teamCatalog.addTitle')}</strong>
          <div className="vault-form-row">
            <FormField label={t('sync.teamCatalog.name')} style={{ flex: 1 }}>
              {(id) => (
                <input
                  id={id}
                  required
                  value={newName}
                  placeholder={t('sync.teamCatalog.namePlaceholder')}
                  onChange={(e) => setNewName(e.target.value)}
                />
              )}
            </FormField>
            <FormField label={t('sync.teamCatalog.repoUrl')} style={{ flex: 2 }}>
              {(id) => (
                <input
                  id={id}
                  required
                  value={newRepoUrl}
                  placeholder="git@github.com:org/infra-catalog.git"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => setNewRepoUrl(e.target.value)}
                />
              )}
            </FormField>
          </div>
          <div className="vault-form-row">
            <FormField label={t('sync.teamCatalog.branch')} style={{ flex: 1 }}>
              {(id) => (
                <input
                  id={id}
                  value={newBranch}
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => setNewBranch(e.target.value)}
                />
              )}
            </FormField>
            <FormField label={t('sync.teamCatalog.filePath')} style={{ flex: 1 }}>
              {(id) => (
                <input
                  id={id}
                  value={newFilePath}
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => setNewFilePath(e.target.value)}
                />
              )}
            </FormField>
            <FormField label={t('sync.teamCatalog.sshKeyPath')} style={{ flex: 1 }}>
              {(id) => (
                <input
                  id={id}
                  value={newSshKeyPath}
                  placeholder="~/.ssh/id_ed25519"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => setNewSshKeyPath(e.target.value)}
                />
              )}
            </FormField>
          </div>
          <div className="vault-form-row">
            <FormField label={t('sync.teamCatalog.username')} style={{ flex: 1 }}>
              {(id) => (
                <input
                  id={id}
                  value={newUsername}
                  placeholder="git"
                  autoCorrect="off"
                  spellCheck={false}
                  onChange={(e) => setNewUsername(e.target.value)}
                />
              )}
            </FormField>
            <FormField label={t('sync.teamCatalog.token')} style={{ flex: 2 }}>
              {(id) => (
                <input
                  id={id}
                  type="password"
                  autoComplete="new-password"
                  value={newToken}
                  placeholder={t('sync.secretPlaceholder')}
                  onChange={(e) => setNewToken(e.target.value)}
                />
              )}
            </FormField>
          </div>
          <div className="page-header-actions">
            <button
              type="submit"
              className="btn-secondary btn-xs"
              disabled={catalogBusy || !newName.trim() || !newRepoUrl.trim()}
            >
              <Plus size={12} aria-hidden="true" />
              <span>{t('sync.teamCatalog.addBtn')}</span>
            </button>
          </div>
        </form>

        {/* Zero-Secret Team Catalog Export */}
        <div className="info-card form-grid">
          <strong>{t('sync.teamCatalog.exportTitle')}</strong>
          <p className="muted-text" style={{ margin: 0 }}>
            {t('sync.teamCatalog.exportSubtitle')}
          </p>
          <div className="vault-form-row">
            <FormField label={t('sync.teamCatalog.exportScope')} style={{ flex: 1 }}>
              {(id) => (
                <select
                  id={id}
                  value={exportGroupId}
                  onChange={(e) => setExportGroupId(e.target.value)}
                >
                  <option value="">{t('sync.teamCatalog.exportAllGroups')}</option>
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.label}
                    </option>
                  ))}
                </select>
              )}
            </FormField>
            <FormField label={t('sync.teamCatalog.exportName')} style={{ flex: 1 }}>
              {(id) => (
                <input
                  id={id}
                  value={exportCatalogName}
                  onChange={(e) => setExportCatalogName(e.target.value)}
                />
              )}
            </FormField>
          </div>
          <div className="page-header-actions">
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={catalogBusy}
              onClick={() => void handleExportCatalog()}
            >
              <Download size={12} aria-hidden="true" />
              <span>{t('sync.teamCatalog.exportBtn')}</span>
            </button>
            {exportResult && (
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => void handleCopyExportJson()}
              >
                {copiedJson ? (
                  <Check size={12} aria-hidden="true" />
                ) : (
                  <Copy size={12} aria-hidden="true" />
                )}
                <span>
                  {copiedJson ? t('sync.teamCatalog.copied') : t('sync.teamCatalog.copyJson')}
                </span>
              </button>
            )}
          </div>
          {exportResult && (
            <div className="form-grid">
              <div className="mono-xs muted-text">
                {exportResult.groupCount} {t('sync.teamCatalog.groupsUnit')} ·{' '}
                {exportResult.hostCount} {t('sync.teamCatalog.hostsUnit')} ·{' '}
                {exportResult.knowledgeCount} {t('sync.teamCatalog.knowledgeUpsert')} ·{' '}
                {t('sync.teamCatalog.redactedNote')}: {exportResult.redactedFieldCount}
              </div>
              <textarea
                readOnly
                rows={8}
                aria-label={t('sync.teamCatalog.exportTitle')}
                className="mono-xs"
                value={exportResult.json}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
