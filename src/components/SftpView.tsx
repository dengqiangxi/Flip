import React, { useCallback, useEffect, useState } from 'react';
import { X } from 'lucide-react';
import type {
  AppSettings,
  FlipErrorPayload,
  HostRecord,
  RemoteEditHandle,
  SessionInfo,
  SftpEntry,
  SftpSessionInfo,
  SftpTransferProgress,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  sftpCancelTransfer,
  sftpChmod,
  sftpClose,
  sftpDelete,
  sftpDiscardEdit,
  sftpDownload,
  sftpListLocal,
  sftpListRemote,
  sftpListSessions,
  sftpMkdir,
  sftpOpen,
  sftpPrepareEdit,
  sftpRename,
  sftpSaveEdit,
  sftpUpload,
} from '../lib/ipc';

interface SftpViewProps {
  hosts: HostRecord[];
  sessions: Record<string, SessionInfo>;
  activeSessionId: string | null;
  transfers: Record<string, SftpTransferProgress>;
  settings: AppSettings;
  pendingOpenRequest: { hostId?: string; reuseSessionId?: string; remotePath?: string } | null;
  t: (key: I18nKey) => string;
  onConsumePendingOpen: () => void;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function formatMode(mode: number): string {
  return (mode & 0o7777).toString(8).padStart(4, '0');
}

function parentDir(path: string): string {
  if (!path || path === '/') return '/';
  const trimmed = path.replace(/\/+$/, '');
  const idx = trimmed.lastIndexOf('/');
  if (idx <= 0) return '/';
  return trimmed.slice(0, idx);
}

export const SftpView: React.FC<SftpViewProps> = ({
  hosts,
  sessions,
  activeSessionId,
  transfers,
  settings,
  pendingOpenRequest,
  t,
  onConsumePendingOpen,
}) => {
  const [sftpSessions, setSftpSessions] = useState<SftpSessionInfo[]>([]);
  const [activeSftpId, setActiveSftpId] = useState<string>('');
  const [selectedHostId, setSelectedHostId] = useState<string>('');
  const [reuseActiveSsh, setReuseActiveSsh] = useState<boolean>(true);
  const [followCwd, setFollowCwd] = useState<boolean>(settings.sftp.followCwd);

  const [localPath, setLocalPath] = useState<string>(settings.sftp.defaultLocalDir ?? '');
  const [localEntries, setLocalEntries] = useState<SftpEntry[]>([]);
  const [remotePath, setRemotePath] = useState<string>('/');
  const [remoteEntries, setRemoteEntries] = useState<SftpEntry[]>([]);

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  // External editor handles & conflict dialog
  const [activeEdits, setActiveEdits] = useState<RemoteEditHandle[]>([]);
  const [conflictEdit, setConflictEdit] = useState<{
    handle: RemoteEditHandle;
    remoteSize: number;
    originalSize: number;
  } | null>(null);

  // In-app action dialog (replaces WKWebView-unsupported window.prompt / window.confirm)
  const [actionDialog, setActionDialog] = useState<
    | { kind: 'mkdir'; value: string }
    | { kind: 'rename'; entry: SftpEntry; value: string }
    | { kind: 'chmod'; entry: SftpEntry; value: string }
    | { kind: 'delete'; entry: SftpEntry }
    | null
  >(null);

  const activeSftp = sftpSessions.find((s) => s.sftpId === activeSftpId) ?? null;

  const refreshLocal = useCallback(
    async (targetPath?: string) => {
      try {
        const res = await sftpListLocal(targetPath ?? (localPath || null));
        setLocalPath(res.path);
        setLocalEntries(res.entries);
      } catch (err) {
        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      }
    },
    [localPath],
  );

  const refreshRemote = useCallback(async (sftpId: string, path: string) => {
    try {
      const res = await sftpListRemote(sftpId, path);
      setRemotePath(res.path);
      setRemoteEntries(res.entries);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  }, []);

  useEffect(() => {
    void refreshLocal(settings.sftp.defaultLocalDir ?? undefined);
    void sftpListSessions().then((list) => {
      setSftpSessions(list);
      if (list.length > 0 && !activeSftpId) {
        setActiveSftpId(list[0].sftpId);
        void refreshRemote(list[0].sftpId, list[0].cwd);
      }
    });
  }, []);

  useEffect(() => {
    if (!selectedHostId && hosts.length > 0) {
      setSelectedHostId(hosts[0].id);
    }
  }, [hosts, selectedHostId]);

  const openForHost = useCallback(
    async (hostId: string, reuseSid?: string | null, initialRemotePath?: string) => {
      setBusy(true);
      setErrorMsg(null);
      setInfoMsg(null);
      try {
        const info = await sftpOpen({ hostId }, reuseSid ?? null);
        setSftpSessions((prev) => [...prev.filter((x) => x.sftpId !== info.sftpId), info]);
        setActiveSftpId(info.sftpId);
        if (info.usedIndependentFallback && info.fallbackReason) {
          setInfoMsg(info.fallbackReason);
        }
        await refreshRemote(info.sftpId, initialRemotePath || info.cwd);
      } catch (err) {
        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      } finally {
        setBusy(false);
      }
    },
    [refreshRemote],
  );

  // Consume external trigger (e.g. "Open in SFTP" button on Host card or Terminal pane)
  useEffect(() => {
    if (!pendingOpenRequest) return;
    const req = pendingOpenRequest;
    onConsumePendingOpen();
    if (req.hostId) {
      setSelectedHostId(req.hostId);
      void openForHost(req.hostId, req.reuseSessionId ?? null, req.remotePath);
    }
  }, [pendingOpenRequest, onConsumePendingOpen, openForHost]);

  // Follow active SSH terminal CWD via OSC 7 (§6.5/§6.7)
  const activeTerminal = activeSessionId ? sessions[activeSessionId] : null;
  useEffect(() => {
    if (!followCwd || !activeSftp || !activeTerminal) return;
    if (
      activeTerminal.kind === 'ssh' &&
      activeTerminal.hostId &&
      activeTerminal.hostId === activeSftp.hostId &&
      activeTerminal.cwd &&
      activeTerminal.cwd !== remotePath
    ) {
      void refreshRemote(activeSftp.sftpId, activeTerminal.cwd);
    }
  }, [followCwd, activeSftp, activeTerminal?.cwd, activeTerminal?.hostId, remotePath, refreshRemote]);

  const handleOpenSelected = () => {
    if (!selectedHostId) return;
    let reuseSid: string | null = null;
    if (reuseActiveSsh) {
      const matching = Object.values(sessions).find(
        (s) => s.kind === 'ssh' && s.hostId === selectedHostId && s.state === 'running',
      );
      if (matching) reuseSid = matching.sessionId;
    }
    void openForHost(selectedHostId, reuseSid);
  };

  const handleCloseSftp = async (sftpId: string) => {
    try {
      await sftpClose(sftpId);
      setActiveEdits((prev) => prev.filter((e) => e.sftpId !== sftpId));
      setSftpSessions((prev) => {
        const next = prev.filter((s) => s.sftpId !== sftpId);
        if (activeSftpId === sftpId) {
          const fallback = next[0];
          setActiveSftpId(fallback?.sftpId ?? '');
          if (fallback) {
            void refreshRemote(fallback.sftpId, fallback.cwd);
          } else {
            setRemoteEntries([]);
          }
        }
        return next;
      });
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleUpload = async (entry: SftpEntry) => {
    if (!activeSftp || entry.isDir) return;
    setErrorMsg(null);
    const dest =
      remotePath === '/' ? `/${entry.name}` : `${remotePath.replace(/\/+$/, '')}/${entry.name}`;
    try {
      await sftpUpload(activeSftp.sftpId, entry.path, dest);
      await refreshRemote(activeSftp.sftpId, remotePath);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDownload = async (entry: SftpEntry) => {
    if (!activeSftp || entry.isDir) return;
    setErrorMsg(null);
    try {
      await sftpDownload(activeSftp.sftpId, entry.path, localPath);
      await refreshLocal(localPath);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleMkdir = () => {
    if (!activeSftp) return;
    setActionDialog({ kind: 'mkdir', value: '' });
  };

  const handleRename = (entry: SftpEntry) => {
    if (!activeSftp) return;
    setActionDialog({ kind: 'rename', entry, value: entry.name });
  };

  const handleChmod = (entry: SftpEntry) => {
    if (!activeSftp) return;
    setActionDialog({ kind: 'chmod', entry, value: formatMode(entry.permissions) });
  };

  const handleDelete = (entry: SftpEntry) => {
    if (!activeSftp) return;
    setActionDialog({ kind: 'delete', entry });
  };

  const handleConfirmActionDialog = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeSftp || !actionDialog) return;
    setErrorMsg(null);
    const dlg = actionDialog;
    setActionDialog(null);
    try {
      if (dlg.kind === 'mkdir') {
        const name = dlg.value.trim();
        if (!name) return;
        const full =
          remotePath === '/' ? `/${name}` : `${remotePath.replace(/\/+$/, '')}/${name}`;
        await sftpMkdir(activeSftp.sftpId, full);
      } else if (dlg.kind === 'rename') {
        const nextName = dlg.value.trim();
        if (!nextName || nextName === dlg.entry.name) return;
        const dir = parentDir(dlg.entry.path);
        const newPath = dir === '/' ? `/${nextName}` : `${dir}/${nextName}`;
        await sftpRename(activeSftp.sftpId, dlg.entry.path, newPath);
      } else if (dlg.kind === 'chmod') {
        const mode = Number.parseInt(dlg.value.trim(), 8);
        if (Number.isNaN(mode)) {
          setErrorMsg(`Invalid octal mode: ${dlg.value}`);
          return;
        }
        await sftpChmod(activeSftp.sftpId, dlg.entry.path, mode);
      } else if (dlg.kind === 'delete') {
        await sftpDelete(activeSftp.sftpId, dlg.entry.path, dlg.entry.isDir);
      }
      await refreshRemote(activeSftp.sftpId, remotePath);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handlePrepareEdit = async (entry: SftpEntry) => {
    if (!activeSftp || entry.isDir) return;
    setErrorMsg(null);
    try {
      const handle = await sftpPrepareEdit(activeSftp.sftpId, entry.path);
      setActiveEdits((prev) => [...prev.filter((e) => e.editId !== handle.editId), handle]);
      setInfoMsg(`0600 temp file ready: ${handle.localTempPath}`);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleSaveEdit = async (handle: RemoteEditHandle, forceOverwrite = false) => {
    setErrorMsg(null);
    try {
      const res = await sftpSaveEdit(handle.editId, forceOverwrite);
      if (res.outcome === 'conflict') {
        setConflictEdit({
          handle,
          remoteSize: res.remoteSize,
          originalSize: res.originalSize,
        });
      } else {
        setConflictEdit(null);
        setInfoMsg(`Saved back to ${handle.remotePath}`);
        if (activeSftp) {
          await refreshRemote(activeSftp.sftpId, remotePath);
        }
      }
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDiscardEdit = async (editId: string) => {
    await sftpDiscardEdit(editId);
    setActiveEdits((prev) => prev.filter((e) => e.editId !== editId));
    if (conflictEdit?.handle.editId === editId) setConflictEdit(null);
  };

  const transferList = Object.values(transfers).slice(-12).reverse();

  return (
    <div className="entity-view sftp-view">
      <div className="entity-header">
        <div>
          <h2>{t('sftp.title')}</h2>
        </div>
        <div className="entity-toolbar">
          <select
            className="inline-select"
            value={selectedHostId}
            onChange={(e) => setSelectedHostId(e.target.value)}
          >
            <option value="">{t('sftp.connectHost')}</option>
            {hosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.label} ({h.address}:{h.port})
              </option>
            ))}
          </select>
          <label className="checkbox-inline">
            <input
              type="checkbox"
              checked={reuseActiveSsh}
              onChange={(e) => setReuseActiveSsh(e.target.checked)}
            />
            <span>{t('sftp.reuseActive')}</span>
          </label>
          <button
            className="btn-primary"
            disabled={!selectedHostId || busy}
            onClick={handleOpenSelected}
          >
            {t('sftp.openBtn')}
          </button>
        </div>
      </div>

      {sftpSessions.length > 0 && (
        <div className="sftp-session-bar">
          <div className="sftp-session-tabs">
            {sftpSessions.map((s) => (
              <div
                key={s.sftpId}
                className={`sftp-session-pill ${s.sftpId === activeSftpId ? 'active' : ''}`}
                onClick={() => {
                  setActiveSftpId(s.sftpId);
                  void refreshRemote(s.sftpId, s.cwd);
                }}
              >
                <span>{s.label}</span>
                {s.usedIndependentFallback && <span className="pill-badge">fallback</span>}
                <button
                  className="btn-ghost btn-xs"
                  onClick={(e) => {
                    e.stopPropagation();
                    void handleCloseSftp(s.sftpId);
                  }}
                >
                  <X size={12} />
                </button>
              </div>
            ))}
          </div>
          <label className="checkbox-inline">
            <input
              type="checkbox"
              checked={followCwd}
              onChange={(e) => setFollowCwd(e.target.checked)}
            />
            <span>{t('sftp.followCwd')}</span>
          </label>
        </div>
      )}

      {errorMsg && <div className="banner-error">{errorMsg}</div>}
      {infoMsg && <div className="banner-info">{infoMsg}</div>}

      <div className="sftp-dual-grid">
        {/* Local Pane */}
        <section className="sftp-pane">
          <div className="sftp-pane-header">
            <strong>{t('sftp.localPane')}</strong>
            <div className="sftp-path-bar">
              <button
                className="btn-ghost btn-xs"
                onClick={() => void refreshLocal(parentDir(localPath))}
              >
                ↑ {t('sftp.up')}
              </button>
              <input
                className="sftp-path-input"
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void refreshLocal(localPath);
                }}
              />
              <button className="btn-ghost btn-xs" onClick={() => void refreshLocal(localPath)}>
                {t('sftp.refresh')}
              </button>
            </div>
          </div>

          <div className="sftp-file-list">
            {localEntries.map((entry) => (
              <div
                key={entry.path}
                className="sftp-row"
                onDoubleClick={() => {
                  if (entry.isDir) void refreshLocal(entry.path);
                }}
              >
                <span className="sftp-name">
                  {entry.isDir ? '📁' : entry.isSymlink ? '🔗' : '📄'} {entry.name}
                </span>
                <span className="sftp-meta">{entry.isDir ? '—' : formatBytes(entry.size)}</span>
                <span className="sftp-meta mono">{formatMode(entry.permissions)}</span>
                <div className="sftp-row-actions">
                  {!entry.isDir && activeSftp && (
                    <button
                      className="btn-secondary btn-xs"
                      onClick={() => void handleUpload(entry)}
                    >
                      {t('sftp.upload')}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Remote Pane */}
        <section className="sftp-pane">
          <div className="sftp-pane-header">
            <strong>
              {t('sftp.remotePane')}
              {activeSftp ? ` — ${activeSftp.label}` : ''}
            </strong>
            {activeSftp && (
              <div className="sftp-path-bar">
                <button
                  className="btn-ghost btn-xs"
                  onClick={() => void refreshRemote(activeSftp.sftpId, parentDir(remotePath))}
                >
                  ↑ {t('sftp.up')}
                </button>
                <input
                  className="sftp-path-input"
                  value={remotePath}
                  onChange={(e) => setRemotePath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void refreshRemote(activeSftp.sftpId, remotePath);
                  }}
                />
                <button className="btn-ghost btn-xs" onClick={() => void handleMkdir()}>
                  + {t('sftp.mkdir')}
                </button>
                <button
                  className="btn-ghost btn-xs"
                  onClick={() => void refreshRemote(activeSftp.sftpId, remotePath)}
                >
                  {t('sftp.refresh')}
                </button>
              </div>
            )}
          </div>

          {!activeSftp ? (
            <div className="empty-state">{t('sftp.emptySessions')}</div>
          ) : (
            <div className="sftp-file-list">
              {remoteEntries.map((entry) => (
                <div
                  key={entry.path}
                  className="sftp-row"
                  onDoubleClick={() => {
                    if (entry.isDir) void refreshRemote(activeSftp.sftpId, entry.path);
                  }}
                >
                  <span className="sftp-name">
                    {entry.isDir ? '📁' : entry.isSymlink ? '🔗' : '📄'} {entry.name}
                  </span>
                  <span className="sftp-meta">{entry.isDir ? '—' : formatBytes(entry.size)}</span>
                  <span className="sftp-meta mono">{formatMode(entry.permissions)}</span>
                  <div className="sftp-row-actions">
                    {!entry.isDir && (
                      <>
                        <button
                          className="btn-secondary btn-xs"
                          onClick={() => void handleDownload(entry)}
                        >
                          {t('sftp.download')}
                        </button>
                        <button
                          className="btn-ghost btn-xs"
                          onClick={() => void handlePrepareEdit(entry)}
                        >
                          {t('sftp.edit')}
                        </button>
                      </>
                    )}
                    <button
                      className="btn-ghost btn-xs"
                      onClick={() => void handleRename(entry)}
                    >
                      {t('sftp.rename')}
                    </button>
                    <button
                      className="btn-ghost btn-xs"
                      onClick={() => void handleChmod(entry)}
                    >
                      {t('sftp.chmod')}
                    </button>
                    <button
                      className="btn-danger-ghost btn-xs"
                      onClick={() => void handleDelete(entry)}
                    >
                      {t('sftp.delete')}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Active External Editor Handles */}
      {activeEdits.filter((e) => !activeSftpId || e.sftpId === activeSftpId).length > 0 && (
        <div className="sftp-bottom-panel">
          <div className="sftp-bottom-title">{t('sftp.activeEdits')}</div>
          {activeEdits
            .filter((e) => !activeSftpId || e.sftpId === activeSftpId)
            .map((ed) => (
            <div key={ed.editId} className="sftp-transfer-row">
              <div className="mono">{ed.remotePath}</div>
              <div className="muted-text mono">{ed.localTempPath}</div>
              <div className="sftp-row-actions">
                <button
                  className="btn-primary btn-xs"
                  onClick={() => void handleSaveEdit(ed, false)}
                >
                  {t('sftp.saveBack')}
                </button>
                <button
                  className="btn-ghost btn-xs"
                  onClick={() => void handleDiscardEdit(ed.editId)}
                >
                  {t('sftp.discard')}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Transfer Queue */}
      {transferList.length > 0 && (
        <div className="sftp-bottom-panel">
          <div className="sftp-bottom-title">{t('sftp.transfers')}</div>
          {transferList.map((tr) => {
            const pct =
              tr.totalBytes > 0
                ? Math.min(100, Math.round((tr.bytesTransferred / tr.totalBytes) * 100))
                : tr.status === 'completed'
                  ? 100
                  : 0;
            return (
              <div key={tr.transferId} className="sftp-transfer-row">
                <span className="pill-badge">
                  {tr.direction === 'upload' ? '↑ UP' : '↓ DN'}
                </span>
                <span className="mono truncate">{tr.remotePath}</span>
                <div className="progress-track">
                  <div className="progress-fill" style={{ width: `${pct}%` }} />
                </div>
                <span className="muted-text">
                  {formatBytes(tr.bytesTransferred)} / {formatBytes(tr.totalBytes)} ({tr.status})
                </span>
                {tr.status === 'running' && (
                  <button
                    className="btn-danger-ghost btn-xs"
                    onClick={() => void sftpCancelTransfer(tr.transferId)}
                  >
                    {t('sftp.cancel')}
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* In-app SFTP Action Modal (mkdir / rename / chmod / delete) */}
      {actionDialog && (
        <div className="modal-backdrop" onMouseDown={() => setActionDialog(null)}>
          <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
            <form onSubmit={(e) => void handleConfirmActionDialog(e)}>
              <div className="modal-header">
                <h3>
                  {actionDialog.kind === 'mkdir'
                    ? t('sftp.mkdir')
                    : actionDialog.kind === 'rename'
                      ? t('sftp.rename')
                      : actionDialog.kind === 'chmod'
                        ? t('sftp.chmod')
                        : t('sftp.delete')}
                </h3>
                <button
                  type="button"
                  className="icon-btn"
                  onClick={() => setActionDialog(null)}
                >
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
                {actionDialog.kind === 'delete' ? (
                  <p className="mono">{actionDialog.entry.path}</p>
                ) : (
                  <label className="form-row">
                    <span>
                      {actionDialog.kind === 'chmod'
                        ? `${t('sftp.chmod')} (octal, e.g. 0644)`
                        : actionDialog.kind === 'rename'
                          ? actionDialog.entry.name
                          : remotePath}
                    </span>
                    <input
                      autoFocus
                      required
                      value={actionDialog.value}
                      onChange={(e) =>
                        setActionDialog({ ...actionDialog, value: e.target.value })
                      }
                    />
                  </label>
                )}
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => setActionDialog(null)}
                >
                  {t('auth.cancel')}
                </button>
                <button
                  type="submit"
                  className={actionDialog.kind === 'delete' ? 'btn-danger' : 'btn-primary'}
                >
                  {actionDialog.kind === 'delete' ? t('sftp.delete') : t('settings.save')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* External Editor Conflict Modal */}
      {conflictEdit && (
        <div className="modal-backdrop" onMouseDown={() => setConflictEdit(null)}>
          <div className="modal-card" onMouseDown={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{t('sftp.conflictTitle')}</h3>
            </div>
            <div className="modal-body">
              <p>{t('sftp.conflictDesc')}</p>
              <p className="muted-text mono">
                {conflictEdit.handle.remotePath} ({conflictEdit.originalSize} B →{' '}
                {conflictEdit.remoteSize} B)
              </p>
            </div>
            <div className="modal-footer">
              <button className="btn-ghost" onClick={() => setConflictEdit(null)}>
                {t('auth.cancel')}
              </button>
              <button
                className="btn-danger"
                onClick={() => void handleSaveEdit(conflictEdit.handle, true)}
              >
                {t('sftp.forceOverwrite')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
