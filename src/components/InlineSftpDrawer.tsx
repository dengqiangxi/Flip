import React, { useCallback, useEffect, useState } from 'react';
import {
  ArrowUp,
  Check,
  Download,
  ExternalLink,
  FileText,
  Folder,
  FolderPlus,
  RefreshCw,
  Save,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type {
  FlipErrorPayload,
  RemoteEditHandle,
  SftpEntry,
  SftpSessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  pickLocalPath,
  sftpClose,
  sftpDelete,
  sftpDiscardEdit,
  sftpDownload,
  sftpListRemote,
  sftpMkdir,
  sftpOpen,
  sftpPrepareEdit,
  sftpSaveEdit,
  sftpUpload,
} from '../lib/ipc';

interface InlineSftpDrawerProps {
  hostId: string;
  sessionId: string;
  remoteCwd?: string | null;
  t: (key: I18nKey) => string;
  onPopOutFull: () => void;
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onClose: () => void;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} K`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} M`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} G`;
}

function joinRemote(base: string, name: string): string {
  if (!base || base === '/') return `/${name}`;
  return `${base.replace(/\/+$/, '')}/${name}`;
}

function parentRemote(path: string): string {
  const clean = path.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  if (idx <= 0) return '/';
  return clean.slice(0, idx);
}

export const InlineSftpDrawer: React.FC<InlineSftpDrawerProps> = ({
  hostId,
  sessionId,
  remoteCwd,
  t,
  onPopOutFull,
  onNotify,
  onClose,
}) => {
  const [sftpSession, setSftpSession] = useState<SftpSessionInfo | null>(null);
  const [cwd, setCwd] = useState<string>(remoteCwd || '.');
  const [pathInput, setPathInput] = useState<string>(remoteCwd || '.');
  const [entries, setEntries] = useState<SftpEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [uploadPath, setUploadPath] = useState('');
  const [mkdirName, setMkdirName] = useState('');
  const [showUploadRow, setShowUploadRow] = useState(false);
  const [showMkdirRow, setShowMkdirRow] = useState(false);
  const [confirmDeletePath, setConfirmDeletePath] = useState<string | null>(null);
  const [activeEdit, setActiveEdit] = useState<RemoteEditHandle | null>(null);
  const [editConflict, setEditConflict] = useState(false);
  const [editBusy, setEditBusy] = useState(false);

  const loadDir = useCallback(async (sftpId: string, dir: string) => {
    setLoading(true);
    setError(null);
    setConfirmDeletePath(null);
    try {
      const listing = await sftpListRemote(sftpId, dir);
      setCwd(listing.path);
      setPathInput(listing.path);
      setEntries(listing.entries);
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    let openedId: string | null = null;
    setLoading(true);
    setError(null);
    void sftpOpen({ hostId }, sessionId)
      .then(async (info) => {
        if (cancelled) {
          void sftpClose(info.sftpId);
          return;
        }
        openedId = info.sftpId;
        setSftpSession(info);
        await loadDir(info.sftpId, remoteCwd || info.cwd || '.');
      })
      .catch((err) => {
        if (!cancelled) {
          setError((err as FlipErrorPayload)?.detail || String(err));
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
      if (openedId) void sftpClose(openedId);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, sessionId]);

  // Follow terminal OSC 7 CWD changes smoothly
  useEffect(() => {
    if (sftpSession && remoteCwd && remoteCwd !== cwd) {
      void loadDir(sftpSession.sftpId, remoteCwd);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [remoteCwd]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sftpSession || !uploadPath.trim()) return;
    const local = uploadPath.trim();
    const fileName = local.split('/').filter(Boolean).pop() || 'upload.bin';
    try {
      await sftpUpload(sftpSession.sftpId, local, joinRemote(cwd, fileName));
      onNotify?.(`Uploaded ${fileName} -> ${cwd}`, 'ok');
      setUploadPath('');
      setShowUploadRow(false);
      void loadDir(sftpSession.sftpId, cwd);
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleMkdir = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sftpSession || !mkdirName.trim()) return;
    try {
      await sftpMkdir(sftpSession.sftpId, joinRemote(cwd, mkdirName.trim()));
      setMkdirName('');
      setShowMkdirRow(false);
      void loadDir(sftpSession.sftpId, cwd);
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDownload = async (entry: SftpEntry) => {
    if (!sftpSession) return;
    try {
      const destDir = '~/Downloads';
      await sftpDownload(sftpSession.sftpId, entry.path, destDir);
      onNotify?.(`Downloaded ${entry.name} -> ${destDir}`, 'ok');
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleEdit = async (entry: SftpEntry) => {
    if (!sftpSession) return;
    setError(null);
    try {
      const handle = await sftpPrepareEdit(sftpSession.sftpId, entry.path);
      setActiveEdit(handle);
      setEditConflict(false);
      onNotify?.(`Editing ${entry.name} (${handle.localTempPath})`, 'info');
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleSaveEdit = async (forceOverwrite: boolean) => {
    if (!activeEdit || !sftpSession) return;
    setEditBusy(true);
    setError(null);
    try {
      const res = await sftpSaveEdit(activeEdit.editId, forceOverwrite);
      if (res.outcome === 'saved') {
        const name = activeEdit.remotePath.split('/').pop() || activeEdit.remotePath;
        setActiveEdit(null);
        setEditConflict(false);
        onNotify?.(`Saved ${name} to remote`, 'ok');
        void loadDir(sftpSession.sftpId, cwd);
      } else {
        setEditConflict(true);
        setError('Remote file changed since edit started. Click Overwrite to force save.');
      }
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setEditBusy(false);
    }
  };

  const handleDiscardEdit = async () => {
    if (!activeEdit) return;
    setEditBusy(true);
    try {
      await sftpDiscardEdit(activeEdit.editId);
      setActiveEdit(null);
      setEditConflict(false);
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setEditBusy(false);
    }
  };

  const handleDelete = async (entry: SftpEntry) => {
    if (!sftpSession) return;
    setConfirmDeletePath(null);
    try {
      await sftpDelete(sftpSession.sftpId, entry.path, entry.isDir);
      onNotify?.(`Deleted ${entry.name}`, 'warn');
      void loadDir(sftpSession.sftpId, cwd);
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  return (
    <div
      className="pane-blocks-drawer inline-sftp-drawer"
      onMouseDown={(e) => e.stopPropagation()}
    >
      <div className="conn-log-header">
        <strong>{t('sftp.inlineTitle')}</strong>
        <div className="pane-ended-actions">
          <button
            type="button"
            className="btn-ghost btn-xs"
            title={t('sftp.uploadFile')}
            onClick={() => setShowUploadRow((v) => !v)}
          >
            <Upload size={12} />
          </button>
          <button
            type="button"
            className="btn-ghost btn-xs"
            title={t('sftp.mkdir')}
            onClick={() => setShowMkdirRow((v) => !v)}
          >
            <FolderPlus size={12} />
          </button>
          <button
            type="button"
            className="btn-ghost btn-xs"
            title={t('sftp.popOut')}
            onClick={onPopOutFull}
          >
            <ExternalLink size={12} />
          </button>
          <button type="button" className="btn-ghost btn-xs" onClick={onClose}>
            <X size={13} />
          </button>
        </div>
      </div>

      <form
        className="sftp-path-bar"
        style={{ padding: '6px 8px', borderBottom: '1px solid var(--ui-border)' }}
        onSubmit={(e) => {
          e.preventDefault();
          if (sftpSession) void loadDir(sftpSession.sftpId, pathInput.trim() || '/');
        }}
      >
        <button
          type="button"
          className="icon-btn"
          title="Parent directory"
          onClick={() => sftpSession && void loadDir(sftpSession.sftpId, parentRemote(cwd))}
        >
          <ArrowUp size={12} />
        </button>
        <input
          className="sftp-path-input"
          value={pathInput}
          onChange={(e) => setPathInput(e.target.value)}
        />
        <button
          type="button"
          className="icon-btn"
          title="Refresh"
          onClick={() => sftpSession && void loadDir(sftpSession.sftpId, cwd)}
        >
          <RefreshCw size={12} />
        </button>
      </form>

      {showUploadRow && (
        <form
          className="sftp-path-bar"
          style={{ padding: '6px 8px', borderBottom: '1px solid var(--ui-border)' }}
          onSubmit={(e) => void handleUpload(e)}
        >
          <input
            className="sftp-path-input"
            placeholder="/path/to/local/file"
            value={uploadPath}
            onChange={(e) => setUploadPath(e.target.value)}
          />
          <button
            type="button"
            className="btn-secondary btn-xs"
            title={t('common.browse')}
            onClick={() => {
              void pickLocalPath({
                title: t('sftp.uploadFile'),
                defaultDir: '~',
                directoryOnly: false,
                showHidden: true,
              })
                .then((picked) => {
                  if (picked) setUploadPath(picked);
                })
                .catch(() => {});
            }}
          >
            <Folder size={11} />
          </button>
          <button type="submit" className="btn-primary btn-xs">
            <Upload size={11} />
          </button>
        </form>
      )}

      {showMkdirRow && (
        <form
          className="sftp-path-bar"
          style={{ padding: '6px 8px', borderBottom: '1px solid var(--ui-border)' }}
          onSubmit={(e) => void handleMkdir(e)}
        >
          <input
            className="sftp-path-input"
            placeholder="new-folder"
            value={mkdirName}
            onChange={(e) => setMkdirName(e.target.value)}
          />
          <button type="submit" className="btn-primary btn-xs">
            OK
          </button>
        </form>
      )}

      {activeEdit && (
        <div
          className="warn-box"
          style={{
            margin: '6px 8px',
            padding: '7px 9px',
            display: 'flex',
            flexDirection: 'column',
            gap: 6,
            fontSize: 11.5,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <strong className="truncate">
              Editing: {activeEdit.remotePath.split('/').pop() || activeEdit.remotePath}
            </strong>
          </div>
          <code className="mono-xs muted-text truncate">{activeEdit.localTempPath}</code>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={editBusy}
              onClick={() => void handleSaveEdit(editConflict)}
            >
              <Save size={11} />
              <span>{editConflict ? 'Force Overwrite' : 'Save to Remote'}</span>
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs"
              disabled={editBusy}
              onClick={() => void handleDiscardEdit()}
            >
              Discard
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="err-box" style={{ margin: 8, fontSize: 11 }}>
          {error}
        </div>
      )}

      <div className="conn-log-list" style={{ padding: 0 }}>
        {loading ? (
          <div className="muted-text" style={{ padding: 12, fontSize: 12 }}>
            Loading…
          </div>
        ) : entries.length === 0 ? (
          <div className="muted-text" style={{ padding: 12, fontSize: 12 }}>
            Empty directory
          </div>
        ) : (
          entries.map((entry) => (
            <div
              key={entry.path}
              className="sftp-row inline-sftp-row"
              onDoubleClick={() => {
                if (entry.isDir && sftpSession) {
                  void loadDir(sftpSession.sftpId, entry.path);
                } else {
                  void handleEdit(entry);
                }
              }}
            >
              <span
                className="sftp-name"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  cursor: entry.isDir ? 'pointer' : 'default',
                }}
                onClick={() => entry.isDir && sftpSession && void loadDir(sftpSession.sftpId, entry.path)}
              >
                {entry.isDir ? (
                  <Folder size={13} style={{ color: 'var(--ui-accent)', flexShrink: 0 }} />
                ) : (
                  <FileText size={13} style={{ color: 'var(--ui-text-muted)', flexShrink: 0 }} />
                )}
                <span className="truncate">{entry.name}</span>
              </span>
              <span className="sftp-meta mono-xs">{entry.isDir ? 'dir' : formatSize(entry.size)}</span>
              <div className="sftp-row-actions">
                {!entry.isDir && confirmDeletePath !== entry.path && (
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    title={t('sftp.download')}
                    onClick={() => void handleDownload(entry)}
                  >
                    <Download size={11} />
                  </button>
                )}
                {confirmDeletePath === entry.path ? (
                  <>
                    <button
                      type="button"
                      className="btn-danger btn-xs"
                      title={t('sftp.delete')}
                      onClick={() => void handleDelete(entry)}
                    >
                      <Check size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      onClick={() => setConfirmDeletePath(null)}
                    >
                      <X size={11} />
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    className="btn-ghost btn-xs text-danger"
                    title={t('sftp.delete')}
                    onClick={() => setConfirmDeletePath(entry.path)}
                  >
                    <Trash2 size={11} />
                  </button>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
