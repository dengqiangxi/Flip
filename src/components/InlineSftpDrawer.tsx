import { ignoreRowKey } from '../lib/inputHygiene';
import React, { useCallback, useEffect, useRef, useState } from 'react';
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
  HostProtectionMode,
  RemoteEditHandle,
  SftpConflictEntry,
  SftpConflictPolicy,
  SftpEntry,
  SftpSessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import type { AnimationPhase } from '../lib/useAnimatedPresence';
import { Drawer } from './ui/Dialog';
import { IconButton, InlineBanner } from './ui/Controls';
import {
  onSftpEditSync,
  onSftpReconnected,
  pickLocalPath,
  releaseAuxSftp,
  sftpCheckConflicts,
  sftpClose,
  sftpDelete,
  sftpDiscardEdit,
  sftpDownloadPath,
  sftpListRemote,
  sftpMkdir,
  sftpOpen,
  sftpPrepareEdit,
  sftpSaveEdit,
  sftpSetEditAutoSync,
  sftpUploadPath,
} from '../lib/ipc';
import { SftpEditorModal } from './SftpEditorModal';

interface InlineSftpDrawerProps {
  hostId: string;
  sessionId: string;
  remoteCwd?: string | null;
  targetPath?: string | null;
  highlightFileName?: string | null;
  initialEditPath?: string | null;
  initialEditLine?: number | null;
  navSeq?: number;
  protectionMode?: HostProtectionMode;
  phase?: AnimationPhase;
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
  targetPath,
  highlightFileName,
  initialEditPath,
  initialEditLine,
  navSeq = 0,
  protectionMode,
  phase = 'open',
  t,
  onPopOutFull,
  onNotify,
  onClose,
}) => {
  const [sftpSession, setSftpSession] = useState<SftpSessionInfo | null>(null);
  const [cwd, setCwd] = useState<string>(targetPath || remoteCwd || '.');
  const [pathInput, setPathInput] = useState<string>(targetPath || remoteCwd || '.');
  const [entries, setEntries] = useState<SftpEntry[]>([]);
  const [focusedRowIdx, setFocusedRowIdx] = useState(0);
  const rowRefs = useRef<Array<HTMLDivElement | null>>([]);
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [needsIndependentConfirm, setNeedsIndependentConfirm] = useState(false);
  const [highlightedName, setHighlightedName] = useState<string | null>(highlightFileName ?? null);
  const [uploadPath, setUploadPath] = useState('');
  const [mkdirName, setMkdirName] = useState('');
  const [showUploadRow, setShowUploadRow] = useState(false);
  const [showMkdirRow, setShowMkdirRow] = useState(false);
  const [confirmDeletePath, setConfirmDeletePath] = useState<string | null>(null);
  const [pendingConflict, setPendingConflict] = useState<{
    direction: 'upload' | 'download';
    sourcePath: string;
    destDir: string;
    label: string;
    conflicts: SftpConflictEntry[];
  } | null>(null);
  const [activeEdit, setActiveEdit] = useState<RemoteEditHandle | null>(null);
  const [editConflict, setEditConflict] = useState(false);
  const [editBusy, setEditBusy] = useState(false);
  const [inlineEditorPath, setInlineEditorPath] = useState<string | null>(initialEditPath ?? null);
  const [inlineEditorLine, setInlineEditorLine] = useState<number | null>(initialEditLine ?? null);
  const activeEditRef = useRef(activeEdit);
  activeEditRef.current = activeEdit;
  const cwdRef = useRef(cwd);
  cwdRef.current = cwd;
  const navigation = useRef({targetPath, remoteCwd, onNotify});
  navigation.current = {targetPath, remoteCwd, onNotify};
  const openedIdRef = useRef<string | null>(null);
  const listContainerRef = useRef<HTMLDivElement | null>(null);

  const listRequest = useRef(0);
  const loadDir = useCallback(async (sftpId: string, dir: string) => {
    if (sftpId !== openedIdRef.current) return;
    const request = ++listRequest.current;
    setLoading(true);
    setListError(null);
    setConfirmDeletePath(null);
    setPendingConflict(null);
    try {
      const listing = await sftpListRemote(sftpId, dir);
      if (request !== listRequest.current || sftpId !== openedIdRef.current) return;
      setCwd(listing.path);
      setPathInput(listing.path);
      setEntries(listing.entries);
    } catch (err) {
      if (request === listRequest.current) setListError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      if (request === listRequest.current) setLoading(false);
    }
  }, []);

  const connectDrawerSftp = useCallback(
    async (allowIndependentFallback: boolean, isCancelled?: () => boolean) => {
      setLoading(true);
      setListError(null);
      setNeedsIndependentConfirm(false);
      // v0.6.1 P1-04: Always release the read-only Aux SFTP channel before claiming the 2nd SSH channel
      await releaseAuxSftp(sessionId).catch(() => {});
      if (isCancelled?.()) return;
      try {
        const info = await sftpOpen({ hostId }, sessionId, allowIndependentFallback);
        if (isCancelled?.()) {
          void sftpClose(info.sftpId).finally(() => {
            void releaseAuxSftp(sessionId).catch(() => {});
          });
          return;
        }
        openedIdRef.current = info.sftpId;
        setEntries([]);
        setSftpSession(info);
        const target = navigation.current;
        await loadDir(info.sftpId, target.targetPath || target.remoteCwd || info.cwd || '.');
      } catch (err) {
        if (isCancelled?.()) return;
        const payload = err as FlipErrorPayload;
        if (payload?.code === 'SFTP_REUSE_FALLBACK_REQUIRED') {
          setNeedsIndependentConfirm(true);
        } else {
          setListError(payload?.detail || String(err));
        }
        setLoading(false);
      }
    },
    [hostId, sessionId, loadDir],
  );

  useEffect(() => {
    let cancelled = false;
    void connectDrawerSftp(false, () => cancelled);
    return () => {
      cancelled = true;
      if (openedIdRef.current) {
        const idToClose = openedIdRef.current;
        openedIdRef.current = null;
        void sftpClose(idToClose).catch((err) => {
          navigation.current.onNotify?.((err as FlipErrorPayload)?.detail || String(err), 'warn');
        }).finally(() => {
          // Clear any cached MaxSessions=2 aux-SFTP refusal now that the 2nd channel slot is free
          void releaseAuxSftp(sessionId).catch(() => {});
        });
      }
    };
  }, [connectDrawerSftp, sessionId]);

  // Navigate to explicit targetPath / highlightFileName / initialEditPath when triggered from TerminalLinkPopover
  useEffect(() => {
    if (targetPath && sftpSession && targetPath !== cwdRef.current) {
      void loadDir(sftpSession.sftpId, targetPath);
    }
    if (highlightFileName) {
      setHighlightedName(highlightFileName);
    }
    if (initialEditPath) {
      setInlineEditorPath(initialEditPath);
      setInlineEditorLine(initialEditLine ?? null);
    }
  }, [navSeq, targetPath, highlightFileName, initialEditPath, initialEditLine, sftpSession, loadDir]);

  // Auto-scroll highlighted target row into view
  useEffect(() => {
    if (!highlightedName || loading) return;
    const el = listContainerRef.current?.querySelector('.inline-sftp-row.is-highlighted') as HTMLElement | null;
    el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }, [highlightedName, entries, loading]);

  // Follow terminal OSC 7 CWD changes smoothly (unless explicitly navigated via targetPath)
  useEffect(() => {
    if (openedIdRef.current && remoteCwd && !navigation.current.targetPath && remoteCwd !== cwdRef.current) {
      void loadDir(openedIdRef.current, remoteCwd);
    }
  }, [remoteCwd, loadDir]);

  // Listen to backend in-place SFTP recovery events so drawer refreshes at restored cwd (v0.3 M1)
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onSftpReconnected((ev) => {
      if (!sftpSession || ev.sftpId !== sftpSession.sftpId) return;
      setListError(null);
      if (ev.cwdFallback) {
        onNotify?.(`SFTP reconnected; previous directory unavailable, fell back to ${ev.cwd}`, 'warn');
      }
      void loadDir(ev.sftpId, ev.cwd);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [sftpSession, loadDir, onNotify]);

  // Listen to backend auto-sync events for external edits started from this drawer
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onSftpEditSync((ev) => {
      const cur = activeEditRef.current;
      if (!cur || ev.editId !== cur.editId) return;
      if (ev.status === 'synced') {
        setEditConflict(false);
        setActionError(null);
        onNotify?.(ev.message, 'ok');
        void loadDir(cur.sftpId, cwdRef.current);
      } else if (ev.status === 'conflict') {
        setEditConflict(true);
        setActionError(ev.message);
      } else {
        setActionError(ev.message);
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [loadDir, onNotify]);

  const executeUpload = async (
    local: string,
    destDir: string,
    conflictPolicy: SftpConflictPolicy,
  ) => {
    if (!sftpSession) return;
    const fileName = local.split('/').filter(Boolean).pop() || 'upload.bin';
    setActionBusy(true);
    setActionError(null);
    try {
      const summary = await sftpUploadPath(sftpSession.sftpId, local, destDir, { conflictPolicy });
      if (summary.outcome === 'cancelled') {
        onNotify?.(`Upload cancelled: ${fileName} (existing remote files preserved)`, 'info');
      } else if (summary.outcome === 'failed') {
        setActionError(summary.failures?.[0]?.error || `Upload failed: ${fileName}`);
      } else if (summary.outcome === 'partial_completed') {
        onNotify?.(
          `Uploaded ${summary.filesTransferred} file(s), ${summary.failedCount} failed -> ${destDir}`,
          'warn',
        );
      } else if (summary.skipped > 0 && summary.filesTransferred === 0) {
        onNotify?.(`Skipped existing file: ${fileName}`, 'info');
      } else {
        onNotify?.(
          summary.dirsCreated > 0
            ? `Uploaded ${fileName} (${summary.filesTransferred} files, ${summary.dirsCreated} dirs) -> ${destDir}`
            : `Uploaded ${fileName} -> ${destDir}`,
          'ok',
        );
      }
      setUploadPath('');
      setShowUploadRow(false);
      void loadDir(sftpSession.sftpId, destDir);
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sftpSession || !uploadPath.trim() || actionBusy) return;
    const local = uploadPath.trim();
    const targetDir = cwd;
    const fileName = local.split('/').filter(Boolean).pop() || 'upload.bin';
    setActionError(null);
    setActionBusy(true);
    try {
      const conflicts = await sftpCheckConflicts(sftpSession.sftpId, 'upload', [
        { sourcePath: local, destDir: targetDir },
      ]);
      if (conflicts.length > 0) {
        setPendingConflict({
          direction: 'upload',
          sourcePath: local,
          destDir: targetDir,
          label: fileName,
          conflicts,
        });
        setActionBusy(false);
        return;
      }
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
      setActionBusy(false);
      return;
    }
    await executeUpload(local, targetDir, 'skip');
  };

  const handleMkdir = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sftpSession || !mkdirName.trim() || actionBusy) return;
    setActionError(null);
    setActionBusy(true);
    try {
      await sftpMkdir(sftpSession.sftpId, joinRemote(cwd, mkdirName.trim()));
      setMkdirName('');
      setShowMkdirRow(false);
      void loadDir(sftpSession.sftpId, cwd);
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const executeDownload = async (
    remotePath: string,
    label: string,
    destDir: string,
    conflictPolicy: SftpConflictPolicy,
  ) => {
    if (!sftpSession) return;
    setActionBusy(true);
    setActionError(null);
    try {
      const summary = await sftpDownloadPath(sftpSession.sftpId, remotePath, destDir, conflictPolicy);
      if (summary.outcome === 'cancelled') {
        onNotify?.(`Download cancelled: ${label} (existing local files preserved)`, 'info');
      } else if (summary.outcome === 'failed') {
        setActionError(summary.failures?.[0]?.error || `Download failed: ${label}`);
      } else if (summary.outcome === 'partial_completed') {
        onNotify?.(
          `Downloaded ${summary.filesTransferred} file(s), ${summary.failedCount} failed -> ${destDir}`,
          'warn',
        );
      } else if (summary.skipped > 0 && summary.filesTransferred === 0) {
        onNotify?.(`Skipped existing file: ${label}`, 'info');
      } else {
        onNotify?.(
          summary.dirsCreated > 0
            ? `Downloaded ${label} (${summary.filesTransferred} files) -> ${destDir}`
            : `Downloaded ${label} -> ${destDir}`,
          'ok',
        );
      }
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handleDownload = async (entry: SftpEntry) => {
    if (!sftpSession || actionBusy) return;
    const destDir = '~/Downloads';
    setActionError(null);
    setActionBusy(true);
    try {
      const conflicts = await sftpCheckConflicts(sftpSession.sftpId, 'download', [
        { sourcePath: entry.path, destDir },
      ]);
      if (conflicts.length > 0) {
        setPendingConflict({
          direction: 'download',
          sourcePath: entry.path,
          destDir,
          label: entry.name,
          conflicts,
        });
        setActionBusy(false);
        return;
      }
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
      setActionBusy(false);
      return;
    }
    await executeDownload(entry.path, entry.name, destDir, 'skip');
  };

  const handleEdit = async (entry: SftpEntry) => {
    if (!sftpSession) return;
    setActionError(null);
    try {
      const handle = await sftpPrepareEdit(sftpSession.sftpId, entry.path);
      setActiveEdit(handle);
      setEditConflict(false);
      onNotify?.(`Editing ${entry.name} (${handle.localTempPath})`, 'info');
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleSaveEdit = async (forceOverwrite: boolean) => {
    if (!activeEdit || !sftpSession) return;
    setEditBusy(true);
    setActionError(null);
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
        setActionError('Remote file changed since edit started. Click Overwrite to force save.');
      }
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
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
      setActionError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setEditBusy(false);
    }
  };

  const handleDelete = async (entry: SftpEntry) => {
    if (!sftpSession || actionBusy) return;
    setConfirmDeletePath(null);
    setActionError(null);
    setActionBusy(true);
    try {
      await sftpDelete(sftpSession.sftpId, entry.path, entry.isDir);
      onNotify?.(`Deleted ${entry.name}`, 'warn');
      void loadDir(sftpSession.sftpId, cwd);
    } catch (err) {
      setActionError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const isExiting = phase === 'exiting';
  return (
    <Drawer
      open={!isExiting && phase !== 'closed'}
      externalPhase={phase}
      onClose={onClose}
      modal={false}
      ariaLabel={t('sftp.inlineTitle')}
      className={`pane-blocks-drawer inline-sftp-drawer anim-drawer is-${phase}`}
    >
      <div className="conn-log-header">
        <strong>{t('sftp.inlineTitle')}</strong>
        <div className="pane-ended-actions">
          <button
            type="button"
            className="btn-ghost btn-xs"
            title={t('sftp.uploadFile')}
            disabled={actionBusy}
            onClick={() => setShowUploadRow((v) => !v)}
          >
            <Upload size={12} />
          </button>
          <button
            type="button"
            className="btn-ghost btn-xs"
            title={t('sftp.mkdir')}
            disabled={actionBusy}
            onClick={() => setShowMkdirRow((v) => !v)}
          >
            <FolderPlus size={12} />
          </button>
          <IconButton
            label={t('sftp.popOut')}
            className="btn-ghost btn-xs"
            title={t('sftp.popOut')}
            onClick={onPopOutFull}
          >
            <ExternalLink size={12} />
          </IconButton>
          <IconButton
            label={t('pane.close')}
            title={t('pane.close')}
            className="btn-ghost btn-xs"
            onClick={onClose}
          >
            <X size={13} />
          </IconButton>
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
            disabled={actionBusy}
            value={uploadPath}
            onChange={(e) => setUploadPath(e.target.value)}
          />
          <button
            type="button"
            className="btn-secondary btn-xs"
            title={t('common.browse')}
            disabled={actionBusy}
            onClick={() => {
              void pickLocalPath({
                title: t('sftp.uploadPick'),
                defaultDir: '~',
                allowBoth: true,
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
          <IconButton
            type="submit"
            label={t('sftp.uploadFile')}
            title={t('sftp.uploadFile')}
            className="btn-primary btn-xs"
            disabled={actionBusy || !uploadPath.trim()}
          >
            <Upload size={11} />
          </IconButton>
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
            disabled={actionBusy}
            value={mkdirName}
            onChange={(e) => setMkdirName(e.target.value)}
          />
          <button type="submit" className="btn-primary btn-xs" disabled={actionBusy || !mkdirName.trim()}>
            OK
          </button>
        </form>
      )}

      {pendingConflict && (
        <InlineBanner
          tone="warn"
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
          <strong>
            {t('sftp.drawerConflictTitle')}: {pendingConflict.label}
          </strong>
          <div className="mono-xs muted-text truncate" title={pendingConflict.conflicts[0]?.destPath}>
            {pendingConflict.conflicts[0]?.destPath} ({formatSize(pendingConflict.conflicts[0]?.existingSize ?? 0)})
            {pendingConflict.conflicts.length > 1
              ? ` (+${pendingConflict.conflicts.length - 1})`
              : ''}
          </div>
          <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }}>
            {(['overwrite', 'rename', 'skip'] as SftpConflictPolicy[]).map((pol) => (
              <button
                key={pol}
                type="button"
                className={pol === 'overwrite' ? 'btn-primary btn-xs' : 'btn-secondary btn-xs'}
                disabled={actionBusy}
                onClick={() => {
                  const cur = pendingConflict;
                  setPendingConflict(null);
                  if (cur.direction === 'upload') {
                    void executeUpload(cur.sourcePath, cur.destDir, pol);
                  } else {
                    void executeDownload(cur.sourcePath, cur.label, cur.destDir, pol);
                  }
                }}
              >
                {pol === 'overwrite'
                  ? t('sftp.drawerConflictOverwrite')
                  : pol === 'rename'
                    ? t('sftp.drawerConflictRename')
                    : t('sftp.drawerConflictSkip')}
              </button>
            ))}
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => setPendingConflict(null)}
            >
              {t('sftp.cancel')}
            </button>
          </div>
        </InlineBanner>
      )}

      {activeEdit && (
        <InlineBanner
          tone="warn"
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
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            <label className="checkbox-inline" style={{ fontSize: 11 }}>
              <input
                type="checkbox"
                checked={activeEdit.autoSync !== false}
                onChange={(e) => {
                  const next = e.target.checked;
                  void sftpSetEditAutoSync(activeEdit.editId, next)
                    .then((actual) =>
                      setActiveEdit((prev) => (prev ? { ...prev, autoSync: actual } : null)),
                    )
                    .catch((err) => setActionError((err as FlipErrorPayload)?.detail || String(err)));
                }}
              />
              <span>{t('sftp.autoSync')}</span>
            </label>
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={editBusy}
              onClick={() => void handleSaveEdit(editConflict)}
            >
              <Save size={11} aria-hidden="true" />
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
        </InlineBanner>
      )}

      {needsIndependentConfirm && (
        <InlineBanner
          tone="warn"
          className="warn-box"
          style={{
            margin: 8,
            fontSize: 11.5,
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <span>{t('link.maxSessionsFallbackTitle')}</span>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6 }}>
            <button type="button" className="btn-ghost btn-xs" onClick={onClose}>
              {t('auth.cancel')}
            </button>
            <button
              type="button"
              className="btn-primary btn-xs"
              onClick={() => void connectDrawerSftp(true)}
            >
              {t('link.maxSessionsFallbackConfirm')}
            </button>
          </div>
        </InlineBanner>
      )}

      {actionError && (
        <div
          className="err-box"
          role="alert"
          style={{
            margin: 8,
            fontSize: 11,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
          }}
        >
          <span style={{ wordBreak: 'break-word' }}>{actionError}</span>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('sftp.dismissError')}
            title={t('pane.close')}
            onClick={() => setActionError(null)}
            style={{ flexShrink: 0 }}
          >
            <X size={12} />
          </button>
        </div>
      )}

      {listError && (
        <div
          className="err-box"
          role="alert"
          style={{
            margin: 8,
            fontSize: 11,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 8,
          }}
        >
          <span style={{ wordBreak: 'break-word' }}>{listError}</span>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('sftp.dismissError')}
            title={t('pane.close')}
            onClick={() => setListError(null)}
            style={{ flexShrink: 0 }}
          >
            <X size={12} />
          </button>
        </div>
      )}

      <div className="conn-log-list" ref={listContainerRef} role="list" style={{ padding: 0 }}>
        {loading ? (
          <div className="muted-text" style={{ padding: 12, fontSize: 12 }}>
            {t('sftp.loading')}
          </div>
        ) : entries.length === 0 ? (
          <div className="muted-text" style={{ padding: 12, fontSize: 12 }}>
            Empty directory
          </div>
        ) : (
          entries.map((entry, idx) => {
            const safeFocusedIdx = Math.min(focusedRowIdx, Math.max(0, entries.length - 1));
            return (
              <div
                key={entry.path}
                ref={(el) => {
                  rowRefs.current[idx] = el;
                }}
                role="listitem"
                tabIndex={idx === safeFocusedIdx ? 0 : -1}
                className={`sftp-row inline-sftp-row ${highlightedName === entry.name ? 'is-highlighted' : ''}`}
                onFocus={() => setFocusedRowIdx(idx)}
                onDoubleClick={() => {
                  if (entry.isDir && sftpSession) {
                    void loadDir(sftpSession.sftpId, entry.path);
                  } else if (sftpSession) {
                    setInlineEditorLine(null);
                    setInlineEditorPath(entry.path);
                  }
                }}
                onKeyDown={(e) => {
                  if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                  if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
                    e.preventDefault();
                    if (entries.length === 0) return;
                    let nextIdx = idx;
                    if (e.key === 'ArrowDown') nextIdx = (idx + 1) % entries.length;
                    else if (e.key === 'ArrowUp') nextIdx = (idx - 1 + entries.length) % entries.length;
                    else if (e.key === 'Home') nextIdx = 0;
                    else if (e.key === 'End') nextIdx = entries.length - 1;
                    setFocusedRowIdx(nextIdx);
                    const nextEl = rowRefs.current[nextIdx];
                    nextEl?.focus();
                    nextEl?.scrollIntoView({ block: 'nearest' });
                  } else if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    if (entry.isDir && sftpSession) {
                      void loadDir(sftpSession.sftpId, entry.path);
                    } else if (sftpSession) {
                      setInlineEditorLine(null);
                      setInlineEditorPath(entry.path);
                    }
                  } else if (e.key === 'Backspace') {
                    e.preventDefault();
                    if (sftpSession) {
                      void loadDir(sftpSession.sftpId, parentRemote(cwd));
                    }
                  }
                }}
              >
                <span
                  className="sftp-name"
                  title={entry.name}
                  role={entry.isDir ? 'button' : undefined}
                  tabIndex={entry.isDir ? 0 : undefined}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 6,
                    cursor: entry.isDir ? 'pointer' : 'default',
                  }}
                  onClick={
                    entry.isDir
                      ? () => sftpSession && void loadDir(sftpSession.sftpId, entry.path)
                      : undefined
                  }
                  onKeyDown={
                    entry.isDir
                      ? (e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            e.stopPropagation();
                            if (sftpSession) void loadDir(sftpSession.sftpId, entry.path);
                          }
                        }
                      : undefined
                  }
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
                  <>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      title={t('sftp.inlineEdit')}
                      onClick={() => {
                        setInlineEditorLine(null);
                        setInlineEditorPath(entry.path);
                      }}
                    >
                      <FileText size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      title={t('sftp.externalEdit')}
                      onClick={() => void handleEdit(entry)}
                    >
                      <ExternalLink size={11} />
                    </button>
                  </>
                )}
                {confirmDeletePath !== entry.path && (
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    title={t('sftp.download')}
                    disabled={actionBusy}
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
                      disabled={actionBusy}
                      onClick={() => void handleDelete(entry)}
                    >
                      <Check size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      disabled={actionBusy}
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
                    disabled={actionBusy}
                    onClick={() => setConfirmDeletePath(entry.path)}
                  >
                    <Trash2 size={11} />
                  </button>
                )}
              </div>
            </div>
            );
          })
        )}
      </div>

      {inlineEditorPath && sftpSession && (
        <SftpEditorModal
          sftpId={sftpSession.sftpId}
          remotePath={inlineEditorPath}
          initialLine={inlineEditorLine}
          protectionMode={protectionMode}
          t={t}
          onSaved={() => {
            onNotify?.(`${t('sftp.editorSaved')}: ${inlineEditorPath.split('/').pop()}`, 'ok');
            void loadDir(sftpSession.sftpId, cwd);
          }}
          onClose={() => {
            setInlineEditorPath(null);
            setInlineEditorLine(null);
          }}
        />
      )}
    </Drawer>
  );
};
