import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowUp,
  Download,
  ExternalLink,
  FileEdit,
  FolderOpen,
  FolderPlus,
  MoreHorizontal,
  Pencil,
  RefreshCw,
  Shield,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { getCurrentWebview } from '@tauri-apps/api/webview';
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
  onSftpEditSync,
  pickLocalPath,
  sftpCancelTransfer,
  sftpChmod,
  sftpClose,
  sftpDelete,
  sftpDiscardEdit,
  sftpDownloadPath,
  sftpListLocal,
  sftpListRemote,
  sftpListSessions,
  sftpMkdir,
  sftpOpen,
  sftpPrepareEdit,
  sftpRename,
  sftpSaveEdit,
  sftpSetEditAutoSync,
  sftpUploadPath,
} from '../lib/ipc';
import { SftpEditorModal } from './SftpEditorModal';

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

  // Multi-select state for batch operations
  const [selectedLocalPaths, setSelectedLocalPaths] = useState<Set<string>>(new Set());
  const [selectedRemotePaths, setSelectedRemotePaths] = useState<Set<string>>(new Set());

  // Drag-and-drop overlay state (Finder -> SFTP Remote Pane)
  const [isDragOverRemote, setIsDragOverRemote] = useState(false);

  // Built-in lightweight text editor modal target
  const [editorTarget, setEditorTarget] = useState<{ sftpId: string; remotePath: string } | null>(
    null,
  );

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
    | { kind: 'batchDelete'; entries: SftpEntry[] }
    | null
  >(null);
  const [remoteRowMenu, setRemoteRowMenu] = useState<{
    entry: SftpEntry;
    x: number;
    y: number;
  } | null>(null);

  useEffect(() => {
    if (!remoteRowMenu) return;
    const close = () => setRemoteRowMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    window.addEventListener('click', close);
    window.addEventListener('blur', close);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', close);
      window.removeEventListener('blur', close);
      window.removeEventListener('keydown', onKey);
    };
  }, [remoteRowMenu]);

  const activeSftp = sftpSessions.find((s) => s.sftpId === activeSftpId) ?? null;
  const activeSftpRef = useRef(activeSftp);
  activeSftpRef.current = activeSftp;
  const remotePathRef = useRef(remotePath);
  remotePathRef.current = remotePath;
  const activeEditsRef = useRef(activeEdits);
  activeEditsRef.current = activeEdits;
  const modalOpenRef = useRef(false);
  modalOpenRef.current = Boolean(editorTarget || actionDialog || conflictEdit);

  const refreshLocal = useCallback(
    async (targetPath?: string) => {
      try {
        const res = await sftpListLocal(targetPath ?? (localPath || null));
        setLocalPath(res.path);
        setLocalEntries(res.entries);
        setSelectedLocalPaths(new Set());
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
      setSelectedRemotePaths(new Set());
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

  // Listen to backend auto-watch sync events for external editor handles
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onSftpEditSync((ev) => {
      if (ev.status === 'synced') {
        setInfoMsg(ev.message);
        const cur = activeSftpRef.current;
        if (cur && cur.sftpId === ev.sftpId) {
          void refreshRemote(cur.sftpId, remotePathRef.current);
        }
      } else if (ev.status === 'conflict') {
        const handle = activeEditsRef.current.find((e) => e.editId === ev.editId);
        if (handle) {
          setConflictEdit({
            handle,
            remoteSize: ev.remoteSize ?? 0,
            originalSize: ev.originalSize ?? handle.originalSize,
          });
        } else {
          setErrorMsg(ev.message);
        }
      } else {
        setErrorMsg(ev.message);
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [refreshRemote]);

  // Native Finder Drag-and-Drop directly onto dual-pane SFTP view (uploads files & folders recursively)
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        const cur = activeSftpRef.current;
        if (!cur || modalOpenRef.current) {
          setIsDragOverRemote(false);
          return;
        }
        const payload = event.payload;
        if (payload.type === 'enter' || payload.type === 'over') {
          setIsDragOverRemote(true);
        } else if (payload.type === 'leave') {
          setIsDragOverRemote(false);
        } else if (payload.type === 'drop') {
          setIsDragOverRemote(false);
          const paths = payload.paths;
          if (!paths || paths.length === 0) return;
          const destDir = remotePathRef.current || '/';
          setErrorMsg(null);
          setInfoMsg(`Uploading ${paths.length} item(s) -> ${destDir}…`);
          void (async () => {
            try {
              let files = 0;
              let dirs = 0;
              for (const p of paths) {
                const summary = await sftpUploadPath(cur.sftpId, p, destDir);
                files += summary.filesTransferred;
                dirs += summary.dirsCreated;
              }
              setInfoMsg(
                dirs > 0
                  ? `Uploaded ${files} file(s) across ${dirs} folder(s) to ${destDir}`
                  : `Uploaded ${files} file(s) to ${destDir}`,
              );
              await refreshRemote(cur.sftpId, destDir);
            } catch (err) {
              setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
            }
          })();
        }
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [refreshRemote]);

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
            setSelectedRemotePaths(new Set());
          }
        }
        return next;
      });
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleUpload = async (entry: SftpEntry) => {
    if (!activeSftp) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const summary = await sftpUploadPath(activeSftp.sftpId, entry.path, remotePath);
      setInfoMsg(
        summary.dirsCreated > 0
          ? `Uploaded ${entry.name} (${summary.filesTransferred} files, ${summary.dirsCreated} dirs)`
          : `Uploaded ${entry.name}`,
      );
      await refreshRemote(activeSftp.sftpId, remotePath);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleBatchUpload = async () => {
    if (!activeSftp || selectedLocalPaths.size === 0) return;
    const targets = localEntries.filter((e) => selectedLocalPaths.has(e.path));
    if (targets.length === 0) return;
    setErrorMsg(null);
    setBusy(true);
    let transferredAny = false;
    try {
      let files = 0;
      let dirs = 0;
      for (const entry of targets) {
        const summary = await sftpUploadPath(activeSftp.sftpId, entry.path, remotePath);
        files += summary.filesTransferred;
        dirs += summary.dirsCreated;
        if (summary.filesTransferred > 0 || summary.dirsCreated > 0) transferredAny = true;
      }
      setInfoMsg(
        dirs > 0
          ? `Batch uploaded ${files} file(s), ${dirs} folder(s) -> ${remotePath}`
          : `Batch uploaded ${files} file(s) -> ${remotePath}`,
      );
      setSelectedLocalPaths(new Set());
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      if (transferredAny) {
        await refreshRemote(activeSftp.sftpId, remotePath);
      }
      setBusy(false);
    }
  };

  const handlePickUpload = async () => {
    if (!activeSftp) return;
    setErrorMsg(null);
    try {
      const picked = await pickLocalPath({
        title: t('sftp.uploadPick'),
        defaultDir: localPath || '~',
        allowBoth: true,
        showHidden: true,
      });
      if (!picked) return;
      setBusy(true);
      const summary = await sftpUploadPath(activeSftp.sftpId, picked, remotePath);
      const base = picked.split('/').filter(Boolean).pop() ?? picked;
      setInfoMsg(
        summary.dirsCreated > 0
          ? `Uploaded ${base} (${summary.filesTransferred} files, ${summary.dirsCreated} dirs)`
          : `Uploaded ${base}`,
      );
      await refreshRemote(activeSftp.sftpId, remotePath);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePickLocalDir = async () => {
    try {
      const picked = await pickLocalPath({
        title: t('sftp.localPane'),
        defaultDir: localPath || '~',
        directoryOnly: true,
        showHidden: true,
      });
      if (picked) {
        await refreshLocal(picked);
      }
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleDownload = async (entry: SftpEntry) => {
    if (!activeSftp) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const summary = await sftpDownloadPath(activeSftp.sftpId, entry.path, localPath);
      setInfoMsg(
        summary.dirsCreated > 0
          ? `Downloaded ${entry.name} (${summary.filesTransferred} files, ${summary.dirsCreated} dirs)`
          : `Downloaded ${entry.name}`,
      );
      await refreshLocal(localPath);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleBatchDownload = async () => {
    if (!activeSftp || selectedRemotePaths.size === 0) return;
    const targets = remoteEntries.filter((e) => selectedRemotePaths.has(e.path));
    if (targets.length === 0) return;
    setErrorMsg(null);
    setBusy(true);
    let transferredAny = false;
    try {
      let files = 0;
      let dirs = 0;
      for (const entry of targets) {
        const summary = await sftpDownloadPath(activeSftp.sftpId, entry.path, localPath);
        files += summary.filesTransferred;
        dirs += summary.dirsCreated;
        if (summary.filesTransferred > 0 || summary.dirsCreated > 0) transferredAny = true;
      }
      setInfoMsg(
        dirs > 0
          ? `Batch downloaded ${files} file(s), ${dirs} folder(s) -> ${localPath}`
          : `Batch downloaded ${files} file(s) -> ${localPath}`,
      );
      setSelectedRemotePaths(new Set());
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      if (transferredAny) {
        await refreshLocal(localPath);
      }
      setBusy(false);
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

  const handleBatchDeletePrompt = () => {
    if (!activeSftp || selectedRemotePaths.size === 0) return;
    const entries = remoteEntries.filter((e) => selectedRemotePaths.has(e.path));
    if (entries.length === 0) return;
    setActionDialog({ kind: 'batchDelete', entries });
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
      } else if (dlg.kind === 'batchDelete') {
        let deleted = 0;
        try {
          for (const item of dlg.entries) {
            await sftpDelete(activeSftp.sftpId, item.path, item.isDir);
            deleted += 1;
          }
          setInfoMsg(`Deleted ${deleted} item(s)`);
        } catch (err) {
          setErrorMsg(
            `Deleted ${deleted}/${dlg.entries.length} item(s) before error: ${(err as FlipErrorPayload)?.detail || String(err)}`,
          );
        }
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
      setInfoMsg(`0600 temp file ready (auto-sync ON): ${handle.localTempPath}`);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleToggleEditAutoSync = async (handle: RemoteEditHandle, enabled: boolean) => {
    try {
      const actual = await sftpSetEditAutoSync(handle.editId, enabled);
      setActiveEdits((prev) =>
        prev.map((e) => (e.editId === handle.editId ? { ...e, autoSync: actual } : e)),
      );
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

  const toggleLocalSelect = (path: string) => {
    setSelectedLocalPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const toggleRemoteSelect = (path: string) => {
    setSelectedRemotePaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const transferList = Object.values(transfers).slice(-12).reverse();
  const allLocalSelected =
    localEntries.length > 0 && selectedLocalPaths.size === localEntries.length;
  const allRemoteSelected =
    remoteEntries.length > 0 && selectedRemotePaths.size === remoteEntries.length;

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
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <label className="checkbox-inline" style={{ fontWeight: 600 }}>
                <input
                  type="checkbox"
                  checked={allLocalSelected}
                  onChange={(e) => {
                    if (e.target.checked) {
                      setSelectedLocalPaths(new Set(localEntries.map((x) => x.path)));
                    } else {
                      setSelectedLocalPaths(new Set());
                    }
                  }}
                />
                <strong>{t('sftp.localPane')}</strong>
              </label>
              {selectedLocalPaths.size > 0 && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span className="mini-tag">
                    {t('sftp.selectedCount')} {selectedLocalPaths.size}
                  </span>
                  {activeSftp && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={busy}
                      onClick={() => void handleBatchUpload()}
                    >
                      {t('sftp.uploadSelected')}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => setSelectedLocalPaths(new Set())}
                  >
                    {t('sftp.clearSelection')}
                  </button>
                </div>
              )}
            </div>
            <div className="sftp-path-bar">
              <button
                type="button"
                className="icon-btn sftp-bar-icon"
                title={t('sftp.up')}
                onClick={() => void refreshLocal(parentDir(localPath))}
              >
                <ArrowUp size={13} />
              </button>
              <input
                className="sftp-path-input"
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void refreshLocal(localPath);
                }}
              />
              <button
                type="button"
                className="icon-btn sftp-bar-icon"
                title={t('common.browse')}
                onClick={() => void handlePickLocalDir()}
              >
                <FolderOpen size={13} />
              </button>
              <button
                type="button"
                className="icon-btn sftp-bar-icon"
                title={t('sftp.refresh')}
                onClick={() => void refreshLocal(localPath)}
              >
                <RefreshCw size={12} />
              </button>
            </div>
          </div>

          <div className="sftp-file-list">
            {localEntries.map((entry) => {
              const checked = selectedLocalPaths.has(entry.path);
              return (
                <div
                  key={entry.path}
                  className={`sftp-row ${checked ? 'is-selected' : ''}`}
                  onDoubleClick={() => {
                    if (entry.isDir) void refreshLocal(entry.path);
                  }}
                >
                  <label
                    className="sftp-check-cell"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleLocalSelect(entry.path)}
                    />
                  </label>
                  <span className="sftp-name">
                    {entry.isDir ? '📁' : entry.isSymlink ? '🔗' : '📄'} {entry.name}
                  </span>
                  <span className="sftp-meta">{entry.isDir ? 'dir' : formatBytes(entry.size)}</span>
                  <span className="sftp-meta mono">{formatMode(entry.permissions)}</span>
                  <div className="sftp-row-actions">
                    {activeSftp && (
                      <button
                        type="button"
                        className="icon-btn sftp-act-btn"
                        title={t('sftp.upload')}
                        disabled={busy}
                        onClick={() => void handleUpload(entry)}
                      >
                        <Upload size={12} />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Remote Pane */}
        <section className="sftp-pane" style={{ position: 'relative' }}>
          <div className="sftp-pane-header">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <label className="checkbox-inline" style={{ fontWeight: 600 }}>
                <input
                  type="checkbox"
                  disabled={!activeSftp}
                  checked={allRemoteSelected}
                  onChange={(e) => {
                    if (e.target.checked) {
                      setSelectedRemotePaths(new Set(remoteEntries.map((x) => x.path)));
                    } else {
                      setSelectedRemotePaths(new Set());
                    }
                  }}
                />
                <strong>
                  {t('sftp.remotePane')}
                  {activeSftp ? ` — ${activeSftp.label}` : ''}
                </strong>
              </label>
              {selectedRemotePaths.size > 0 && activeSftp && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span className="mini-tag">
                    {t('sftp.selectedCount')} {selectedRemotePaths.size}
                  </span>
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    disabled={busy}
                    onClick={() => void handleBatchDownload()}
                  >
                    {t('sftp.downloadSelected')}
                  </button>
                  <button
                    type="button"
                    className="btn-danger-ghost btn-xs"
                    disabled={busy}
                    onClick={handleBatchDeletePrompt}
                  >
                    {t('sftp.deleteSelected')}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => setSelectedRemotePaths(new Set())}
                  >
                    {t('sftp.clearSelection')}
                  </button>
                </div>
              )}
            </div>
            {activeSftp && (
              <div className="sftp-path-bar">
                <button
                  type="button"
                  className="icon-btn sftp-bar-icon"
                  title={t('sftp.up')}
                  onClick={() => void refreshRemote(activeSftp.sftpId, parentDir(remotePath))}
                >
                  <ArrowUp size={13} />
                </button>
                <input
                  className="sftp-path-input"
                  value={remotePath}
                  onChange={(e) => setRemotePath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void refreshRemote(activeSftp.sftpId, remotePath);
                  }}
                />
                <button
                  type="button"
                  className="btn-secondary btn-xs sftp-bar-btn"
                  title={t('sftp.uploadPick')}
                  disabled={busy}
                  onClick={() => void handlePickUpload()}
                >
                  <Upload size={11} />
                  <span>{t('sftp.upload')}</span>
                </button>
                <button
                  type="button"
                  className="icon-btn sftp-bar-icon"
                  title={t('sftp.mkdir')}
                  onClick={() => void handleMkdir()}
                >
                  <FolderPlus size={13} />
                </button>
                <button
                  type="button"
                  className="icon-btn sftp-bar-icon"
                  title={t('sftp.refresh')}
                  onClick={() => void refreshRemote(activeSftp.sftpId, remotePath)}
                >
                  <RefreshCw size={12} />
                </button>
              </div>
            )}
          </div>

          {!activeSftp ? (
            <div className="empty-state">{t('sftp.emptySessions')}</div>
          ) : (
            <div className="sftp-file-list">
              {remoteEntries.map((entry) => {
                const checked = selectedRemotePaths.has(entry.path);
                return (
                  <div
                    key={entry.path}
                    className={`sftp-row ${checked ? 'is-selected' : ''}`}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      setRemoteRowMenu({
                        entry,
                        x: Math.max(8, Math.min(e.clientX, window.innerWidth - 196)),
                        y: Math.max(8, Math.min(e.clientY + 4, window.innerHeight - 230)),
                      });
                    }}
                    onDoubleClick={() => {
                      if (entry.isDir) {
                        void refreshRemote(activeSftp.sftpId, entry.path);
                      } else {
                        setEditorTarget({ sftpId: activeSftp.sftpId, remotePath: entry.path });
                      }
                    }}
                  >
                    <label
                      className="sftp-check-cell"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleRemoteSelect(entry.path)}
                      />
                    </label>
                    <span className="sftp-name" title={entry.name}>
                      {entry.isDir ? '📁' : entry.isSymlink ? '🔗' : '📄'} {entry.name}
                    </span>
                    <span className="sftp-meta tabular-nums">
                      {entry.isDir ? 'dir' : formatBytes(entry.size)}
                    </span>
                    <span className="sftp-meta mono tabular-nums">{formatMode(entry.permissions)}</span>
                    <div className="sftp-row-actions">
                      <button
                        type="button"
                        className="icon-btn sftp-act-btn"
                        title={t('sftp.download')}
                        disabled={busy}
                        onClick={() => void handleDownload(entry)}
                      >
                        <Download size={12} />
                      </button>
                      {!entry.isDir && (
                        <button
                          type="button"
                          className="icon-btn sftp-act-btn"
                          title={t('sftp.inlineEdit')}
                          onClick={() =>
                            setEditorTarget({ sftpId: activeSftp.sftpId, remotePath: entry.path })
                          }
                        >
                          <FileEdit size={12} />
                        </button>
                      )}
                      <button
                        type="button"
                        className="icon-btn sftp-act-btn"
                        title={t('sftp.moreActions')}
                        onClick={(e) => {
                          e.stopPropagation();
                          const rect = e.currentTarget.getBoundingClientRect();
                          setRemoteRowMenu({
                            entry,
                            x: Math.max(8, Math.min(rect.right - 180, window.innerWidth - 196)),
                            y: Math.max(8, Math.min(rect.bottom + 4, window.innerHeight - 230)),
                          });
                        }}
                      >
                        <MoreHorizontal size={13} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {isDragOverRemote && activeSftp && (
            <div className="pane-drop-overlay">
              <Upload size={26} />
              <strong>{t('sftp.dropHere')}</strong>
              <code className="mono-xs">{remotePath}</code>
            </div>
          )}
        </section>
      </div>

      {remoteRowMenu && activeSftp && (
        <div
          className="ui-ctx-menu"
          style={{ left: remoteRowMenu.x, top: remoteRowMenu.y, minWidth: 184 }}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="ui-ctx-item"
            disabled={busy}
            onClick={() => {
              const target = remoteRowMenu.entry;
              setRemoteRowMenu(null);
              void handleDownload(target);
            }}
          >
            <span className="ctx-item-label"><Download size={12} /> {t('sftp.download')}</span>
          </button>
          {!remoteRowMenu.entry.isDir && (
            <>
              <button
                type="button"
                className="ui-ctx-item"
                onClick={() => {
                  const target = remoteRowMenu.entry;
                  setRemoteRowMenu(null);
                  setEditorTarget({ sftpId: activeSftp.sftpId, remotePath: target.path });
                }}
              >
                <span className="ctx-item-label"><FileEdit size={12} /> {t('sftp.inlineEdit')}</span>
              </button>
              <button
                type="button"
                className="ui-ctx-item"
                onClick={() => {
                  const target = remoteRowMenu.entry;
                  setRemoteRowMenu(null);
                  void handlePrepareEdit(target);
                }}
              >
                <span className="ctx-item-label"><ExternalLink size={12} /> {t('sftp.externalEdit')}</span>
              </button>
            </>
          )}
          <div className="ui-ctx-sep" />
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              const target = remoteRowMenu.entry;
              setRemoteRowMenu(null);
              void handleRename(target);
            }}
          >
            <span className="ctx-item-label"><Pencil size={12} /> {t('sftp.rename')}</span>
          </button>
          <button
            type="button"
            className="ui-ctx-item"
            onClick={() => {
              const target = remoteRowMenu.entry;
              setRemoteRowMenu(null);
              void handleChmod(target);
            }}
          >
            <span className="ctx-item-label"><Shield size={12} /> {t('sftp.chmod')}</span>
          </button>
          <div className="ui-ctx-sep" />
          <button
            type="button"
            className="ui-ctx-item is-danger"
            onClick={() => {
              const target = remoteRowMenu.entry;
              setRemoteRowMenu(null);
              void handleDelete(target);
            }}
          >
            <span className="ctx-item-label"><Trash2 size={12} /> {t('sftp.delete')}</span>
          </button>
        </div>
      )}

      {/* Active External Editor Handles (with live Auto-Sync watch toggle) */}
      {activeEdits.filter((e) => !activeSftpId || e.sftpId === activeSftpId).length > 0 && (
        <div className="sftp-bottom-panel">
          <div className="sftp-bottom-title">{t('sftp.activeEdits')}</div>
          {activeEdits
            .filter((e) => !activeSftpId || e.sftpId === activeSftpId)
            .map((ed) => (
              <div key={ed.editId} className="sftp-transfer-row">
                <div className="mono">{ed.remotePath}</div>
                <div className="muted-text mono truncate">{ed.localTempPath}</div>
                <div className="sftp-row-actions">
                  <label className="checkbox-inline" style={{ fontSize: 11.5 }}>
                    <input
                      type="checkbox"
                      checked={ed.autoSync !== false}
                      onChange={(e) => void handleToggleEditAutoSync(ed, e.target.checked)}
                    />
                    <span>{t('sftp.autoSync')}</span>
                  </label>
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

      {/* Built-in Lightweight Text/Code Editor Modal */}
      {editorTarget && (
        <SftpEditorModal
          sftpId={editorTarget.sftpId}
          remotePath={editorTarget.remotePath}
          t={t}
          onSaved={(savedPath) => {
            setInfoMsg(`${t('sftp.editorSaved')}: ${savedPath}`);
            if (activeSftp) {
              void refreshRemote(activeSftp.sftpId, remotePath);
            }
          }}
          onClose={() => setEditorTarget(null)}
        />
      )}

      {/* In-app SFTP Action Modal (mkdir / rename / chmod / delete / batchDelete) */}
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
                        : actionDialog.kind === 'batchDelete'
                          ? `${t('sftp.deleteSelected')} (${actionDialog.entries.length})`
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
                ) : actionDialog.kind === 'batchDelete' ? (
                  <div className="diff-list" style={{ maxHeight: 200 }}>
                    {actionDialog.entries.map((entry) => (
                      <div key={entry.path} className="diff-row mono-xs">
                        <span>{entry.isDir ? '📁' : '📄'}</span>
                        <span className="truncate">{entry.path}</span>
                      </div>
                    ))}
                  </div>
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
                  className={
                    actionDialog.kind === 'delete' || actionDialog.kind === 'batchDelete'
                      ? 'btn-danger'
                      : 'btn-primary'
                  }
                >
                  {actionDialog.kind === 'delete' || actionDialog.kind === 'batchDelete'
                    ? t('sftp.delete')
                    : t('settings.save')}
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
