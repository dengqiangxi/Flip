import { ignoreRowKey } from '../lib/inputHygiene';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowUp,
  Download,
  ExternalLink,
  FileEdit,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  Laptop,
  Link2,
  Lock,
  MoreHorizontal,
  Pencil,
  RefreshCw,
  Server,
  Shield,
  Star,
  Trash2,
  Unlock,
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
  SftpConflictEntry,
  SftpConflictPolicy,
  SftpEntry,
  SftpResumeCheckpointRecord,
  SftpSessionInfo,
  SftpTransferProgress,
  TempProtectionUnlockStatus,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { checkTransfer, transferBatch } from '../lib/sftpTransfer';
import { SftpConflictDialog, formatBytes } from './SftpConflictDialog';
import { Dialog, Drawer } from './ui/Dialog';
import { VirtualizedFileList, type VirtualizedFileListHandle } from './VirtualizedFileList';
import { useAnimatedPresence, useRetainedValue } from '../lib/useAnimatedPresence';
import {
  getSftpTempUnlock,
  grantSftpTempUnlock,
  onSftpEditSync,
  onSftpReconnected,
  pickLocalPath,
  revokeSftpTempUnlock,
  sftpCancelTransfer,
  sftpChmod,
  sftpClose,
  sftpDelete,
  sftpDiscardEdit,
  sftpDiscardResumeCheckpoint,
  sftpDownload,
  sftpListLocal,
  sftpListRemote,
  sftpListResumeCheckpoints,
  sftpListSessions,
  sftpListEdits,
  sftpMkdir,
  sftpOpen,
  sftpPrepareEdit,
  sftpRename,
  sftpResumeTransfer,
  sftpSaveEdit,
  sftpSetEditAutoSync,
  sftpUpload,
} from '../lib/ipc';
import { SftpEditorModal } from './SftpEditorModal';
import { EnvironmentBadge, IconButton, InlineBanner } from './ui/Controls';
import {
  getVisibleSftpBookmarks,
  isSftpPathBookmarked,
  removeSftpBookmark,
  toggleSftpBookmark,
} from '../lib/sftpBookmarks';

interface SftpViewProps {
  hosts: HostRecord[];
  sessions: Record<string, SessionInfo>;
  activeSessionId: string | null;
  transfers: Record<string, SftpTransferProgress>;
  settings: AppSettings;
  pendingOpenRequest: { hostId?: string; reuseSessionId?: string; remotePath?: string } | null;
  t: (key: I18nKey) => string;
  onConsumePendingOpen: () => void;
  onSaveSettings?: (next: AppSettings) => Promise<void>;
}

function formatMode(mode: number): string {
  return (mode & 0o7777).toString(8).padStart(4, '0');
}

function FileName({ entry }: { entry: SftpEntry }) {
  const Icon = entry.isSymlink ? Link2 : entry.isDir ? Folder : FileText;
  return (
    <span className="sftp-name" title={entry.name}>
      <Icon size={15} className={entry.isDir ? 'is-folder' : undefined} />
      <span className="truncate">{entry.name}</span>
    </span>
  );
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
  onSaveSettings,
}) => {
  const [sftpSessions, setSftpSessions] = useState<SftpSessionInfo[]>([]);
  const selectedSftp = useRef('');
  const [activeSftpId, setActiveSftpId] = useState<string>('');
  const [selectedHostId, setSelectedHostId] = useState<string>('');
  const [reuseActiveSsh, setReuseActiveSsh] = useState<boolean>(true);
  const [followCwd, setFollowCwd] = useState<boolean>(settings.sftp.followCwd);

  const [localPath, setLocalPath] = useState<string>(settings.sftp.defaultLocalDir ?? '');
  const [localEntries, setLocalEntries] = useState<SftpEntry[]>([]);
  const [localLoading, setLocalLoading] = useState<boolean>(false);
  const [remotePath, setRemotePath] = useState<string>('/');
  const [remoteEntries, setRemoteEntries] = useState<SftpEntry[]>([]);
  const [remoteLoading, setRemoteLoading] = useState<boolean>(false);
  const [listedPath, setListedPath] = useState<string | null>(null);
  const remoteReady = listedPath === remotePath && !remoteLoading;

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

  // Pre-transfer conflict resolution modal (v0.2 M1)
  const [pendingConflictTransfer, setPendingConflictTransfer] = useState<{
    sftpId: string;
    direction: 'upload' | 'download';
    sourcePaths: string[];
    destDir: string;
    conflicts: SftpConflictEntry[];
    clearSelectionOnDone?: boolean;
  } | null>(null);

  // Explicit risk confirmation modal for Dev/Staging non-atomic fallback or non-Prod ownership change
  const [riskConfirm, setRiskConfirm] = useState<{
    kind: 'fallback' | 'ownership';
    detail: string;
    retry: (opts: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean }) => Promise<void>;
  } | null>(null);

  // In-app action dialog (replaces WKWebView-unsupported window.prompt / window.confirm)
  const [actionDialog, setActionDialog] = useState<null | (
    { sftpId: string; directory: string } & (
      | { kind: 'mkdir'; value: string }
      | { kind: 'rename'; entry: SftpEntry; value: string }
      | { kind: 'chmod'; entry: SftpEntry; value: string }
      | { kind: 'delete'; entry: SftpEntry }
      | { kind: 'batchDelete'; entries: SftpEntry[] }
    )
  )>(null);
  const [remoteRowMenu, setRemoteRowMenu] = useState<{
    entry: SftpEntry;
    x: number;
    y: number;
  } | null>(null);

  useEffect(() => {
    if (!remoteRowMenu) return;
    const close = () => setRemoteRowMenu(null);
    window.addEventListener('blur', close);
    return () => {
      window.removeEventListener('blur', close);
    };
  }, [remoteRowMenu]);

  const sessionPillRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const [localFocusedIdx, setLocalFocusedIdx] = useState(0);
  const localRowRefs = useRef<Array<HTMLDivElement | null>>([]);
  const localListRef = useRef<VirtualizedFileListHandle | null>(null);
  const [remoteFocusedIdx, setRemoteFocusedIdx] = useState(0);
  const remoteRowRefs = useRef<Array<HTMLDivElement | null>>([]);
  const remoteListRef = useRef<VirtualizedFileListHandle | null>(null);
  const activeSftp = sftpSessions.find((s) => s.sftpId === activeSftpId) ?? null;
  const remoteRowMenuPresence = useAnimatedPresence(Boolean(remoteRowMenu && activeSftp), {
    exitMs: 140,
  });
  const retainedRemoteRowMenu = useRetainedValue(remoteRowMenu, remoteRowMenuPresence.mounted);
  const activeSftpHost = activeSftp?.hostId
    ? (hosts.find((h) => h.id === activeSftp.hostId) ?? null)
    : null;
  const activeSftpEnv = activeSftpHost?.effectiveEnvironment ?? activeSftpHost?.environment ?? null;
  const activeSftpProtection = activeSftpHost?.effectiveProtectionMode ?? 'standard';
  const isActiveSftpProtected =
    activeSftpProtection === 'guarded' || activeSftpProtection === 'strict_readonly';
  const [sftpUnlock, setSftpUnlock] = useState<TempProtectionUnlockStatus | null>(null);
  const [sftpUnlockRemaining, setSftpUnlockRemaining] = useState<number>(0);
  const [resumeCheckpoints, setResumeCheckpoints] = useState<SftpResumeCheckpointRecord[]>([]);

  const checkpointRequest = useRef(0);
  const refreshResumeCheckpoints = useCallback(async () => {
    const request = ++checkpointRequest.current;
    if (!activeSftp) {
      setResumeCheckpoints([]);
      return;
    }
    try {
      const list = await sftpListResumeCheckpoints(activeSftp.hostId ?? null);
      if (request !== checkpointRequest.current || activeSftp.sftpId !== selectedSftp.current) return;
      setResumeCheckpoints(
        activeSftp.hostId ? list : list.filter((ck) => ck.hostId === null),
      );
    } catch {
      // Ignore transient errors
    }
  }, [activeSftp]);

  const transferStatusKey = Object.values(transfers)
    .map((tr) => `${tr.transferId}:${tr.status}:${tr.checkpointId ?? ''}`)
    .join('|');

  useEffect(() => {
    void refreshResumeCheckpoints();
  }, [refreshResumeCheckpoints, transferStatusKey]);

  useEffect(() => {
    if (!activeSftp || !isActiveSftpProtected) {
      setSftpUnlock(null);
      setSftpUnlockRemaining(0);
      return;
    }
    let alive = true;
    void getSftpTempUnlock(activeSftp.sftpId)
      .then((st) => {
        if (!alive) return;
        setSftpUnlock(st);
        setSftpUnlockRemaining(st?.remainingSecs ?? 0);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [activeSftp, isActiveSftpProtected]);

  useEffect(() => {
    if (!sftpUnlock) return;
    const timer = window.setInterval(() => {
      const rem = Math.max(0, Math.ceil((sftpUnlock.expiresAtEpochMs - Date.now()) / 1000));
      setSftpUnlockRemaining(rem);
      if (rem <= 0) {
        setSftpUnlock(null);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [sftpUnlock]);

  const handleToggleSftpUnlock = async () => {
    if (!activeSftp) return;
    setErrorMsg(null);
    try {
      if (sftpUnlock) {
        await revokeSftpTempUnlock(activeSftp.sftpId);
        setSftpUnlock(null);
        setSftpUnlockRemaining(0);
        setInfoMsg(t('protect.relock'));
      } else {
        const st = await grantSftpTempUnlock(activeSftp.sftpId, 900);
        setSftpUnlock(st);
        setSftpUnlockRemaining(st.remainingSecs);
        setInfoMsg(t('protect.unlockedHint'));
      }
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };
  const sessionsListRef = useRef(sftpSessions);
  sessionsListRef.current = sftpSessions;
  const activeSftpRef = useRef(activeSftp);
  activeSftpRef.current = activeSftp;
  const remotePathRef = useRef(remotePath);
  remotePathRef.current = remotePath;
  const activeEditsRef = useRef(activeEdits);
  activeEditsRef.current = activeEdits;
  const modalOpenRef = useRef(false);
  modalOpenRef.current = Boolean(
    editorTarget || actionDialog || conflictEdit || pendingConflictTransfer || riskConfirm,
  );
  const triggerTransferRef = useRef<
    | ((
        sftpId: string,
        direction: 'upload' | 'download',
        sourcePaths: string[],
        destDir: string,
        clearSelectionOnDone: boolean,
      ) => Promise<void>)
    | null
  >(null);

  const localRequest = useRef(0);
  const refreshLocal = useCallback(
    async (targetPath?: string) => {
      const request = ++localRequest.current;
      setLocalLoading(true);
      try {
        const res = await sftpListLocal(targetPath || null);
        if (request !== localRequest.current) return;
        setLocalPath(res.path);
        setLocalEntries(res.entries);
        setSelectedLocalPaths(new Set());
      } catch (err) {
        if (request === localRequest.current) setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      } finally {
        if (request === localRequest.current) setLocalLoading(false);
      }
    },
    [],
  );

  const remoteRequest = useRef(0);
  const selectSftp = useCallback((id: string) => {
    selectedSftp.current = id;
    ++remoteRequest.current;
    setActiveSftpId(id);
    setResumeCheckpoints([]);
    setSftpUnlock(null);
    setConflictEdit(null);
    setRemoteEntries([]);
    setRemotePath('/');
    setListedPath(null);
    setSelectedRemotePaths(new Set());
    setRemoteRowMenu(null);
    setActionDialog(null);
    setPendingConflictTransfer(null);
    setRiskConfirm(null);
    setRemoteLoading(false);
    setErrorMsg(null);
  }, []);

  const refreshRemote = useCallback(async (sftpId: string, path: string) => {
    if (sftpId !== selectedSftp.current) return;
    const request = ++remoteRequest.current;
    setRemoteLoading(true);
    try {
      const res = await sftpListRemote(sftpId, path);
      if (request !== remoteRequest.current) return;
      setListedPath(res.path);
      setRemotePath(res.path);
      setRemoteEntries(res.entries);
      setSelectedRemotePaths(new Set());
      setRemoteRowMenu(null);
    } catch (err) {
      if (request === remoteRequest.current) setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      if (request === remoteRequest.current) setRemoteLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshLocal(settings.sftp.defaultLocalDir ?? undefined);
  }, [refreshLocal, settings.sftp.defaultLocalDir]);

  useEffect(() => {
    void sftpListSessions().then((list) => {
      if (selectedSftp.current) return;
      setSftpSessions(list);
      if (list.length > 0) {
        selectSftp(list[0].sftpId);
        void refreshRemote(list[0].sftpId, list[0].cwd);
      }
    }).catch((err) => setErrorMsg((err as FlipErrorPayload)?.detail || String(err)));
  }, [refreshRemote, selectSftp]);

  useEffect(() => {
    if (!activeSftpId) return;
    let cancelled = false;
    void sftpListEdits(activeSftpId).then((edits) => {
      if (cancelled) return;
      setActiveEdits(prev => [...prev.filter(edit => edit.sftpId !== activeSftpId), ...edits]);
    }).catch((err) => setErrorMsg((err as FlipErrorPayload)?.detail || String(err)));
    return () => { cancelled = true; };
  }, [activeSftpId]);

  useEffect(() => {
    if (!selectedHostId && hosts.length > 0) {
      setSelectedHostId(hosts[0].id);
    }
  }, [hosts, selectedHostId]);

  // Listen to backend auto-watch sync events for external editor handles
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onSftpEditSync((ev) => {
      if (ev.sftpId !== selectedSftp.current) return;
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

  // Listen to backend in-place SFTP recovery events (v0.3 M1) so open tabs keep sftpId & reload restored cwd
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onSftpReconnected((ev) => {
      setSftpSessions((prev) =>
        prev.map((s) => (s.sftpId === ev.sftpId ? { ...s, cwd: ev.cwd } : s)),
      );
      if (activeSftpRef.current?.sftpId === ev.sftpId) {
        setErrorMsg(null);
        if (ev.cwdFallback) {
          setInfoMsg(
            `SFTP reconnected; previous directory (${ev.previousCwd}) unavailable, fell back to ${ev.cwd}`,
          );
        }
        void refreshRemote(ev.sftpId, ev.cwd);
        void refreshResumeCheckpoints();
      }
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, [refreshRemote, refreshResumeCheckpoints]);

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
          const destDir = remotePathRef.current;
          void triggerTransferRef.current?.(cur.sftpId, 'upload', paths, destDir, false);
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
        selectSftp(info.sftpId);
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
    [refreshRemote, selectSftp],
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
  const terminalHost = activeTerminal?.kind === 'ssh' ? activeTerminal.hostId : null;
  const terminalCwd = activeTerminal?.cwd;
  useEffect(() => {
    if (followCwd && activeSftp && terminalHost && terminalHost === activeSftp.hostId &&
        terminalCwd && terminalCwd !== remotePathRef.current) {
      void refreshRemote(activeSftp.sftpId, terminalCwd);
    }
  }, [followCwd, activeSftp, terminalHost, terminalCwd, refreshRemote]);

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
      setSftpSessions((prev) => prev.filter((s) => s.sftpId !== sftpId));
      if (selectedSftp.current === sftpId) {
        const fallback = sessionsListRef.current.find((s) => s.sftpId !== sftpId);
        selectSftp(fallback?.sftpId ?? '');
        if (fallback) void refreshRemote(fallback.sftpId, fallback.cwd);
      }
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const executeTransfers = useCallback(
    async (
      sftpId: string,
      direction: 'upload' | 'download',
      sourcePaths: string[],
      destDir: string,
      conflictPolicy: SftpConflictPolicy,
      clearSelectionOnDone: boolean,
      overrideOpts?: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean },
    ) => {
      setErrorMsg(null);
      setBusy(true);
      try {
        const result = await transferBatch(sftpId, direction, sourcePaths, destDir, conflictPolicy, overrideOpts);
        if (sftpId !== selectedSftp.current) return;
        if (result.level === 'danger') setErrorMsg(result.message);
        else setInfoMsg(result.message);

        if (clearSelectionOnDone && result.level === 'ok') {
          if (direction === 'upload') setSelectedLocalPaths(new Set());
          else setSelectedRemotePaths(new Set());
        }
      } catch (err) {
        if (sftpId !== selectedSftp.current) return;
        const payload = err as FlipErrorPayload;
        const code = payload?.code;
        if (
          direction === 'upload' &&
          sourcePaths.length === 1 &&
          (code === 'SFTP_ATOMIC_REPLACE_UNSUPPORTED' || code === 'SFTP_PARENT_DIR_NOT_WRITABLE')
        ) {
          setRiskConfirm({
            kind: 'fallback',
            detail: payload.detail || String(err),
            retry: async (opts) => {
              await executeTransfers(
                sftpId,
                direction,
                sourcePaths,
                destDir,
                conflictPolicy,
                clearSelectionOnDone,
                opts,
              );
            },
          });
        } else if (
          direction === 'upload' &&
          sourcePaths.length === 1 &&
          code === 'SFTP_OWNERSHIP_PRESERVE_FAILED'
        ) {
          setRiskConfirm({
            kind: 'ownership',
            detail: payload.detail || String(err),
            retry: async (opts) => {
              await executeTransfers(
                sftpId,
                direction,
                sourcePaths,
                destDir,
                conflictPolicy,
                clearSelectionOnDone,
                opts,
              );
            },
          });
        } else {
          setErrorMsg(payload?.detail || String(err));
        }
      } finally {
        if (direction === 'upload') {
          await refreshRemote(sftpId, destDir);
        } else {
          await refreshLocal(destDir);
        }
        setBusy(false);
      }
    },
    [refreshLocal, refreshRemote],
  );

  const triggerTransferWithConflictCheck = useCallback(
    async (
      sftpId: string,
      direction: 'upload' | 'download',
      sourcePaths: string[],
      destDir: string,
      clearSelectionOnDone: boolean,
    ) => {
      if (sourcePaths.length === 0 || sftpId !== selectedSftp.current) return;
      if (direction === 'upload' && (!remoteReady || listedPath !== destDir)) {
        setErrorMsg(t('sftp.confirmDirectory'));
        return;
      }
      setErrorMsg(null);
      setBusy(true);
      try {
        const conflicts = await checkTransfer(sftpId, direction, sourcePaths, destDir);
        if (selectedSftp.current !== sftpId) {
          setBusy(false);
          return;
        }
        if (conflicts.length > 0) {
          setPendingConflictTransfer({
            sftpId,
            direction,
            sourcePaths,
            destDir,
            conflicts,
            clearSelectionOnDone,
          });
          setBusy(false);
          return;
        }
      } catch (err) {
        const detail = (err as FlipErrorPayload)?.detail || String(err);
        setErrorMsg(`Conflict check failed: ${detail}. Transfer stopped to prevent overwrite.`);
        setBusy(false);
        return;
      }
      await executeTransfers(
        sftpId,
        direction,
        sourcePaths,
        destDir,
        'skip',
        clearSelectionOnDone,
      );
    },
    [executeTransfers, listedPath, remoteReady, t],
  );
  triggerTransferRef.current = triggerTransferWithConflictCheck;

  const handleUpload = async (entry: SftpEntry) => {
    if (!activeSftp) return;
    await triggerTransferWithConflictCheck(
      activeSftp.sftpId,
      'upload',
      [entry.path],
      remotePath,
      false,
    );
  };

  const handleBatchUpload = async () => {
    if (!activeSftp || selectedLocalPaths.size === 0) return;
    const targets = localEntries.filter((e) => selectedLocalPaths.has(e.path));
    if (targets.length === 0) return;
    await triggerTransferWithConflictCheck(
      activeSftp.sftpId,
      'upload',
      targets.map((e) => e.path),
      remotePath,
      true,
    );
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
      await triggerTransferWithConflictCheck(
        activeSftp.sftpId,
        'upload',
        [picked],
        remotePath,
        false,
      );
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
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
    await triggerTransferWithConflictCheck(
      activeSftp.sftpId,
      'download',
      [entry.path],
      localPath,
      false,
    );
  };

  const handleBatchDownload = async () => {
    if (!activeSftp || selectedRemotePaths.size === 0) return;
    const targets = remoteEntries.filter((e) => selectedRemotePaths.has(e.path));
    if (targets.length === 0) return;
    await triggerTransferWithConflictCheck(
      activeSftp.sftpId,
      'download',
      targets.map((e) => e.path),
      localPath,
      true,
    );
  };

  const handleResumeCheckpoint = async (checkpointId: string, sftpId: string) => {
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await sftpResumeTransfer(checkpointId, sftpId);
      setInfoMsg(
        res.resumedFromBytes && res.resumedFromBytes > 0
          ? `${t('sftp.resumeTransfer')} OK (${t('sftp.resumedFrom')} ${formatBytes(res.resumedFromBytes)}): ${res.remotePath}`
          : `${t('sftp.resumeTransfer')} OK: ${res.remotePath}`,
      );
      if (activeSftp && activeSftp.sftpId === sftpId) {
        await refreshRemote(activeSftp.sftpId, remotePath);
      }
      await refreshLocal(localPath);
      await refreshResumeCheckpoints();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      await refreshResumeCheckpoints();
    } finally {
      setBusy(false);
    }
  };

  const handleDiscardCheckpoint = async (
    checkpointId: string,
    sftpId?: string | null,
  ): Promise<boolean> => {
    setErrorMsg(null);
    try {
      await sftpDiscardResumeCheckpoint(checkpointId, sftpId ?? activeSftp?.sftpId ?? null);
      await refreshResumeCheckpoints();
      return true;
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
      return false;
    }
  };

  const handleDiscardAndRestart = async (tr: SftpTransferProgress) => {
    if (!tr.checkpointId) {
      await handleRetryTransfer(tr);
      return;
    }
    const ok = await handleDiscardCheckpoint(tr.checkpointId, tr.sftpId);
    if (ok) {
      await handleRetryTransfer(tr);
    }
  };

  const handleRetryTransfer = async (
    tr: SftpTransferProgress,
    overrideOpts?: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean },
  ) => {
    setErrorMsg(null);
    setBusy(true);
    try {
      if (tr.direction === 'upload') {
        await sftpUpload(tr.sftpId, tr.localPath, tr.remotePath, {
          conflictPolicy: 'overwrite',
          allowNonAtomicFallback: overrideOpts?.allowNonAtomicFallback ?? false,
          allowOwnershipChange: overrideOpts?.allowOwnershipChange ?? false,
        });
        setInfoMsg(`Retried upload: ${tr.remotePath}`);
        if (activeSftp && activeSftp.sftpId === tr.sftpId) {
          await refreshRemote(activeSftp.sftpId, remotePath);
        }
      } else {
        const destDir = parentDir(tr.localPath);
        await sftpDownload(tr.sftpId, tr.remotePath, destDir, 'overwrite');
        setInfoMsg(`Retried download: ${tr.remotePath}`);
        await refreshLocal(localPath);
      }
    } catch (err) {
      const payload = err as FlipErrorPayload;
      const code = payload?.code;
      if (
        tr.direction === 'upload' &&
        (code === 'SFTP_ATOMIC_REPLACE_UNSUPPORTED' || code === 'SFTP_PARENT_DIR_NOT_WRITABLE')
      ) {
        setRiskConfirm({
          kind: 'fallback',
          detail: payload.detail || String(err),
          retry: async (opts) => handleRetryTransfer(tr, opts),
        });
      } else if (tr.direction === 'upload' && code === 'SFTP_OWNERSHIP_PRESERVE_FAILED') {
        setRiskConfirm({
          kind: 'ownership',
          detail: payload.detail || String(err),
          retry: async (opts) => handleRetryTransfer(tr, opts),
        });
      } else {
        setErrorMsg(payload?.detail || String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleMkdir = () => {
    if (!activeSftp) return;
    setActionDialog({ sftpId: activeSftp.sftpId, directory: remotePath, kind: 'mkdir', value: '' });
  };

  const handleRename = (entry: SftpEntry) => {
    if (!activeSftp) return;
    setActionDialog({ sftpId: activeSftp.sftpId, directory: remotePath, kind: 'rename', entry, value: entry.name });
  };

  const handleChmod = (entry: SftpEntry) => {
    if (!activeSftp) return;
    setActionDialog({ sftpId: activeSftp.sftpId, directory: remotePath, kind: 'chmod', entry, value: formatMode(entry.permissions) });
  };

  const handleDelete = (entry: SftpEntry) => {
    if (!activeSftp) return;
    setActionDialog({ sftpId: activeSftp.sftpId, directory: remotePath, kind: 'delete', entry });
  };

  const handleBatchDeletePrompt = () => {
    if (!activeSftp || selectedRemotePaths.size === 0) return;
    const entries = remoteEntries.filter((e) => selectedRemotePaths.has(e.path));
    if (entries.length === 0) return;
    setActionDialog({ sftpId: activeSftp.sftpId, directory: remotePath, kind: 'batchDelete', entries });
  };

  const handleConfirmActionDialog = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeSftp || !actionDialog || actionDialog.sftpId !== selectedSftp.current) return;
    setErrorMsg(null);
    const dlg = actionDialog;
    setActionDialog(null);
    try {
      if (dlg.kind === 'mkdir') {
        const name = dlg.value.trim();
        if (!name) return;
        const full =
          dlg.directory === '/' ? `/${name}` : `${dlg.directory.replace(/\/+$/, '')}/${name}`;
        await sftpMkdir(dlg.sftpId, full);
      } else if (dlg.kind === 'rename') {
        const nextName = dlg.value.trim();
        if (!nextName || nextName === dlg.entry.name) return;
        const dir = parentDir(dlg.entry.path);
        const newPath = dir === '/' ? `/${nextName}` : `${dir}/${nextName}`;
        await sftpRename(dlg.sftpId, dlg.entry.path, newPath);
      } else if (dlg.kind === 'chmod') {
        const mode = Number.parseInt(dlg.value.trim(), 8);
        if (Number.isNaN(mode)) {
          setErrorMsg(`Invalid octal mode: ${dlg.value}`);
          return;
        }
        await sftpChmod(dlg.sftpId, dlg.entry.path, mode);
      } else if (dlg.kind === 'delete') {
        await sftpDelete(dlg.sftpId, dlg.entry.path, dlg.entry.isDir);
      } else if (dlg.kind === 'batchDelete') {
        let deleted = 0;
        try {
          for (const item of dlg.entries) {
            await sftpDelete(dlg.sftpId, item.path, item.isDir);
            deleted += 1;
          }
          setInfoMsg(`Deleted ${deleted} item(s)`);
        } catch (err) {
          setErrorMsg(
            `Deleted ${deleted}/${dlg.entries.length} item(s) before error: ${(err as FlipErrorPayload)?.detail || String(err)}`,
          );
        }
      }
      await refreshRemote(dlg.sftpId, remotePath);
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

  const handleSaveEdit = async (
    handle: RemoteEditHandle,
    forceOverwrite = false,
    overrideOpts?: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean },
  ) => {
    setErrorMsg(null);
    try {
      const res = await sftpSaveEdit(handle.editId, forceOverwrite, overrideOpts);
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
      const payload = err as FlipErrorPayload;
      const code = payload?.code;
      if (code === 'SFTP_ATOMIC_REPLACE_UNSUPPORTED' || code === 'SFTP_PARENT_DIR_NOT_WRITABLE') {
        setRiskConfirm({
          kind: 'fallback',
          detail: payload.detail || String(err),
          retry: async (opts) => handleSaveEdit(handle, forceOverwrite, opts),
        });
      } else if (code === 'SFTP_OWNERSHIP_PRESERVE_FAILED') {
        setRiskConfirm({
          kind: 'ownership',
          detail: payload.detail || String(err),
          retry: async (opts) => handleSaveEdit(handle, forceOverwrite, opts),
        });
      } else {
        setErrorMsg(payload?.detail || String(err));
      }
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

  const transferList = Object.values(transfers).reverse();
  // Active transfers stay cancellable even if more than twelve other files finish.
  transferList.sort((a, b) => Number(b.status === 'running') - Number(a.status === 'running'));
  const allLocalSelected =
    localEntries.length > 0 && selectedLocalPaths.size === localEntries.length;
  const allRemoteSelected =
    remoteEntries.length > 0 && selectedRemotePaths.size === remoteEntries.length;
  const columnLabels = (
    <>
      <span>{t('sftp.name')}</span>
      <span>{t('sftp.size')}</span>
      <span>{t('sftp.mode')}</span>
    </>
  );

  return (
    <div className="page-shell workbench-page sftp-view">
      <div className="page-header">
        <h2>{t('sftp.browserTitle')}</h2>
        <div className="page-header-actions">
          <select
            className="ui-select"
            aria-label={t('sftp.connectHost')}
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
          <label className="checkbox-inline" title={t('sftp.reuseActive')}>
            <input
              type="checkbox"
              aria-label={t('sftp.reuseActive')}
              checked={reuseActiveSsh}
              onChange={(e) => setReuseActiveSsh(e.target.checked)}
            />
            <span>{t('sftp.reuseShort')}</span>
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
          <div className="sftp-session-tabs" role="tablist">
            {sftpSessions.map((s, sIdx) => {
              const isSelected = s.sftpId === activeSftpId;
              const isTabStop = isSelected || (!activeSftp && sIdx === 0);
              return (
                <div
                  key={s.sftpId}
                  ref={(el) => {
                    if (el) sessionPillRefs.current.set(s.sftpId, el);
                    else sessionPillRefs.current.delete(s.sftpId);
                  }}
                  role="tab"
                  aria-selected={isSelected}
                  tabIndex={isTabStop ? 0 : -1}
                  className={`sftp-session-pill ${isSelected ? 'active' : ''}`}
                  onClick={() => {
                    selectSftp(s.sftpId);
                    void refreshRemote(s.sftpId, s.cwd);
                  }}
                  onKeyDown={(e) => {
                    if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      selectSftp(s.sftpId);
                      void refreshRemote(s.sftpId, s.cwd);
                    } else if (
                      e.key === 'ArrowLeft' ||
                      e.key === 'ArrowRight' ||
                      e.key === 'Home' ||
                      e.key === 'End'
                    ) {
                      e.preventDefault();
                      if (sftpSessions.length === 0) return;
                      let nextIdx = sIdx;
                      if (e.key === 'ArrowRight') nextIdx = (sIdx + 1) % sftpSessions.length;
                      else if (e.key === 'ArrowLeft')
                        nextIdx = (sIdx - 1 + sftpSessions.length) % sftpSessions.length;
                      else if (e.key === 'Home') nextIdx = 0;
                      else if (e.key === 'End') nextIdx = sftpSessions.length - 1;
                      const nextSess = sftpSessions[nextIdx];
                      selectSftp(nextSess.sftpId);
                      void refreshRemote(nextSess.sftpId, nextSess.cwd);
                      sessionPillRefs.current.get(nextSess.sftpId)?.focus();
                    }
                  }}
                >
                  <span className="truncate" title={s.label}>{s.label}</span>
                  {s.usedIndependentFallback && (
                    <span className="pill-badge" title={s.fallbackReason ?? undefined}>
                      {t('sftp.fallback')}
                    </span>
                  )}
                  <IconButton
                    className="btn-ghost btn-xs"
                    label={`${t('tab.close')}: ${s.label}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleCloseSftp(s.sftpId);
                    }}
                  >
                    <X size={12} />
                  </IconButton>
                </div>
              );
            })}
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

      {errorMsg && (
        <div
          className="banner-error"
          role="alert"
          style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}
        >
          <span>{errorMsg}</span>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('sftp.dismissError')}
            title={t('pane.close')}
            onClick={() => setErrorMsg(null)}
            style={{ flexShrink: 0 }}
          >
            <X size={13} />
          </button>
        </div>
      )}
      {infoMsg && (
        <div
          className="banner-info"
          role="status"
          style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}
        >
          <span>{infoMsg}</span>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('sftp.dismissNotice')}
            title={t('pane.close')}
            onClick={() => setInfoMsg(null)}
            style={{ flexShrink: 0 }}
          >
            <X size={13} />
          </button>
        </div>
      )}

      <div className="sftp-dual-grid">
        {/* Local Pane */}
        <section className="sftp-pane">
          <div className="sftp-pane-header">
            <div className="sftp-pane-heading">
              <div className="sftp-pane-title">
                <Laptop size={15} />
                <strong>{t('sftp.localPane')}</strong>
                <span className="tabular-nums">{localEntries.length}</span>
              </div>
              {selectedLocalPaths.size > 0 && (
                <div className="sftp-batch-actions">
                  <span className="mini-tag">
                    {t('sftp.selectedCount')} {selectedLocalPaths.size}
                  </span>
                  {activeSftp && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={busy || !remoteReady}
                      aria-label={t('sftp.uploadSelected')}
                      onClick={() => void handleBatchUpload()}
                    >
                      {t('sftp.uploadShort')}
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
              <IconButton
                className="icon-btn sftp-bar-icon"
                label={t('sftp.up')}
                title={t('sftp.up')}
                onClick={() => void refreshLocal(parentDir(localPath))}
              >
                <ArrowUp size={13} />
              </IconButton>
              <input
                className="sftp-path-input"
                aria-label={t('sftp.localPane')}
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void refreshLocal(localPath);
                }}
              />
              <IconButton
                className="icon-btn sftp-bar-icon"
                label={t('common.browse')}
                title={t('common.browse')}
                onClick={() => void handlePickLocalDir()}
              >
                <FolderOpen size={13} />
              </IconButton>
              <IconButton
                className="icon-btn sftp-bar-icon"
                label={t('sftp.refresh')}
                title={t('sftp.refresh')}
                disabled={localLoading}
                onClick={() => void refreshLocal(localPath)}
              >
                <RefreshCw size={12} />
              </IconButton>
            </div>
          </div>

          <div className="sftp-column-header">
            <label className="sftp-check-cell">
              <input
                type="checkbox"
                aria-label={`${t('batch.selectAll')} · ${t('sftp.localPane')}`}
                checked={allLocalSelected}
                onChange={(e) => {
                  if (e.target.checked) {
                    setSelectedLocalPaths(new Set(localEntries.map((x) => x.path)));
                  } else {
                    setSelectedLocalPaths(new Set());
                  }
                }}
              />
            </label>
            {columnLabels}
          </div>
          <VirtualizedFileList
            ref={localListRef}
            items={localEntries}
            rowHeight={34}
            className="sftp-file-list"
            role="list"
            ariaBusy={localLoading}
            getKey={(entry) => entry.path}
            empty={
              localLoading ? (
                <div className="empty-state muted-text" role="status">
                  {t('sftp.loading')}
                </div>
              ) : (
                <div className="empty-state"><FolderOpen size={22} />{t('sftp.emptyDir')}</div>
              )
            }
            header={
              localLoading ? (
                <div
                  className="muted-text"
                  role="status"
                  style={{
                    padding: '6px 10px',
                    fontSize: 11.5,
                    borderBottom: '1px solid var(--ui-border)',
                  }}
                >
                  {t('sftp.loading')}
                </div>
              ) : null
            }
            renderRow={(entry, idx) => {
              const checked = selectedLocalPaths.has(entry.path);
              const safeIdx = Math.min(localFocusedIdx, Math.max(0, localEntries.length - 1));
              return (
                <div
                  ref={(el) => {
                    localRowRefs.current[idx] = el;
                  }}
                  role="listitem"
                  tabIndex={idx === safeIdx ? 0 : -1}
                  className={`sftp-row ${checked ? 'is-selected' : ''}`}
                  onFocus={() => setLocalFocusedIdx(idx)}
                  onDoubleClick={() => {
                    if (entry.isDir) void refreshLocal(entry.path);
                  }}
                  onKeyDown={(e) => {
                    if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                    if (
                      e.key === 'ArrowDown' ||
                      e.key === 'ArrowUp' ||
                      e.key === 'Home' ||
                      e.key === 'End' ||
                      e.key === 'PageDown' ||
                      e.key === 'PageUp'
                    ) {
                      e.preventDefault();
                      if (localEntries.length === 0) return;
                      let nextIdx = idx;
                      if (e.key === 'ArrowDown') nextIdx = (idx + 1) % localEntries.length;
                      else if (e.key === 'ArrowUp') nextIdx = (idx - 1 + localEntries.length) % localEntries.length;
                      else if (e.key === 'Home') nextIdx = 0;
                      else if (e.key === 'End') nextIdx = localEntries.length - 1;
                      else if (e.key === 'PageDown') nextIdx = Math.min(localEntries.length - 1, idx + 15);
                      else if (e.key === 'PageUp') nextIdx = Math.max(0, idx - 15);
                      setLocalFocusedIdx(nextIdx);
                      localListRef.current?.scrollToIndex(nextIdx);
                      const immediate = localRowRefs.current[nextIdx];
                      if (immediate) {
                        immediate.focus();
                        immediate.scrollIntoView({ block: 'nearest' });
                      } else {
                        requestAnimationFrame(() => {
                          localRowRefs.current[nextIdx]?.focus();
                        });
                      }
                    } else if (e.key === 'Enter') {
                      e.preventDefault();
                      if (entry.isDir) void refreshLocal(entry.path);
                    } else if (e.key === ' ') {
                      e.preventDefault();
                      toggleLocalSelect(entry.path);
                    } else if (e.key === 'Backspace') {
                      e.preventDefault();
                      void refreshLocal(parentDir(localPath));
                    }
                  }}
                >
                  <label
                    className="sftp-check-cell"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      type="checkbox"
                      aria-label={entry.name}
                      checked={checked}
                      onChange={() => toggleLocalSelect(entry.path)}
                    />
                  </label>
                  <FileName entry={entry} />
                  <span className="sftp-meta">{entry.isDir ? '—' : formatBytes(entry.size)}</span>
                  <span className="sftp-meta mono">{formatMode(entry.permissions)}</span>
                  <div className="sftp-row-actions">
                    {activeSftp && (
                      <IconButton
                        className="icon-btn sftp-act-btn"
                        label={`${t('sftp.upload')}: ${entry.name}`}
                        title={t('sftp.upload')}
                        disabled={busy || !remoteReady}
                        onClick={() => void handleUpload(entry)}
                      >
                        <Upload size={12} />
                      </IconButton>
                    )}
                  </div>
                </div>
              );
            }}
          />
        </section>

        {/* Remote Pane */}
        <section className="sftp-pane sftp-remote-pane">
          <div className="sftp-pane-header">
            <div className="sftp-pane-heading">
              <div className="sftp-pane-title">
                <Server size={15} />
                <strong>{t('sftp.remotePane')}</strong>
                {activeSftp && (
                  <>
                    <span className="truncate" title={activeSftp.label}>{activeSftp.label}</span>
                    <EnvironmentBadge env={activeSftpEnv ?? 'unknown'} t={t} />
                  </>
                )}
                {activeSftp && isActiveSftpProtected && (
                  <button
                    type="button"
                    className={`btn-xs ${sftpUnlock ? 'btn-secondary' : 'btn-danger-ghost'}`}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: 4, marginLeft: 4 }}
                    title={
                      sftpUnlock
                        ? `${t('protect.unlockedHint')} — ${t('protect.relock')}`
                        : t('protect.tempUnlock')
                    }
                    onClick={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      void handleToggleSftpUnlock();
                    }}
                  >
                    {sftpUnlock ? (
                      <>
                        <Unlock size={11} />
                        <span className="tabular-nums">
                          {Math.floor(sftpUnlockRemaining / 60)}:
                          {String(sftpUnlockRemaining % 60).padStart(2, '0')} · {t('protect.relock')}
                        </span>
                      </>
                    ) : (
                      <>
                        {activeSftpProtection === 'strict_readonly' ? (
                          <Lock size={11} />
                        ) : (
                          <Shield size={11} />
                        )}
                        <span>
                          {activeSftpProtection === 'strict_readonly'
                            ? t('protect.badgeStrict')
                            : t('protect.badgeGuarded')}{' '}
                          · {t('protect.tempUnlock')}
                        </span>
                      </>
                    )}
                  </button>
                )}
              </div>
              {selectedRemotePaths.size > 0 && activeSftp && (
                <div className="sftp-batch-actions">
                  <span className="mini-tag">
                    {t('sftp.selectedCount')} {selectedRemotePaths.size}
                  </span>
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    disabled={busy}
                    aria-label={t('sftp.downloadSelected')}
                    onClick={() => void handleBatchDownload()}
                  >
                    {t('sftp.downloadShort')}
                  </button>
                  <button
                    type="button"
                    className="btn-danger-ghost btn-xs"
                    disabled={busy}
                    aria-label={t('sftp.deleteSelected')}
                    onClick={handleBatchDeletePrompt}
                  >
                    {t('sftp.delete')}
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
              <>
                <div className="sftp-path-bar">
                  <IconButton
                    className="icon-btn sftp-bar-icon"
                    label={t('sftp.up')}
                    title={t('sftp.up')}
                    onClick={() => void refreshRemote(activeSftp.sftpId, parentDir(remotePath))}
                  >
                    <ArrowUp size={13} />
                  </IconButton>
                  <input
                    className="sftp-path-input"
                    aria-label={t('sftp.remotePane')}
                    value={remotePath}
                    onChange={(e) => setRemotePath(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') void refreshRemote(activeSftp.sftpId, remotePath);
                    }}
                  />
                  {onSaveSettings && (
                    <IconButton
                      className={`icon-btn sftp-bar-icon ${
                        isSftpPathBookmarked(settings.sftp.bookmarks, activeSftp.hostId, remotePath)
                          ? 'is-bookmarked'
                          : ''
                      }`}
                      label={
                        isSftpPathBookmarked(settings.sftp.bookmarks, activeSftp.hostId, remotePath)
                          ? t('sftp.bookmarkRemove')
                          : t('sftp.bookmarkAdd')
                      }
                      title={
                        isSftpPathBookmarked(settings.sftp.bookmarks, activeSftp.hostId, remotePath)
                          ? t('sftp.bookmarkRemove')
                          : t('sftp.bookmarkAdd')
                      }
                      onClick={() => {
                        const { next } = toggleSftpBookmark(
                          settings.sftp.bookmarks,
                          activeSftp.hostId,
                          remotePath,
                        );
                        void onSaveSettings({
                          ...settings,
                          sftp: { ...settings.sftp, bookmarks: next },
                        });
                      }}
                    >
                      <Star
                        size={13}
                        fill={
                          isSftpPathBookmarked(settings.sftp.bookmarks, activeSftp.hostId, remotePath)
                            ? 'currentColor'
                            : 'none'
                        }
                      />
                    </IconButton>
                  )}
                  <button
                    type="button"
                    className="btn-secondary btn-xs sftp-bar-btn"
                    title={t('sftp.uploadPick')}
                    aria-label={t('sftp.uploadPick')}
                    disabled={busy || !remoteReady}
                    onClick={() => void handlePickUpload()}
                  >
                    <Upload size={14} aria-hidden="true" />
                    <span>{t('sftp.uploadShort')}</span>
                  </button>
                  <IconButton
                    className="icon-btn sftp-bar-icon"
                    label={t('sftp.mkdir')}
                    title={t('sftp.mkdir')}
                    disabled={!remoteReady}
                    onClick={() => void handleMkdir()}
                  >
                    <FolderPlus size={13} />
                  </IconButton>
                  <IconButton
                    className="icon-btn sftp-bar-icon"
                    label={t('sftp.refresh')}
                    title={t('sftp.refresh')}
                    disabled={remoteLoading}
                    onClick={() => void refreshRemote(activeSftp.sftpId, remotePath)}
                  >
                    <RefreshCw size={12} />
                  </IconButton>
                </div>
                {(() => {
                  const visibleBookmarks = getVisibleSftpBookmarks(
                    settings.sftp.bookmarks,
                    activeSftp.hostId,
                  );
                  if (visibleBookmarks.length === 0) return null;
                  return (
                    <div
                      className="sftp-bookmarks-bar"
                      role="region"
                      aria-label={t('sftp.bookmarksLabel')}
                    >
                      {visibleBookmarks.map((bm) => (
                        <span key={bm.id} className="sftp-bookmark-chip" title={bm.path}>
                          <button
                            type="button"
                            className="sftp-bookmark-jump"
                            onClick={() => void refreshRemote(activeSftp.sftpId, bm.path)}
                          >
                            <Star size={10} />
                            <span>{bm.label}</span>
                          </button>
                          {onSaveSettings && (
                            <button
                              type="button"
                              className="sftp-bookmark-del"
                              aria-label={`${t('sftp.bookmarkRemove')} ${bm.label}`}
                              onClick={() => {
                                const next = removeSftpBookmark(settings.sftp.bookmarks, bm.id);
                                void onSaveSettings({
                                  ...settings,
                                  sftp: { ...settings.sftp, bookmarks: next },
                                });
                              }}
                            >
                              <X size={10} />
                            </button>
                          )}
                        </span>
                      ))}
                    </div>
                  );
                })()}
              </>
            )}
          </div>

          {activeSftp && (
            <div className="sftp-column-header">
              <label className="sftp-check-cell">
                <input
                  type="checkbox"
                  aria-label={`${t('batch.selectAll')} · ${t('sftp.remotePane')}`}
                  checked={allRemoteSelected}
                  onChange={(e) => {
                    if (e.target.checked) {
                      setSelectedRemotePaths(new Set(remoteEntries.map((x) => x.path)));
                    } else {
                      setSelectedRemotePaths(new Set());
                    }
                  }}
                />
              </label>
              {columnLabels}
            </div>
          )}
          {!activeSftp ? (
            <div className="empty-state sftp-disconnected">
              <Server size={28} strokeWidth={1.5} />
              <strong>{t('sftp.notConnected')}</strong>
              <span>{t('sftp.emptySessions')}</span>
            </div>
          ) : (
            <VirtualizedFileList
              ref={remoteListRef}
              items={remoteEntries}
              rowHeight={34}
              className="sftp-file-list"
              role="list"
              ariaBusy={remoteLoading}
              getKey={(entry) => entry.path}
              empty={
                remoteLoading ? (
                  <div className="empty-state muted-text" role="status">
                    {t('sftp.loading')}
                  </div>
                ) : (
                  <div className="empty-state"><FolderOpen size={22} />{t('sftp.emptyDir')}</div>
                )
              }
              header={
                remoteLoading ? (
                  <div
                    className="muted-text"
                    role="status"
                    style={{
                      padding: '6px 10px',
                      fontSize: 11.5,
                      borderBottom: '1px solid var(--ui-border)',
                    }}
                  >
                    {t('sftp.loading')}
                  </div>
                ) : null
              }
              renderRow={(entry, idx) => {
                const checked = selectedRemotePaths.has(entry.path);
                const safeIdx = Math.min(remoteFocusedIdx, Math.max(0, remoteEntries.length - 1));
                return (
                  <div
                    ref={(el) => {
                      remoteRowRefs.current[idx] = el;
                    }}
                    role="listitem"
                    tabIndex={idx === safeIdx ? 0 : -1}
                    className={`sftp-row ${checked ? 'is-selected' : ''}`}
                    onFocus={() => setRemoteFocusedIdx(idx)}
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
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget || ignoreRowKey(e.nativeEvent)) return;
                      if (
                        e.key === 'ArrowDown' ||
                        e.key === 'ArrowUp' ||
                        e.key === 'Home' ||
                        e.key === 'End' ||
                        e.key === 'PageDown' ||
                        e.key === 'PageUp'
                      ) {
                        e.preventDefault();
                        if (remoteEntries.length === 0) return;
                        let nextIdx = idx;
                        if (e.key === 'ArrowDown') nextIdx = (idx + 1) % remoteEntries.length;
                        else if (e.key === 'ArrowUp') nextIdx = (idx - 1 + remoteEntries.length) % remoteEntries.length;
                        else if (e.key === 'Home') nextIdx = 0;
                        else if (e.key === 'End') nextIdx = remoteEntries.length - 1;
                        else if (e.key === 'PageDown') nextIdx = Math.min(remoteEntries.length - 1, idx + 15);
                        else if (e.key === 'PageUp') nextIdx = Math.max(0, idx - 15);
                        setRemoteFocusedIdx(nextIdx);
                        remoteListRef.current?.scrollToIndex(nextIdx);
                        const immediate = remoteRowRefs.current[nextIdx];
                        if (immediate) {
                          immediate.focus();
                          immediate.scrollIntoView({ block: 'nearest' });
                        } else {
                          requestAnimationFrame(() => {
                            remoteRowRefs.current[nextIdx]?.focus();
                          });
                        }
                      } else if (e.key === 'Enter') {
                        e.preventDefault();
                        if (entry.isDir) {
                          void refreshRemote(activeSftp.sftpId, entry.path);
                        } else {
                          setEditorTarget({ sftpId: activeSftp.sftpId, remotePath: entry.path });
                        }
                      } else if (e.key === ' ') {
                        e.preventDefault();
                        toggleRemoteSelect(entry.path);
                      } else if (e.key === 'Backspace') {
                        e.preventDefault();
                        void refreshRemote(activeSftp.sftpId, parentDir(remotePath));
                      }
                    }}
                  >
                    <label
                      className="sftp-check-cell"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <input
                        type="checkbox"
                        aria-label={entry.name}
                        checked={checked}
                        onChange={() => toggleRemoteSelect(entry.path)}
                      />
                    </label>
                    <FileName entry={entry} />
                    <span className="sftp-meta tabular-nums">
                      {entry.isDir ? '—' : formatBytes(entry.size)}
                    </span>
                    <span className="sftp-meta mono tabular-nums">{formatMode(entry.permissions)}</span>
                    <div className="sftp-row-actions">
                      <IconButton
                        className="icon-btn sftp-act-btn"
                        label={`${t('sftp.download')}: ${entry.name}`}
                        title={t('sftp.download')}
                        disabled={busy}
                        onClick={() => void handleDownload(entry)}
                      >
                        <Download size={12} />
                      </IconButton>
                      {!entry.isDir && (
                        <IconButton
                          className="icon-btn sftp-act-btn"
                          label={`${t('sftp.inlineEdit')}: ${entry.name}`}
                          title={t('sftp.inlineEdit')}
                          onClick={() =>
                            setEditorTarget({ sftpId: activeSftp.sftpId, remotePath: entry.path })
                          }
                        >
                          <FileEdit size={12} />
                        </IconButton>
                      )}
                      <IconButton
                        className="icon-btn sftp-act-btn"
                        label={`${t('sftp.moreActions')}: ${entry.name}`}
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
                      </IconButton>
                    </div>
                  </div>
                );
              }}
            />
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

      {remoteRowMenuPresence.mounted && retainedRemoteRowMenu && activeSftp && remoteEntries.includes(retainedRemoteRowMenu.entry) && (
        <Drawer
          open={Boolean(remoteRowMenu && activeSftp)}
          externalPhase={remoteRowMenuPresence.phase}
          onClose={() => setRemoteRowMenu(null)}
          modal={false}
          closeOnClickOutside
          autoFocus={false}
          restoreFocus={false}
          ariaLabel={retainedRemoteRowMenu.entry.name}
          className="ui-ctx-menu anim-popover"
          style={{ left: retainedRemoteRowMenu.x, top: retainedRemoteRowMenu.y, minWidth: 184 }}
        >
          <button
            type="button"
            className="ui-ctx-item"
            disabled={busy}
            onClick={() => {
              const target = retainedRemoteRowMenu.entry;
              setRemoteRowMenu(null);
              void handleDownload(target);
            }}
          >
            <span className="ctx-item-label"><Download size={12} /> {t('sftp.download')}</span>
          </button>
          {!retainedRemoteRowMenu.entry.isDir && (
            <>
              <button
                type="button"
                className="ui-ctx-item"
                onClick={() => {
                  const target = retainedRemoteRowMenu.entry;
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
                  const target = retainedRemoteRowMenu.entry;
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
              const target = retainedRemoteRowMenu.entry;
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
              const target = retainedRemoteRowMenu.entry;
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
              const target = retainedRemoteRowMenu.entry;
              setRemoteRowMenu(null);
              void handleDelete(target);
            }}
          >
            <span className="ctx-item-label"><Trash2 size={12} /> {t('sftp.delete')}</span>
          </button>
        </Drawer>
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

      {/* Transfer Queue & Persisted Resumable Checkpoints (v0.3 M5) */}
      {(transferList.length > 0 || (activeSftp && resumeCheckpoints.length > 0)) && (
        <div className="sftp-bottom-panel">
          {transferList.length > 0 && (
            <>
              <div className="sftp-bottom-title">{t('sftp.transfers')}</div>
              {transferList.map((tr) => {
                const pct =
                  tr.totalBytes > 0
                    ? Math.min(100, Math.round((tr.bytesTransferred / tr.totalBytes) * 100))
                    : tr.status === 'completed'
                      ? 100
                      : 0;
                const canActOnSession = sftpSessions.some((s) => s.sftpId === tr.sftpId);
                const hasActiveCheckpoint = Boolean(
                  tr.checkpointId &&
                    resumeCheckpoints.some((ck) => ck.id === tr.checkpointId),
                );
                const isResumableFailure = Boolean(
                  tr.status === 'failed' &&
                    tr.resumable &&
                    hasActiveCheckpoint &&
                    canActOnSession &&
                    !(tr.error && tr.error.includes('SFTP_REPLACE_OUTCOME_UNKNOWN')),
                );
                return (
                  <div
                    key={tr.transferId}
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                      ...(tr.status === 'failed'
                        ? {
                            padding: '4px 6px',
                            borderRadius: 6,
                            background: 'rgba(248, 81, 73, 0.08)',
                          }
                        : {}),
                    }}
                  >
                    <div className="sftp-transfer-row">
                      <span className="pill-badge">
                        {tr.direction === 'upload' ? t('sftp.uploadShort') : t('sftp.downloadShort')}
                      </span>
                      <span className="mono truncate" title={tr.remotePath}>{tr.remotePath}</span>
                      <div className="progress-track">
                        <div className="progress-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="muted-text">
                        {formatBytes(tr.bytesTransferred)} / {formatBytes(tr.totalBytes)} ({t(`sftp.status.${tr.status}`)})
                        {tr.resumedFromBytes && tr.resumedFromBytes > 0
                          ? ` · ${t('sftp.resumedFrom')} ${formatBytes(tr.resumedFromBytes)}`
                          : ''}
                      </span>
                      {tr.status === 'running' && (
                        <button
                          className="btn-danger-ghost btn-xs"
                          onClick={() => void sftpCancelTransfer(tr.transferId)}
                        >
                          {t('sftp.cancel')}
                        </button>
                      )}
                      {isResumableFailure && tr.checkpointId && (
                        <>
                          <button
                            className="btn-primary btn-xs"
                            disabled={busy}
                            onClick={() => void handleResumeCheckpoint(tr.checkpointId!, tr.sftpId)}
                          >
                            <RefreshCw size={11} /> {t('sftp.resumeTransfer')}
                          </button>
                          <button
                            className="btn-ghost btn-xs"
                            disabled={busy}
                            onClick={() => void handleDiscardAndRestart(tr)}
                          >
                            {t('sftp.discardAndRestart')}
                          </button>
                        </>
                      )}
                      {!isResumableFailure &&
                        (tr.status === 'failed' || tr.status === 'cancelled') &&
                        !(tr.error && tr.error.includes('SFTP_REPLACE_OUTCOME_UNKNOWN')) &&
                        canActOnSession && (
                          <button
                            className="btn-secondary btn-xs"
                            disabled={busy}
                            onClick={() => void handleRetryTransfer(tr)}
                          >
                            <RefreshCw size={11} /> {t('sftp.retryTransfer')}
                          </button>
                        )}
                    </div>
                    {tr.error && (
                      <div
                        className="text-danger"
                        role="alert"
                        style={{
                          fontSize: 11.5,
                          paddingLeft: 4,
                          wordBreak: 'break-word',
                        }}
                      >
                        {tr.error}
                      </div>
                    )}
                  </div>
                );
              })}
            </>
          )}

          {activeSftp &&
            resumeCheckpoints
              .filter(
                (ck) =>
                  !transferList.some(
                    (tr) =>
                      tr.status === 'failed' &&
                      tr.resumable &&
                      tr.checkpointId === ck.id &&
                      sftpSessions.some((s) => s.sftpId === tr.sftpId),
                  ),
              )
              .map((ck, idx) => {
                const pct =
                  ck.sourceSize > 0
                    ? Math.min(100, Math.round((ck.transferredBytes / ck.sourceSize) * 100))
                    : 0;
                return (
                  <React.Fragment key={ck.id}>
                    {idx === 0 && (
                      <div className="sftp-bottom-title" style={{ marginTop: transferList.length > 0 ? 8 : 0 }}>
                        {t('sftp.resumableCheckpoints')}
                      </div>
                    )}
                    <div className="sftp-transfer-row">
                      <span className="pill-badge">
                        {ck.direction === 'upload' ? t('sftp.uploadShort') : t('sftp.downloadShort')}
                      </span>
                      <span className="mono truncate" title={`${ck.localPath} ↔ ${ck.remotePath}`}>
                        {ck.remotePath}
                      </span>
                      <div className="progress-track">
                        <div className="progress-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="muted-text">
                        {formatBytes(ck.transferredBytes)} / {formatBytes(ck.sourceSize)} ({pct}%)
                      </span>
                      <button
                        className="btn-primary btn-xs"
                        disabled={busy}
                        onClick={() => void handleResumeCheckpoint(ck.id, activeSftp.sftpId)}
                      >
                        <RefreshCw size={11} /> {t('sftp.resumeTransfer')}
                      </button>
                      <button
                        className="btn-danger-ghost btn-xs"
                        disabled={busy}
                        onClick={() => void handleDiscardCheckpoint(ck.id, activeSftp.sftpId)}
                      >
                        {t('sftp.discardCheckpoint')}
                      </button>
                    </div>
                  </React.Fragment>
                );
              })}
        </div>
      )}

      {/* Built-in Lightweight Text/Code Editor Modal */}
      {editorTarget && (() => {
        const editorSession =
          sftpSessions.find((s) => s.sftpId === editorTarget.sftpId) ?? activeSftp;
        const editorHost = editorSession?.hostId
          ? (hosts.find((h) => h.id === editorSession.hostId) ?? null)
          : null;
        const editorProtectionMode =
          editorHost?.effectiveProtectionMode ?? activeSftpProtection;
        return (
          <SftpEditorModal
            sftpId={editorTarget.sftpId}
            remotePath={editorTarget.remotePath}
            protectionMode={editorProtectionMode}
            t={t}
            onSaved={(savedPath) => {
              setInfoMsg(`${t('sftp.editorSaved')}: ${savedPath}`);
              if (activeSftp) {
                void refreshRemote(activeSftp.sftpId, remotePath);
              }
            }}
            onClose={() => {
              setEditorTarget(null);
              if (activeSftp && isActiveSftpProtected) {
                void getSftpTempUnlock(activeSftp.sftpId)
                  .then((st) => {
                    setSftpUnlock(st);
                    setSftpUnlockRemaining(st?.remainingSecs ?? 0);
                  })
                  .catch(() => {});
              }
            }}
          />
        );
      })()}

      {/* In-app SFTP Action Modal (mkdir / rename / chmod / delete / batchDelete) */}
      {actionDialog && (
        <Dialog
          open
          role={actionDialog.kind === 'delete' || actionDialog.kind === 'batchDelete' ? 'alertdialog' : 'dialog'}
          onClose={() => setActionDialog(null)}
          ariaLabelledBy="sftp-action-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <form onSubmit={(e) => void handleConfirmActionDialog(e)}>
              <div className="modal-header">
                <h3 id="sftp-action-modal-title">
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
                <IconButton
                  label={t('auth.cancel')}
                  onClick={() => setActionDialog(null)}
                >
                  <X size={14} />
                </IconButton>
              </div>
              <div className="modal-body form-grid">
                <strong>{activeSftp?.label}</strong>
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
        </Dialog>
      )}

      {pendingConflictTransfer && (
        <SftpConflictDialog
          host={activeSftp?.label}
          conflicts={pendingConflictTransfer.conflicts}
          t={t}
          onChoose={(policy) => {
            const req = pendingConflictTransfer;
            setPendingConflictTransfer(null);
            if (!policy || req.sftpId !== selectedSftp.current) return;
            void executeTransfers(req.sftpId, req.direction, req.sourcePaths, req.destDir,
              policy, Boolean(req.clearSelectionOnDone));
          }}
        />
      )}

      {/* Explicit Risk Confirmation Modal (Dev/Staging non-atomic fallback or non-Prod ownership change) */}
      {riskConfirm && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setRiskConfirm(null)}
          ariaLabelledBy="sftp-risk-confirm-title"
          cardClassName="modal-card modal-sm"
        >
            <div className="modal-header">
              <h3 id="sftp-risk-confirm-title" className="text-danger">
                {riskConfirm.kind === 'fallback'
                  ? t('sftp.riskFallbackTitle')
                  : t('sftp.riskOwnershipTitle')}
              </h3>
            </div>
            <div className="modal-body form-grid">
              <InlineBanner tone="warn" className="warn-box">
                {riskConfirm.kind === 'fallback'
                  ? t('sftp.riskFallbackBody')
                  : t('sftp.riskOwnershipBody')}
              </InlineBanner>
              <div className="muted-text mono-xs" style={{ wordBreak: 'break-all' }}>
                {riskConfirm.detail}
              </div>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setRiskConfirm(null)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={() => {
                  const cur = riskConfirm;
                  setRiskConfirm(null);
                  void cur.retry({
                    allowNonAtomicFallback: cur.kind === 'fallback',
                    allowOwnershipChange: cur.kind === 'ownership',
                  });
                }}
              >
                {t('sftp.riskProceed')}
              </button>
            </div>
        </Dialog>
      )}

      {/* External Editor Conflict Modal */}
      {conflictEdit && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setConflictEdit(null)}
          ariaLabelledBy="sftp-conflict-edit-title"
          cardClassName="modal-card"
        >
            <div className="modal-header">
              <h3 id="sftp-conflict-edit-title">{t('sftp.conflictTitle')}</h3>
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
        </Dialog>
      )}
    </div>
  );
};
