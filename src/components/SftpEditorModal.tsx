import React, { Suspense, lazy, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, Code2, FileDiff, Lock, RefreshCw, Save, Shield, Unlock, WrapText, X } from 'lucide-react';
import type {
  FlipErrorPayload,
  HostProtectionMode,
  RemoteTextFile,
  TempProtectionUnlockStatus,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { InlineBanner } from './ui/Controls';
import { RichDiffViewer } from './RichDiffViewer';
import { buildUnifiedDiff } from '../lib/unifiedDiff';
import {
  getSftpTempUnlock,
  grantSftpTempUnlock,
  readLocalTextPreview,
  readSessionTextPreview,
  sftpReadText,
  sftpWriteText,
} from '../lib/ipc';
import {
  insertTwoSpacesAtSelection,
  resolveEditorTextareaKeyAction,
  resolveEditorWindowKeyAction,
} from './sftpEditorKeyboard';

const LazyCodeMirrorSurface = lazy(() => import('./CodeMirrorSurface'));

function supportsCodeMirrorLayout(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof Range !== 'undefined' &&
    typeof Range.prototype?.getClientRects === 'function'
  );
}

interface SftpEditorModalProps {
  mode?: 'sftp' | 'session-preview' | 'local-preview';
  sftpId?: string;
  sessionId?: string;
  remotePath: string;
  readOnly?: boolean;
  initialLine?: number | null;
  initialCol?: number | null;
  protectionMode?: HostProtectionMode;
  t: (key: I18nKey) => string;
  onSaved?: (remotePath: string, newSize: number) => void;
  onClose: () => void;
}

function detectLanguageBadge(path: string): string {
  const name = path.split('/').pop()?.toLowerCase() ?? '';
  if (name === 'dockerfile' || name.startsWith('dockerfile.')) return 'DOCKER';
  if (name === 'makefile') return 'MAKE';
  if (name.endsWith('.json') || name.endsWith('.jsonc')) return 'JSON';
  if (name.endsWith('.yml') || name.endsWith('.yaml')) return 'YAML';
  if (name.endsWith('.toml')) return 'TOML';
  if (name.endsWith('.sh') || name.endsWith('.bash') || name.endsWith('.zsh')) return 'SHELL';
  if (name.endsWith('.conf') || name.endsWith('.cfg') || name.endsWith('.ini') || name.endsWith('.cnf')) return 'CONF';
  if (name.endsWith('.env') || name.startsWith('.env')) return 'ENV';
  if (name.endsWith('.py')) return 'PYTHON';
  if (name.endsWith('.ts') || name.endsWith('.tsx')) return 'TS';
  if (name.endsWith('.js') || name.endsWith('.mjs') || name.endsWith('.cjs')) return 'JS';
  if (name.endsWith('.rs')) return 'RUST';
  if (name.endsWith('.go')) return 'GO';
  if (name.endsWith('.java')) return 'JAVA';
  if (name.endsWith('.sql')) return 'SQL';
  if (name.endsWith('.xml') || name.endsWith('.html')) return 'XML';
  if (name.endsWith('.md')) return 'MD';
  if (name.endsWith('.log')) return 'LOG';
  return 'TEXT';
}

function findLineOffsets(text: string, lineOneBased: number): { start: number; end: number } {
  const target = Math.max(1, Math.floor(lineOneBased));
  let line = 1;
  let start = 0;
  for (let i = 0; i < text.length && line < target; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      start = i + 1;
    }
  }
  let end = text.indexOf('\n', start);
  if (end === -1) end = text.length;
  return { start, end };
}

export const SftpEditorModal: React.FC<SftpEditorModalProps> = ({
  mode = 'sftp',
  sftpId,
  sessionId,
  remotePath,
  readOnly = false,
  initialLine = null,
  initialCol = null,
  protectionMode,
  t,
  onSaved,
  onClose,
}) => {
  const effectiveReadOnly =
    readOnly || mode !== 'sftp' || protectionMode === 'strict_readonly';
  const [file, setFile] = useState<RemoteTextFile | null>(null);
  const [draft, setDraft] = useState('');
  const [savedContent, setSavedContent] = useState('');
  const [mtime, setMtime] = useState<number | null>(null);
  const [origSize, setOrigSize] = useState<number>(0);
  const [origSha256, setOrigSha256] = useState<string | null>(null);
  const [lastBackupPath, setLastBackupPath] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedFlash, setSavedFlash] = useState(false);
  const [conflict, setConflict] = useState<{ remoteSize: number; originalSize: number } | null>(null);
  const [riskPrompt, setRiskPrompt] = useState<{
    kind: 'fallback' | 'ownership';
    forceOverwrite: boolean;
    detail: string;
  } | null>(null);
  const [wordWrap, setWordWrap] = useState(false);
  const [tabIndentMode, setTabIndentMode] = useState(false);
  const [useCodeMirror, setUseCodeMirror] = useState(() => supportsCodeMirrorLayout());
  const [diffMode, setDiffMode] = useState<'none' | 'unsaved' | 'conflict'>('none');
  const [conflictRemoteText, setConflictRemoteText] = useState<string | null>(null);
  const [loadingConflictDiff, setLoadingConflictDiff] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState<'close' | 'reload' | null>(null);
  const [sftpUnlock, setSftpUnlock] = useState<TempProtectionUnlockStatus | null>(null);
  const [unlocking, setUnlocking] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const headerToolbarRef = useRef<HTMLDivElement | null>(null);
  const tabHintId = useId();

  // Independently inspect SFTP temporary unlock status keyed strictly by `sftpId` (v0.6.1 P1-04)
  useEffect(() => {
    if (mode !== 'sftp' || effectiveReadOnly || protectionMode !== 'guarded' || !sftpId) {
      setSftpUnlock(null);
      return;
    }
    let alive = true;
    void getSftpTempUnlock(sftpId)
      .then((st) => {
        if (alive) setSftpUnlock(st);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [mode, effectiveReadOnly, protectionMode, sftpId]);

  const isDirty = !effectiveReadOnly && draft !== savedContent;
  const lineCount = useMemo(() => {
    if (!draft) return 1;
    let count = 1;
    for (let i = 0; i < draft.length; i += 1) {
      if (draft.charCodeAt(i) === 10) count += 1;
    }
    return count;
  }, [draft]);

  const highlightedLine = useMemo(() => {
    if (!initialLine || initialLine < 1) return null;
    return Math.min(initialLine, lineCount);
  }, [initialLine, lineCount]);

  const lineNumbersText = useMemo(() => {
    const nums = new Array<string>(lineCount);
    for (let i = 0; i < lineCount; i += 1) {
      const ln = i + 1;
      nums[i] = highlightedLine === ln ? `▸${ln}` : String(ln);
    }
    return nums.join('\n');
  }, [lineCount, highlightedLine]);

  const jumpToLine = useCallback((content: string, lineNum: number, colNum?: number | null) => {
    const el = textareaRef.current;
    if (!el) return;
    const { start, end } = findLineOffsets(content, lineNum);
    const computed = window.getComputedStyle(el);
    const lh = Number.parseFloat(computed.lineHeight) || 20;
    const targetTop = Math.max(0, (lineNum - 1) * lh - el.clientHeight * 0.35);
    el.focus();
    const selStart = colNum && colNum > 1 ? Math.min(end, start + colNum - 1) : start;
    el.setSelectionRange(selStart, end);
    el.scrollTop = targetTop;
    if (gutterRef.current) {
      gutterRef.current.scrollTop = targetTop;
    }
  }, []);

  const loadFile = useCallback(async () => {
    setLoading(true);
    setError(null);
    setConflict(null);
    setConflictRemoteText(null);
    setDiffMode('none');
    setRiskPrompt(null);
    setLastBackupPath(null);
    setConfirmDiscard(null);
    try {
      let res: RemoteTextFile;
      if (mode === 'local-preview') {
        const preview = await readLocalTextPreview(remotePath);
        res = {
          sftpId: '',
          remotePath: preview.path,
          resolvedPath: preview.resolvedPath,
          content: preview.content,
          originalMtime: preview.mtime,
          originalSize: preview.originalSize,
          originalSha256: null,
          permissions: preview.permissions,
          sizeBytes: preview.sizeBytes,
          lossyUtf8: preview.lossyUtf8,
        };
      } else if (mode === 'session-preview') {
        if (!sessionId) throw new Error('Missing sessionId for read-only preview');
        const preview = await readSessionTextPreview(sessionId, remotePath);
        res = {
          sftpId: '',
          remotePath: preview.path,
          resolvedPath: preview.resolvedPath,
          content: preview.content,
          originalMtime: preview.mtime,
          originalSize: preview.originalSize,
          originalSha256: null,
          permissions: preview.permissions,
          sizeBytes: preview.sizeBytes,
          lossyUtf8: preview.lossyUtf8,
        };
      } else {
        if (!sftpId) throw new Error('Missing sftpId for SFTP editor');
        res = await sftpReadText(sftpId, remotePath);
      }
      setFile(res);
      setDraft(res.content);
      setSavedContent(res.content);
      setMtime(res.originalMtime);
      setOrigSize(res.originalSize);
      setOrigSha256(res.originalSha256 ?? null);
      requestAnimationFrame(() => {
        if (initialLine && initialLine >= 1) {
          jumpToLine(res.content, initialLine, initialCol);
        } else {
          textareaRef.current?.focus();
        }
      });
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setLoading(false);
    }
  }, [mode, sftpId, sessionId, remotePath, initialLine, initialCol, jumpToLine]);

  useEffect(() => {
    void loadFile();
  }, [loadFile]);

  const handleSave = useCallback(
    async (
      forceOverwrite = false,
      overrideOpts?: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean },
    ) => {
      if (effectiveReadOnly || mode !== 'sftp' || !sftpId) return;
      if (saving || loading || !file) return;
      if (!isDirty && !forceOverwrite && !overrideOpts) return;
      setConfirmDiscard(null);
      setSaving(true);
      setError(null);
      setRiskPrompt(null);
      try {
        const res = await sftpWriteText({
          sftpId,
          remotePath,
          content: draft,
          expectedMtime: mtime,
          expectedSize: origSize,
          expectedSha256: origSha256,
          forceOverwrite,
          allowNonAtomicFallback: overrideOpts?.allowNonAtomicFallback ?? false,
          allowOwnershipChange: overrideOpts?.allowOwnershipChange ?? false,
        });
        if (res.outcome === 'conflict') {
          setConflict({
            remoteSize: res.remoteSize,
            originalSize: res.originalSize,
          });
        } else {
          setConflict(null);
          setSavedContent(draft);
          setMtime(res.newMtime);
          setOrigSize(res.newSize);
          setOrigSha256(res.newSha256 ?? null);
          setLastBackupPath(res.backupPath ?? null);
          setSavedFlash(true);
          window.setTimeout(() => setSavedFlash(false), 1800);
          onSaved?.(res.resolvedPath || remotePath, res.newSize);
        }
      } catch (err) {
        const payload = err as FlipErrorPayload;
        const code = payload?.code;
        if (
          code === 'SFTP_ATOMIC_REPLACE_UNSUPPORTED' ||
          code === 'SFTP_PARENT_DIR_NOT_WRITABLE'
        ) {
          setRiskPrompt({
            kind: 'fallback',
            forceOverwrite,
            detail: payload.detail || String(err),
          });
        } else if (code === 'SFTP_OWNERSHIP_PRESERVE_FAILED') {
          setRiskPrompt({
            kind: 'ownership',
            forceOverwrite,
            detail: payload.detail || String(err),
          });
        } else {
          if (
            (code === 'HOST_PROTECTED_DENIED' || code === 'HOST_STRICT_READONLY_DENIED') &&
            sftpId
          ) {
            void getSftpTempUnlock(sftpId)
              .then((st) => setSftpUnlock(st))
              .catch(() => {});
          }
          setError(payload?.detail || String(err));
        }
      } finally {
        setSaving(false);
      }
    },
    [
      effectiveReadOnly,
      mode,
      saving,
      loading,
      file,
      isDirty,
      sftpId,
      remotePath,
      draft,
      mtime,
      origSize,
      origSha256,
      onSaved,
    ],
  );

  const attemptClose = useCallback(() => {
    if (isDirty) {
      setConfirmDiscard('close');
      return;
    }
    onClose();
  }, [isDirty, onClose]);

  const attemptRefresh = useCallback(() => {
    if (loading || saving) return;
    if (isDirty) {
      setConfirmDiscard('reload');
      return;
    }
    void loadFile();
  }, [loading, saving, isDirty, loadFile]);

  const handleEditorKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    const action = resolveEditorWindowKeyAction(e, {
      confirmDiscard: confirmDiscard !== null,
      isTextareaFocused: e.target === textareaRef.current,
    });
    if (action === 'passthrough') return;
    e.preventDefault();
    e.stopPropagation();
    if (action === 'save') {
      void handleSave(false);
    } else if (action === 'dismiss-discard') {
      setConfirmDiscard(null);
    } else if (action === 'release-editor-focus') {
      headerToolbarRef.current?.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
    } else {
      attemptClose();
    }
  };

  const handleKeyDownInEditor = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    const action = resolveEditorTextareaKeyAction(e, {
      effectiveReadOnly,
      tabIndentMode,
    });
    if (action === 'toggle-tab-indent') {
      e.preventDefault();
      setTabIndentMode((v) => !v);
      return;
    }
    if (action === 'insert-spaces') {
      e.preventDefault();
      const el = e.currentTarget;
      const { nextDraft, nextCursor } = insertTwoSpacesAtSelection(
        draft,
        el.selectionStart,
        el.selectionEnd,
      );
      setDraft(nextDraft);
      requestAnimationFrame(() => {
        el.selectionStart = nextCursor;
        el.selectionEnd = nextCursor;
      });
    }
  };

  const handleCompareConflictDiff = useCallback(async () => {
    if (!sftpId || mode !== 'sftp') return;
    setLoadingConflictDiff(true);
    setError(null);
    try {
      const latest = await sftpReadText(sftpId, remotePath);
      setConflictRemoteText(latest.content);
      setDiffMode('conflict');
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setLoadingConflictDiff(false);
    }
  }, [sftpId, mode, remotePath]);

  const activeDiffText = useMemo(() => {
    if (diffMode === 'conflict' && conflictRemoteText !== null) {
      return buildUnifiedDiff(
        `${remotePath.split('/').pop() || remotePath} (remote latest)`,
        `${remotePath.split('/').pop() || remotePath} (your draft)`,
        conflictRemoteText,
        draft,
      );
    }
    if (diffMode === 'unsaved') {
      const baseName = remotePath.split('/').pop() || remotePath;
      return buildUnifiedDiff(`${baseName} (saved)`, `${baseName} (draft)`, savedContent, draft);
    }
    return '';
  }, [diffMode, conflictRemoteText, savedContent, draft, remotePath]);

  const fileName = remotePath.split('/').pop() || remotePath;
  const langBadge = detectLanguageBadge(remotePath);
  const byteSize = useMemo(() => new TextEncoder().encode(draft).length, [draft]);
  const needsGuardedSftpUnlock =
    mode === 'sftp' &&
    !effectiveReadOnly &&
    protectionMode === 'guarded' &&
    Boolean(sftpId) &&
    !sftpUnlock;

  return (
    <Dialog
      open
      onClose={confirmDiscard ? () => setConfirmDiscard(null) : attemptClose}
      closeOnEscape={false}
      onKeyDown={handleEditorKey}
      ariaLabel={fileName}
      cardClassName="modal-card sftp-editor-modal"
      allowTabPassThrough={(e) =>
        e.target === textareaRef.current &&
        resolveEditorTextareaKeyAction(e, { effectiveReadOnly, tabIndentMode }) === 'insert-spaces'
      }
    >
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
            <strong className="truncate">{fileName}</strong>
            <span className="mini-tag">{langBadge}</span>
            {mode === 'local-preview' && (
              <span className="mini-tag">{t('sftp.editorLocalBadge')}</span>
            )}
            {effectiveReadOnly && (
              <span className="pill-badge" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <Lock size={10} />
                {t('sftp.editorReadOnlyBadge')}
              </span>
            )}
            {highlightedLine && (
              <span className="mini-tag">
                {t('sftp.editorJumpLine')} {highlightedLine}
              </span>
            )}
            {isDirty && (
              <span className="pill-badge" style={{ color: 'var(--ui-warn)' }}>
                ● {t('sftp.editorUnsaved')}
              </span>
            )}
            {savedFlash && (
              <span className="pill-badge text-ok" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <Check size={11} />
                {t('sftp.editorSaved')}
              </span>
            )}
          </div>
          <div ref={headerToolbarRef} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            {supportsCodeMirrorLayout() && (
              <button
                type="button"
                className={`btn-ghost btn-xs ${useCodeMirror ? 'active' : ''}`}
                title={useCodeMirror ? t('sftp.editorCodeMode') : t('sftp.editorPlainMode')}
                onClick={() => setUseCodeMirror((v) => !v)}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
              >
                <Code2 size={12} />
                <span>{useCodeMirror ? t('sftp.editorCodeMode') : t('sftp.editorPlainMode')}</span>
              </button>
            )}
            {isDirty && (
              <button
                type="button"
                className={`btn-ghost btn-xs ${diffMode !== 'none' ? 'active' : ''}`}
                onClick={() => setDiffMode((m) => (m === 'none' ? 'unsaved' : 'none'))}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
              >
                <FileDiff size={12} />
                <span>
                  {diffMode !== 'none' ? t('sftp.editorBackToEdit') : t('sftp.editorDiffPreview')}
                </span>
              </button>
            )}
            <button
              type="button"
              className={`btn-ghost btn-xs ${wordWrap ? 'active' : ''}`}
              title="Toggle word wrap"
              onClick={() => setWordWrap((v) => !v)}
            >
              <WrapText size={12} />
            </button>
            {!effectiveReadOnly && (
              <button
                type="button"
                className={`btn-ghost btn-xs ${tabIndentMode ? 'active' : ''}`}
                aria-pressed={tabIndentMode}
                title={t('sftp.editorTabIndentTitle')}
                style={
                  tabIndentMode
                    ? {
                        borderColor: 'var(--ui-accent)',
                        color: 'var(--ui-accent)',
                      }
                    : undefined
                }
                onClick={() => setTabIndentMode((v) => !v)}
              >
                {t('sftp.editorTabIndentLabel')}
              </button>
            )}
            <button
              type="button"
              className="btn-ghost btn-xs"
              aria-label={t('sftp.refresh')}
              title={t('sftp.refresh')}
              disabled={loading || saving}
              onClick={attemptRefresh}
            >
              <RefreshCw size={12} />
            </button>
            {!effectiveReadOnly && (
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={loading || saving || !file || !isDirty}
                onClick={() => void handleSave(false)}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
              >
                <Save size={12} />
                <span>{saving ? 'Saving…' : t('sftp.editorSave')}</span>
              </button>
            )}
            <button type="button" className="icon-btn" aria-label={t('pane.close')} onClick={attemptClose}>
              <X size={14} />
            </button>
          </div>
        </div>

        <div className="sftp-editor-subbar mono-xs muted-text">
          <span className="truncate">
            {remotePath}
            {file?.resolvedPath && file.resolvedPath !== remotePath
              ? ` → ${t('sftp.editorResolvedLink')}: ${file.resolvedPath}`
              : ''}
          </span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexShrink: 0 }}>
            {!effectiveReadOnly && (
              <span id={tabHintId}>
                {tabIndentMode ? t('sftp.editorTabHintIndent') : t('sftp.editorTabHintNav')}
              </span>
            )}
            <span>
              {lineCount} lines · {byteSize} B
              {file ? ` · ${(file.permissions & 0o7777).toString(8).padStart(4, '0')}` : ''}
            </span>
          </div>
        </div>

        {needsGuardedSftpUnlock && sftpId && (
          <InlineBanner
            tone="warn"
            className="warn-box"
            style={{
              margin: '8px 14px 0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              fontSize: 12,
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <Shield size={13} aria-hidden="true" />
              {t('sftp.unlockNeededEdit')}
            </span>
            <button
              type="button"
              className="btn-secondary btn-xs"
              disabled={unlocking}
              onClick={() => {
                setUnlocking(true);
                void grantSftpTempUnlock(sftpId, 900)
                  .then((st) => {
                    setSftpUnlock(st);
                    setError(null);
                  })
                  .catch((err) => setError((err as FlipErrorPayload)?.detail || String(err)))
                  .finally(() => setUnlocking(false));
              }}
              style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexShrink: 0 }}
            >
              <Unlock size={11} aria-hidden="true" />
              <span>{t('sftp.unlockForEdit')}</span>
            </button>
          </InlineBanner>
        )}

        {lastBackupPath && (
          <div className="info-card mono-xs" style={{ margin: '8px 14px 0', padding: '6px 10px' }}>
            {t('sftp.editorBackupCreated')}: {lastBackupPath}
          </div>
        )}

        {riskPrompt && (
          <InlineBanner
            tone="error"
            className="warn-box"
            style={{
              margin: '8px 14px 0',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
              fontSize: 12,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
              <AlertTriangle size={14} aria-hidden="true" />
              <span>
                {riskPrompt.kind === 'fallback'
                  ? t('sftp.riskFallbackTitle')
                  : t('sftp.riskOwnershipTitle')}
              </span>
            </div>
            <div>
              {riskPrompt.kind === 'fallback'
                ? t('sftp.riskFallbackBody')
                : t('sftp.riskOwnershipBody')}
            </div>
            <div className="muted-text mono-xs">{riskPrompt.detail}</div>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6 }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setRiskPrompt(null)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-danger btn-xs"
                disabled={saving}
                onClick={() =>
                  void handleSave(riskPrompt.forceOverwrite, {
                    allowNonAtomicFallback: riskPrompt.kind === 'fallback',
                    allowOwnershipChange: riskPrompt.kind === 'ownership',
                  })
                }
              >
                {t('sftp.riskProceed')}
              </button>
            </div>
          </InlineBanner>
        )}

        {file?.lossyUtf8 && (
          <InlineBanner tone="warn" className="warn-box" style={{ margin: '8px 14px 0', fontSize: 12 }}>
            ⚠ {t('sftp.editorLossyWarn')}
          </InlineBanner>
        )}

        {conflict && (
          <InlineBanner
            tone="error"
            className="warn-box"
            style={{
              margin: '8px 14px 0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              fontSize: 12,
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <AlertTriangle size={14} aria-hidden="true" />
              {t('sftp.editorConflict')} ({conflict.originalSize} B → {conflict.remoteSize} B)
            </span>
            <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={loading || saving || loadingConflictDiff}
                onClick={() => void handleCompareConflictDiff()}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
              >
                <FileDiff size={11} />
                <span>{loadingConflictDiff ? '…' : t('sftp.editorCompareDiff')}</span>
              </button>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={loading || saving}
                onClick={attemptRefresh}
              >
                {t('sftp.refresh')}
              </button>
              <button
                type="button"
                className="btn-danger btn-xs"
                disabled={saving}
                onClick={() => void handleSave(true)}
              >
                {t('sftp.editorForceOverwrite')}
              </button>
            </div>
          </InlineBanner>
        )}

        {confirmDiscard && (
          <InlineBanner
            tone="error"
            className="warn-box"
            style={{
              margin: '8px 14px 0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              fontSize: 12,
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <AlertTriangle size={14} aria-hidden="true" />
              {t(confirmDiscard === 'reload' ? 'sftp.confirmReload' : 'sftp.confirmClose')}
            </span>
            <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setConfirmDiscard(null)}
              >
                {t('auth.cancel')}
              </button>
              {confirmDiscard === 'reload' ? (
                <button
                  type="button"
                  className="btn-danger btn-xs"
                  onClick={() => void loadFile()}
                >
                  {t('sftp.discardReload')}
                </button>
              ) : (
                <button type="button" className="btn-danger btn-xs" onClick={onClose}>
                  {t('sftp.discard')}
                </button>
              )}
            </div>
          </InlineBanner>
        )}

        {error && (
          <div
            className="err-box"
            role="alert"
            style={{
              margin: '8px 14px 0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
            }}
          >
            <span style={{ wordBreak: 'break-word' }}>{error}</span>
            <button
              type="button"
              className="icon-btn"
              aria-label={t('sftp.dismissError')}
              title={t('pane.close')}
              onClick={() => setError(null)}
              style={{ flexShrink: 0 }}
            >
              <X size={12} />
            </button>
          </div>
        )}

        <div className="sftp-editor-body">
          {loading ? (
            <div className="empty-state muted-text">{t('media.loadingRemote')}</div>
          ) : !file ? (
            <div className="empty-state muted-text">Unable to open file in built-in editor.</div>
          ) : diffMode !== 'none' ? (
            <div style={{ padding: '10px 14px', height: '100%', overflow: 'auto' }}>
              {activeDiffText ? (
                <RichDiffViewer
                  diffText={activeDiffText}
                  t={t}
                  defaultMode={diffMode === 'conflict' ? 'split' : 'unified'}
                />
              ) : (
                <div className="empty-state muted-text">{t('sftp.editorNoChanges')}</div>
              )}
            </div>
          ) : useCodeMirror ? (
            <div className="sftp-editor-canvas">
              <Suspense
                fallback={
                  <div className="empty-state muted-text">{t('media.loadingRemote')}</div>
                }
              >
                <LazyCodeMirrorSurface
                  value={draft}
                  filePath={remotePath}
                  ariaLabel={fileName}
                  ariaDescribedBy={!effectiveReadOnly ? tabHintId : undefined}
                  readOnly={effectiveReadOnly}
                  wordWrap={wordWrap}
                  tabIndentMode={tabIndentMode}
                  initialLine={initialLine}
                  initialCol={initialCol}
                  onChange={(nextVal) => {
                    if (effectiveReadOnly) return;
                    setDraft(nextVal);
                    if (riskPrompt) setRiskPrompt(null);
                  }}
                  onToggleTabIndent={() => setTabIndentMode((v) => !v)}
                  onSaveRequest={() => void handleSave(false)}
                  onReleaseFocus={() => {
                    headerToolbarRef.current
                      ?.querySelector<HTMLButtonElement>('button:not(:disabled)')
                      ?.focus();
                  }}
                />
              </Suspense>
            </div>
          ) : (
            <div className="sftp-editor-canvas">
              {!wordWrap && (
                <pre className="sftp-editor-gutter" ref={gutterRef as unknown as React.RefObject<HTMLPreElement>} aria-hidden="true">
                  {lineNumbersText}
                </pre>
              )}
              <textarea
                ref={textareaRef}
                aria-label={fileName}
                className={`sftp-editor-textarea ${wordWrap ? 'is-wrapped' : ''} ${effectiveReadOnly ? 'is-readonly' : ''}`}
                aria-describedby={!effectiveReadOnly ? tabHintId : undefined}
                readOnly={effectiveReadOnly}
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                value={draft}
                onChange={(e) => {
                  if (effectiveReadOnly) return;
                  setDraft(e.target.value);
                  if (riskPrompt) setRiskPrompt(null);
                }}
                onKeyDown={handleKeyDownInEditor}
                onScroll={(e) => {
                  if (gutterRef.current) {
                    gutterRef.current.scrollTop = e.currentTarget.scrollTop;
                  }
                }}
              />
            </div>
          )}
        </div>
    </Dialog>
  );
};
