import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, RefreshCw, Save, WrapText, X } from 'lucide-react';
import type { FlipErrorPayload, RemoteTextFile } from '../types';
import type { I18nKey } from '../lib/i18n';
import { sftpReadText, sftpWriteText } from '../lib/ipc';

interface SftpEditorModalProps {
  sftpId: string;
  remotePath: string;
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

export const SftpEditorModal: React.FC<SftpEditorModalProps> = ({
  sftpId,
  remotePath,
  t,
  onSaved,
  onClose,
}) => {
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
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const gutterRef = useRef<HTMLDivElement | null>(null);

  const isDirty = draft !== savedContent;
  const lineCount = useMemo(() => {
    if (!draft) return 1;
    let count = 1;
    for (let i = 0; i < draft.length; i += 1) {
      if (draft.charCodeAt(i) === 10) count += 1;
    }
    return count;
  }, [draft]);

  const lineNumbersText = useMemo(() => {
    const nums = new Array<string>(lineCount);
    for (let i = 0; i < lineCount; i += 1) {
      nums[i] = String(i + 1);
    }
    return nums.join('\n');
  }, [lineCount]);

  const loadFile = useCallback(async () => {
    setLoading(true);
    setError(null);
    setConflict(null);
    setRiskPrompt(null);
    setLastBackupPath(null);
    setConfirmDiscard(false);
    try {
      const res = await sftpReadText(sftpId, remotePath);
      setFile(res);
      setDraft(res.content);
      setSavedContent(res.content);
      setMtime(res.originalMtime);
      setOrigSize(res.originalSize);
      setOrigSha256(res.originalSha256 ?? null);
      requestAnimationFrame(() => textareaRef.current?.focus());
    } catch (err) {
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setLoading(false);
    }
  }, [sftpId, remotePath]);

  useEffect(() => {
    void loadFile();
  }, [loadFile]);

  const handleSave = useCallback(
    async (
      forceOverwrite = false,
      overrideOpts?: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean },
    ) => {
      if (saving || loading || !file) return;
      if (!isDirty && !forceOverwrite && !overrideOpts) return;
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
          setError(payload?.detail || String(err));
        }
      } finally {
        setSaving(false);
      }
    },
    [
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
      setConfirmDiscard(true);
      return;
    }
    onClose();
  }, [isDirty, onClose]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSave(false);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        if (confirmDiscard) {
          setConfirmDiscard(false);
        } else {
          attemptClose();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleSave, attemptClose, confirmDiscard]);

  const handleKeyDownInEditor = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Tab') {
      e.preventDefault();
      const el = e.currentTarget;
      const start = el.selectionStart;
      const end = el.selectionEnd;
      const next = `${draft.slice(0, start)}  ${draft.slice(end)}`;
      setDraft(next);
      requestAnimationFrame(() => {
        el.selectionStart = start + 2;
        el.selectionEnd = start + 2;
      });
    }
  };

  const fileName = remotePath.split('/').pop() || remotePath;
  const langBadge = detectLanguageBadge(remotePath);
  const byteSize = useMemo(() => new TextEncoder().encode(draft).length, [draft]);

  return (
    <div className="modal-backdrop" onMouseDown={attemptClose}>
      <div
        className="modal-card sftp-editor-modal"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
            <strong className="truncate">{fileName}</strong>
            <span className="mini-tag">{langBadge}</span>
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
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <button
              type="button"
              className={`btn-ghost btn-xs ${wordWrap ? 'active' : ''}`}
              title="Toggle word wrap"
              onClick={() => setWordWrap((v) => !v)}
            >
              <WrapText size={12} />
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs"
              title={t('sftp.refresh')}
              disabled={loading || saving}
              onClick={() => void loadFile()}
            >
              <RefreshCw size={12} />
            </button>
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
            <button type="button" className="icon-btn" onClick={attemptClose}>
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
          <span style={{ flexShrink: 0 }}>
            {lineCount} lines · {byteSize} B
            {file ? ` · ${(file.permissions & 0o7777).toString(8).padStart(4, '0')}` : ''}
          </span>
        </div>

        {lastBackupPath && (
          <div className="info-card mono-xs" style={{ margin: '8px 14px 0', padding: '6px 10px' }}>
            {t('sftp.editorBackupCreated')}: {lastBackupPath}
          </div>
        )}

        {riskPrompt && (
          <div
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
              <AlertTriangle size={14} />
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
          </div>
        )}

        {file?.lossyUtf8 && (
          <div className="warn-box" style={{ margin: '8px 14px 0', fontSize: 12 }}>
            ⚠ {t('sftp.editorLossyWarn')}
          </div>
        )}

        {conflict && (
          <div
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
              <AlertTriangle size={14} />
              {t('sftp.editorConflict')} ({conflict.originalSize} B → {conflict.remoteSize} B)
            </span>
            <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => void loadFile()}
              >
                Reload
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
          </div>
        )}

        {confirmDiscard && (
          <div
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
            <span>{t('sftp.editorUnsaved')} — discard changes and close?</span>
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setConfirmDiscard(false)}
              >
                {t('auth.cancel')}
              </button>
              <button type="button" className="btn-danger btn-xs" onClick={onClose}>
                {t('sftp.discard')}
              </button>
            </div>
          </div>
        )}

        {error && (
          <div className="err-box" style={{ margin: '8px 14px 0' }}>
            {error}
          </div>
        )}

        <div className="sftp-editor-body">
          {loading ? (
            <div className="empty-state muted-text">Loading remote file…</div>
          ) : !file ? (
            <div className="empty-state muted-text">Unable to open file in built-in editor.</div>
          ) : (
            <div className="sftp-editor-canvas">
              {!wordWrap && (
                <pre className="sftp-editor-gutter" ref={gutterRef as unknown as React.RefObject<HTMLPreElement>} aria-hidden="true">
                  {lineNumbersText}
                </pre>
              )}
              <textarea
                ref={textareaRef}
                className={`sftp-editor-textarea ${wordWrap ? 'is-wrapped' : ''}`}
                spellCheck={false}
                autoCorrect="off"
                autoCapitalize="off"
                value={draft}
                onChange={(e) => {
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
      </div>
    </div>
  );
};
