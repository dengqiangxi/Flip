import React, { useMemo, useState } from 'react';
import { Folder, ShieldAlert, X } from 'lucide-react';
import type { SnippetExpandPreview, SnippetRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { deleteSnippet, expandSnippetPreview, saveSnippet } from '../lib/ipc';
import { useAsyncAction } from '../lib/actionGuard';
import { IconButton, SettingRow, Switch } from './ui/Controls';
import { extractSnippetCustomVars, isDangerousSnippet } from '../lib/highlighter';

export interface SnippetContext {
  hostLabel?: string | null;
  hostAddress?: string | null;
  hostUsername?: string | null;
  sessionCwd?: string | null;
}

interface SnippetsViewProps {
  snippets: SnippetRecord[];
  hasActiveTerminal: boolean;
  activeContext: SnippetContext;
  t: (key: I18nKey) => string;
  onRefresh: () => Promise<void>;
  onSendSnippet: (script: string, executeEnter: boolean) => void;
  onRunSnippetRecord?: (snippet: SnippetRecord) => void;
}

export const SnippetsView: React.FC<SnippetsViewProps> = ({
  snippets,
  hasActiveTerminal,
  activeContext,
  t,
  onRefresh,
  onSendSnippet,
  onRunSnippetRecord,
}) => {
  const [query, setQuery] = useState('');
  const [selectedFolder, setSelectedFolder] = useState<string>('ALL');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [label, setLabel] = useState('');
  const [folder, setFolder] = useState('');
  const [confirmBeforeRun, setConfirmBeforeRun] = useState(false);
  const [script, setScript] = useState('');
  const [tags, setTags] = useState('');
  const [initialSnapshot, setInitialSnapshot] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<SnippetRecord | null>(null);
  const saveAction = useAsyncAction({ key: 'save-snippet' });

  const currentSnapshot = JSON.stringify({
    label,
    folder,
    confirmBeforeRun,
    script,
    tags,
  });
  const isSnippetDirty = modalOpen && currentSnapshot !== initialSnapshot;

  // Safe variable-expansion preview modal (§6.18)
  const [previewTarget, setPreviewTarget] = useState<{
    snippet: SnippetRecord;
    preview: SnippetExpandPreview;
  } | null>(null);

  const folders = useMemo(() => {
    const set = new Set<string>();
    for (const s of snippets) {
      if (s.folder?.trim()) set.add(s.folder.trim());
    }
    return Array.from(set).sort();
  }, [snippets]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return snippets.filter((s) => {
      if (selectedFolder !== 'ALL' && (s.folder ?? '') !== selectedFolder) return false;
      if (!q) return true;
      return (
        s.label.toLowerCase().includes(q) ||
        s.script.toLowerCase().includes(q) ||
        (s.folder && s.folder.toLowerCase().includes(q)) ||
        s.tags.some((tg) => tg.toLowerCase().includes(q))
      );
    });
  }, [snippets, query, selectedFolder]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await saveAction.run(async () => {
      await saveSnippet({
        id: editingId,
        label: label.trim(),
        script,
        folder: folder.trim() || null,
        confirmBeforeRun,
        tags: tags
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setModalOpen(false);
      setEditingId(null);
      setLabel('');
      setFolder('');
      setConfirmBeforeRun(false);
      setScript('');
      setTags('');
      await onRefresh();
    });
  };

  const handleRunClick = async (snippet: SnippetRecord) => {
    if (onRunSnippetRecord) {
      onRunSnippetRecord(snippet);
      return;
    }
    const preview = await expandSnippetPreview(snippet.script, activeContext);
    setPreviewTarget({ snippet, preview });
  };

  return (
    <div className="page-shell">
      <div className="page-header">
        <h2>{t('snippets.title')}</h2>
        <button
          className="btn-primary"
          onClick={() => {
            const nextFolder = selectedFolder !== 'ALL' ? selectedFolder : '';
            setEditingId(null);
            setLabel('');
            setFolder(nextFolder);
            setConfirmBeforeRun(false);
            setScript('');
            setTags('');
            setInitialSnapshot(
              JSON.stringify({
                label: '',
                folder: nextFolder,
                confirmBeforeRun: false,
                script: '',
                tags: '',
              }),
            );
            saveAction.clearError();
            setModalOpen(true);
          }}
        >
          + {t('snippets.new')}
        </button>
      </div>

      <p className="muted-text">
        {t('snippets.varsHint')} · <code>{'{{var:default}}'}</code>
      </p>

      <input
        className="filter-input"
        value={query}
        placeholder={t('snippets.search')}
        onChange={(e) => setQuery(e.target.value)}
      />

      {folders.length > 0 && (
        <div className="tag-filter-row">
          <button
            type="button"
            className={`tag-chip ${selectedFolder === 'ALL' ? 'active' : ''}`}
            onClick={() => setSelectedFolder('ALL')}
          >
            All ({snippets.length})
          </button>
          {folders.map((f) => (
            <button
              key={f}
              type="button"
              className={`tag-chip ${selectedFolder === f ? 'active' : ''}`}
              onClick={() => setSelectedFolder(selectedFolder === f ? 'ALL' : f)}
            >
              <Folder size={10} style={{ verticalAlign: -1, marginRight: 4 }} />
              {f}
            </button>
          ))}
        </div>
      )}

      {filtered.length === 0 ? (
        <div className="empty-state muted-text">{t('snippets.empty')}</div>
      ) : (
        <div className="entity-grid">
          {filtered.map((s) => {
            const customVars = extractSnippetCustomVars(s.script);
            const danger = isDangerousSnippet(s.script);
            return (
              <div key={s.id} className="entity-card">
                <div className="entity-card-main">
                  <div className="entity-card-title">
                    <strong>{s.label}</strong>
                    {s.folder && (
                      <span className="mini-tag">
                        <Folder size={9} style={{ verticalAlign: -1, marginRight: 3 }} />
                        {s.folder}
                      </span>
                    )}
                    {customVars.length > 0 && (
                      <span className="pill-badge">{customVars.length} vars</span>
                    )}
                    {(s.confirmBeforeRun || danger) && (
                      <span className="mini-tag text-danger">
                        <ShieldAlert size={9} style={{ verticalAlign: -1, marginRight: 3 }} />
                        confirm
                      </span>
                    )}
                    {s.tags.map((tg) => (
                      <span key={tg} className="mini-tag">
                        #{tg}
                      </span>
                    ))}
                  </div>
                  <pre className="snippet-preview">{s.script}</pre>
                </div>
                <div className="entity-card-actions">
                  <button
                    className="btn-primary btn-xs"
                    disabled={!hasActiveTerminal}
                    onClick={() => void handleRunClick(s)}
                  >
                    {t('snippets.run')}
                  </button>
                  <button
                    className="btn-ghost btn-xs"
                    onClick={() => {
                      const nextFolder = s.folder ?? '';
                      const nextConfirm = Boolean(s.confirmBeforeRun);
                      const nextTags = s.tags.join(', ');
                      setEditingId(s.id);
                      setLabel(s.label);
                      setFolder(nextFolder);
                      setConfirmBeforeRun(nextConfirm);
                      setScript(s.script);
                      setTags(nextTags);
                      setInitialSnapshot(
                        JSON.stringify({
                          label: s.label,
                          folder: nextFolder,
                          confirmBeforeRun: nextConfirm,
                          script: s.script,
                          tags: nextTags,
                        }),
                      );
                      saveAction.clearError();
                      setModalOpen(true);
                    }}
                  >
                    {t('hosts.edit')}
                  </button>
                  <button
                    className="btn-ghost btn-xs text-danger"
                    onClick={() => setDeleteTarget(s)}
                  >
                    {t('hosts.delete')}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Create / Edit Snippet Modal */}
      {modalOpen && (
        <Dialog
          open
          dirty={isSnippetDirty}
          closeOnBackdrop={!saveAction.pending}
          closeOnEscape={!saveAction.pending}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setModalOpen(false)}
          ariaLabelledBy="snippet-edit-modal-title"
          cardClassName="modal-card modal-sm"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleSave(e)}>
              <div className="modal-header">
                <h3 id="snippet-edit-modal-title">{editingId ? t('hosts.edit') : t('snippets.new')}</h3>
              </div>
              <div className="modal-body form-grid">
                {saveAction.error && <div className="err-box" role="alert">{saveAction.error}</div>}
                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('hosts.label')}</span>
                    <input
                      required
                      autoFocus
                      value={label}
                      onChange={(e) => setLabel(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('snippet.folder')}</span>
                    <input
                      value={folder}
                      placeholder="Kubernetes / Ops"
                      onChange={(e) => setFolder(e.target.value)}
                    />
                  </label>
                </div>
                <label className="form-row">
                  <span>{t('snippets.script')}</span>
                  <textarea
                    required
                    rows={5}
                    value={script}
                    placeholder="kubectl logs -n {{namespace:default}} deploy/{{service}} --tail=200"
                    onChange={(e) => setScript(e.target.value)}
                  />
                  <small className="muted-text">
                    {t('snippets.varsHint')} · <code>{'{{var:default}}'}</code>
                  </small>
                </label>
                <label className="form-row">
                  <span>{t('hosts.tags')}</span>
                  <input
                    value={tags}
                    placeholder="diag, docker"
                    onChange={(e) => setTags(e.target.value)}
                  />
                </label>
                <SettingRow label={t('snippet.confirmBeforeRun')}>
                  {(labelId) => (
                    <Switch
                      checked={confirmBeforeRun}
                      ariaLabelledBy={labelId}
                      onChange={setConfirmBeforeRun}
                    />
                  )}
                </SettingRow>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={saveAction.pending}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={saveAction.pending}>
                  {saveAction.pending ? t('common.saving') : t('settings.save')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('confirm.deleteTitle')}
        message={t('confirm.deleteIrreversible')}
        targetSummary={
          deleteTarget ? (
            <div className="diff-row mono-xs">
              <strong>{deleteTarget.label}</strong>
              {deleteTarget.folder && <span className="muted-text">{deleteTarget.folder}</span>}
            </div>
          ) : null
        }
        confirmLabel={t('hosts.delete')}
        pendingLabel={t('confirm.deleting')}
        cancelLabel={t('auth.cancel')}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return;
          await deleteSnippet(deleteTarget.id);
          setDeleteTarget(null);
          await onRefresh();
        }}
      />

      {/* Variable Expansion Preview Modal (Safe Paste Default vs Explicit Run) */}
      {previewTarget && (
        <Dialog
          open
          onClose={() => setPreviewTarget(null)}
          ariaLabelledBy="snippet-preview-modal-title"
          cardClassName="modal-card modal-lg"
        >
            <div className="modal-header">
              <h3 id="snippet-preview-modal-title">
                {t('snippets.previewTitle')} — {previewTarget.snippet.label}
              </h3>
              <IconButton label={t('auth.cancel')} onClick={() => setPreviewTarget(null)}>
                <X size={14} />
              </IconButton>
            </div>
            <div className="modal-body form-grid">
              <pre className="snippet-preview snippet-preview-lg">
                {previewTarget.preview.resolved}
              </pre>
              {previewTarget.preview.unresolvedVars.length > 0 && (
                <div className="warn-box">
                  Unresolved variables kept verbatim:{' '}
                  <code>{previewTarget.preview.unresolvedVars.join(', ')}</code>
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setPreviewTarget(null)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  const text = previewTarget.preview.resolved;
                  setPreviewTarget(null);
                  onSendSnippet(text, false);
                }}
              >
                {t('snippets.pasteOnly')}
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  const text = previewTarget.preview.resolved;
                  setPreviewTarget(null);
                  onSendSnippet(text, true);
                }}
              >
                {t('snippets.runEnter')}
              </button>
            </div>
        </Dialog>
      )}
    </div>
  );
};
