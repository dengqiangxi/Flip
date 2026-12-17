import React, { useMemo, useState } from 'react';
import { X } from 'lucide-react';
import type { SnippetExpandPreview, SnippetRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import { deleteSnippet, expandSnippetPreview, saveSnippet } from '../lib/ipc';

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
}

export const SnippetsView: React.FC<SnippetsViewProps> = ({
  snippets,
  hasActiveTerminal,
  activeContext,
  t,
  onRefresh,
  onSendSnippet,
}) => {
  const [query, setQuery] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [label, setLabel] = useState('');
  const [script, setScript] = useState('');
  const [tags, setTags] = useState('');

  // Safe variable-expansion preview modal (§6.18)
  const [previewTarget, setPreviewTarget] = useState<{
    snippet: SnippetRecord;
    preview: SnippetExpandPreview;
  } | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return snippets;
    return snippets.filter(
      (s) =>
        s.label.toLowerCase().includes(q) ||
        s.script.toLowerCase().includes(q) ||
        s.tags.some((tg) => tg.toLowerCase().includes(q)),
    );
  }, [snippets, query]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await saveSnippet({
      id: editingId,
      label: label.trim(),
      script,
      tags: tags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    });
    setModalOpen(false);
    setEditingId(null);
    setLabel('');
    setScript('');
    setTags('');
    await onRefresh();
  };

  const openPreview = async (snippet: SnippetRecord) => {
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
            setEditingId(null);
            setLabel('');
            setScript('');
            setTags('');
            setModalOpen(true);
          }}
        >
          + {t('snippets.new')}
        </button>
      </div>

      <p className="muted-text">{t('snippets.varsHint')}</p>

      <input
        className="filter-input"
        value={query}
        placeholder={t('snippets.search')}
        onChange={(e) => setQuery(e.target.value)}
      />

      {filtered.length === 0 ? (
        <div className="empty-state muted-text">{t('snippets.empty')}</div>
      ) : (
        <div className="entity-grid">
          {filtered.map((s) => (
            <div key={s.id} className="entity-card">
              <div className="entity-card-main">
                <div className="entity-card-title">
                  <strong>{s.label}</strong>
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
                  onClick={() => void openPreview(s)}
                >
                  {t('snippets.run')}
                </button>
                <button
                  className="btn-ghost btn-xs"
                  onClick={() => {
                    setEditingId(s.id);
                    setLabel(s.label);
                    setScript(s.script);
                    setTags(s.tags.join(', '));
                    setModalOpen(true);
                  }}
                >
                  {t('hosts.edit')}
                </button>
                <button
                  className="btn-ghost btn-xs text-danger"
                  onClick={() => void deleteSnippet(s.id).then(onRefresh)}
                >
                  {t('hosts.delete')}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Create / Edit Snippet Modal */}
      {modalOpen && (
        <div className="modal-backdrop" onMouseDown={() => setModalOpen(false)}>
          <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
            <form onSubmit={(e) => void handleSave(e)}>
              <div className="modal-header">
                <h3>{editingId ? t('hosts.edit') : t('snippets.new')}</h3>
              </div>
              <div className="modal-body form-grid">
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
                  <span>{t('snippets.script')}</span>
                  <textarea
                    required
                    rows={5}
                    value={script}
                    placeholder="echo ${host.label} @ ${session.cwd}"
                    onChange={(e) => setScript(e.target.value)}
                  />
                  <small className="muted-text">{t('snippets.varsHint')}</small>
                </label>
                <label className="form-row">
                  <span>{t('hosts.tags')}</span>
                  <input
                    value={tags}
                    placeholder="diag, docker"
                    onChange={(e) => setTags(e.target.value)}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => setModalOpen(false)}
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

      {/* Variable Expansion Preview Modal (Safe Paste Default vs Explicit Run) */}
      {previewTarget && (
        <div className="modal-backdrop" onMouseDown={() => setPreviewTarget(null)}>
          <div className="modal-card modal-lg" onMouseDown={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>
                {t('snippets.previewTitle')} — {previewTarget.snippet.label}
              </h3>
              <button className="icon-btn" onClick={() => setPreviewTarget(null)}>
                <X size={14} />
              </button>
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
          </div>
        </div>
      )}
    </div>
  );
};
