import React, { useState } from 'react';
import type { SnippetRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import { deleteSnippet, saveSnippet } from '../lib/ipc';

interface SnippetsViewProps {
  snippets: SnippetRecord[];
  hasActiveTerminal: boolean;
  t: (key: I18nKey) => string;
  onRefresh: () => Promise<void>;
  onRunSnippet: (script: string) => void;
}

export const SnippetsView: React.FC<SnippetsViewProps> = ({
  snippets,
  hasActiveTerminal,
  t,
  onRefresh,
  onRunSnippet,
}) => {
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [label, setLabel] = useState('');
  const [script, setScript] = useState('');
  const [tags, setTags] = useState('');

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

      {snippets.length === 0 ? (
        <div className="empty-state muted-text">{t('snippets.empty')}</div>
      ) : (
        <div className="entity-grid">
          {snippets.map((s) => (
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
                  onClick={() => onRunSnippet(s.script)}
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
                    onChange={(e) => setScript(e.target.value)}
                  />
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
    </div>
  );
};
