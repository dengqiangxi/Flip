import React, { useEffect, useRef, useState } from 'react';
import { Trash2, X } from 'lucide-react';
import type { CommandHistoryRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  clearCommandHistory,
  clipboardWriteText,
  deleteCommandHistoryEntry,
  searchCommandHistory,
} from '../lib/ipc';

interface HistoryModalProps {
  open: boolean;
  hasActiveTerminal: boolean;
  t: (key: I18nKey) => string;
  onClose: () => void;
  onRunCommand: (command: string) => void;
}

export const HistoryModal: React.FC<HistoryModalProps> = ({
  open,
  hasActiveTerminal,
  t,
  onClose,
  onRunCommand,
}) => {
  const [query, setQuery] = useState('');
  const [items, setItems] = useState<CommandHistoryRecord[]>([]);
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) {
      setConfirmClearAll(false);
      return;
    }
    requestAnimationFrame(() => inputRef.current?.focus());
    const timer = window.setTimeout(() => {
      void searchCommandHistory(query, null, 80)
        .then(setItems)
        .catch(() => setItems([]));
    }, 80);
    return () => window.clearTimeout(timer);
  }, [open, query]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open, onClose]);

  if (!open) return null;

  const handleDelete = async (id: string) => {
    await deleteCommandHistoryEntry(id);
    setItems((prev) => prev.filter((x) => x.id !== id));
  };

  const handleClearAll = async () => {
    try {
      await clearCommandHistory('all');
      setItems([]);
      setConfirmClearAll(false);
    } catch {
      setConfirmClearAll(false);
    }
  };

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal-card modal-lg" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{t('history.title')}</h3>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {items.length > 0 && !confirmClearAll && (
              <button
                type="button"
                className="btn-danger-ghost btn-xs"
                onClick={() => setConfirmClearAll(true)}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
              >
                <Trash2 size={12} />
                <span>{t('history.clearAll')}</span>
              </button>
            )}
            {confirmClearAll && (
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                <span className="text-danger">{t('history.clearAllConfirm')}</span>
                <button
                  type="button"
                  className="btn-danger btn-xs"
                  onClick={() => void handleClearAll()}
                >
                  {t('history.clearAll')}
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => setConfirmClearAll(false)}
                >
                  {t('auth.cancel')}
                </button>
              </div>
            )}
            <button className="icon-btn" onClick={onClose}>
              <X size={14} />
            </button>
          </div>
        </div>
        <div className="modal-body">
          <input
            ref={inputRef}
            className="palette-input"
            value={query}
            placeholder={t('history.placeholder')}
            onChange={(e) => setQuery(e.target.value)}
          />
          <div className="history-list">
            {items.length === 0 ? (
              <div className="empty-state">{t('history.empty')}</div>
            ) : (
              items.map((item) => (
                <div key={item.id} className="history-row">
                  <div className="history-row-main">
                    <code className="history-cmd">{item.command}</code>
                    <div className="muted-text mono">
                      {item.cwd || '~'} · exit {item.exitCode ?? '?'}
                      {item.durationMs != null ? ` · ${item.durationMs}ms` : ''}
                      {item.shell ? ` · ${item.shell}` : ''}
                    </div>
                  </div>
                  <div className="sftp-row-actions">
                    {hasActiveTerminal && (
                      <button
                        className="btn-primary btn-xs"
                        onClick={() => {
                          onRunCommand(item.command);
                          onClose();
                        }}
                      >
                        {t('history.run')}
                      </button>
                    )}
                    <button
                      className="btn-ghost btn-xs"
                      onClick={() => void clipboardWriteText(item.command)}
                    >
                      {t('history.copy')}
                    </button>
                    <button
                      className="btn-danger-ghost btn-xs"
                      onClick={() => void handleDelete(item.id)}
                    >
                      {t('history.delete')}
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
