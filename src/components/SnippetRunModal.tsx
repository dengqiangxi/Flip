import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Play, Terminal, X } from 'lucide-react';
import type { EnvTag, SnippetRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  expandSnippetVariables,
  extractSnippetCustomVars,
  isDangerousSnippet,
} from '../lib/highlighter';

interface SnippetRunModalProps {
  snippet: SnippetRecord | null;
  context: {
    hostLabel?: string | null;
    hostAddress?: string | null;
    hostUsername?: string | null;
    sessionCwd?: string | null;
  };
  targetEnvTag?: EnvTag | null;
  broadcastTargetCount?: number;
  t: (key: I18nKey) => string;
  onExecute: (expandedScript: string, executeEnter: boolean) => void;
  onClose: () => void;
}

function loadSavedVars(snippetId: string): Record<string, string> {
  try {
    const raw = window.localStorage.getItem(`flip.snippetVars.${snippetId}`);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveVars(snippetId: string, values: Record<string, string>): void {
  try {
    window.localStorage.setItem(`flip.snippetVars.${snippetId}`, JSON.stringify(values));
  } catch {
    // ignore storage quota errors
  }
}

export const SnippetRunModal: React.FC<SnippetRunModalProps> = ({
  snippet,
  context,
  targetEnvTag,
  broadcastTargetCount = 1,
  t,
  onExecute,
  onClose,
}) => {
  const vars = useMemo(
    () => (snippet ? extractSnippetCustomVars(snippet.script) : []),
    [snippet],
  );
  const [values, setValues] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!snippet) return;
    const saved = loadSavedVars(snippet.id);
    const init: Record<string, string> = {};
    for (const v of vars) {
      init[v.name] = saved[v.name] ?? v.defaultValue;
    }
    setValues(init);
  }, [snippet, vars]);

  useEffect(() => {
    if (!snippet) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [snippet, onClose]);

  if (!snippet) return null;

  const expanded = expandSnippetVariables(snippet.script, context, values);
  const dangerous = isDangerousSnippet(expanded) || targetEnvTag === 'prod';

  const run = (executeEnter: boolean) => {
    if (vars.length > 0) saveVars(snippet.id, values);
    onExecute(expanded, executeEnter);
    onClose();
  };

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal-card modal-md" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Terminal size={15} />
            <span>
              {t('snippet.runModalTitle')}: {snippet.label}
            </span>
          </h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            run(true);
          }}
        >
          <div className="modal-body form-grid">
            {broadcastTargetCount > 1 && (
              <div className="warn-box" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertTriangle size={15} style={{ flexShrink: 0, color: 'var(--ui-accent)' }} />
                <span>
                  {t('batch.snippetModalBroadcastWarn')} ({broadcastTargetCount})
                </span>
              </div>
            )}

            {dangerous && (
              <div className="warn-box" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <AlertTriangle size={15} style={{ flexShrink: 0, color: 'var(--ui-warn)' }} />
                <span>{t('snippet.dangerWarn')}</span>
              </div>
            )}

            {vars.length > 0 && (
              <div className="info-card form-grid">
                <span className="muted-text" style={{ fontSize: 11.5 }}>
                  {t('snippet.fillVars')}
                </span>
                {vars.map((v, idx) => (
                  <label key={v.name} className="form-row">
                    <span className="mono-xs">{`{{${v.name}}}`}</span>
                    <input
                      autoFocus={idx === 0}
                      value={values[v.name] ?? ''}
                      placeholder={v.defaultValue || v.name}
                      onChange={(e) =>
                        setValues((prev) => ({ ...prev, [v.name]: e.target.value }))
                      }
                    />
                  </label>
                ))}
              </div>
            )}

            <div className="form-row">
              <span>{t('snippets.previewTitle')}</span>
              <pre className="snippet-preview-lg mono-xs">{expanded}</pre>
            </div>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn-ghost" onClick={onClose}>
              {t('auth.cancel')}
            </button>
            <button type="button" className="btn-secondary" onClick={() => run(false)}>
              {t('snippet.insertOnly')}
            </button>
            <button
              type="submit"
              className={dangerous ? 'btn-danger' : 'btn-primary'}
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
            >
              <Play size={12} />
              <span>{t('snippet.executeNow')}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
