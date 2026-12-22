import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, EyeOff, Play, Terminal, Trash2, X } from 'lucide-react';
import type { EnvTag, SnippetRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { IconButton, InlineBanner } from './ui/Controls';
import {
  expandSnippetVariables,
  extractSnippetCustomVars,
  isDangerousSnippet,
} from '../lib/highlighter';
import { redactCheckText } from '../lib/ipc';
import { filterPersistableSnippetVars, isSensitiveSnippetVarName } from '../lib/privacy';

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
  isPrivateTarget?: boolean;
  t: (key: I18nKey) => string;
  onExecute: (expandedScript: string, executeEnter: boolean) => void;
  onClose: () => void;
}

function loadSavedVars(snippetId: string): Record<string, string> {
  try {
    const raw = window.localStorage.getItem(`flip.snippetVars.${snippetId}`);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    return filterPersistableSnippetVars(parsed as Record<string, string>);
  } catch {
    return {};
  }
}

async function saveNonSensitiveVars(snippetId: string, values: Record<string, string>): Promise<void> {
  try {
    const candidate = filterPersistableSnippetVars(values);
    const verified: Record<string, string> = {};
    for (const [k, v] of Object.entries(candidate)) {
      if (!v.trim()) continue;
      try {
        const res = await redactCheckText(v);
        if (res.hadSecrets) continue;
      } catch {
        // Fallback already applied via filterPersistableSnippetVars
      }
      verified[k] = v;
    }
    if (Object.keys(verified).length === 0) {
      window.localStorage.removeItem(`flip.snippetVars.${snippetId}`);
    } else {
      window.localStorage.setItem(`flip.snippetVars.${snippetId}`, JSON.stringify(verified));
    }
  } catch {
    // ignore storage quota errors
  }
}

function clearSavedVars(snippetId: string): void {
  try {
    window.localStorage.removeItem(`flip.snippetVars.${snippetId}`);
  } catch {
    // ignore
  }
}

export const SnippetRunModal: React.FC<SnippetRunModalProps> = ({
  snippet,
  context,
  targetEnvTag,
  broadcastTargetCount = 1,
  isPrivateTarget = false,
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
    const saved = isPrivateTarget ? {} : loadSavedVars(snippet.id);
    const init: Record<string, string> = {};
    for (const v of vars) {
      init[v.name] = isSensitiveSnippetVarName(v.name)
        ? v.defaultValue
        : (saved[v.name] ?? v.defaultValue);
    }
    setValues(init);
  }, [snippet, vars, isPrivateTarget]);

  if (!snippet) return null;

  const expanded = expandSnippetVariables(snippet.script, context, values);
  const dangerous = isDangerousSnippet(expanded) || targetEnvTag === 'prod';

  const run = (executeEnter: boolean) => {
    if (vars.length > 0 && !isPrivateTarget) {
      void saveNonSensitiveVars(snippet.id, values);
    }
    onExecute(expanded, executeEnter);
    onClose();
  };

  return (
    <Dialog
      open
      onClose={onClose}
      ariaLabelledBy="snippet-run-modal-title"
      cardClassName="modal-card modal-md"
    >
        <div className="modal-header">
          <h3 id="snippet-run-modal-title" style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Terminal size={15} />
            <span>
              {t('snippet.runModalTitle')}: {snippet.label}
            </span>
          </h3>
          <IconButton label={t('pane.close')} title={t('pane.close')} onClick={onClose}>
            <X size={14} />
          </IconButton>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            run(true);
          }}
        >
          <div className="modal-body form-grid">
            {broadcastTargetCount > 1 && (
              <InlineBanner
                tone="warn"
                className="warn-box"
                style={{ display: 'flex', alignItems: 'center', gap: 8 }}
                icon={<AlertTriangle size={15} style={{ flexShrink: 0, color: 'var(--ui-accent)' }} />}
              >
                <span>
                  {t('batch.snippetModalBroadcastWarn')} ({broadcastTargetCount})
                </span>
              </InlineBanner>
            )}

            {dangerous && (
              <InlineBanner
                tone="warn"
                className="warn-box"
                style={{ display: 'flex', alignItems: 'center', gap: 8 }}
                icon={<AlertTriangle size={15} style={{ flexShrink: 0, color: 'var(--ui-warn)' }} />}
              >
                <span>{t('snippet.dangerWarn')}</span>
              </InlineBanner>
            )}

            {isPrivateTarget && (
              <div className="info-card" style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                <EyeOff size={14} style={{ flexShrink: 0 }} />
                <span>{t('snippet.privateNoSave')}</span>
              </div>
            )}

            {vars.length > 0 && (
              <div className="info-card form-grid">
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <span className="muted-text" style={{ fontSize: 11.5 }}>
                    {t('snippet.fillVars')}
                  </span>
                  {!isPrivateTarget && (
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      onClick={() => {
                        clearSavedVars(snippet.id);
                        const reset: Record<string, string> = {};
                        for (const v of vars) reset[v.name] = v.defaultValue;
                        setValues(reset);
                      }}
                      style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
                    >
                      <Trash2 size={11} />
                      <span>{t('snippet.clearSavedVars')}</span>
                    </button>
                  )}
                </div>
                {vars.map((v, idx) => {
                  const sensitive = isSensitiveSnippetVarName(v.name);
                  return (
                    <label key={v.name} className="form-row">
                      <span className="mono-xs">
                        {`{{${v.name}}}`}
                        {sensitive && (
                          <span className="muted-text" style={{ marginLeft: 6, fontSize: 10.5 }}>
                            ({t('snippet.sensitiveVarHint')})
                          </span>
                        )}
                      </span>
                      <input
                        autoFocus={idx === 0}
                        type={sensitive ? 'password' : 'text'}
                        autoComplete="off"
                        value={values[v.name] ?? ''}
                        placeholder={v.defaultValue || v.name}
                        onChange={(e) =>
                          setValues((prev) => ({ ...prev, [v.name]: e.target.value }))
                        }
                      />
                    </label>
                  );
                })}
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
    </Dialog>
  );
};
