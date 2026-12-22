import React, { useCallback, useEffect, useState } from 'react';
import { BookOpen, Plus, Trash2, X } from 'lucide-react';
import type {
  FlipErrorPayload,
  OpsKnowledgeScopeType,
  OpsKnowledgeSource,
  OpsLogPathEntry,
  OpsRunbookEntry,
  OpsServiceEntry,
  ResolvedHostOpsKnowledge,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { useArmedAction } from '../lib/actionGuard';
import {
  deleteOpsKnowledge,
  getOpsKnowledge,
  resolveHostOpsKnowledge,
  saveOpsKnowledge,
} from '../lib/ipc';

interface OpsKnowledgeModalProps {
  target: { scopeType: OpsKnowledgeScopeType; scopeId: string; label: string } | null;
  t: (key: I18nKey) => string;
  onClose: () => void;
}

function sourceBadge(src: OpsKnowledgeSource): string {
  return src.kind === 'host' ? 'Host' : `Group: ${src.groupPath}`;
}

export const OpsKnowledgeModal: React.FC<OpsKnowledgeModalProps> = ({ target, t, onClose }) => {
  const [roleSummary, setRoleSummary] = useState('');
  const [guardrailsText, setGuardrailsText] = useState('');
  const [services, setServices] = useState<OpsServiceEntry[]>([]);
  const [logPaths, setLogPaths] = useState<OpsLogPathEntry[]>([]);
  const [runbooks, setRunbooks] = useState<OpsRunbookEntry[]>([]);
  const [hasExisting, setHasExisting] = useState(false);
  const [resolved, setResolved] = useState<ResolvedHostOpsKnowledge | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [initialSnapshot, setInitialSnapshot] = useState<string>('');

  const currentSnapshot = JSON.stringify({
    roleSummary,
    guardrailsText,
    services,
    logPaths,
    runbooks,
  });
  const isDirty = Boolean(target) && !loading && initialSnapshot !== '' && currentSnapshot !== initialSnapshot;

  const load = useCallback(async () => {
    if (!target) return;
    setLoading(true);
    setErr(null);
    setMsg(null);
    try {
      const rec = await getOpsKnowledge(target.scopeType, target.scopeId);
      const nextRole = rec?.roleSummary ?? '';
      const nextGuardrails = rec?.guardrailsText ?? '';
      const nextServices = rec?.services ?? [];
      const nextLogs = rec?.logPaths ?? [];
      const nextRunbooks = rec?.runbooks ?? [];
      setHasExisting(Boolean(rec));
      setRoleSummary(nextRole);
      setGuardrailsText(nextGuardrails);
      setServices(nextServices);
      setLogPaths(nextLogs);
      setRunbooks(nextRunbooks);
      setInitialSnapshot(
        JSON.stringify({
          roleSummary: nextRole,
          guardrailsText: nextGuardrails,
          services: nextServices,
          logPaths: nextLogs,
          runbooks: nextRunbooks,
        }),
      );
      if (target.scopeType === 'host') {
        const merged = await resolveHostOpsKnowledge(target.scopeId);
        setResolved(merged);
      } else {
        setResolved(null);
      }
    } catch (ex) {
      setErr((ex as FlipErrorPayload)?.detail || String(ex));
    } finally {
      setLoading(false);
    }
  }, [target]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleClear = useCallback(async () => {
    if (!target) return;
    setSaving(true);
    setErr(null);
    setMsg(null);
    try {
      await deleteOpsKnowledge(target.scopeType, target.scopeId);
      setHasExisting(false);
      setRoleSummary('');
      setGuardrailsText('');
      setServices([]);
      setLogPaths([]);
      setRunbooks([]);
      setInitialSnapshot(
        JSON.stringify({
          roleSummary: '',
          guardrailsText: '',
          services: [],
          logPaths: [],
          runbooks: [],
        }),
      );
      setMsg(t('knowledge.cleared'));
      if (target.scopeType === 'host') {
        setResolved(await resolveHostOpsKnowledge(target.scopeId));
      }
    } catch (ex) {
      setErr((ex as FlipErrorPayload)?.detail || String(ex));
    } finally {
      setSaving(false);
    }
  }, [target, t]);

  const clearGuard = useArmedAction({
    timeoutMs: 4000,
    onConfirm: handleClear,
  });
  const { disarm: disarmClear } = clearGuard;

  useEffect(() => {
    disarmClear();
  }, [target?.scopeType, target?.scopeId, disarmClear]);

  if (!target) return null;

  const handleSave = async () => {
    setSaving(true);
    setErr(null);
    setMsg(null);
    try {
      await saveOpsKnowledge({
        scopeType: target.scopeType,
        scopeId: target.scopeId,
        roleSummary,
        guardrailsText,
        services,
        logPaths,
        runbooks,
      });
      setHasExisting(true);
      setInitialSnapshot(
        JSON.stringify({
          roleSummary,
          guardrailsText,
          services,
          logPaths,
          runbooks,
        }),
      );
      setMsg(t('knowledge.saved'));
      if (target.scopeType === 'host') {
        setResolved(await resolveHostOpsKnowledge(target.scopeId));
      }
    } catch (ex) {
      const p = ex as FlipErrorPayload;
      setErr(p?.code ? `[${p.code}] ${p.detail || p.code}` : String(ex));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      open
      dirty={isDirty}
      onClose={onClose}
      closeOnBackdrop={!saving && !clearGuard.busy}
      closeOnEscape={!saving && !clearGuard.busy}
      confirmDiscardMessage={t('sftp.confirmClose')}
      confirmDiscardLabel={t('sftp.discard')}
      keepEditingLabel={t('dialog.keepEditing')}
      ariaLabelledBy="ops-knowledge-modal-title"
      cardClassName="modal-card modal-card-lg"
      cardStyle={{ maxWidth: 780, maxHeight: '88vh', display: 'flex', flexDirection: 'column' }}
    >
      {(_phase, requestClose) => (
        <>
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <BookOpen size={16} />
            <div>
              <h3 id="ops-knowledge-modal-title" style={{ margin: 0 }}>
                {target.scopeType === 'host' ? t('knowledge.titleHost') : t('knowledge.titleGroup')}
              </h3>
              <div className="muted-text" style={{ fontSize: 12 }}>
                {target.label}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('auth.cancel')}
            disabled={saving || clearGuard.busy}
            onClick={requestClose}
          >
            <X size={15} />
          </button>
        </div>

        <div className="modal-body form-grid" style={{ overflowY: 'auto', flex: 1 }}>
          <div className="muted-text" style={{ fontSize: 11.5 }}>
            {t('knowledge.secretNotice')}
          </div>
          {err && <div className="err-box">{err}</div>}
          {msg && <div className="ok-box">{msg}</div>}
          {loading && <div className="muted-text">Loading...</div>}

          <label className="form-row">
            <span>{t('knowledge.roleSummary')}</span>
            <textarea
              className="input"
              rows={2}
              placeholder={t('knowledge.rolePlaceholder')}
              value={roleSummary}
              onChange={(e) => setRoleSummary(e.target.value)}
            />
          </label>

          <label className="form-row">
            <span>{t('knowledge.guardrails')}</span>
            <textarea
              className="input"
              rows={2}
              placeholder={t('knowledge.guardrailsPlaceholder')}
              value={guardrailsText}
              onChange={(e) => setGuardrailsText(e.target.value)}
            />
          </label>

          {/* Services */}
          <div className="info-card form-grid">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong>{t('knowledge.services')} ({services.length}/50)</strong>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={services.length >= 50}
                onClick={() => setServices([...services, { name: '', kind: 'systemd', port: null, notes: '' }])}
              >
                <Plus size={12} /> {t('knowledge.addService')}
              </button>
            </div>
            {services.map((s, idx) => (
              <div key={idx} style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.9fr 0.6fr 1.4fr auto', gap: 6 }}>
                <input
                  className="input"
                  placeholder="name (nginx)"
                  value={s.name}
                  onChange={(e) =>
                    setServices(services.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))
                  }
                />
                <input
                  className="input"
                  placeholder="kind (systemd/docker)"
                  value={s.kind}
                  onChange={(e) =>
                    setServices(services.map((x, i) => (i === idx ? { ...x, kind: e.target.value } : x)))
                  }
                />
                <input
                  className="input"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="port"
                  value={s.port ?? ''}
                  onChange={(e) => {
                    const raw = e.target.value.trim();
                    let nextPort: number | null = null;
                    if (raw) {
                      const n = Math.floor(Number(raw));
                      if (Number.isFinite(n)) {
                        nextPort = Math.min(65535, Math.max(1, n));
                      }
                    }
                    setServices(
                      services.map((x, i) => (i === idx ? { ...x, port: nextPort } : x)),
                    );
                  }}
                />
                <input
                  className="input"
                  placeholder="notes"
                  value={s.notes ?? ''}
                  onChange={(e) =>
                    setServices(services.map((x, i) => (i === idx ? { ...x, notes: e.target.value } : x)))
                  }
                />
                <button
                  type="button"
                  className="icon-btn text-danger"
                  onClick={() => setServices(services.filter((_, i) => i !== idx))}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))}
          </div>

          {/* Log Paths */}
          <div className="info-card form-grid">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong>{t('knowledge.logPaths')} ({logPaths.length}/50)</strong>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={logPaths.length >= 50}
                onClick={() => setLogPaths([...logPaths, { path: '', description: '' }])}
              >
                <Plus size={12} /> {t('knowledge.addLog')}
              </button>
            </div>
            {logPaths.map((l, idx) => (
              <div key={idx} style={{ display: 'grid', gridTemplateColumns: '1.4fr 1.4fr auto', gap: 6 }}>
                <input
                  className="input mono-xs"
                  placeholder="/var/log/nginx/error.log"
                  value={l.path}
                  onChange={(e) =>
                    setLogPaths(logPaths.map((x, i) => (i === idx ? { ...x, path: e.target.value } : x)))
                  }
                />
                <input
                  className="input"
                  placeholder="description"
                  value={l.description ?? ''}
                  onChange={(e) =>
                    setLogPaths(
                      logPaths.map((x, i) => (i === idx ? { ...x, description: e.target.value } : x)),
                    )
                  }
                />
                <button
                  type="button"
                  className="icon-btn text-danger"
                  onClick={() => setLogPaths(logPaths.filter((_, i) => i !== idx))}
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))}
          </div>

          {/* Runbooks */}
          <div className="info-card form-grid">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong>{t('knowledge.runbooks')} ({runbooks.length}/50)</strong>
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={runbooks.length >= 50}
                onClick={() =>
                  setRunbooks([
                    ...runbooks,
                    { title: '', command: '', description: '', readonlyHint: true },
                  ])
                }
              >
                <Plus size={12} /> {t('knowledge.addRunbook')}
              </button>
            </div>
            {runbooks.map((r, idx) => (
              <div key={idx} className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 6, padding: 8 }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.5fr auto', gap: 6 }}>
                  <input
                    className="input"
                    placeholder="Title"
                    value={r.title}
                    onChange={(e) =>
                      setRunbooks(runbooks.map((x, i) => (i === idx ? { ...x, title: e.target.value } : x)))
                    }
                  />
                  <input
                    className="input mono-xs"
                    placeholder="Command (e.g. nginx -t)"
                    value={r.command}
                    onChange={(e) =>
                      setRunbooks(runbooks.map((x, i) => (i === idx ? { ...x, command: e.target.value } : x)))
                    }
                  />
                  <button
                    type="button"
                    className="icon-btn text-danger"
                    onClick={() => setRunbooks(runbooks.filter((_, i) => i !== idx))}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <input
                    className="input"
                    style={{ flex: 1 }}
                    placeholder="Description"
                    value={r.description ?? ''}
                    onChange={(e) =>
                      setRunbooks(
                        runbooks.map((x, i) => (i === idx ? { ...x, description: e.target.value } : x)),
                      )
                    }
                  />
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11.5 }}>
                    <input
                      type="checkbox"
                      checked={r.readonlyHint}
                      onChange={(e) =>
                        setRunbooks(
                          runbooks.map((x, i) =>
                            i === idx ? { ...x, readonlyHint: e.target.checked } : x,
                          ),
                        )
                      }
                    />
                    <span>{t('knowledge.readonlyHint')}</span>
                  </label>
                </div>
              </div>
            ))}
          </div>

          {/* Merged / Inherited Preview for Hosts */}
          {target.scopeType === 'host' && resolved && (
            <details className="info-card" open>
              <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: 12.5 }}>
                {t('knowledge.inheritedPreview')}
                {resolved.groupPath ? ` (${resolved.groupPath})` : ''}
              </summary>
              <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                {resolved.roleSummary && (
                  <div>
                    <strong>Role:</strong> {resolved.roleSummary}{' '}
                    {resolved.roleSummarySource && (
                      <span className="mini-tag">{sourceBadge(resolved.roleSummarySource)}</span>
                    )}
                  </div>
                )}
                {resolved.guardrailsText && (
                  <div>
                    <strong>Guardrails:</strong> {resolved.guardrailsText}{' '}
                    {resolved.guardrailsSource && (
                      <span className="mini-tag">{sourceBadge(resolved.guardrailsSource)}</span>
                    )}
                  </div>
                )}
                {resolved.services.length > 0 && (
                  <div>
                    <strong>Services ({resolved.services.length}):</strong>{' '}
                    {resolved.services.map((s, i) => (
                      <span key={i} className="mini-tag" style={{ marginRight: 4 }}>
                        {s.name}
                        {s.port ? `:${s.port}` : ''} ({sourceBadge(s.source)})
                      </span>
                    ))}
                  </div>
                )}
                {resolved.logPaths.length > 0 && (
                  <div>
                    <strong>Logs ({resolved.logPaths.length}):</strong>{' '}
                    {resolved.logPaths.map((l, i) => (
                      <span key={i} className="mini-tag mono-xs" style={{ marginRight: 4 }}>
                        {l.path} ({sourceBadge(l.source)})
                      </span>
                    ))}
                  </div>
                )}
                {resolved.runbooks.length > 0 && (
                  <div>
                    <strong>Runbooks ({resolved.runbooks.length}):</strong>{' '}
                    {resolved.runbooks.map((r, i) => (
                      <span key={i} className="mini-tag" style={{ marginRight: 4 }}>
                        {r.title} ({sourceBadge(r.source)})
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </details>
          )}
        </div>

        <div className="modal-footer">
          {hasExisting && (
            <button
              type="button"
              className={clearGuard.armed ? 'btn-danger' : 'btn-ghost text-danger'}
              style={{ marginRight: 'auto' }}
              disabled={saving || clearGuard.busy}
              onClick={() => void clearGuard.trigger()}
              onBlur={() => clearGuard.disarm()}
            >
              <Trash2 size={13} />{' '}
              {clearGuard.busy
                ? t('confirm.clearing')
                : clearGuard.armed
                  ? t('confirm.clearAction')
                  : 'Clear'}
            </button>
          )}
          <button
            type="button"
            className="btn-secondary"
            disabled={saving || clearGuard.busy}
            onClick={requestClose}
          >
            Close
          </button>
          <button
            type="button"
            className="btn-primary"
            disabled={saving || clearGuard.busy}
            onClick={() => void handleSave()}
          >
            {saving ? t('common.saving') : 'Save'}
          </button>
        </div>
        </>
      )}
    </Dialog>
  );
};
