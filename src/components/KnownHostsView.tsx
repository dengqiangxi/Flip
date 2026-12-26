import React, { useMemo, useState } from 'react';
import { X } from 'lucide-react';
import type {
  FlipErrorPayload,
  KnownHostRecord,
  KnownHostsImportPreview,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import {
  applyKnownHostsImport,
  deleteKnownHost,
  previewKnownHostsImport,
} from '../lib/ipc';

interface KnownHostsViewProps {
  records: KnownHostRecord[];
  t: (key: I18nKey) => string;
  onRefresh: () => Promise<void>;
}

export const KnownHostsView: React.FC<KnownHostsViewProps> = ({
  records,
  t,
  onRefresh,
}) => {
  const [query, setQuery] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importPath, setImportPath] = useState('~/.ssh/known_hosts');
  const [asSystemSource, setAsSystemSource] = useState(true);
  const [preview, setPreview] = useState<KnownHostsImportPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return records;
    return records.filter(
      (r) =>
        r.hostnames.toLowerCase().includes(q) ||
        r.fingerprint.toLowerCase().includes(q) ||
        r.keyType.toLowerCase().includes(q) ||
        r.source.toLowerCase().includes(q),
    );
  }, [records, query]);

  const handlePreview = async () => {
    setBusy(true);
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await previewKnownHostsImport(importPath.trim() || null);
      setPreview(res);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApply = async () => {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await applyKnownHostsImport(importPath.trim() || null, asSystemSource);
      setStatusMsg(
        `Imported ${res.imported} entries (skipped ${res.skipped} duplicates, source=${res.source})`,
      );
      setPreview(null);
      setImportOpen(false);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page-shell">
      <div className="page-header">
        <h2>
          {t('knownHosts.title')} ({records.length})
        </h2>
        <button
          className="btn-secondary"
          onClick={() => {
            setPreview(null);
            setErrorMsg(null);
            setImportOpen(true);
          }}
        >
          {t('knownHosts.importBtn')}
        </button>
      </div>
      <p className="muted-text">{t('knownHosts.readonlyHint')}</p>
      {statusMsg && <div className="ok-box">{statusMsg}</div>}
      {errorMsg && !importOpen && <div className="err-box">{errorMsg}</div>}

      <input
        className="filter-input"
        value={query}
        placeholder={t('knownHosts.search')}
        onChange={(e) => setQuery(e.target.value)}
      />

      {filtered.length === 0 ? (
        <div className="empty-state muted-text">{t('knownHosts.empty')}</div>
      ) : (
        <div className="entity-grid">
          {filtered.map((rec) => (
            <div key={rec.id} className="entity-card">
              <div className="entity-card-main">
                <div className="entity-card-title">
                  <strong className="mono-sm selectable">{rec.hostnames}</strong>
                  <span className={`mini-tag source-${rec.source}`}>{rec.source}</span>
                  <span className="mini-tag">{rec.keyType}</span>
                  {rec.marker && (
                    <span
                      className={`mini-tag ${
                        rec.marker === '@revoked' ? 'text-danger' : ''
                      }`}
                    >
                      {rec.marker}
                    </span>
                  )}
                  {rec.overridesSystem && (
                    <span className="tag-pill">{t('knownHosts.overridesSystem')}</span>
                  )}
                </div>
                <div className="mono-xs muted-text selectable">{rec.fingerprint}</div>
              </div>
              <div className="entity-card-actions">
                {!rec.id.startsWith('system-') &&
                  (confirmDeleteId === rec.id ? (
                    <>
                      <button
                        className="btn-ghost btn-xs text-danger"
                        onClick={() => {
                          setConfirmDeleteId(null);
                          void deleteKnownHost(rec.id)
                            .then(onRefresh)
                            .catch((err) =>
                              setErrorMsg((err as FlipErrorPayload)?.detail || String(err)),
                            );
                        }}
                      >
                        ✓ {t('hosts.delete')}
                      </button>
                      <button
                        className="btn-ghost btn-xs"
                        onClick={() => setConfirmDeleteId(null)}
                      >
                        {t('auth.cancel')}
                      </button>
                    </>
                  ) : (
                    <button
                      className="btn-ghost btn-xs text-danger"
                      onClick={() => setConfirmDeleteId(rec.id)}
                    >
                      {t('hosts.delete')}
                    </button>
                  ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {importOpen && (
        <Dialog
          open
          onClose={() => setImportOpen(false)}
          ariaLabelledBy="known-hosts-import-title"
          cardClassName="modal-card modal-lg"
        >
            <div className="modal-header">
              <h3 id="known-hosts-import-title">{t('knownHosts.importTitle')}</h3>
              <button className="icon-btn" onClick={() => setImportOpen(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="modal-body form-grid">
              <label className="form-row">
                <span>known_hosts Path</span>
                <div className="vault-form-row">
                  <input
                    value={importPath}
                    placeholder="~/.ssh/known_hosts"
                    onChange={(e) => setImportPath(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={busy}
                    onClick={() => void handlePreview()}
                  >
                    {t('knownHosts.importPreview')}
                  </button>
                </div>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={asSystemSource}
                  onChange={(e) => setAsSystemSource(e.target.checked)}
                />
                <span>
                  Mark imported entries as <code>source=system</code> (uncheck for unverified{' '}
                  <code>source=import</code> candidates)
                </span>
              </label>

              {errorMsg && <div className="err-box">{errorMsg}</div>}

              {preview && (
                <div className="info-card">
                  <div className="info-kv">
                    <span>Source</span>
                    <code>{preview.sourcePath}</code>
                  </div>
                  <div className="info-kv">
                    <span>Summary</span>
                    <strong>
                      +{preview.newEntries} new / {preview.duplicateEntries} duplicates (
                      {preview.totalEntries} total)
                    </strong>
                  </div>
                  <div className="diff-list">
                    {preview.entries.slice(0, 60).map((item, idx) => (
                      <div key={idx} className="diff-row">
                        <span className={`mini-tag ${item.duplicate ? '' : 'tag-pill'}`}>
                          {item.duplicate ? 'skip' : 'new'}
                        </span>
                        <span className="mono-xs">{item.hostnames}</span>
                        <span className="mini-tag">{item.keyType}</span>
                        <span className="mono-xs muted-text">{item.fingerprint}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn-ghost"
                onClick={() => setImportOpen(false)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-primary"
                disabled={busy || !preview || preview.newEntries === 0}
                onClick={() => void handleApply()}
              >
                {t('knownHosts.importApply')}
              </button>
            </div>
        </Dialog>
      )}
    </div>
  );
};
