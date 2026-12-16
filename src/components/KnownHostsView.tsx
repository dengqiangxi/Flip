import React, { useMemo, useState } from 'react';
import type { KnownHostRecord } from '../types';
import type { I18nKey } from '../lib/i18n';
import { deleteKnownHost } from '../lib/ipc';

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

  return (
    <div className="page-shell">
      <div className="page-header">
        <h2>
          {t('knownHosts.title')} ({records.length})
        </h2>
      </div>
      <p className="muted-text">{t('knownHosts.readonlyHint')}</p>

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
                  <strong className="mono-sm">{rec.hostnames}</strong>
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
                <div className="mono-xs muted-text">{rec.fingerprint}</div>
              </div>
              <div className="entity-card-actions">
                {rec.source !== 'system' && (
                  <button
                    className="btn-ghost btn-xs text-danger"
                    onClick={() => void deleteKnownHost(rec.id).then(onRefresh)}
                  >
                    {t('hosts.delete')}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
