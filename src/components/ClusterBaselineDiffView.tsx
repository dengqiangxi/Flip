import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Check, Copy, Search, Trash2 } from 'lucide-react';
import type { ClusterBaselineMeta, ClusterBaselineRecord, ClusterTaskReport } from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  diffClusterBaseline,
  formatClusterBaselineDiffMarkdown,
  type BaselineDriftStatus,
} from '../lib/clusterBaseline';
import { InlineBanner } from './ui/Controls';

interface ClusterBaselineDiffViewProps {
  activeReport: ClusterTaskReport;
  baselines: ClusterBaselineMeta[];
  selectedBaselineId: string;
  selectedBaseline: ClusterBaselineRecord | null;
  loadingBaseline: boolean;
  onSelectBaseline: (id: string) => void;
  onDeleteBaseline: (id: string) => void;
  onCopyMarkdown: (markdown: string) => Promise<boolean>;
  t: (key: I18nKey) => string;
}

export const ClusterBaselineDiffView: React.FC<ClusterBaselineDiffViewProps> = ({
  activeReport,
  baselines,
  selectedBaselineId,
  selectedBaseline,
  loadingBaseline,
  onSelectBaseline,
  onDeleteBaseline,
  onCopyMarkdown,
  t,
}) => {
  const [changesOnly, setChangesOnly] = useState(true);
  const [filterText, setFilterText] = useState('');
  const [copiedMd, setCopiedMd] = useState(false);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const diff = useMemo(() => {
    if (!selectedBaseline || !activeReport.structured) return null;
    return diffClusterBaseline(selectedBaseline, activeReport);
  }, [selectedBaseline, activeReport]);

  const visibleRows = useMemo(() => {
    if (!diff) return [];
    const q = filterText.trim().toLowerCase();
    return diff.rows.filter((row) => {
      if (changesOnly && row.status === 'unchanged') return false;
      if (!q) return true;
      if (row.hostLabel.toLowerCase().includes(q)) return true;
      if (row.rowIdentity.toLowerCase().includes(q)) return true;
      if (row.beforeCells.some((c) => c.toLowerCase().includes(q))) return true;
      if (row.afterCells.some((c) => c.toLowerCase().includes(q))) return true;
      return false;
    });
  }, [diff, changesOnly, filterText]);

  const driftBadge = (status: BaselineDriftStatus) => {
    switch (status) {
      case 'added':
        return <span className="cluster-pill tone-ok">+ {t('cluster.baselineAdded')}</span>;
      case 'removed':
        return <span className="cluster-pill tone-danger">- {t('cluster.baselineRemoved')}</span>;
      case 'changed':
        return <span className="cluster-pill tone-warn">~ {t('cluster.baselineChanged')}</span>;
      default:
        return <span className="cluster-pill tone-muted">{t('cluster.baselineUnchanged')}</span>;
    }
  };

  if (!activeReport.structured) {
    return <div className="cluster-info-note">{t('cluster.baselineNoStructured')}</div>;
  }

  return (
    <div className="cluster-aggregated" style={{ gap: 10 }}>
      <div className="cluster-table-controls" style={{ flexWrap: 'wrap' }}>
        <label
          htmlFor="cluster-baseline-select"
          className="muted-text"
          style={{ fontSize: 11.5, display: 'inline-flex', alignItems: 'center', gap: 6 }}
        >
          <span>{t('cluster.baselineSelectLabel')}</span>
          <select
            id="cluster-baseline-select"
            value={selectedBaselineId}
            onChange={(e) => onSelectBaseline(e.target.value)}
            style={{ minWidth: 220, height: 28, fontSize: 12 }}
          >
            <option value="">{t('cluster.baselineNone')}</option>
            {baselines.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name} ({b.hostCount}h · {b.rowCount}r · {b.createdAt.slice(0, 16).replace('T', ' ')})
              </option>
            ))}
          </select>
        </label>

        {selectedBaselineId && (
          <button
            type="button"
            className="btn-ghost btn-xs text-danger"
            onClick={() => onDeleteBaseline(selectedBaselineId)}
            title={t('cluster.baselineDeleteBtn')}
          >
            <Trash2 size={12} aria-hidden="true" />
            <span>{t('cluster.baselineDeleteBtn')}</span>
          </button>
        )}

        {diff && diff.lensMatch && (
          <>
            <div className="cluster-search-input">
              <Search size={12} aria-hidden="true" />
              <input
                type="text"
                aria-label={t('cluster.filterTargets')}
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder={t('cluster.filterTargets')}
              />
            </div>

            <label className="cluster-check">
              <input
                type="checkbox"
                checked={changesOnly}
                onChange={(e) => setChangesOnly(e.target.checked)}
              />
              <span>
                {t('cluster.baselineChangesOnly')} ({diff.summary.totalDrifts})
              </span>
            </label>

            <button
              type="button"
              className="btn-secondary btn-xs"
              style={{ marginLeft: 'auto' }}
              onClick={() => {
                const md = formatClusterBaselineDiffMarkdown(diff);
                void onCopyMarkdown(md).then((ok) => {
                  if (!ok) return;
                  setCopiedMd(true);
                  if (copiedTimerRef.current !== null) {
                    window.clearTimeout(copiedTimerRef.current);
                  }
                  copiedTimerRef.current = window.setTimeout(() => {
                    copiedTimerRef.current = null;
                    setCopiedMd(false);
                  }, 1600);
                });
              }}
            >
              {copiedMd ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
              <span>{t('cluster.baselineCopyMarkdown')}</span>
            </button>
          </>
        )}
      </div>

      {loadingBaseline && <div className="cluster-info-note">Loading baseline…</div>}

      {!loadingBaseline && !selectedBaseline && (
        <div className="cluster-info-note">{t('cluster.baselineEmptyHint')}</div>
      )}

      {!loadingBaseline && diff && !diff.lensMatch && (
        <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={13} />}>
          <span>
            {t('cluster.baselineLensMismatch')} ({diff.baselineLens} ≠ {diff.currentLens})
          </span>
        </InlineBanner>
      )}

      {!loadingBaseline && diff && diff.lensMatch && (
        <>
          <div className="cluster-status-badges" style={{ flexWrap: 'wrap' }}>
            <span className="cluster-pill tone-info">
              Hosts {diff.summary.comparedHosts}
            </span>
            <span className={`cluster-pill ${diff.summary.changed > 0 ? 'tone-warn' : 'tone-muted'}`}>
              {t('cluster.baselineChanged')} {diff.summary.changed}
            </span>
            <span className={`cluster-pill ${diff.summary.added > 0 ? 'tone-ok' : 'tone-muted'}`}>
              {t('cluster.baselineAdded')} {diff.summary.added}
            </span>
            <span
              className={`cluster-pill ${diff.summary.removed > 0 ? 'tone-danger' : 'tone-muted'}`}
            >
              {t('cluster.baselineRemoved')} {diff.summary.removed}
            </span>
            <span className="cluster-pill tone-muted">
              {t('cluster.baselineUnchanged')} {diff.summary.unchanged}
            </span>
          </div>

          {diff.incompleteHosts.length > 0 && (
            <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={13} />}>
              <span>
                {t('cluster.baselineIncompleteNotice')}:{' '}
                {diff.incompleteHosts.map((h) => h.hostLabel).join(', ')}
              </span>
            </InlineBanner>
          )}

          {diff.missingInCurrentHosts.length > 0 && (
            <InlineBanner tone="info" className="cluster-warn-banner">
              <span>
                {t('cluster.baselineMissingCurrentNotice')}:{' '}
                {diff.missingInCurrentHosts.join(', ')}
              </span>
            </InlineBanner>
          )}

          {diff.missingInBaselineHosts.length > 0 && (
            <InlineBanner tone="info" className="cluster-warn-banner">
              <span>
                {t('cluster.baselineMissingBaseNotice')}:{' '}
                {diff.missingInBaselineHosts.join(', ')}
              </span>
            </InlineBanner>
          )}

          {diff.summary.totalDrifts === 0 && changesOnly ? (
            <div className="cluster-info-note">{t('cluster.baselineNoDrift')}</div>
          ) : (
            <div className="cluster-table-wrap">
              <table className="cluster-table">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Drift</th>
                    {diff.columns.map((c) => (
                      <th key={c.key} className={c.numeric ? 'num' : ''}>
                        {c.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {visibleRows.map((row) => {
                    const deltaByCol = new Map(row.changedCells.map((d) => [d.colIndex, d]));
                    const rowTone =
                      row.status === 'removed'
                        ? 'danger'
                        : row.status === 'changed'
                          ? 'warn'
                          : row.status === 'added'
                            ? 'ok'
                            : 'muted';
                    return (
                      <tr key={row.id} className={`row-tone-${rowTone}`}>
                        <td>
                          <div className="cell-host">
                            <strong>{row.hostLabel}</strong>
                            <span className={`env-badge env-${row.environment}`}>
                              {row.environment.toUpperCase()}
                            </span>
                          </div>
                        </td>
                        <td>{driftBadge(row.status)}</td>
                        {diff.columns.map((c, cIdx) => {
                          const delta = deltaByCol.get(cIdx);
                          if (delta) {
                            return (
                              <td
                                key={c.key}
                                className={`${c.numeric ? 'num mono' : ''} cell-trunc`}
                                title={`${delta.before} → ${delta.after}`}
                              >
                                <span
                                  className="muted-text"
                                  style={{ textDecoration: 'line-through', marginRight: 4 }}
                                >
                                  {delta.before || '∅'}
                                </span>
                                <span className="text-warn" style={{ fontWeight: 600 }}>
                                  → {delta.after || '∅'}
                                </span>
                              </td>
                            );
                          }
                          const val =
                            row.status === 'removed'
                              ? (row.beforeCells[cIdx] ?? '')
                              : (row.afterCells[cIdx] ?? '');
                          return (
                            <td
                              key={c.key}
                              className={`${c.numeric ? 'num mono' : ''} cell-trunc`}
                              title={val}
                            >
                              {val}
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
};
