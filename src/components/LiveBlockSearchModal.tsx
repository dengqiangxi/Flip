import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  EyeOff,
  Inbox,
  PictureInPicture2,
  Search,
  Table2,
  Terminal,
  X,
} from 'lucide-react';
import type { ClusterLensKind, LiveBlockSearchHit } from '../types';
import type { I18nKey } from '../lib/i18n';
import { IconButton } from './ui/Controls';
import { getLensDisplayTitle, getLensShortLabel } from '../lib/commandBlocks';
import { searchLiveCommandBlocks } from '../lib/ipc';

interface LiveBlockSearchModalProps {
  open: boolean;
  parkedSessionIds: Set<string>;
  pipSessionId: string | null;
  t: (key: I18nKey) => string;
  onJumpToHit: (hit: LiveBlockSearchHit) => void;
  onClose: () => void;
}

const LENS_OPTIONS: ClusterLensKind[] = [
  'disk_usage',
  'docker_ps',
  'kubectl_pods',
  'kubectl_resources',
  'systemctl_services',
  'listening_ports',
  'memory_usage',
  'process_list',
  'json_document',
  'journalctl_logs',
  'open_files',
  'git_status',
  'git_log',
  'git_diff',
  'terraform_plan',
  'helm_releases',
  'network_diag',
  'custom',
];

export const LiveBlockSearchModal: React.FC<LiveBlockSearchModalProps> = ({
  open,
  parkedSessionIds,
  pipSessionId,
  t,
  onJumpToHit,
  onClose,
}) => {
  const [query, setQuery] = useState('');
  const [onlyFailed, setOnlyFailed] = useState(false);
  const [onlyAnomalies, setOnlyAnomalies] = useState(false);
  const [lensFilter, setLensFilter] = useState<ClusterLensKind | ''>('');
  const [includePrivate, setIncludePrivate] = useState(false);
  const [hits, setHits] = useState<LiveBlockSearchHit[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const reqSeqRef = useRef(0);

  useEffect(() => {
    if (open) {
      setSelectedIdx(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    } else {
      // Reset explicit private opt-in whenever modal closes so privacy stays opt-in per search.
      setIncludePrivate(false);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const seq = ++reqSeqRef.current;
    setLoading(true);
    const timer = window.setTimeout(() => {
      void searchLiveCommandBlocks({
        query: query.trim(),
        onlyFailed,
        onlyAnomalies,
        lensFilter: lensFilter || null,
        includePrivate,
        limit: 80,
      })
        .then((rows) => {
          if (reqSeqRef.current !== seq) return;
          setHits(rows);
          setSelectedIdx(0);
        })
        .catch(() => {
          if (reqSeqRef.current !== seq) return;
          setHits([]);
        })
        .finally(() => {
          if (reqSeqRef.current === seq) setLoading(false);
        });
    }, 90);
    return () => window.clearTimeout(timer);
  }, [open, query, onlyFailed, onlyAnomalies, lensFilter, includePrivate]);

  const matchBadge = useMemo(
    () => (src: string) => {
      if (src === 'lens') return t('liveSearch.matchLens');
      if (src === 'output') return t('liveSearch.matchOutput');
      return t('liveSearch.matchCommand');
    },
    [t],
  );

  if (!open) return null;

  const choose = (hit: LiveBlockSearchHit | undefined) => {
    if (!hit) return;
    onClose();
    onJumpToHit(hit);
  };

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal-card live-search-modal"
        onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.preventDefault();
            onClose();
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            setSelectedIdx((i) => (hits.length === 0 ? 0 : (i + 1) % hits.length));
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            setSelectedIdx((i) => (hits.length === 0 ? 0 : (i - 1 + hits.length) % hits.length));
          } else if (e.key === 'Enter' && hits[selectedIdx]) {
            e.preventDefault();
            choose(hits[selectedIdx]);
          }
        }}
      >
        <div className="modal-header" style={{ padding: '10px 14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flex: 1, minWidth: 0 }}>
            <Search size={15} aria-hidden="true" style={{ color: 'var(--ui-accent)', flexShrink: 0 }} />
            <input
              ref={inputRef}
              aria-label={t('liveSearch.placeholder')}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t('liveSearch.placeholder')}
              style={{
                flex: 1,
                minWidth: 0,
                border: 'none',
                outline: 'none',
                background: 'transparent',
                color: 'var(--ui-text)',
                fontSize: 13,
              }}
            />
          </div>
          <span className="shortcut-kbd">⇧⌘F</span>
          <IconButton className="btn-ghost btn-xs" label={t('auth.cancel')} onClick={onClose}>
            <X size={14} />
          </IconButton>
        </div>

        <div className="live-search-filters">
          <button
            type="button"
            className={onlyFailed ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
            onClick={() => setOnlyFailed((v) => !v)}
          >
            {t('liveSearch.onlyFailed')}
          </button>
          <button
            type="button"
            className={onlyAnomalies ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
            onClick={() => setOnlyAnomalies((v) => !v)}
          >
            <AlertTriangle size={11} aria-hidden="true" />
            {t('liveSearch.onlyAnomalies')}
          </button>
          <select
            className="input"
            aria-label={t('liveSearch.allLenses')}
            style={{ width: 'auto', height: 24, padding: '0 8px', fontSize: 11.5 }}
            value={lensFilter}
            onChange={(e) => setLensFilter(e.target.value as ClusterLensKind | '')}
          >
            <option value="">{t('liveSearch.allLenses')}</option>
            {LENS_OPTIONS.map((k) => (
              <option key={k} value={k}>
                {getLensDisplayTitle(k)}
              </option>
            ))}
          </select>

          <label
            className="cluster-check"
            style={{ marginLeft: 'auto', fontSize: 11.5, cursor: 'pointer' }}
          >
            <input
              type="checkbox"
              checked={includePrivate}
              onChange={(e) => setIncludePrivate(e.target.checked)}
            />
            <EyeOff size={11} />
            <span>{t('liveSearch.includePrivate')}</span>
          </label>
        </div>

        <div className="live-search-list">
          {loading && hits.length === 0 ? (
            <div className="muted-text" style={{ padding: 20, textAlign: 'center', fontSize: 12 }}>
              Searching…
            </div>
          ) : hits.length === 0 ? (
            <div className="muted-text" style={{ padding: 24, textAlign: 'center', fontSize: 12 }}>
              {t('liveSearch.empty')}
            </div>
          ) : (
            hits.map((hit, idx) => {
              const isParked = parkedSessionIds.has(hit.sessionId);
              const isPip = pipSessionId === hit.sessionId;
              return (
                <button
                  key={`${hit.sessionId}:${hit.blockId}`}
                  type="button"
                  className={`live-search-item ${idx === selectedIdx ? 'active' : ''}`}
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => choose(hit)}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                      flexWrap: 'wrap',
                      width: '100%',
                    }}
                  >
                    <Terminal size={12} style={{ color: 'var(--ui-accent)', flexShrink: 0 }} />
                    <strong style={{ fontSize: 12 }}>{hit.sessionTitle}</strong>
                    {isParked && (
                      <span className="mini-tag">
                        <Inbox size={10} /> {t('liveSearch.parkedTag')}
                      </span>
                    )}
                    {isPip && (
                      <span className="mini-tag">
                        <PictureInPicture2 size={10} /> {t('liveSearch.pipTag')}
                      </span>
                    )}
                    {hit.privateSession && (
                      <span className="mini-tag" style={{ color: 'var(--ui-warn)' }}>
                        <EyeOff size={10} /> {t('liveSearch.privateTag')}
                      </span>
                    )}
                    <span
                      className={`exit-pill ${hit.exitCode === null || hit.exitCode === undefined ? 'exit-running' : hit.exitCode === 0 ? 'exit-ok' : 'exit-err'}`}
                    >
                      {hit.exitCode === null || hit.exitCode === undefined ? '…' : hit.exitCode}
                    </span>
                    <code
                      className="mono-xs truncate"
                      style={{ flex: 1, minWidth: 120 }}
                      title={hit.command}
                    >
                      {hit.command}
                    </code>
                    {hit.lensKind && (
                      <span
                        className={`lens-pill ${(hit.lensAnomalyCount ?? 0) > 0 ? 'has-anomaly' : ''}`}
                      >
                        <Table2 size={10} />
                        {getLensShortLabel(hit.lensKind)}
                        {(hit.lensAnomalyCount ?? 0) > 0 ? ` · ${hit.lensAnomalyCount}!` : ''}
                      </span>
                    )}
                    <span className="mini-tag">{matchBadge(hit.matchSource)}</span>
                  </div>

                  {hit.snippet && <div className="live-search-snippet">{hit.snippet}</div>}

                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      fontSize: 11,
                      color: 'var(--ui-text-muted)',
                    }}
                  >
                    {hit.cwd && <span className="truncate">{hit.cwd}</span>}
                    <span className="tabular-nums">
                      {hit.durationMs >= 1000
                        ? `${(hit.durationMs / 1000).toFixed(1)}s`
                        : `${hit.durationMs}ms`}
                    </span>
                    {hit.outputEvicted && (
                      <span className="cluster-badge tone-warn" style={{ fontSize: 10 }}>
                        {t('liveSearch.evictedBadge')}
                      </span>
                    )}
                    <span style={{ marginLeft: 'auto', opacity: 0.75 }}>
                      ↵ {t('liveSearch.openBlock')}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
