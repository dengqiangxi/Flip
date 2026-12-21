import React, { useEffect, useRef } from 'react';
import { FileText, Folder, Link2, Search, Terminal as TerminalIcon } from 'lucide-react';
import type { PathCompletionEntry } from '../types';
import type { I18nKey } from '../lib/i18n';
import { unescapePosixSegment } from '../lib/pathCompletion';

interface PathCompletionPopupProps {
  entries: PathCompletionEntry[];
  totalMatchedCount: number;
  selectedIndex: number;
  rawToken: string;
  rawBasePrefix: string;
  filterInput: string;
  truncated: boolean;
  left: number;
  top: number;
  placeAbove: boolean;
  phase?: 'entering' | 'open' | 'exiting' | 'closed';
  t: (key: I18nKey) => string;
  onSelect: (entry: PathCompletionEntry) => void;
  onHover: (idx: number) => void;
}

function formatCompactSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} K`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} M`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} G`;
}

export const PathCompletionPopup: React.FC<PathCompletionPopupProps> = ({
  entries,
  totalMatchedCount,
  selectedIndex,
  rawToken,
  rawBasePrefix,
  filterInput,
  truncated,
  left,
  top,
  placeAbove,
  phase = 'open',
  t,
  onSelect,
  onHover,
}) => {
  const listRef = useRef<HTMLDivElement | null>(null);
  const unescapedBaseLen = unescapePosixSegment(rawBasePrefix).length;
  const isExiting = phase === 'exiting';

  useEffect(() => {
    const active = listRef.current?.querySelector('.path-ac-item.is-active') as HTMLElement | null;
    active?.scrollIntoView({ block: 'nearest' });
  }, [selectedIndex, entries.length]);

  const countLabel =
    filterInput.length > 0
      ? `${entries.length}/${totalMatchedCount}`
      : `${entries.length}${truncated ? '+' : ''}`;

  return (
    <div
      className={`path-ac-popup ${placeAbove ? 'is-above' : ''} anim-popover is-${phase}`}
      style={{ left, top, pointerEvents: isExiting ? 'none' : undefined }}
      aria-hidden={isExiting ? 'true' : undefined}
      onMouseDown={(e) => {
        e.preventDefault();
        e.stopPropagation();
      }}
    >
      <div className="path-ac-header">
        <Search size={12} className="path-ac-search-icon" />
        <div className="path-ac-query truncate">
          <span className="path-ac-token-base">{rawToken}</span>
          {filterInput && <span className="path-ac-token-filter">{filterInput}</span>}
          <span className="path-ac-caret" aria-hidden="true" />
        </div>
        <span className="path-ac-count tabular-nums">{countLabel}</span>
      </div>

      {truncated && (
        <div className="path-ac-truncated-banner">
          {t('pathAc.truncatedBanner')}
        </div>
      )}

      <div className="path-ac-list" ref={listRef}>
        {entries.length === 0 ? (
          <div className="path-ac-empty">{t('pathAc.noFilterMatch')}</div>
        ) : (
          entries.map((entry, idx) => {
            const matchedPrefix = entry.name.slice(0, unescapedBaseLen);
            const restName = entry.name.slice(unescapedBaseLen);
            return (
              <button
                key={`${entry.name}:${entry.isDir ? 'd' : 'f'}`}
                type="button"
                disabled={isExiting}
                className={`path-ac-item ${idx === selectedIndex ? 'is-active' : ''}`}
                onMouseEnter={() => {
                  if (!isExiting) onHover(idx);
                }}
                onClick={() => {
                  if (!isExiting) onSelect(entry);
                }}
              >
                <span
                  className={`path-ac-icon ${
                    entry.isDir
                      ? 'is-dir'
                      : entry.isSymlink
                        ? 'is-link'
                        : entry.isExecutable
                          ? 'is-exec'
                          : 'is-file'
                  }`}
                >
                  {entry.isDir ? (
                    <Folder size={13} />
                  ) : entry.isSymlink ? (
                    <Link2 size={13} />
                  ) : entry.isExecutable ? (
                    <TerminalIcon size={13} />
                  ) : (
                    <FileText size={13} />
                  )}
                </span>
                <code className="path-ac-name truncate">
                  {matchedPrefix && <span className="path-ac-match">{matchedPrefix}</span>}
                  <span>{restName}</span>
                  {entry.isDir && <span className="path-ac-slash">/</span>}
                </code>
                <span className="path-ac-meta tabular-nums">
                  {entry.isSymlink && <span className="path-ac-badge">→</span>}
                  {entry.isDir ? 'DIR' : formatCompactSize(entry.size)}
                </span>
              </button>
            );
          })
        )}
      </div>

      <div className="path-ac-footer">{t('pathAc.hint')}</div>
    </div>
  );
};
