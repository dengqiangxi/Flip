import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Code2,
  Command,
  EyeOff,
  History,
  LayoutGrid,
  Palette,
  Search,
  Server,
  Sparkles,
  Star,
  Terminal,
  Zap,
} from 'lucide-react';
import type { CommandHistoryRecord, EnvTag, LiveBlockSearchHit } from '../types';
import type { I18nKey } from '../lib/i18n';
import { ignoreRowKey } from '../lib/inputHygiene';
import { parsePaletteQuery } from '../lib/paletteSearch';
import { useAnimatedPresence, useRetainedValue } from '../lib/useAnimatedPresence';
import { Dialog } from './ui/Dialog';

export type PaletteCategory =
  | 'quick'
  | 'pane'
  | 'live_block'
  | 'host'
  | 'history'
  | 'snippet'
  | 'preset'
  | 'action'
  | 'appearance';

export interface PaletteCommand {
  id: string;
  label: string;
  subtitle?: string;
  shortcut?: string;
  keywords?: string;
  category?: PaletteCategory;
  envTag?: EnvTag;
  isFavorite?: boolean;
  isPrivate?: boolean;
  badge?: string;
  historyRecord?: CommandHistoryRecord;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  commands: PaletteCommand[];
  hostLabelsById?: Record<string, { label: string; envTag: EnvTag }>;
  t: (key: I18nKey) => string;
  onQuickConnect?: (raw: string) => void;
  onSearchHistory?: (query: string) => Promise<CommandHistoryRecord[]>;
  onSelectHistory?: (rec: CommandHistoryRecord, copyOnly: boolean) => void;
  onSearchLiveBlocks?: (query: string) => Promise<LiveBlockSearchHit[]>;
  onSelectLiveBlock?: (hit: LiveBlockSearchHit) => void;
  onClose: () => void;
}

const CATEGORY_ORDER: PaletteCategory[] = [
  'quick',
  'pane',
  'live_block',
  'host',
  'history',
  'snippet',
  'preset',
  'action',
  'appearance',
];

function categoryTitle(cat: PaletteCategory, t: (key: I18nKey) => string): string {
  switch (cat) {
    case 'quick':
      return t('palette.groupQuick');
    case 'pane':
      return t('palette.groupPanes');
    case 'live_block':
      return t('palette.groupLiveBlocks');
    case 'host':
      return t('palette.groupHosts');
    case 'history':
      return t('palette.groupHistory');
    case 'snippet':
      return t('palette.groupSnippets');
    case 'preset':
      return t('palette.groupPresets');
    case 'appearance':
      return t('palette.groupAppearance');
    default:
      return t('palette.groupCommands');
  }
}

function categoryIcon(cat: PaletteCategory, cmd: PaletteCommand): React.ReactNode {
  if (cat === 'host') {
    if (cmd.isFavorite) {
      return <Star size={12} fill="currentColor" style={{ color: 'var(--ui-warn)' }} />;
    }
    if (cmd.envTag) {
      return <span className={`env-dot env-dot-${cmd.envTag}`} />;
    }
    return <Server size={13} strokeWidth={1.7} />;
  }
  if (cat === 'pane') {
    if (cmd.isPrivate) {
      return <EyeOff size={12} style={{ color: 'var(--ui-warn)' }} />;
    }
    if (cmd.envTag) {
      return <span className={`env-dot env-dot-${cmd.envTag}`} />;
    }
    return <Terminal size={13} strokeWidth={1.7} />;
  }
  switch (cat) {
    case 'quick':
      return <Zap size={13} strokeWidth={1.8} style={{ color: 'var(--ui-accent)' }} />;
    case 'live_block':
      return <Search size={13} strokeWidth={1.7} style={{ color: 'var(--ui-accent)' }} />;
    case 'history':
      return <History size={13} strokeWidth={1.7} />;
    case 'snippet':
      return <Code2 size={13} strokeWidth={1.7} />;
    case 'preset':
      return <LayoutGrid size={13} strokeWidth={1.7} />;
    case 'appearance':
      return <Palette size={13} strokeWidth={1.7} />;
    default:
      return <Command size={13} strokeWidth={1.7} />;
  }
}

function looksLikeQuickConnect(q: string): boolean {
  const s = q.trim();
  if (s.length < 3 || s.includes(' ')) return false;
  if (s.startsWith('ssh://')) return true;
  if (s.includes('@') && s.indexOf('@') > 0 && s.indexOf('@') < s.length - 1) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(s)) return true;
  return false;
}

function formatHistoryTime(iso: string): string {
  const secs = Number(iso);
  if (Number.isFinite(secs) && secs > 1_000_000_000) {
    const d = new Date(secs * 1000);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return '';
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  commands,
  hostLabelsById,
  t,
  onQuickConnect,
  onSearchHistory,
  onSelectHistory,
  onSearchLiveBlocks,
  onSelectLiveBlock,
  onClose,
}) => {
  const [query, setQuery] = useState('');
  const listboxId = useId();
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [historyHits, setHistoryHits] = useState<CommandHistoryRecord[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [liveBlockHits, setLiveBlockHits] = useState<LiveBlockSearchHit[]>([]);
  const [liveBlockLoading, setLiveBlockLoading] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const activeRowRef = useRef<HTMLButtonElement | null>(null);
  const historySeqRef = useRef(0);
  const liveBlockSeqRef = useRef(0);

  const parsed = useMemo(() => parsePaletteQuery(query), [query]);

  // Debounced async FTS5 history lookup (120ms, cancels stale responses via monotonic seq)
  useEffect(() => {
    if (!open || !onSearchHistory) {
      setHistoryHits([]);
      setHistoryLoading(false);
      return;
    }
    const shouldQuery =
      parsed.mode === 'history' || (parsed.mode === 'all' && parsed.term.length >= 2);
    if (!shouldQuery) {
      setHistoryHits([]);
      setHistoryLoading(false);
      return;
    }

    const reqSeq = ++historySeqRef.current;
    setHistoryLoading(true);
    const timer = window.setTimeout(() => {
      void onSearchHistory(parsed.term)
        .then((rows) => {
          if (historySeqRef.current !== reqSeq) return;
          setHistoryHits(rows);
        })
        .catch(() => {
          if (historySeqRef.current !== reqSeq) return;
          setHistoryHits([]);
        })
        .finally(() => {
          if (historySeqRef.current === reqSeq) {
            setHistoryLoading(false);
          }
        });
    }, 120);

    return () => {
      window.clearTimeout(timer);
    };
  }, [open, onSearchHistory, parsed.mode, parsed.term]);

  // Debounced cross-session live command block search (`?` prefix, private sessions excluded)
  useEffect(() => {
    if (!open || !onSearchLiveBlocks || parsed.mode !== 'live_block') {
      setLiveBlockHits([]);
      setLiveBlockLoading(false);
      return;
    }
    const reqSeq = ++liveBlockSeqRef.current;
    setLiveBlockLoading(true);
    const timer = window.setTimeout(() => {
      void onSearchLiveBlocks(parsed.term)
        .then((rows) => {
          if (liveBlockSeqRef.current !== reqSeq) return;
          setLiveBlockHits(rows);
        })
        .catch(() => {
          if (liveBlockSeqRef.current !== reqSeq) return;
          setLiveBlockHits([]);
        })
        .finally(() => {
          if (liveBlockSeqRef.current === reqSeq) {
            setLiveBlockLoading(false);
          }
        });
    }, 90);
    return () => window.clearTimeout(timer);
  }, [open, onSearchLiveBlocks, parsed.mode, parsed.term]);

  const presence = useAnimatedPresence(open, { exitMs: 140 });
  const isExiting = !open || presence.phase === 'exiting';
  const effectiveCommands = useRetainedValue(open ? commands : null, presence.mounted) ?? commands;

  const groupedAndFlat = useMemo(() => {
    const { mode, term } = parsed;
    const ql = term.toLowerCase();
    const isEmptyUnfiltered = mode === 'all' && !ql;

    const categoryAllowed = (cat: PaletteCategory): boolean => {
      switch (mode) {
        case 'pane':
          return cat === 'pane';
        case 'host':
          return cat === 'host';
        case 'history':
          return cat === 'history';
        case 'live_block':
          return cat === 'live_block';
        case 'snippet':
          return cat === 'snippet' || cat === 'preset';
        case 'action':
          return cat === 'action' || cat === 'appearance';
        default:
          return true;
      }
    };

    const buckets = new Map<PaletteCategory, PaletteCommand[]>();

    if (mode === 'all' && onQuickConnect && looksLikeQuickConnect(term)) {
      buckets.set('quick', [
        {
          id: '__quick-connect__',
          label: `${t('palette.quickConnect')}: ${term}`,
          shortcut: '↵',
          category: 'quick',
          run: () => onQuickConnect(term),
        },
      ]);
    }

    if (mode !== 'history' && mode !== 'live_block') {
      for (const cmd of effectiveCommands) {
        const cat: PaletteCategory =
          cmd.category ??
          (cmd.id.startsWith('pane-')
            ? 'pane'
            : cmd.id.startsWith('host-')
              ? 'host'
              : cmd.id.startsWith('preset-')
                ? 'preset'
                : cmd.id.startsWith('snippet-')
                  ? 'snippet'
                  : cmd.id.startsWith('theme-') || cmd.id.startsWith('uistyle-')
                    ? 'appearance'
                    : 'action');
        if (!categoryAllowed(cat)) continue;
        if (
          ql &&
          !(
            cmd.label.toLowerCase().includes(ql) ||
            (cmd.subtitle && cmd.subtitle.toLowerCase().includes(ql)) ||
            (cmd.keywords && cmd.keywords.toLowerCase().includes(ql))
          )
        ) {
          continue;
        }
        const list = buckets.get(cat) ?? [];
        list.push({ ...cmd, category: cat });
        buckets.set(cat, list);
      }
    }

    if ((mode === 'history' || (mode === 'all' && term.length >= 2)) && historyHits.length > 0) {
      const cap = mode === 'history' ? 15 : 6;
      const hItems: PaletteCommand[] = historyHits.slice(0, cap).map((rec) => {
        const hostMeta = rec.hostId ? hostLabelsById?.[rec.hostId] : undefined;
        const parts: string[] = [];
        if (hostMeta) {
          parts.push(
            hostMeta.envTag === 'prod' ? `${hostMeta.label} [PROD]` : hostMeta.label,
          );
        } else if (rec.source === 'batch') {
          parts.push('batch');
        } else if (rec.hostId) {
          parts.push('ssh');
        }
        if (rec.cwd) parts.push(rec.cwd);
        const ts = formatHistoryTime(rec.startedAt);
        if (ts) parts.push(ts);
        return {
          id: `hist-${rec.id}`,
          label: rec.command,
          subtitle: parts.join(' · '),
          shortcut: '↵ / ⇧↵',
          category: 'history',
          envTag: hostMeta?.envTag,
          badge: rec.exitCode !== null && rec.exitCode !== undefined ? `exit ${rec.exitCode}` : undefined,
          historyRecord: rec,
          run: () => onSelectHistory?.(rec, false),
        };
      });
      buckets.set('history', hItems);
    }

    if (mode === 'live_block' && liveBlockHits.length > 0) {
      const lbItems: PaletteCommand[] = liveBlockHits.slice(0, 18).map((hit) => {
        const subParts: string[] = [hit.sessionTitle];
        if (hit.snippet) {
          subParts.push(hit.snippet.replace(/\n/g, ' ⏎ ').slice(0, 110));
        } else if (hit.cwd) {
          subParts.push(hit.cwd);
        }
        if (hit.outputEvicted) subParts.push(t('liveSearch.evictedBadge'));
        return {
          id: `liveblk-${hit.sessionId}-${hit.blockId}`,
          label: hit.command,
          subtitle: subParts.join(' · '),
          shortcut: '↵',
          category: 'live_block',
          badge:
            hit.exitCode !== null && hit.exitCode !== undefined
              ? `exit ${hit.exitCode}`
              : undefined,
          run: () => onSelectLiveBlock?.(hit),
        };
      });
      buckets.set('live_block', lbItems);
    }

    const sections: Array<{
      category: PaletteCategory;
      items: Array<PaletteCommand & { flatIndex: number }>;
    }> = [];
    const flat: PaletteCommand[] = [];

    for (const cat of CATEGORY_ORDER) {
      const list = buckets.get(cat);
      if (!list || list.length === 0) continue;

      // Smart empty default view (v0.3 M2): Active Panes -> Favorite/Recent Hosts (Top 6) -> Common Actions (Top 8);
      // skip flooding default view with dozens of themes/snippets until user types or selects a prefix.
      let capped = list;
      if (isEmptyUnfiltered) {
        if (cat === 'appearance') continue;
        if (cat === 'pane') capped = list.slice(0, 8);
        else if (cat === 'host') capped = list.slice(0, 6);
        else if (cat === 'snippet') capped = list.slice(0, 4);
        else if (cat === 'preset') capped = list.slice(0, 3);
        else if (cat === 'action') capped = list.slice(0, 8);
      }

      const indexed = capped.map((item) => {
        const flatIndex = flat.length;
        flat.push(item);
        return { ...item, flatIndex };
      });
      sections.push({ category: cat, items: indexed });
    }
    return { sections, flat };
  }, [effectiveCommands, hostLabelsById, parsed, historyHits, liveBlockHits, onQuickConnect, onSelectHistory, onSelectLiveBlock, t]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIdx(0);
      setHistoryHits([]);
      setLiveBlockHits([]);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  useEffect(() => {
    setSelectedIdx((idx) =>
      groupedAndFlat.flat.length === 0 ? 0 : Math.min(idx, groupedAndFlat.flat.length - 1),
    );
  }, [groupedAndFlat.flat.length]);

  useEffect(() => {
    activeRowRef.current?.scrollIntoView({ block: 'nearest' });
  }, [selectedIdx]);

  if (!presence.mounted) return null;

  const execute = (cmd: PaletteCommand | undefined, shiftKey = false) => {
    if (!cmd || isExiting) return;
    onClose();
    if (cmd.historyRecord && onSelectHistory) {
      onSelectHistory(cmd.historyRecord, shiftKey);
      return;
    }
    cmd.run();
  };

  const prefixChips: Array<{ prefix: '/' | '@' | '!' | '?' | '#' | '>'; label: string }> = [
    { prefix: '/', label: t('palette.prefixPanes') },
    { prefix: '@', label: t('palette.prefixHosts') },
    { prefix: '!', label: t('palette.prefixHistory') },
    { prefix: '?', label: t('liveSearch.matchOutput') },
    { prefix: '#', label: t('palette.prefixSnippets') },
    { prefix: '>', label: t('palette.prefixActions') },
  ];

  const applyPrefixChip = (prefix: '/' | '@' | '!' | '?' | '#' | '>') => {
    if (isExiting) return;
    if (parsed.prefix === prefix) {
      setQuery(parsed.term);
    } else {
      setQuery(`${prefix}${parsed.term ? ` ${parsed.term}` : ''}`);
    }
    setSelectedIdx(0);
    inputRef.current?.focus();
  };

  const hasOptions = groupedAndFlat.flat.length > 0;
  const clampedSelectedIdx = hasOptions
    ? Math.min(Math.max(selectedIdx, 0), groupedAndFlat.flat.length - 1)
    : -1;
  const activeOptionId =
    clampedSelectedIdx >= 0 ? `${listboxId}-opt-${clampedSelectedIdx}` : undefined;

  return (
    <Dialog
      open={open}
      externalPhase={presence.phase}
      onClose={onClose}
      ariaLabel={t('palette.unifiedPlaceholder')}
      backdropClassName="palette-backdrop"
      cardClassName="palette-card"
      initialFocusRef={inputRef}
    >
        <div className="palette-input-row">
          <Search size={15} strokeWidth={1.7} aria-hidden="true" />
          <input
            ref={inputRef}
            className="palette-input"
            role="combobox"
            aria-autocomplete="list"
            aria-expanded={hasOptions}
            aria-controls={listboxId}
            aria-activedescendant={activeOptionId}
            aria-label={t('tab.commandPalette')}
            value={query}
            disabled={isExiting}
            placeholder={t('palette.unifiedPlaceholder')}
            onChange={(e) => {
              if (isExiting) return;
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            onKeyDown={(e) => {
              if (isExiting || ignoreRowKey(e.nativeEvent)) return;
              const len = groupedAndFlat.flat.length;
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setSelectedIdx((i) => (len ? (i + 1) % len : 0));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setSelectedIdx((i) => (len ? (i - 1 + len) % len : 0));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                execute(groupedAndFlat.flat[clampedSelectedIdx], e.shiftKey);
              }
            }}
          />
          <kbd>ESC</kbd>
        </div>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 5,
            padding: '5px 12px',
            borderBottom: '1px solid var(--ui-border)',
            flexWrap: 'wrap',
          }}
        >
          {prefixChips.map((chip) => {
            const active = parsed.prefix === chip.prefix;
            return (
              <button
                key={chip.prefix}
                type="button"
                className={active ? 'btn-primary btn-xs btn-compact' : 'btn-ghost btn-xs btn-compact'}
                style={{ fontSize: 11, padding: '0 7px' }}
                onClick={() => applyPrefixChip(chip.prefix)}
              >
                <span className="mono-xs" style={{ fontWeight: 700, marginRight: 3 }}>
                  {chip.prefix}
                </span>
                {chip.label}
              </button>
            );
          })}
          {(historyLoading || liveBlockLoading) && (
            <span className="muted-text mono-xs" style={{ marginLeft: 'auto', fontSize: 10.5 }}>
              {t('palette.searchingHistory')}
            </span>
          )}
        </div>

        <div
          id={listboxId}
          className="palette-list"
          role={hasOptions ? 'listbox' : undefined}
          aria-label={hasOptions ? t('tab.commandPalette') : undefined}
        >
          {groupedAndFlat.flat.length === 0 ? (
            <div className="palette-empty" role="status" aria-live="polite">
              {t('palette.empty')}
            </div>
          ) : (
            groupedAndFlat.sections.map((sec) => (
              <div
                key={sec.category}
                className="palette-section"
                role="group"
                aria-label={categoryTitle(sec.category, t)}
              >
                <div className="palette-section-title" aria-hidden="true">
                  {categoryTitle(sec.category, t)}
                </div>
                {sec.items.map((cmd) => {
                  const isSel = cmd.flatIndex === clampedSelectedIdx;
                  return (
                    <button
                      key={cmd.id}
                      id={`${listboxId}-opt-${cmd.flatIndex}`}
                      ref={isSel ? activeRowRef : null}
                      type="button"
                      role="option"
                      aria-selected={isSel}
                      tabIndex={-1}
                      className={`palette-row ${isSel ? 'selected' : ''}`}
                      onMouseEnter={() => setSelectedIdx(cmd.flatIndex)}
                      onClick={(e) => execute(cmd, e.shiftKey)}
                    >
                      <span className="palette-row-left">
                        <span className="palette-row-icon" aria-hidden="true">
                          {categoryIcon(sec.category, cmd)}
                        </span>
                        <span
                          className={`palette-row-label ${sec.category === 'history' ? 'mono-xs' : ''}`}
                        >
                          {cmd.label}
                        </span>
                        {cmd.badge && (
                          <span
                            className="mini-tag"
                            style={{
                              fontSize: 10,
                              color:
                                cmd.historyRecord &&
                                cmd.historyRecord.exitCode !== null &&
                                cmd.historyRecord.exitCode !== 0
                                  ? 'var(--ui-danger)'
                                  : undefined,
                            }}
                          >
                            {cmd.badge}
                          </span>
                        )}
                        {cmd.subtitle && (
                          <span className="palette-row-sub mono-xs">{cmd.subtitle}</span>
                        )}
                      </span>
                      {cmd.shortcut && <kbd>{cmd.shortcut}</kbd>}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="palette-footer">
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <Sparkles size={11} />
            <span>
              {parsed.mode === 'history'
                ? t('palette.historySafeHint')
                : t('palette.unifiedFooterHint')}
            </span>
          </span>
          <span className="mono-xs">flip ⌘K</span>
        </div>
    </Dialog>
  );
};
