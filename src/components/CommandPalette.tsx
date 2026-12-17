import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Code2,
  Command,
  Palette,
  Search,
  Server,
  Sparkles,
  Zap,
} from 'lucide-react';
import type { EnvTag } from '../types';
import type { I18nKey } from '../lib/i18n';

export type PaletteCategory = 'quick' | 'host' | 'snippet' | 'appearance' | 'action';

export interface PaletteCommand {
  id: string;
  label: string;
  subtitle?: string;
  shortcut?: string;
  keywords?: string;
  category?: PaletteCategory;
  envTag?: EnvTag;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  commands: PaletteCommand[];
  t: (key: I18nKey) => string;
  onQuickConnect?: (raw: string) => void;
  onClose: () => void;
}

const CATEGORY_ORDER: PaletteCategory[] = ['quick', 'host', 'snippet', 'action', 'appearance'];

function categoryTitle(cat: PaletteCategory, t: (key: I18nKey) => string): string {
  switch (cat) {
    case 'quick':
      return t('palette.groupQuick');
    case 'host':
      return t('palette.groupHosts');
    case 'snippet':
      return t('palette.groupSnippets');
    case 'appearance':
      return t('palette.groupAppearance');
    default:
      return t('palette.groupCommands');
  }
}

function categoryIcon(cat: PaletteCategory, envTag?: EnvTag): React.ReactNode {
  if (cat === 'host' && envTag) {
    return <span className={`env-dot env-dot-${envTag}`} />;
  }
  switch (cat) {
    case 'quick':
      return <Zap size={13} strokeWidth={1.8} style={{ color: 'var(--ui-accent)' }} />;
    case 'host':
      return <Server size={13} strokeWidth={1.7} />;
    case 'snippet':
      return <Code2 size={13} strokeWidth={1.7} />;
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

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  commands,
  t,
  onQuickConnect,
  onClose,
}) => {
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const activeRowRef = useRef<HTMLButtonElement | null>(null);

  const groupedAndFlat = useMemo(() => {
    const q = query.trim();
    const ql = q.toLowerCase();
    const matched = commands.filter((c) => {
      if (!ql) return true;
      return (
        c.label.toLowerCase().includes(ql) ||
        (c.subtitle && c.subtitle.toLowerCase().includes(ql)) ||
        (c.keywords && c.keywords.toLowerCase().includes(ql))
      );
    });

    const buckets = new Map<PaletteCategory, PaletteCommand[]>();
    if (onQuickConnect && looksLikeQuickConnect(q)) {
      buckets.set('quick', [
        {
          id: '__quick-connect__',
          label: `${t('palette.quickConnect')}: ${q}`,
          shortcut: '↵',
          category: 'quick',
          run: () => onQuickConnect(q),
        },
      ]);
    }

    for (const cmd of matched) {
      const cat: PaletteCategory =
        cmd.category ??
        (cmd.id.startsWith('host-')
          ? 'host'
          : cmd.id.startsWith('snippet-')
            ? 'snippet'
            : cmd.id.startsWith('theme-') || cmd.id.startsWith('uistyle-')
              ? 'appearance'
              : 'action');
      const list = buckets.get(cat) ?? [];
      list.push({ ...cmd, category: cat });
      buckets.set(cat, list);
    }

    const sections: Array<{ category: PaletteCategory; items: Array<PaletteCommand & { flatIndex: number }> }> = [];
    const flat: PaletteCommand[] = [];
    for (const cat of CATEGORY_ORDER) {
      const list = buckets.get(cat);
      if (!list || list.length === 0) continue;
      // Keep default unfiltered list snappy by showing top items per group
      const capped = !ql && cat === 'appearance' ? list.slice(0, 6) : list;
      const indexed = capped.map((item) => {
        const flatIndex = flat.length;
        flat.push(item);
        return { ...item, flatIndex };
      });
      sections.push({ category: cat, items: indexed });
    }
    return { sections, flat };
  }, [commands, query, onQuickConnect, t]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIdx(0);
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

  if (!open) return null;

  const execute = (cmd: PaletteCommand | undefined) => {
    if (!cmd) return;
    onClose();
    cmd.run();
  };

  return (
    <div className="modal-backdrop palette-backdrop" onMouseDown={onClose}>
      <div className="palette-card" onMouseDown={(e) => e.stopPropagation()}>
        <div className="palette-input-row">
          <Search size={15} strokeWidth={1.7} />
          <input
            ref={inputRef}
            className="palette-input"
            value={query}
            placeholder={t('palette.placeholder')}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            onKeyDown={(e) => {
              const len = groupedAndFlat.flat.length;
              if (e.key === 'Escape') {
                e.preventDefault();
                onClose();
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setSelectedIdx((i) => (len ? (i + 1) % len : 0));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setSelectedIdx((i) => (len ? (i - 1 + len) % len : 0));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                execute(groupedAndFlat.flat[selectedIdx]);
              }
            }}
          />
          <kbd>ESC</kbd>
        </div>

        <div className="palette-list">
          {groupedAndFlat.flat.length === 0 ? (
            <div className="palette-empty">{t('palette.empty')}</div>
          ) : (
            groupedAndFlat.sections.map((sec) => (
              <div key={sec.category} className="palette-section">
                <div className="palette-section-title">{categoryTitle(sec.category, t)}</div>
                {sec.items.map((cmd) => {
                  const isSel = cmd.flatIndex === selectedIdx;
                  return (
                    <button
                      key={cmd.id}
                      ref={isSel ? activeRowRef : null}
                      type="button"
                      className={`palette-row ${isSel ? 'selected' : ''}`}
                      onMouseEnter={() => setSelectedIdx(cmd.flatIndex)}
                      onClick={() => execute(cmd)}
                    >
                      <span className="palette-row-left">
                        <span className="palette-row-icon">
                          {categoryIcon(sec.category, cmd.envTag)}
                        </span>
                        <span className="palette-row-label">{cmd.label}</span>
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
            <span>{t('palette.footerHint')}</span>
          </span>
          <span className="mono-xs">flip ⌘K</span>
        </div>
      </div>
    </div>
  );
};
