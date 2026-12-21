import React, { useEffect, useRef } from 'react';
import type { AutocompleteItem } from '../lib/autocomplete';
import type { I18nKey } from '../lib/i18n';

interface AutocompletePopupProps {
  items: AutocompleteItem[];
  selectedIndex: number;
  left: number;
  top: number;
  placeAbove: boolean;
  phase?: 'entering' | 'open' | 'exiting' | 'closed';
  t: (key: I18nKey) => string;
  onSelect: (item: AutocompleteItem) => void;
  onHover: (idx: number) => void;
}

const KIND_LABEL: Record<AutocompleteItem['kind'], string> = {
  cmd: 'CMD',
  sub: 'SUB',
  flag: 'FLAG',
  arg: 'ARG',
  hist: 'HIST',
};

export const AutocompletePopup: React.FC<AutocompletePopupProps> = ({
  items,
  selectedIndex,
  left,
  top,
  placeAbove,
  phase = 'open',
  t,
  onSelect,
  onHover,
}) => {
  const listRef = useRef<HTMLDivElement | null>(null);
  const isExiting = phase === 'exiting';

  useEffect(() => {
    const active = listRef.current?.querySelector('.ac-item.is-active') as HTMLElement | null;
    active?.scrollIntoView({ block: 'nearest' });
  }, [selectedIndex, items.length]);

  if (items.length === 0) return null;

  return (
    <div
      className={`ac-popup ${placeAbove ? 'is-above' : ''} anim-popover is-${phase}`}
      aria-hidden={isExiting ? 'true' : undefined}
      style={{
        left,
        top,
        pointerEvents: isExiting ? 'none' : undefined,
      }}
      onMouseDown={(e) => {
        e.preventDefault();
        e.stopPropagation();
      }}
    >
      <div className="ac-list" ref={listRef}>
        {items.map((item, idx) => (
          <button
            key={item.id}
            type="button"
            disabled={isExiting}
            className={`ac-item ${idx === selectedIndex ? 'is-active' : ''}`}
            onMouseEnter={() => {
              if (!isExiting) onHover(idx);
            }}
            onClick={() => {
              if (!isExiting) onSelect(item);
            }}
          >
            <span className={`ac-kind ac-kind-${item.kind}`}>{KIND_LABEL[item.kind]}</span>
            <code className="ac-label truncate">{item.label}</code>
            <span className="ac-desc truncate">{item.description}</span>
            {item.meta && <span className="ac-meta">{item.meta}</span>}
          </button>
        ))}
      </div>
      <div className="ac-footer">{t('ac.hint')}</div>
    </div>
  );
};
