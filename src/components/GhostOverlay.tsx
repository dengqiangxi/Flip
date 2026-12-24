import { memo, useSyncExternalStore } from 'react';
import type { GhostOverlayState } from '../lib/ghostOverlay';
import type { ValueStore } from '../lib/valueStore';

interface GhostOverlayProps {
  store: ValueStore<GhostOverlayState | null>;
  visible: boolean;
  fontFamily: string;
  fontSize: number;
}

/**
 * Inline ghost-suggestion overlay. Subscribes to its own store so per-keystroke / per-echo
 * suggestion updates re-render only this element instead of the whole (very large) TerminalPane.
 */
export const GhostOverlay = memo(function GhostOverlay({
  store,
  visible,
  fontFamily,
  fontSize,
}: GhostOverlayProps) {
  const ghost = useSyncExternalStore(store.subscribe, store.get);
  if (!ghost || !visible) return null;
  return (
    <div
      className="term-ghost-overlay"
      aria-hidden="true"
      style={{
        left: ghost.left,
        top: ghost.top,
        maxWidth: ghost.maxWidth,
        height: ghost.cellHeight,
        lineHeight: `${ghost.cellHeight}px`,
        fontFamily,
        fontSize,
      }}
    >
      <span className="term-ghost-text">{ghost.insertText}</span>
      <span className="term-ghost-hint">→</span>
    </div>
  );
});
