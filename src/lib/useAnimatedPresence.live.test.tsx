// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useAnimatedPresence } from './useAnimatedPresence';
import designCss from '../styles/design-2035.css?raw';
import appCss from '../styles/app.css?raw';

const originalMatchMedia = window.matchMedia;

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute('data-reduce-motion');
  window.matchMedia = originalMatchMedia;
  vi.useRealTimers();
});

function createMockMatchMedia(initialMatches: boolean) {
  let matches = initialMatches;
  const listeners = new Set<(e: MediaQueryListEvent) => void>();

  const mql = {
    get matches() {
      return matches;
    },
    media: '(prefers-reduced-motion: reduce)',
    onchange: null,
    addEventListener: vi.fn((type: string, cb: (e: MediaQueryListEvent) => void) => {
      if (type === 'change') listeners.add(cb);
    }),
    removeEventListener: vi.fn((type: string, cb: (e: MediaQueryListEvent) => void) => {
      if (type === 'change') listeners.delete(cb);
    }),
    addListener: vi.fn((cb: (e: MediaQueryListEvent) => void) => {
      listeners.add(cb);
    }),
    removeListener: vi.fn((cb: (e: MediaQueryListEvent) => void) => {
      listeners.delete(cb);
    }),
    dispatchEvent: vi.fn(),
  } as unknown as MediaQueryList;

  const setMatches = (next: boolean) => {
    matches = next;
    const evt = { matches: next, media: '(prefers-reduced-motion: reduce)' } as MediaQueryListEvent;
    for (const cb of listeners) {
      cb(evt);
    }
  };

  window.matchMedia = vi.fn().mockReturnValue(mql);
  return { mql, setMatches, listenerCount: () => listeners.size };
}

const PresenceProbe: React.FC<{ open: boolean; exitMs?: number }> = ({ open, exitMs = 140 }) => {
  const { mounted, phase } = useAnimatedPresence(open, { exitMs });
  return (
    <div data-testid="probe" data-mounted={String(mounted)} data-phase={phase} />
  );
};

describe('useAnimatedPresence live reduced-motion reactivity', () => {
  it('shares one motion subscription across mounted terminal panes', () => {
    const { listenerCount } = createMockMatchMedia(false);
    const { unmount } = render(<><PresenceProbe open /><PresenceProbe open={false} /></>);
    expect(listenerCount()).toBe(1);
    unmount();
    expect(listenerCount()).toBe(0);
  });

  it('responds live to window.matchMedia prefers-reduced-motion changes without reload', () => {
    vi.useFakeTimers();
    const { setMatches, listenerCount } = createMockMatchMedia(false);

    const { getByTestId, rerender, unmount } = render(<PresenceProbe open={false} />);
    expect(listenerCount()).toBe(1);

    // Normal mode: opening enters 'entering', closing enters 'exiting'
    rerender(<PresenceProbe open />);
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('entering');

    // Toggle OS reduced motion ON at runtime
    act(() => {
      setMatches(true);
    });
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('open');

    // Closing now bypasses 'exiting' and unmounts synchronously
    rerender(<PresenceProbe open={false} />);
    expect(getByTestId('probe').getAttribute('data-mounted')).toBe('false');
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('closed');

    // Toggle OS reduced motion OFF at runtime
    act(() => {
      setMatches(false);
    });
    rerender(<PresenceProbe open />);
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('entering');

    unmount();
    expect(listenerCount()).toBe(0);
  });

  it('responds live to data-reduce-motion attribute mutations on documentElement', async () => {
    createMockMatchMedia(false);

    const { getByTestId, rerender } = render(<PresenceProbe open />);
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('entering');

    await act(async () => {
      document.documentElement.setAttribute('data-reduce-motion', 'true');
      await Promise.resolve();
    });
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('open');

    rerender(<PresenceProbe open={false} />);
    expect(getByTestId('probe').getAttribute('data-mounted')).toBe('false');
    expect(getByTestId('probe').getAttribute('data-phase')).toBe('closed');
  });
});

describe('Reduced-motion and overlay motion CSS guardrails', () => {
  it('caps animation-iteration-count to 1 !important in both reduced-motion blocks', () => {
    const attrBlock = designCss.match(/\[data-reduce-motion='true'\]\s*\*,[\s\S]*?\}/)?.[0] ?? '';
    expect(attrBlock).toContain('animation-duration: 0.01ms !important');
    expect(attrBlock).toContain('animation-iteration-count: 1 !important');

    const mediaBlock = designCss.match(/@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{\s*\*,[\s\S]*?\}\s*\}/)?.[0] ?? '';
    expect(mediaBlock).toContain('animation-duration: 0.01ms !important');
    expect(mediaBlock).toContain('animation-iteration-count: 1 !important');
  });

  it('provides calm static reduced-motion fallbacks for .spin, .media-preview-spinner, and .rec-pulse-dot', () => {
    expect(appCss).toMatch(/\[data-reduce-motion='true'\]\s*\.spin\s*\{[\s\S]*?animation:\s*none\s*!important/);
    expect(appCss).toMatch(/\[data-reduce-motion='true'\]\s*\.media-preview-spinner\s*\{[\s\S]*?animation:\s*none\s*!important/);
    expect(designCss).toMatch(/\[data-reduce-motion='true'\]\s*\.rec-pulse-dot\s*\{[\s\S]*?animation:\s*none\s*!important/);
  });

  it('uses compositor-safe transform and opacity transitions on .pane-split-ghost without transition: all', () => {
    const ghostBlock = designCss.match(/\.pane-split-ghost\s*\{[\s\S]*?\}/)?.[0] ?? '';
    expect(ghostBlock).not.toContain('transition: all');
    expect(ghostBlock).toContain('transform var(--dur-micro) var(--ease)');
    expect(ghostBlock).toContain('opacity var(--dur-micro) var(--ease)');
  });
});
