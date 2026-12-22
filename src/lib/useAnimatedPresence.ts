import React, { useEffect, useRef, useState } from 'react';

export type AnimationPhase = 'entering' | 'open' | 'exiting' | 'closed';

export interface AnimatedPresenceOptions {
  /** Exit duration in ms before unmounting (default 140ms). */
  exitMs?: number;
  /** Explicit override; also automatically checks `[data-reduce-motion="true"]` and OS prefers-reduced-motion. */
  reduceMotion?: boolean;
}

export interface AnimatedPresenceState {
  mounted: boolean;
  phase: AnimationPhase;
}

export function isReducedMotionActive(explicit?: boolean): boolean {
  if (explicit === true) return true;
  if (typeof document !== 'undefined') {
    const attr = document.documentElement?.getAttribute('data-reduce-motion');
    if (attr === 'true') return true;
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    try {
      if ((motionQuery ?? window.matchMedia('(prefers-reduced-motion: reduce)')).matches) {
        return true;
      }
    } catch {
      // Ignore matchMedia errors in headless test runners
    }
  }
  return false;
}

/**
 * Pure state-transition reducer for unit testing and deterministic rapid-toggle behavior.
 */
export function computeNextPresencePhase(
  current: AnimationPhase,
  open: boolean,
  reducedMotion: boolean,
): AnimationPhase {
  if (reducedMotion) {
    return open ? 'open' : 'closed';
  }
  if (open) {
    if (current === 'open') return 'open';
    return 'entering';
  }
  if (current === 'closed') return 'closed';
  return 'exiting';
}

// One subscription per window, even when each split pane owns several overlays.
const motionListeners = new Set<() => void>();
let motionQuery: MediaQueryList | undefined;
let motionObserver: MutationObserver | undefined;

function notifyMotionChange() {
  motionListeners.forEach(listener => listener());
}

function subscribeToMotion(listener: () => void) {
  motionListeners.add(listener);
  if (motionListeners.size === 1) {
    motionQuery = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    motionQuery?.addEventListener('change', notifyMotionChange);
    motionObserver = new MutationObserver(notifyMotionChange);
    motionObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-reduce-motion'],
    });
  }
  return () => {
    motionListeners.delete(listener);
    if (motionListeners.size !== 0) return;
    motionQuery?.removeEventListener('change', notifyMotionChange);
    motionQuery = undefined;
    motionObserver?.disconnect();
    motionObserver = undefined;
  };
}

export function useReducedMotion(explicit?: boolean): boolean {
  const reduced = React.useSyncExternalStore(subscribeToMotion, isReducedMotionActive, isReducedMotionActive);
  return explicit === true || reduced;
}

/**
 * Zero-dependency presence hook enabling enter/exit transitions without unmounting
 * before exit animation completes, with synchronous bypass when reduceMotion is active (v0.6.1 M3).
 */
export function useAnimatedPresence(
  open: boolean,
  options?: AnimatedPresenceOptions,
): AnimatedPresenceState {
  const exitMs = options?.exitMs ?? 140;
  const reduced = useReducedMotion(options?.reduceMotion);

  const [phase, setPhase] = useState<AnimationPhase>(() =>
    open ? (reduced ? 'open' : 'entering') : 'closed',
  );
  const phaseRef = useRef<AnimationPhase>(phase);
  phaseRef.current = phase;
  const timerRef = useRef<number | null>(null);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (rafRef.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }

    if (reduced) {
      const next: AnimationPhase = open ? 'open' : 'closed';
      phaseRef.current = next;
      setPhase(next);
      return;
    }

    if (open) {
      if (phaseRef.current !== 'open') {
        phaseRef.current = 'entering';
        setPhase('entering');
      }
      if (typeof requestAnimationFrame === 'function') {
        rafRef.current = requestAnimationFrame(() => {
          rafRef.current = requestAnimationFrame(() => {
            rafRef.current = null;
            phaseRef.current = 'open';
            setPhase('open');
          });
        });
      } else {
        phaseRef.current = 'open';
        setPhase('open');
      }
    } else if (phaseRef.current !== 'closed') {
      phaseRef.current = 'exiting';
      setPhase('exiting');
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        phaseRef.current = 'closed';
        setPhase('closed');
      }, exitMs);
    }

    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (rafRef.current !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [open, exitMs, reduced]);

  if (reduced) {
    return open
      ? { mounted: true, phase: 'open' }
      : { mounted: false, phase: 'closed' };
  }

  // Ensure mounting happens synchronously on the render where `open` flips true
  if (open && phase === 'closed') {
    return { mounted: true, phase: 'entering' };
  }
  // Ensure exiting interaction-freeze happens synchronously on the render where `open` flips false
  if (!open && (phase === 'open' || phase === 'entering')) {
    return { mounted: true, phase: 'exiting' };
  }

  return {
    mounted: phase !== 'closed',
    phase,
  };
}

/**
 * Retains the last non-null value while an exit animation is playing so nullable-state
 * overlays (`acState`, `linkPopover`, `McpApprovalModal`) stay visually intact during fade-out
 * while logical `open` has already turned `false`.
 */
export function useRetainedValue<T>(value: T | null, mounted: boolean): T | null {
  const ref = useRef<T | null>(value);
  if (value !== null) {
    ref.current = value;
  } else if (!mounted) {
    ref.current = null;
  }
  return value !== null ? value : mounted ? ref.current : null;
}

interface AnimatedMountProps {
  open: boolean;
  exitMs?: number;
  reduceMotion?: boolean;
  className?: string;
  style?: React.CSSProperties;
  /** If true, renders children via render-prop without adding an extra wrapper element. */
  children: React.ReactNode | ((phase: AnimationPhase) => React.ReactNode);
}

/**
 * Keeps mounted during exit transition and IMMEDIATELY freezes pointer interactions
 * (`pointer-events: none` + `aria-hidden="true"`) the moment logical `open` becomes `false` (v0.6.1 M3).
 */
export const AnimatedMount: React.FC<AnimatedMountProps> = ({
  open,
  exitMs = 140,
  reduceMotion,
  className = '',
  style,
  children,
}) => {
  const { mounted, phase } = useAnimatedPresence(open, { exitMs, reduceMotion });
  if (!mounted) return null;

  if (typeof children === 'function') {
    return React.createElement(React.Fragment, null, children(phase));
  }

  const isExiting = phase === 'exiting';
  return React.createElement(
    'div',
    {
      className: `anim-mount is-${phase} ${className}`.trim(),
      'data-anim-phase': phase,
      'aria-hidden': isExiting ? 'true' : undefined,
      style: {
        ...style,
        pointerEvents: isExiting ? 'none' : style?.pointerEvents,
      },
    },
    children,
  );
};
