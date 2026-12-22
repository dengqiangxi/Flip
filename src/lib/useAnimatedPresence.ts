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
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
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

/**
 * Reactive hook tracking explicit reduceMotion prop, `[data-reduce-motion="true"]`,
 * and live OS `prefers-reduced-motion: reduce` media query changes without reload.
 */
export function useReducedMotion(explicit?: boolean): boolean {
  const [, setVersion] = useState(0);

  useEffect(() => {
    if (explicit === true) return;

    const triggerUpdate = () => {
      setVersion((v) => v + 1);
    };

    let mql: MediaQueryList | null = null;
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      try {
        mql = window.matchMedia('(prefers-reduced-motion: reduce)');
        if (typeof mql.addEventListener === 'function') {
          mql.addEventListener('change', triggerUpdate);
        } else if (typeof mql.addListener === 'function') {
          mql.addListener(triggerUpdate);
        }
      } catch {
        mql = null;
      }
    }

    let observer: MutationObserver | null = null;
    if (
      typeof MutationObserver === 'function' &&
      typeof document !== 'undefined' &&
      document.documentElement
    ) {
      observer = new MutationObserver(triggerUpdate);
      observer.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-reduce-motion'],
      });
    }

    return () => {
      if (mql) {
        try {
          if (typeof mql.removeEventListener === 'function') {
            mql.removeEventListener('change', triggerUpdate);
          } else if (typeof mql.removeListener === 'function') {
            mql.removeListener(triggerUpdate);
          }
        } catch {
          // Ignore cleanup errors in synthetic environments
        }
      }
      observer?.disconnect();
    };
  }, [explicit]);

  return isReducedMotionActive(explicit);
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
