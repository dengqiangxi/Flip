import React, { useEffect, useId, useRef } from 'react';
import {
  focusInitialElement,
  overlayStack,
  restoreFocusTarget,
  type OverlayEntry,
} from '../../lib/overlayStack';
import {
  useAnimatedPresence,
  type AnimationPhase,
} from '../../lib/useAnimatedPresence';

export interface DialogProps {
  /** Logical open state. */
  open: boolean;
  /** Called when the user dismisses via Escape or backdrop click. */
  onClose?: () => void;
  /** ARIA role: 'dialog' (default) or 'alertdialog' for critical confirmations. */
  role?: 'dialog' | 'alertdialog';
  /** Accessible name via aria-label (provide either ariaLabel or ariaLabelledBy). */
  ariaLabel?: string;
  /** Accessible name via aria-labelledby referencing a heading element ID inside the dialog. */
  ariaLabelledBy?: string;
  /** Optional aria-describedby referencing a description element ID inside the dialog. */
  ariaDescribedBy?: string;
  /** Whether clicking the backdrop dismisses the dialog (default: true when onClose is provided). */
  closeOnBackdrop?: boolean;
  /** Whether pressing Escape dismisses the dialog (default: true when onClose is provided). */
  closeOnEscape?: boolean;
  /** Use built-in useAnimatedPresence enter/exit transitions (default: false). */
  animated?: boolean;
  /** Exit animation duration in ms when animated=true (default: 140). */
  exitMs?: number;
  /**
   * Optional externally managed AnimationPhase (for components that pair
   * useAnimatedPresence with useRetainedValue so content stays intact during fade-out).
   */
  externalPhase?: AnimationPhase;
  /** Extra CSS class(es) appended to `.modal-backdrop`. */
  backdropClassName?: string;
  /** Inline style for `.modal-backdrop`. */
  backdropStyle?: React.CSSProperties;
  /** CSS class(es) for the dialog card container (default: 'modal-card'). */
  cardClassName?: string;
  /** Inline style for the dialog card container. */
  cardStyle?: React.CSSProperties;
  /** Explicit element ref to receive initial focus on open. */
  initialFocusRef?: React.RefObject<HTMLElement | null>;
  /**
   * Opt-in Tab pass-through for embedded code editors (e.g., SftpEditorModal)
   * so Tab inserts spaces while Escape remains an active exit path (WCAG 2.2 G21).
   */
  allowTabPassThrough?: OverlayEntry['allowTabPassThrough'];
  /** Whether to restore focus to the trigger element on close (default: true). */
  restoreFocus?: boolean;
  /** Optional onKeyDown handler on the dialog card. */
  onKeyDown?: React.KeyboardEventHandler<HTMLDivElement>;
  /** Children or render-prop receiving the current AnimationPhase. */
  children: React.ReactNode | ((phase: AnimationPhase) => React.ReactNode);
}

/**
 * Shared accessible modal Dialog primitive with LIFO overlay stacking,
 * focus trapping, focus restoration, Escape dismissal, and animated presence support.
 */
export const Dialog: React.FC<DialogProps> = ({
  open,
  onClose,
  role = 'dialog',
  ariaLabel,
  ariaLabelledBy,
  ariaDescribedBy,
  closeOnBackdrop = true,
  closeOnEscape = true,
  animated = false,
  exitMs = 140,
  externalPhase,
  backdropClassName = '',
  backdropStyle,
  cardClassName = 'modal-card',
  cardStyle,
  initialFocusRef,
  allowTabPassThrough,
  restoreFocus = true,
  onKeyDown,
  children,
}) => {
  const id = useId();
  const cardRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const allowTabRef = useRef(allowTabPassThrough);
  allowTabRef.current = allowTabPassThrough;

  const internalPresence = useAnimatedPresence(animated ? open : false, { exitMs });

  const hasAnimation = externalPhase !== undefined || animated;
  const phase: AnimationPhase =
    externalPhase !== undefined
      ? externalPhase
      : animated
        ? internalPresence.phase
        : open
          ? 'open'
          : 'closed';
  const mounted =
    externalPhase !== undefined
      ? externalPhase !== 'closed'
      : animated
        ? internalPresence.mounted
        : open;

  const isExiting = phase === 'exiting';
  const isActive = open && mounted && !isExiting;

  useEffect(() => {
    if (!isActive) return;

    previousFocusRef.current =
      typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null;

    const unregister = overlayStack.push({
      id: `dialog-${id}`,
      getContainer: () => cardRef.current,
      modal: true,
      closeOnEscape: closeOnEscape && Boolean(onCloseRef.current),
      onEscape: () => onCloseRef.current?.(),
      allowTabPassThrough: (e) => {
        const opt = allowTabRef.current;
        if (!opt) return false;
        if (typeof opt === 'function') return opt(e);
        const target = e.target as HTMLElement | null;
        if (!target) return false;
        if (target.getAttribute?.('data-allow-tab') === 'true') return true;
        if (target.tagName === 'TEXTAREA') {
          const ta = target as HTMLTextAreaElement;
          return !ta.readOnly && !ta.disabled;
        }
        return false;
      },
    });

    // Move focus inside the dialog after mount/paint so refs and autoFocus settle.
    const rafId =
      typeof requestAnimationFrame === 'function'
        ? requestAnimationFrame(() => {
            focusInitialElement(cardRef.current, initialFocusRef?.current ?? null);
          })
        : null;
    if (rafId === null) {
      focusInitialElement(cardRef.current, initialFocusRef?.current ?? null);
    }

    return () => {
      if (rafId !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafId);
      }
      unregister();
      if (restoreFocus) {
        const prev = previousFocusRef.current;
        previousFocusRef.current = null;
        restoreFocusTarget(prev);
      }
    };
  }, [id, isActive, closeOnEscape, restoreFocus, initialFocusRef]);

  if (!mounted) return null;

  const backdropClasses = [
    'modal-backdrop',
    backdropClassName,
    hasAnimation ? `anim-modal-backdrop is-${phase}` : '',
  ]
    .filter(Boolean)
    .join(' ');

  const cardClasses = [
    cardClassName,
    hasAnimation ? `anim-modal-card is-${phase}` : '',
  ]
    .filter(Boolean)
    .join(' ');

  const mergedBackdropStyle: React.CSSProperties | undefined =
    isExiting || backdropStyle
      ? {
          ...backdropStyle,
          pointerEvents: isExiting ? 'none' : backdropStyle?.pointerEvents,
        }
      : undefined;

  return (
    <div
      className={backdropClasses}
      aria-hidden={isExiting ? 'true' : undefined}
      style={mergedBackdropStyle}
      onMouseDown={(e) => {
        e.stopPropagation();
        if (!isExiting && closeOnBackdrop && onClose && e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={cardRef}
        role={role}
        aria-modal={isExiting ? undefined : 'true'}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
        aria-describedby={ariaDescribedBy}
        tabIndex={-1}
        className={cardClasses}
        style={cardStyle}
        onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={onKeyDown}
      >
        {typeof children === 'function' ? children(phase) : children}
      </div>
    </div>
  );
};

export interface DrawerProps {
  /** Logical open state. */
  open: boolean;
  /** Called when the user dismisses via Escape or click-outside. */
  onClose?: () => void;
  /** Accessible name via aria-label (provide either ariaLabel or ariaLabelledBy). */
  ariaLabel?: string;
  /** Accessible name via aria-labelledby referencing a heading element ID inside the drawer. */
  ariaLabelledBy?: string;
  /** Optional aria-describedby referencing a description element ID. */
  ariaDescribedBy?: string;
  /**
   * Modal mode: when true, sets `aria-modal="true"` and traps Tab navigation inside the drawer.
   * Default: false for non-modal side drawers and popovers.
   */
  modal?: boolean;
  /** Whether pressing Escape dismisses the drawer (default: true when onClose is provided). */
  closeOnEscape?: boolean;
  /** Whether clicking outside the drawer dismisses it (default: false; useful for popovers). */
  closeOnClickOutside?: boolean;
  /** Use built-in useAnimatedPresence enter/exit transitions (default: false). */
  animated?: boolean;
  /** Exit animation duration in ms when animated=true (default: 140). */
  exitMs?: number;
  /** Optional externally managed AnimationPhase (e.g. with useRetainedValue). */
  externalPhase?: AnimationPhase;
  /** CSS class(es) for the drawer root element. */
  className?: string;
  /** Inline style for the drawer root element. */
  style?: React.CSSProperties;
  /** Explicit element ref to receive initial focus on open. */
  initialFocusRef?: React.RefObject<HTMLElement | null>;
  /** Whether to move focus into the drawer on open (default: true). */
  autoFocus?: boolean;
  /** Whether to restore focus to the trigger element on close (default: true). */
  restoreFocus?: boolean;
  /** Whether to stop mousedown propagation on the drawer container (default: true). */
  stopMouseDownPropagation?: boolean;
  /** Children or render-prop receiving the current AnimationPhase. */
  children: React.ReactNode | ((phase: AnimationPhase) => React.ReactNode);
}

/**
 * Shared accessible Drawer / Popover primitive reusing overlayStack,
 * Escape dismissal, accessible naming, animated presence, and focus restoration.
 */
export const Drawer: React.FC<DrawerProps> = ({
  open,
  onClose,
  ariaLabel,
  ariaLabelledBy,
  ariaDescribedBy,
  modal = false,
  closeOnEscape = true,
  closeOnClickOutside = false,
  animated = false,
  exitMs = 140,
  externalPhase,
  className = '',
  style,
  initialFocusRef,
  autoFocus = true,
  restoreFocus = true,
  stopMouseDownPropagation = true,
  children,
}) => {
  const id = useId();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const internalPresence = useAnimatedPresence(animated ? open : false, { exitMs });

  const hasAnimation = externalPhase !== undefined || animated;
  const phase: AnimationPhase =
    externalPhase !== undefined
      ? externalPhase
      : animated
        ? internalPresence.phase
        : open
          ? 'open'
          : 'closed';
  const mounted =
    externalPhase !== undefined
      ? externalPhase !== 'closed'
      : animated
        ? internalPresence.mounted
        : open;

  const isExiting = phase === 'exiting';
  const isActive = open && mounted && !isExiting;

  useEffect(() => {
    if (!isActive) return;

    previousFocusRef.current =
      typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null;

    const unregister = overlayStack.push({
      id: `drawer-${id}`,
      getContainer: () => containerRef.current,
      modal,
      closeOnEscape: closeOnEscape && Boolean(onCloseRef.current),
      onEscape: () => onCloseRef.current?.(),
      onClickOutside:
        closeOnClickOutside && onCloseRef.current
          ? () => onCloseRef.current?.()
          : undefined,
    });

    let rafId: number | null = null;
    if (autoFocus) {
      if (typeof requestAnimationFrame === 'function') {
        rafId = requestAnimationFrame(() => {
          focusInitialElement(containerRef.current, initialFocusRef?.current ?? null);
        });
      } else {
        focusInitialElement(containerRef.current, initialFocusRef?.current ?? null);
      }
    }

    return () => {
      if (rafId !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafId);
      }
      unregister();
      if (restoreFocus) {
        const prev = previousFocusRef.current;
        previousFocusRef.current = null;
        restoreFocusTarget(prev);
      }
    };
  }, [id, isActive, modal, closeOnEscape, closeOnClickOutside, autoFocus, restoreFocus, initialFocusRef]);

  if (!mounted) return null;

  const rootClasses = [
    className,
    hasAnimation && !className.includes(`is-${phase}`) ? `is-${phase}` : '',
  ]
    .filter(Boolean)
    .join(' ');

  const mergedStyle: React.CSSProperties | undefined =
    isExiting || style
      ? {
          ...style,
          pointerEvents: isExiting ? 'none' : style?.pointerEvents,
        }
      : undefined;

  return (
    <div
      ref={containerRef}
      role="dialog"
      aria-modal={modal && !isExiting ? 'true' : undefined}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      aria-describedby={ariaDescribedBy}
      aria-hidden={isExiting ? 'true' : undefined}
      tabIndex={-1}
      className={rootClasses}
      style={mergedStyle}
      onMouseDown={stopMouseDownPropagation ? (e) => e.stopPropagation() : undefined}
    >
      {typeof children === 'function' ? children(phase) : children}
    </div>
  );
};
