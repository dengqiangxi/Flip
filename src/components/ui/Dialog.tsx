import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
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

function registerOverlay(
  entry: OverlayEntry,
  autoFocus: boolean,
  restoreFocus: boolean,
  initialFocusRef?: React.RefObject<HTMLElement | null>,
) {
  const previous = typeof document === 'undefined' ? null : document.activeElement as HTMLElement | null;
  const unregister = overlayStack.push(entry);
  const focus = () => {
    if (overlayStack.isTop(entry.id)) {
      focusInitialElement(entry.getContainer(), initialFocusRef?.current ?? null);
    }
  };
  let frame: number | undefined;
  if (autoFocus) {
    if (typeof requestAnimationFrame === 'function') frame = requestAnimationFrame(focus);
    else focus();
  }

  return () => {
    if (frame !== undefined) cancelAnimationFrame(frame);
    const wasTop = overlayStack.isTop(entry.id);
    unregister();
    if (wasTop && restoreFocus) restoreFocusTarget(previous);
  };
}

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
  /** Use built-in useAnimatedPresence enter/exit transitions (default: true). */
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
  /** Whether the dialog contains unsaved edits that require discard confirmation before closing. */
  dirty?: boolean;
  /** Message shown in the inline discard confirmation banner when dirty is true. */
  confirmDiscardMessage?: string;
  /** Label for the discard confirmation button (default: 'Discard'). */
  confirmDiscardLabel?: string;
  /** Label for the keep-editing button (default: 'Keep Editing'). */
  keepEditingLabel?: string;
  /** Optional onKeyDown handler on the dialog card. */
  onKeyDown?: React.KeyboardEventHandler<HTMLDivElement>;
  /** Children or render-prop receiving the current AnimationPhase and guarded requestClose helper. */
  children: React.ReactNode | ((phase: AnimationPhase, requestClose: () => void) => React.ReactNode);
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
  animated = true,
  exitMs = 140,
  externalPhase,
  backdropClassName = '',
  backdropStyle,
  cardClassName = 'modal-card',
  cardStyle,
  initialFocusRef,
  allowTabPassThrough,
  restoreFocus = true,
  dirty = false,
  confirmDiscardMessage = 'Discard unsaved changes and close?',
  confirmDiscardLabel = 'Discard',
  keepEditingLabel = 'Keep Editing',
  onKeyDown,
  children,
}) => {
  const id = useId();
  const cardRef = useRef<HTMLDivElement | null>(null);
  const [confirmDiscardOpen, setConfirmDiscardOpen] = useState(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const closeOnEscapeRef = useRef(closeOnEscape);
  closeOnEscapeRef.current = closeOnEscape;
  const allowTabRef = useRef(allowTabPassThrough);
  allowTabRef.current = allowTabPassThrough;
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
  const confirmDiscardOpenRef = useRef(confirmDiscardOpen);
  confirmDiscardOpenRef.current = confirmDiscardOpen;

  useEffect(() => {
    if (!open || !dirty) {
      setConfirmDiscardOpen(false);
    }
  }, [open, dirty]);

  const internalPresence = useAnimatedPresence(
    externalPhase === undefined && animated ? open : false,
    { exitMs },
  );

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

  const requestClose = useCallback(() => {
    if (isExiting) return;
    if (dirtyRef.current) {
      setConfirmDiscardOpen(true);
      return;
    }
    onCloseRef.current?.();
  }, [isExiting]);

  const handleEscapeRef = useRef<() => void>(() => {});
  handleEscapeRef.current = () => {
    if (confirmDiscardOpenRef.current) {
      setConfirmDiscardOpen(false);
      return;
    }
    if (dirtyRef.current) {
      setConfirmDiscardOpen(true);
      return;
    }
    onCloseRef.current?.();
  };

  useEffect(() => {
    if (!isActive) return;

    return registerOverlay({
      id: `dialog-${id}`,
      getContainer: () => cardRef.current,
      modal: true,
      get closeOnEscape() {
        return closeOnEscapeRef.current && Boolean(onCloseRef.current);
      },
      onEscape: () => handleEscapeRef.current(),
      get allowTabPassThrough() {
        return allowTabRef.current;
      },
    }, true, restoreFocus, initialFocusRef);
  }, [id, isActive, restoreFocus, initialFocusRef]);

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
        if (
          !isExiting && closeOnBackdrop && onClose && e.target === e.currentTarget &&
          overlayStack.isTop(`dialog-${id}`)
        ) {
          requestClose();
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
        {confirmDiscardOpen && dirty && (closeOnBackdrop || closeOnEscape) && (
          <div
            className="warn-box"
            role="alert"
            style={{
              margin: '10px 14px 0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 10,
              fontSize: 12,
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
              <AlertTriangle size={14} />
              <span>{confirmDiscardMessage}</span>
            </span>
            <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setConfirmDiscardOpen(false)}
              >
                {keepEditingLabel}
              </button>
              <button
                type="button"
                className="btn-danger btn-xs"
                onClick={() => {
                  setConfirmDiscardOpen(false);
                  onCloseRef.current?.();
                }}
              >
                {confirmDiscardLabel}
              </button>
            </div>
          </div>
        )}
        {typeof children === 'function' ? children(phase, requestClose) : children}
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
  /** Use built-in useAnimatedPresence enter/exit transitions (default: true). */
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
  animated = true,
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
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const closeOnEscapeRef = useRef(closeOnEscape);
  closeOnEscapeRef.current = closeOnEscape;

  const internalPresence = useAnimatedPresence(
    externalPhase === undefined && animated ? open : false,
    { exitMs },
  );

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

    return registerOverlay({
      id: `drawer-${id}`,
      getContainer: () => containerRef.current,
      modal,
      get closeOnEscape() {
        return closeOnEscapeRef.current && Boolean(onCloseRef.current);
      },
      onEscape: () => onCloseRef.current?.(),
      onClickOutside:
        closeOnClickOutside && onCloseRef.current
          ? () => onCloseRef.current?.()
          : undefined,
    }, autoFocus, restoreFocus, initialFocusRef);
  }, [id, isActive, modal, closeOnClickOutside, autoFocus, restoreFocus, initialFocusRef]);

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
