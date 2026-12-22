/**
 * Shared LIFO overlay stack manager for Dialog, Drawer, and Popover primitives.
 *
 * Ensures only the topmost active overlay intercepts Escape and Tab focus trapping,
 * and provides detached-trigger focus restoration fallback.
 */

export const FOCUSABLE_SELECTOR = [
  'a[href]',
  'area[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  'iframe',
  'audio[controls]',
  'video[controls]',
  '[contenteditable]:not([contenteditable="false"])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export const FALLBACK_FOCUS_SELECTOR = [
  '.xterm-helper-textarea',
  '[data-terminal-focus-target]',
  'main [tabindex]:not([tabindex="-1"])',
  'main',
  '#root',
].join(', ');

export interface OverlayEntry {
  id: string;
  getContainer: () => HTMLElement | null;
  modal: boolean;
  closeOnEscape: boolean;
  onEscape?: () => void;
  allowTabPassThrough?: boolean | ((event: KeyboardEvent) => boolean);
  onClickOutside?: (event: MouseEvent) => void;
}

export interface OverlayStack {
  push: (entry: OverlayEntry) => () => void;
  remove: (id: string) => void;
  getTop: () => OverlayEntry | null;
  isTop: (id: string) => boolean;
  size: () => number;
  getEntries: () => readonly OverlayEntry[];
  handleKeyDown: (event: KeyboardEvent) => void;
  handleMouseDown: (event: MouseEvent) => void;
  clear: () => void;
}

/**
 * Checks whether an element is visibly rendered and capable of receiving focus.
 */
export function isElementFocusable(el: HTMLElement | null | undefined): el is HTMLElement {
  if (!el || typeof el.focus !== 'function') return false;
  if ('isConnected' in el && !el.isConnected) return false;
  if ('disabled' in el && Boolean((el as HTMLButtonElement).disabled)) return false;
  if (el.hidden) return false;
  if (el.getAttribute?.('aria-hidden') === 'true') return false;
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    try {
      const style = window.getComputedStyle(el);
      if (style && (style.display === 'none' || style.visibility === 'hidden')) {
        return false;
      }
    } catch {
      // Ignore getComputedStyle errors in synthetic test environments
    }
  }
  return true;
}

/**
 * Returns all focusable descendants within `container` in DOM order.
 */
export function getFocusableElements(container: HTMLElement | null): HTMLElement[] {
  if (!container || typeof container.querySelectorAll !== 'function') return [];
  const nodes = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
  return nodes.filter((el) => isElementFocusable(el));
}

/**
 * Determines whether a Tab key event should bypass the dialog's focus trap
 * (e.g., for embedded code editors like SftpEditorModal where Tab inserts spaces).
 */
export function shouldPassThroughTab(
  allowTabPassThrough: OverlayEntry['allowTabPassThrough'],
  event: KeyboardEvent,
): boolean {
  if (!allowTabPassThrough) return false;
  if (typeof allowTabPassThrough === 'function') {
    return allowTabPassThrough(event);
  }
  const target = event.target as HTMLElement | null;
  if (!target) return false;
  if (target.getAttribute?.('data-allow-tab') === 'true') return true;
  if (target.tagName === 'TEXTAREA') {
    const ta = target as HTMLTextAreaElement;
    return !ta.readOnly && !ta.disabled;
  }
  return false;
}

/**
 * Focuses an element safely without scrolling the viewport.
 */
export function safeFocus(el: HTMLElement | null | undefined): boolean {
  if (!el || typeof el.focus !== 'function') return false;
  if ('isConnected' in el && !el.isConnected) return false;
  try {
    el.focus({ preventScroll: true });
  } catch {
    try {
      el.focus();
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Moves initial focus inside an opened overlay container.
 */
export function focusInitialElement(
  container: HTMLElement | null,
  initialFocusEl?: HTMLElement | null,
  doc: Document | null = typeof document !== 'undefined' ? document : null,
): HTMLElement | null {
  if (!container) return null;

  if (initialFocusEl && isElementFocusable(initialFocusEl)) {
    if (safeFocus(initialFocusEl)) return initialFocusEl;
  }

  // If React autoFocus already placed focus inside the container, keep it.
  const active = (doc?.activeElement as HTMLElement | null) ?? null;
  if (active && active !== container && typeof container.contains === 'function' && container.contains(active)) {
    return active;
  }

  const autoFocusEl =
    typeof container.querySelector === 'function'
      ? container.querySelector<HTMLElement>('[autofocus]')
      : null;
  if (autoFocusEl && isElementFocusable(autoFocusEl)) {
    if (safeFocus(autoFocusEl)) return autoFocusEl;
  }

  const focusables = getFocusableElements(container);
  if (focusables.length > 0 && safeFocus(focusables[0])) {
    return focusables[0];
  }

  if (safeFocus(container)) return container;
  return null;
}

/**
 * Resolves a fallback focus target when the saved trigger element is detached or unmounted.
 */
export function resolveFallbackFocusTarget(
  stack: OverlayStack = overlayStack,
  doc: Document | null = typeof document !== 'undefined' ? document : null,
): HTMLElement | null {
  // 1. If a parent overlay remains on the stack, return focus to it.
  const parent = stack.getTop();
  if (parent) {
    const parentContainer = parent.getContainer();
    if (parentContainer) {
      const parentFocusables = getFocusableElements(parentContainer);
      if (parentFocusables.length > 0) return parentFocusables[0];
      if (isElementFocusable(parentContainer)) return parentContainer;
    }
  }

  // 2. Otherwise fall back to the main terminal pane or nearest focusable container.
  if (doc && typeof doc.querySelector === 'function') {
    const fallback = doc.querySelector<HTMLElement>(FALLBACK_FOCUS_SELECTOR);
    if (fallback && isElementFocusable(fallback)) {
      return fallback;
    }
    if (doc.body && typeof doc.body.focus === 'function') {
      return doc.body;
    }
  }

  return null;
}

/**
 * Restores focus to `previousFocus` if still connected and focusable, otherwise
 * falls back to the parent overlay or main terminal container.
 */
export function restoreFocusTarget(
  previousFocus: HTMLElement | null,
  stack: OverlayStack = overlayStack,
  doc: Document | null = typeof document !== 'undefined' ? document : null,
): HTMLElement | null {
  if (previousFocus && isElementFocusable(previousFocus)) {
    if (safeFocus(previousFocus)) return previousFocus;
  }
  const fallback = resolveFallbackFocusTarget(stack, doc);
  if (fallback) {
    safeFocus(fallback);
  }
  return fallback;
}

/**
 * Creates an isolated LIFO overlay stack instance.
 */
export function createOverlayStack(
  win: Window | null = typeof window !== 'undefined' ? window : null,
  doc: Document | null = typeof document !== 'undefined' ? document : null,
): OverlayStack {
  const entries: OverlayEntry[] = [];
  let listenersAttached = false;

  const getTop = (): OverlayEntry | null =>
    entries.length > 0 ? entries[entries.length - 1] : null;

  const handleKeyDown = (event: KeyboardEvent) => {
    const top = getTop();
    if (!top) return;

    // Ignore IME composition events so cancelling an IME candidate doesn't dismiss overlays.
    if (event.isComposing || event.keyCode === 229) return;

    if (event.key === 'Escape') {
      if (top.closeOnEscape && top.onEscape) {
        event.preventDefault();
        event.stopPropagation();
        top.onEscape();
      }
      return;
    }

    if (event.key === 'Tab' && top.modal) {
      if (shouldPassThroughTab(top.allowTabPassThrough, event)) {
        return;
      }

      const container = top.getContainer();
      if (!container) return;

      const focusables = getFocusableElements(container);
      if (focusables.length === 0) {
        event.preventDefault();
        safeFocus(container);
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = (doc?.activeElement as HTMLElement | null) ?? null;
      const isInside = active !== null && typeof container.contains === 'function' && container.contains(active);

      if (event.shiftKey) {
        if (!isInside || active === first || active === container) {
          event.preventDefault();
          safeFocus(last);
        }
      } else {
        if (!isInside || active === last) {
          event.preventDefault();
          safeFocus(first);
        }
      }
    }
  };

  const handleMouseDown = (event: MouseEvent) => {
    const top = getTop();
    if (!top || !top.onClickOutside) return;
    const container = top.getContainer();
    const target = event.target as Node | null;
    if (container && target && typeof container.contains === 'function' && container.contains(target)) {
      return;
    }
    top.onClickOutside(event);
  };

  const syncListeners = () => {
    if (!win || typeof win.addEventListener !== 'function') return;
    if (entries.length > 0 && !listenersAttached) {
      win.addEventListener('keydown', handleKeyDown, true);
      win.addEventListener('mousedown', handleMouseDown);
      listenersAttached = true;
    } else if (entries.length === 0 && listenersAttached) {
      win.removeEventListener('keydown', handleKeyDown, true);
      win.removeEventListener('mousedown', handleMouseDown);
      listenersAttached = false;
    }
  };

  const remove = (id: string) => {
    const idx = entries.findIndex((e) => e.id === id);
    if (idx !== -1) {
      entries.splice(idx, 1);
      syncListeners();
    }
  };

  const push = (entry: OverlayEntry): (() => void) => {
    const existingIdx = entries.findIndex((e) => e.id === entry.id);
    if (existingIdx !== -1) {
      entries.splice(existingIdx, 1);
    }
    entries.push(entry);
    syncListeners();
    return () => remove(entry.id);
  };

  const clear = () => {
    entries.length = 0;
    syncListeners();
  };

  return {
    push,
    remove,
    getTop,
    isTop: (id: string) => getTop()?.id === id,
    size: () => entries.length,
    getEntries: () => entries,
    handleKeyDown,
    handleMouseDown,
    clear,
  };
}

let overlaySeq = 0;
export function nextOverlayId(prefix = 'overlay'): string {
  overlaySeq += 1;
  return `${prefix}-${overlaySeq}`;
}

export const overlayStack: OverlayStack = createOverlayStack();
