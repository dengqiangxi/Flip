import { describe, expect, it, vi } from 'vitest';
import {
  createOverlayStack,
  focusInitialElement,
  restoreFocusTarget,
  type OverlayEntry,
} from './overlayStack';

interface MockElementOptions {
  tagName?: string;
  disabled?: boolean;
  readOnly?: boolean;
  hidden?: boolean;
  isConnected?: boolean;
  attrs?: Record<string, string>;
  children?: MockElement[];
  autofocus?: boolean;
}

interface MockElement {
  tagName: string;
  disabled: boolean;
  readOnly: boolean;
  hidden: boolean;
  isConnected: boolean;
  focused: boolean;
  focusCount: number;
  children: MockElement[];
  attrs: Record<string, string>;
  focus: () => void;
  contains: (target: unknown) => boolean;
  getAttribute: (name: string) => string | null;
  querySelectorAll: (selector: string) => MockElement[];
  querySelector: (selector: string) => MockElement | null;
}

function createMockDoc() {
  const doc = {
    activeElement: null as MockElement | null,
    body: null as MockElement | null,
    fallbackTarget: null as MockElement | null,
    querySelector: (_selector: string) => doc.fallbackTarget,
  };
  return doc;
}

function createMockElement(
  doc: ReturnType<typeof createMockDoc>,
  opts: MockElementOptions = {},
): MockElement {
  const el: MockElement = {
    tagName: (opts.tagName ?? 'DIV').toUpperCase(),
    disabled: opts.disabled ?? false,
    readOnly: opts.readOnly ?? false,
    hidden: opts.hidden ?? false,
    isConnected: opts.isConnected ?? true,
    focused: false,
    focusCount: 0,
    children: opts.children ?? [],
    attrs: {
      ...(opts.autofocus ? { autofocus: '' } : {}),
      ...(opts.attrs ?? {}),
    },
    focus() {
      if (!el.isConnected) return;
      if (doc.activeElement) doc.activeElement.focused = false;
      doc.activeElement = el;
      el.focused = true;
      el.focusCount += 1;
    },
    contains(target: unknown): boolean {
      if (target === el) return true;
      return el.children.some((c) => c.contains(target));
    },
    getAttribute(name: string) {
      return Object.prototype.hasOwnProperty.call(el.attrs, name) ? el.attrs[name] : null;
    },
    querySelectorAll(_selector: string): MockElement[] {
      const result: MockElement[] = [];
      const walk = (node: MockElement) => {
        for (const child of node.children) {
          if (
            ['BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'A'].includes(child.tagName) ||
            (child.attrs.tabindex !== undefined && child.attrs.tabindex !== '-1')
          ) {
            result.push(child);
          }
          walk(child);
        }
      };
      walk(el);
      return result;
    },
    querySelector(selector: string): MockElement | null {
      if (selector === '[autofocus]') {
        const walk = (node: MockElement): MockElement | null => {
          for (const child of node.children) {
            if (child.getAttribute('autofocus') !== null) return child;
            const found = walk(child);
            if (found) return found;
          }
          return null;
        };
        return walk(el);
      }
      return null;
    },
  };
  return el;
}

function createKeyEvent(
  key: string,
  opts: { shiftKey?: boolean; isComposing?: boolean; keyCode?: number; target?: unknown } = {},
) {
  let defaultPrevented = false;
  let propagationStopped = false;
  const event = {
    key,
    shiftKey: opts.shiftKey ?? false,
    isComposing: opts.isComposing ?? false,
    keyCode: opts.keyCode ?? 0,
    target: opts.target ?? null,
    get defaultPrevented() {
      return defaultPrevented;
    },
    get propagationStopped() {
      return propagationStopped;
    },
    preventDefault() {
      defaultPrevented = true;
    },
    stopPropagation() {
      propagationStopped = true;
    },
  };
  return event;
}

describe('overlayStack LIFO management and focus trapping', () => {
  it('handles Escape on single dialog and detaches window listeners when empty', () => {
    const doc = createMockDoc();
    const listeners = new Map<string, Set<Function>>();
    const mockWin = {
      addEventListener: vi.fn((type: string, fn: Function) => {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type)!.add(fn);
      }),
      removeEventListener: vi.fn((type: string, fn: Function) => {
        listeners.get(type)?.delete(fn);
      }),
    };

    const stack = createOverlayStack(mockWin as unknown as Window, doc as unknown as Document);
    const onEscape = vi.fn();
    const container = createMockElement(doc);

    const remove = stack.push({
      id: 'dlg-1',
      getContainer: () => container as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
      onEscape,
    });

    expect(stack.size()).toBe(1);
    expect(stack.isTop('dlg-1')).toBe(true);
    expect(mockWin.addEventListener).toHaveBeenCalledTimes(2);

    const esc = createKeyEvent('Escape');
    stack.handleKeyDown(esc as unknown as KeyboardEvent);
    expect(onEscape).toHaveBeenCalledTimes(1);
    expect(esc.defaultPrevented).toBe(true);
    expect(esc.propagationStopped).toBe(true);

    remove();
    expect(stack.size()).toBe(0);
    expect(mockWin.removeEventListener).toHaveBeenCalledTimes(2);
  });

  it('intercepts Escape only on the topmost overlay in nested stacks', () => {
    const doc = createMockDoc();
    const stack = createOverlayStack(null, doc as unknown as Document);

    const parentBtn = createMockElement(doc, { tagName: 'BUTTON' });
    const parentContainer = createMockElement(doc, { children: [parentBtn] });
    const childBtn = createMockElement(doc, { tagName: 'BUTTON' });
    const childContainer = createMockElement(doc, { children: [childBtn] });

    const onParentEscape = vi.fn();
    const onChildEscape = vi.fn();

    const removeParent = stack.push({
      id: 'parent',
      getContainer: () => parentContainer as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
      onEscape: onParentEscape,
    });

    const removeChild = stack.push({
      id: 'child',
      getContainer: () => childContainer as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
      onEscape: onChildEscape,
    });

    expect(stack.isTop('child')).toBe(true);
    expect(stack.isTop('parent')).toBe(false);

    // First Escape closes only child
    stack.handleKeyDown(createKeyEvent('Escape') as unknown as KeyboardEvent);
    expect(onChildEscape).toHaveBeenCalledTimes(1);
    expect(onParentEscape).toHaveBeenCalledTimes(0);

    // Pop child -> parent becomes topmost
    removeChild();
    expect(stack.isTop('parent')).toBe(true);

    // Second Escape closes parent
    stack.handleKeyDown(createKeyEvent('Escape') as unknown as KeyboardEvent);
    expect(onParentEscape).toHaveBeenCalledTimes(1);

    removeParent();
  });

  it('ignores Escape during IME composition', () => {
    const doc = createMockDoc();
    const stack = createOverlayStack(null, doc as unknown as Document);
    const onEscape = vi.fn();
    const container = createMockElement(doc);

    stack.push({
      id: 'ime-dlg',
      getContainer: () => container as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
      onEscape,
    });

    stack.handleKeyDown(createKeyEvent('Escape', { isComposing: true }) as unknown as KeyboardEvent);
    stack.handleKeyDown(createKeyEvent('Escape', { keyCode: 229 }) as unknown as KeyboardEvent);
    expect(onEscape).not.toHaveBeenCalled();
  });

  it('traps Tab and Shift+Tab inside modal dialogs', () => {
    const doc = createMockDoc();
    const stack = createOverlayStack(null, doc as unknown as Document);

    const btn1 = createMockElement(doc, { tagName: 'BUTTON' });
    const btn2 = createMockElement(doc, { tagName: 'BUTTON' });
    const btn3 = createMockElement(doc, { tagName: 'BUTTON' });
    const container = createMockElement(doc, { children: [btn1, btn2, btn3] });

    stack.push({
      id: 'trap-dlg',
      getContainer: () => container as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
    });

    // Focus last element -> Tab wraps to first
    btn3.focus();
    const tabForward = createKeyEvent('Tab');
    stack.handleKeyDown(tabForward as unknown as KeyboardEvent);
    expect(tabForward.defaultPrevented).toBe(true);
    expect(doc.activeElement).toBe(btn1);

    // Focus first element -> Shift+Tab wraps to last
    const tabBack = createKeyEvent('Tab', { shiftKey: true });
    stack.handleKeyDown(tabBack as unknown as KeyboardEvent);
    expect(tabBack.defaultPrevented).toBe(true);
    expect(doc.activeElement).toBe(btn3);

    // Focus middle element -> Tab does not prevent default (browser moves naturally)
    btn2.focus();
    const tabMid = createKeyEvent('Tab');
    stack.handleKeyDown(tabMid as unknown as KeyboardEvent);
    expect(tabMid.defaultPrevented).toBe(false);
  });

  it('supports Tab pass-through in editable textareas while keeping Escape active', () => {
    const doc = createMockDoc();
    const stack = createOverlayStack(null, doc as unknown as Document);

    const saveBtn = createMockElement(doc, { tagName: 'BUTTON' });
    const editorTextarea = createMockElement(doc, { tagName: 'TEXTAREA', readOnly: false });
    const container = createMockElement(doc, { children: [saveBtn, editorTextarea] });
    const onEscape = vi.fn();

    stack.push({
      id: 'editor-dlg',
      getContainer: () => container as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
      onEscape,
      allowTabPassThrough: true,
    });

    // Tab inside editable textarea is NOT trapped
    editorTextarea.focus();
    const tabInEditor = createKeyEvent('Tab', { target: editorTextarea });
    stack.handleKeyDown(tabInEditor as unknown as KeyboardEvent);
    expect(tabInEditor.defaultPrevented).toBe(false);

    // Escape inside editable textarea STILL dismisses the dialog
    const escInEditor = createKeyEvent('Escape', { target: editorTextarea });
    stack.handleKeyDown(escInEditor as unknown as KeyboardEvent);
    expect(escInEditor.defaultPrevented).toBe(true);
    expect(onEscape).toHaveBeenCalledTimes(1);

    // When textarea is readonly, Tab IS trapped normally
    editorTextarea.readOnly = true;
    const tabReadOnly = createKeyEvent('Tab', { target: editorTextarea });
    stack.handleKeyDown(tabReadOnly as unknown as KeyboardEvent);
    expect(tabReadOnly.defaultPrevented).toBe(true);
    expect(doc.activeElement).toBe(saveBtn);
  });

  it('restores focus to trigger element, or falls back to parent overlay or terminal pane when detached', () => {
    const doc = createMockDoc();
    const stack = createOverlayStack(null, doc as unknown as Document);

    const trigger = createMockElement(doc, { tagName: 'BUTTON', isConnected: true });
    const terminalFallback = createMockElement(doc, { tagName: 'TEXTAREA', isConnected: true });
    doc.fallbackTarget = terminalFallback;

    // 1. Connected trigger -> restores to trigger
    const restored1 = restoreFocusTarget(
      trigger as unknown as HTMLElement,
      stack,
      doc as unknown as Document,
    );
    expect(restored1).toBe(trigger);
    expect(doc.activeElement).toBe(trigger);

    // 2. Detached trigger with parent overlay on stack -> restores to parent overlay control
    trigger.isConnected = false;
    const parentBtn = createMockElement(doc, { tagName: 'BUTTON' });
    const parentContainer = createMockElement(doc, { children: [parentBtn] });
    const removeParent = stack.push({
      id: 'parent',
      getContainer: () => parentContainer as unknown as HTMLElement,
      modal: true,
      closeOnEscape: true,
    });

    const restored2 = restoreFocusTarget(
      trigger as unknown as HTMLElement,
      stack,
      doc as unknown as Document,
    );
    expect(restored2).toBe(parentBtn);
    expect(doc.activeElement).toBe(parentBtn);

    // 3. Detached trigger with empty stack -> falls back to terminal/main target
    removeParent();
    const restored3 = restoreFocusTarget(
      trigger as unknown as HTMLElement,
      stack,
      doc as unknown as Document,
    );
    expect(restored3).toBe(terminalFallback);
    expect(doc.activeElement).toBe(terminalFallback);
  });

  it('handles non-modal drawer click-outside without trapping Tab', () => {
    const doc = createMockDoc();
    const stack = createOverlayStack(null, doc as unknown as Document);

    const insideBtn = createMockElement(doc, { tagName: 'BUTTON' });
    const drawerContainer = createMockElement(doc, { children: [insideBtn] });
    const outsideEl = createMockElement(doc, { tagName: 'DIV' });
    const onClickOutside = vi.fn();

    const entry: OverlayEntry = {
      id: 'popover-1',
      getContainer: () => drawerContainer as unknown as HTMLElement,
      modal: false,
      closeOnEscape: true,
      onClickOutside,
    };
    stack.push(entry);

    // Tab is NOT trapped for non-modal drawer
    insideBtn.focus();
    const tabEvt = createKeyEvent('Tab');
    stack.handleKeyDown(tabEvt as unknown as KeyboardEvent);
    expect(tabEvt.defaultPrevented).toBe(false);

    // Click inside does NOT dismiss
    stack.handleMouseDown({ target: insideBtn } as unknown as MouseEvent);
    expect(onClickOutside).not.toHaveBeenCalled();

    // Click outside DOES dismiss
    stack.handleMouseDown({ target: outsideEl } as unknown as MouseEvent);
    expect(onClickOutside).toHaveBeenCalledTimes(1);
  });

  it('moves initial focus to explicit target, autofocus, first focusable, or container', () => {
    const doc = createMockDoc();
    const btn1 = createMockElement(doc, { tagName: 'BUTTON' });
    const autoInput = createMockElement(doc, { tagName: 'INPUT', autofocus: true });
    const explicitBtn = createMockElement(doc, { tagName: 'BUTTON' });
    const container = createMockElement(doc, { children: [btn1, autoInput, explicitBtn] });

    // Explicit initial target wins
    expect(
      focusInitialElement(
        container as unknown as HTMLElement,
        explicitBtn as unknown as HTMLElement,
        doc as unknown as Document,
      ),
    ).toBe(explicitBtn);

    // Otherwise [autofocus] wins
    doc.activeElement = null;
    expect(
      focusInitialElement(container as unknown as HTMLElement, null, doc as unknown as Document),
    ).toBe(autoInput);

    // Empty container falls back to container itself
    doc.activeElement = null;
    const emptyContainer = createMockElement(doc);
    expect(
      focusInitialElement(
        emptyContainer as unknown as HTMLElement,
        null,
        doc as unknown as Document,
      ),
    ).toBe(emptyContainer);
  });
});
