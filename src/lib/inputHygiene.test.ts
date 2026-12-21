import { describe, expect, it } from 'vitest';
import { applyInputHygiene, installGlobalInputHygiene } from './inputHygiene';

function createFakeElement(tag: string, attrs: Record<string, string> = {}): Element {
  const map = new Map<string, string>(Object.entries(attrs));
  const el = {
    tagName: tag.toUpperCase(),
    spellcheck: true,
    getAttribute(name: string) {
      return map.has(name) ? (map.get(name) ?? null) : null;
    },
    setAttribute(name: string, value: string) {
      map.set(name, value);
    },
    hasAttribute(name: string) {
      return map.has(name);
    },
    querySelectorAll() {
      return [];
    },
  };
  return el as unknown as Element;
}

describe('inputHygiene', () => {
  it('disables autocorrect, autocapitalize, spellcheck, and default autocomplete on text inputs and textareas', () => {
    const input = createFakeElement('input');
    applyInputHygiene(input);
    expect(input.getAttribute('autocorrect')).toBe('off');
    expect(input.getAttribute('autocapitalize')).toBe('off');
    expect(input.getAttribute('spellcheck')).toBe('false');
    expect((input as unknown as { spellcheck: boolean }).spellcheck).toBe(false);
    expect(input.getAttribute('autocomplete')).toBe('off');

    const textarea = createFakeElement('textarea');
    applyInputHygiene(textarea);
    expect(textarea.getAttribute('autocorrect')).toBe('off');
    expect(textarea.getAttribute('autocapitalize')).toBe('off');
    expect(textarea.getAttribute('spellcheck')).toBe('false');
    expect(textarea.getAttribute('autocomplete')).toBe('off');
  });

  it('preserves explicit autocomplete attributes and skips non-text inputs or opt-in elements', () => {
    const pw = createFakeElement('input', { type: 'password', autocomplete: 'current-password' });
    applyInputHygiene(pw);
    expect(pw.getAttribute('autocorrect')).toBe('off');
    expect(pw.getAttribute('spellcheck')).toBe('false');
    expect(pw.getAttribute('autocomplete')).toBe('current-password');

    const checkbox = createFakeElement('input', { type: 'checkbox' });
    applyInputHygiene(checkbox);
    expect(checkbox.getAttribute('autocorrect')).toBeNull();

    const optedIn = createFakeElement('textarea', { 'data-allow-autocorrect': 'true' });
    applyInputHygiene(optedIn);
    expect(optedIn.getAttribute('autocorrect')).toBeNull();
  });

  it('applies to focusin events through installGlobalInputHygiene', () => {
    const listeners = new Map<string, EventListener>();
    const fakeDoc = {
      documentElement: null,
      addEventListener(type: string, fn: EventListener) {
        listeners.set(type, fn);
      },
      removeEventListener(type: string) {
        listeners.delete(type);
      },
    } as unknown as Document;

    const cleanup = installGlobalInputHygiene(fakeDoc);
    expect(listeners.has('focusin')).toBe(true);
    cleanup();
    expect(listeners.has('focusin')).toBe(false);
  });
});
