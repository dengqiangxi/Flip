import { describe, expect, it } from 'vitest';
import {
  captureShortcutFromEvent,
  DEFAULT_SHORTCUTS,
  formatShortcutDisplay,
  isNativeTerminalControlShortcut,
  matchesShortcut,
  shouldPassShortcutToApp,
} from './shortcuts';

function fakeKeyEvent(init: Partial<KeyboardEvent>): KeyboardEvent {
  return {
    type: 'keydown',
    key: '',
    code: '',
    metaKey: false,
    ctrlKey: false,
    shiftKey: false,
    altKey: false,
    ...init,
  } as KeyboardEvent;
}

describe('keyboard shortcuts', () => {
  it('formats macOS shortcut symbols clearly', () => {
    expect(formatShortcutDisplay(DEFAULT_SHORTCUTS.commandPalette)).toBe('⌘K');
    expect(formatShortcutDisplay(DEFAULT_SHORTCUTS.splitHorizontal)).toBe('⌘⇧D');
    expect(formatShortcutDisplay(DEFAULT_SHORTCUTS.nextTab)).toBe('⌘⇧]');
  });

  it('matches Mod bindings and shifted punctuation keys accurately', () => {
    expect(matchesShortcut(fakeKeyEvent({ key: 'k', metaKey: true }), 'Mod+K')).toBe(true);
    expect(matchesShortcut(fakeKeyEvent({ key: 'k', metaKey: true, shiftKey: true }), 'Mod+K')).toBe(
      false,
    );
    // Shift+] produces '}' on US keyboards
    expect(
      matchesShortcut(fakeKeyEvent({ key: '}', metaKey: true, shiftKey: true }), 'Mod+Shift+]'),
    ).toBe(true);
    expect(
      matchesShortcut(fakeKeyEvent({ key: '{', metaKey: true, shiftKey: true }), 'Mod+Shift+['),
    ).toBe(true);
  });

  it('rejects bare keys without modifiers when capturing', () => {
    expect(captureShortcutFromEvent(fakeKeyEvent({ key: 'k' }))).toBeNull();
    expect(captureShortcutFromEvent(fakeKeyEvent({ key: 'Meta', metaKey: true }))).toBeNull();
    expect(
      captureShortcutFromEvent(fakeKeyEvent({ key: 'b', metaKey: true, shiftKey: true })),
    ).toBe('Mod+Shift+B');
  });

  it('routes custom user shortcuts via shouldPassShortcutToApp while preserving native Ctrl+C/D/R/L', () => {
    // Native terminal control sequences MUST stay in the terminal even if customized
    for (const k of ['c', 'd', 'r', 'l', 'z']) {
      const ev = fakeKeyEvent({ key: k, ctrlKey: true });
      expect(isNativeTerminalControlShortcut(ev)).toBe(true);
      expect(
        shouldPassShortcutToApp(ev, { historySearch: `Ctrl+${k.toUpperCase()}` }),
      ).toBe(false);
    }

    // Rebinding newTab from Mod+T to Alt+N routes Alt+N to app and releases Mod+T
    const custom = { newTab: 'Alt+N' };
    expect(shouldPassShortcutToApp(fakeKeyEvent({ key: 'n', altKey: true }), custom)).toBe(true);
    expect(shouldPassShortcutToApp(fakeKeyEvent({ key: 't', metaKey: true }), custom)).toBe(false);

    // Built-in app shortcuts still pass through on keydown, never on keyup
    expect(shouldPassShortcutToApp(fakeKeyEvent({ key: 'i', metaKey: true }))).toBe(true);
    expect(
      shouldPassShortcutToApp(fakeKeyEvent({ type: 'keyup', key: 'i', metaKey: true })),
    ).toBe(false);
    expect(
      shouldPassShortcutToApp(
        fakeKeyEvent({ key: 'ArrowDown', ctrlKey: true, shiftKey: true }),
      ),
    ).toBe(true);
    expect(
      shouldPassShortcutToApp(
        fakeKeyEvent({ key: 'f', code: 'KeyF', metaKey: true, shiftKey: true }),
      ),
    ).toBe(true);
  });
});
