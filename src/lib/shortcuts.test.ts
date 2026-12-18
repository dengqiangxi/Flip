import { describe, expect, it } from 'vitest';
import {
  captureShortcutFromEvent,
  DEFAULT_SHORTCUTS,
  formatShortcutDisplay,
  matchesShortcut,
} from './shortcuts';

function fakeKeyEvent(init: Partial<KeyboardEvent>): KeyboardEvent {
  return {
    key: '',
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
});
