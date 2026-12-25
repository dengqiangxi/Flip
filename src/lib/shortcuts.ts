import type { ShortcutSettings } from '../types';

export const DEFAULT_SHORTCUTS: ShortcutSettings = {
  newTab: 'Mod+T',
  closeTab: 'Mod+W',
  commandPalette: 'Mod+K',
  terminalSearch: 'Mod+F',
  settings: 'Mod+,',
  toggleSidebar: 'Mod+B',
  splitVertical: 'Mod+D',
  splitHorizontal: 'Mod+Shift+D',
  historySearch: 'Mod+R',
  nextTab: 'Mod+Shift+]',
  prevTab: 'Mod+Shift+[',
};

export type ShortcutAction = keyof ShortcutSettings;

export const SHORTCUT_ACTIONS: ShortcutAction[] = [
  'commandPalette',
  'newTab',
  'closeTab',
  'splitVertical',
  'splitHorizontal',
  'terminalSearch',
  'historySearch',
  'nextTab',
  'prevTab',
  'toggleSidebar',
  'settings',
];

const SHIFTED_KEY_NORMALIZE: Record<string, string> = {
  '{': '[',
  '}': ']',
  '<': ',',
  '>': '.',
  '?': '/',
  '!': '1',
  '@': '2',
  '#': '3',
  $: '4',
  '%': '5',
  '^': '6',
  '&': '7',
  '*': '8',
  '(': '9',
  ')': '0',
};

function normalizeKeyToken(rawKey: string): string {
  if (!rawKey) return '';
  if (SHIFTED_KEY_NORMALIZE[rawKey]) return SHIFTED_KEY_NORMALIZE[rawKey];
  if (rawKey.length === 1) return rawKey.toUpperCase();
  return rawKey;
}

export function formatShortcutDisplay(binding: string): string {
  if (!binding) return '';
  return binding
    .split('+')
    .map((part) => {
      switch (part.toLowerCase()) {
        case 'mod':
          return '⌘';
        case 'shift':
          return '⇧';
        case 'alt':
          return '⌥';
        case 'ctrl':
          return '⌃';
        default:
          return part.length === 1 ? part.toUpperCase() : part;
      }
    })
    .join('');
}

export function captureShortcutFromEvent(e: KeyboardEvent): string | null {
  if (['Meta', 'Control', 'Shift', 'Alt'].includes(e.key)) {
    return null;
  }
  const parts: string[] = [];
  if (e.metaKey) parts.push('Mod');
  if (e.ctrlKey) parts.push('Ctrl');
  if (e.altKey) parts.push('Alt');
  if (e.shiftKey) parts.push('Shift');
  if (parts.length === 0) return null; // Require at least one modifier
  const k = normalizeKeyToken(e.key);
  if (!k) return null;
  parts.push(k);
  return parts.join('+');
}

export function matchesShortcut(e: KeyboardEvent, binding: string | undefined): boolean {
  if (!binding) return false;
  const parts = binding.split('+').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return false;
  let wantMod = false;
  let wantCtrl = false;
  let wantAlt = false;
  let wantShift = false;
  let wantKey = '';

  for (const part of parts) {
    const low = part.toLowerCase();
    if (low === 'mod') wantMod = true;
    else if (low === 'ctrl') wantCtrl = true;
    else if (low === 'alt') wantAlt = true;
    else if (low === 'shift') wantShift = true;
    else wantKey = normalizeKeyToken(part);
  }
  if (!wantKey) return false;
  if (e.metaKey !== wantMod) return false;
  if (e.ctrlKey !== wantCtrl) return false;
  if (e.altKey !== wantAlt) return false;
  if (e.shiftKey !== wantShift) return false;

  const actualKey = normalizeKeyToken(e.key);
  return actualKey === wantKey;
}

export function findShortcutConflicts(shortcuts: ShortcutSettings): Record<string, ShortcutAction[]> {
  const map: Record<string, ShortcutAction[]> = {};
  for (const act of SHORTCUT_ACTIONS) {
    const b = (shortcuts[act] || '').trim().toLowerCase();
    if (!b) continue;
    if (!map[b]) map[b] = [];
    map[b].push(act);
  }
  const conflicts: Record<string, ShortcutAction[]> = {};
  for (const [k, list] of Object.entries(map)) {
    if (list.length > 1) {
      conflicts[k] = list;
    }
  }
  return conflicts;
}

const NATIVE_TERMINAL_CTRL_KEYS = new Set([
  'c',
  'd',
  'r',
  'l',
  'z',
  'a',
  'e',
  'k',
  'u',
  'w',
]);

/**
 * Bare Control+<letter> sequences that belong natively to the shell / TTY
 * (SIGINT, EOF, reverse-i-search, clear screen, suspend, readline editing).
 */
export function isNativeTerminalControlShortcut(e: KeyboardEvent): boolean {
  return (
    e.ctrlKey &&
    !e.metaKey &&
    !e.altKey &&
    !e.shiftKey &&
    NATIVE_TERMINAL_CTRL_KEYS.has(e.key.toLowerCase())
  );
}

/**
 * Single source of truth deciding whether a keydown inside xterm should be yielded
 * to Flip's global app shortcut dispatcher instead of consumed by the terminal.
 *
 * - Always preserves native terminal control chords (`Ctrl+C/D/R/L/...`).
 * - Honors dynamic user bindings in `settings.shortcuts` (`SHORTCUT_ACTIONS`).
 * - Includes built-in non-configurable app shortcuts (`⌘I`, `⌘⇧F`, `⌘⇧U`, `⌥⌘L`,
 *   `⌃⌘P`, `⌃⇧↓`, `⌘⇧B/E/K/T/Enter`, `⌘±/0`, `⌘1..9`, `⌘[/]`, `⌥⌘Arrow*`).
 */
export function shouldPassShortcutToApp(
  e: KeyboardEvent,
  shortcuts?: Partial<ShortcutSettings> | null,
): boolean {
  if (e.type !== 'keydown') return false;
  if (isNativeTerminalControlShortcut(e)) return false;

  const effective: ShortcutSettings = { ...DEFAULT_SHORTCUTS, ...(shortcuts ?? {}) };
  for (const act of SHORTCUT_ACTIONS) {
    if (matchesShortcut(e, effective[act])) {
      return true;
    }
  }

  const lower = e.key.toLowerCase();

  // Park active pane (`Ctrl+Shift+ArrowDown`)
  if (e.ctrlKey && e.shiftKey && !e.metaKey && !e.altKey && e.key === 'ArrowDown') {
    return true;
  }

  // Broadcast / Batch / Zoom shortcuts accept Meta or Ctrl + Shift
  if ((e.metaKey || e.ctrlKey) && e.shiftKey && !e.altKey) {
    if (lower === 'b' || lower === 'e' || e.key === 'Enter') {
      return true;
    }
  }

  if (!e.metaKey) return false;

  // Built-in Meta shortcuts handled by App.tsx
  if (!e.shiftKey && !e.altKey && !e.ctrlKey) {
    if (
      lower === 'i' ||
      e.key === '[' ||
      e.key === ']' ||
      e.key === '=' ||
      e.key === '+' ||
      e.key === '-' ||
      e.key === '_' ||
      e.key === '0' ||
      (e.key >= '1' && e.key <= '9')
    ) {
      return true;
    }
  }

  if (e.shiftKey && !e.ctrlKey && !e.altKey) {
    if (
      lower === 'k' ||
      lower === 't' ||
      e.code === 'KeyU' ||
      lower === 'u' ||
      e.code === 'KeyF' ||
      lower === 'f'
    ) {
      return true;
    }
  }

  if (e.altKey && !e.ctrlKey && !e.shiftKey) {
    if (e.code === 'KeyL' || lower === 'l' || e.key.startsWith('Arrow')) {
      return true;
    }
  }

  if (e.ctrlKey && !e.shiftKey && !e.altKey) {
    if (e.code === 'KeyP' || lower === 'p') {
      return true;
    }
  }

  return false;
}
