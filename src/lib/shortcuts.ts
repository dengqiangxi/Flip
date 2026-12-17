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
