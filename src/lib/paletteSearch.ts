import { sanitizeAiCommandForInsert } from './aiHelpers';

export type PaletteFilterMode =
  | 'all'
  | 'pane'
  | 'host'
  | 'history'
  | 'live_block'
  | 'snippet'
  | 'action';

export interface ParsedPaletteQuery {
  mode: PaletteFilterMode;
  prefix: '' | '/' | '@' | '!' | '?' | '#' | '>';
  term: string;
}

/**
 * Parse unified ⌘K prefix syntax (v0.3 M2 + v0.5.2 M2):
 * - `/` active panes/tabs in current window
 * - `@` hosts (favorites & recent first, matching owner/purpose/notes)
 * - `!` FTS5 command history
 * - `?` cross-session live command blocks & outputs (tabs, splits, Parked Panes, PiP)
 * - `#` snippets & workspace presets
 * - `>` actions & appearance themes
 */
export function parsePaletteQuery(raw: string): ParsedPaletteQuery {
  const trimmedStart = raw.trimStart();
  if (!trimmedStart) {
    return { mode: 'all', prefix: '', term: '' };
  }
  const head = trimmedStart[0];
  if (head === '/') {
    return { mode: 'pane', prefix: '/', term: trimmedStart.slice(1).trim() };
  }
  if (head === '@') {
    return { mode: 'host', prefix: '@', term: trimmedStart.slice(1).trim() };
  }
  if (head === '!') {
    return { mode: 'history', prefix: '!', term: trimmedStart.slice(1).trim() };
  }
  if (head === '?') {
    return { mode: 'live_block', prefix: '?', term: trimmedStart.slice(1).trim() };
  }
  if (head === '#') {
    return { mode: 'snippet', prefix: '#', term: trimmedStart.slice(1).trim() };
  }
  if (head === '>') {
    return { mode: 'action', prefix: '>', term: trimmedStart.slice(1).trim() };
  }
  return { mode: 'all', prefix: '', term: trimmedStart.trim() };
}

export type PaletteHistoryInsertPlan =
  | { action: 'noop' }
  | {
      action: 'copy_clipboard';
      text: string;
      reason: 'explicit_copy' | 'strict_readonly' | 'no_active_terminal';
    }
  | {
      action: 'paste_confirm';
      text: string;
      lineCount: number;
      byteLength: number;
    }
  | {
      action: 'insert_terminal';
      text: string;
    };

/**
 * Safe history insertion planner for ⌘K (v0.3 M2):
 * - NEVER appends a newline or auto-executes a history command.
 * - On `strict_readonly` terminals or when no terminal is active, falls back to clipboard copy.
 * - Multi-line commands are routed through the Paste Confirmation dialog.
 */
export function planPaletteHistoryInsert(
  rawCommand: string,
  opts: {
    copyOnly?: boolean;
    isStrictReadonly: boolean;
    hasActiveTerminal: boolean;
  },
): PaletteHistoryInsertPlan {
  const plan = sanitizeAiCommandForInsert(rawCommand);
  if (plan.kind === 'empty') {
    return { action: 'noop' };
  }
  if (opts.copyOnly) {
    return { action: 'copy_clipboard', text: plan.text, reason: 'explicit_copy' };
  }
  if (!opts.hasActiveTerminal) {
    return { action: 'copy_clipboard', text: plan.text, reason: 'no_active_terminal' };
  }
  if (opts.isStrictReadonly) {
    return { action: 'copy_clipboard', text: plan.text, reason: 'strict_readonly' };
  }
  if (plan.kind === 'multi_line_confirm') {
    return {
      action: 'paste_confirm',
      text: plan.text,
      lineCount: plan.lineCount,
      byteLength: plan.byteLength,
    };
  }
  return { action: 'insert_terminal', text: plan.text };
}
