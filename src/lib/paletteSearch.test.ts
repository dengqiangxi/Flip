import { describe, expect, it } from 'vitest';
import { parsePaletteQuery, planPaletteHistoryInsert } from './paletteSearch';

describe('V3-T2: Unified CommandPalette prefix parsing & safe history insert', () => {
  it('parses all five category prefixes and normalizes whitespace', () => {
    expect(parsePaletteQuery('')).toEqual({ mode: 'all', prefix: '', term: '' });
    expect(parsePaletteQuery('  / prod-web ')).toEqual({
      mode: 'pane',
      prefix: '/',
      term: 'prod-web',
    });
    expect(parsePaletteQuery('@payment')).toEqual({
      mode: 'host',
      prefix: '@',
      term: 'payment',
    });
    expect(parsePaletteQuery('!systemctl status')).toEqual({
      mode: 'history',
      prefix: '!',
      term: 'systemctl status',
    });
    expect(parsePaletteQuery('?OOMKilled')).toEqual({
      mode: 'live_block',
      prefix: '?',
      term: 'OOMKilled',
    });
    expect(parsePaletteQuery('#deploy')).toEqual({
      mode: 'snippet',
      prefix: '#',
      term: 'deploy',
    });
    expect(parsePaletteQuery('> theme')).toEqual({
      mode: 'action',
      prefix: '>',
      term: 'theme',
    });
    expect(parsePaletteQuery('nginx -t')).toEqual({
      mode: 'all',
      prefix: '',
      term: 'nginx -t',
    });
  });

  it('strips trailing CR/LF so history selection NEVER auto-executes on Enter', () => {
    const plan = planPaletteHistoryInsert('systemctl status nginx\r\n', {
      isStrictReadonly: false,
      hasActiveTerminal: true,
    });
    expect(plan).toEqual({
      action: 'insert_terminal',
      text: 'systemctl status nginx',
    });
    if (plan.action === 'insert_terminal') {
      expect(plan.text.endsWith('\n')).toBe(false);
      expect(plan.text.endsWith('\r')).toBe(false);
    }
  });

  it('routes multi-line history entries through Paste Confirmation instead of direct input', () => {
    const plan = planPaletteHistoryInsert('cd /opt/app\n./check.sh\n', {
      isStrictReadonly: false,
      hasActiveTerminal: true,
    });
    expect(plan.action).toBe('paste_confirm');
    if (plan.action === 'paste_confirm') {
      expect(plan.lineCount).toBe(2);
      expect(plan.text).toBe('cd /opt/app\n./check.sh');
    }
  });

  it('blocks terminal input on StrictReadonly panes and falls back to clipboard copy', () => {
    const plan = planPaletteHistoryInsert('rm -rf /tmp/demo\n', {
      isStrictReadonly: true,
      hasActiveTerminal: true,
    });
    expect(plan).toEqual({
      action: 'copy_clipboard',
      text: 'rm -rf /tmp/demo',
      reason: 'strict_readonly',
    });
  });

  it('copies to clipboard on Shift+Enter or when no terminal pane is active', () => {
    expect(
      planPaletteHistoryInsert('docker ps', {
        copyOnly: true,
        isStrictReadonly: false,
        hasActiveTerminal: true,
      }),
    ).toEqual({
      action: 'copy_clipboard',
      text: 'docker ps',
      reason: 'explicit_copy',
    });

    expect(
      planPaletteHistoryInsert('docker ps', {
        isStrictReadonly: false,
        hasActiveTerminal: false,
      }),
    ).toEqual({
      action: 'copy_clipboard',
      text: 'docker ps',
      reason: 'no_active_terminal',
    });
  });
});
