import { describe, expect, it } from 'vitest';
import type { CommandHistoryRecord } from '../types';
import {
  computeAutocompleteItems,
  computeGhostSuggestion,
  extractNextGhostSegment,
  resolveAutocompleteMode,
} from './autocomplete';

function makeHist(overrides: Partial<CommandHistoryRecord>): CommandHistoryRecord {
  return {
    id: overrides.id ?? 'h-1',
    command: overrides.command ?? 'cat /etc/hosts',
    hostId: overrides.hostId ?? 'host-es-1',
    cwd: overrides.cwd ?? '/root',
    exitCode: overrides.exitCode === undefined ? 0 : overrides.exitCode,
    durationMs: 12,
    startedAt: '2026-12-21T10:00:00Z',
    source: 'osc1337',
    sessionId: 'sess-1',
    shell: 'bash',
    environment: 'prod',
    ...overrides,
  };
}

describe('computeAutocompleteItems', () => {
  it('suppresses failed (non-zero exit) history on auto-popup and ranks same-cwd exit-0 first', () => {
    const history: CommandHistoryRecord[] = [
      makeHist({
        id: '1',
        command: 'cat /nonexistent/start.sh',
        cwd: '/root',
        exitCode: 1,
      }),
      makeHist({
        id: '2',
        command: 'cat /var/log/es.log',
        cwd: '/var/log',
        exitCode: 0,
      }),
      makeHist({
        id: '3',
        command: 'cat setup-es.sh',
        cwd: '/root',
        exitCode: 0,
      }),
    ];

    const autoItems = computeAutocompleteItems('cat ', history, false, 8, {
      currentCwd: '/root',
    });
    expect(autoItems.map((x) => x.label)).toEqual([
      'cat setup-es.sh',
      'cat /var/log/es.log',
    ]);

    // Manual trigger (Ctrl+Space) still makes the failed command reachable at the bottom
    const manualItems = computeAutocompleteItems('cat ', history, true, 8, {
      currentCwd: '/root',
    });
    expect(manualItems.map((x) => x.label)).toEqual([
      'cat setup-es.sh',
      'cat /var/log/es.log',
      'cat /nonexistent/start.sh',
    ]);
  });

  it('still suggests built-in CLI specs when the current host has zero history', () => {
    const items = computeAutocompleteItems('kubectl get ', [], false, 8);
    expect(items.some((x) => x.kind === 'arg' && x.label === 'pods')).toBe(true);
  });
});

describe('inline ghost suggestions (v0.6.1 UX overhaul)', () => {
  it('resolves legacy autocompleteEnabled booleans cleanly into AutocompleteMode', () => {
    expect(resolveAutocompleteMode({ autocompleteEnabled: true })).toBe('ghost');
    expect(resolveAutocompleteMode({ autocompleteEnabled: false })).toBe('off');
    expect(resolveAutocompleteMode({ autocompleteEnabled: true, autocompleteMode: 'manual' })).toBe(
      'manual',
    );
    expect(resolveAutocompleteMode({ autocompleteEnabled: false, autocompleteMode: 'ghost' })).toBe(
      'ghost',
    );
    expect(resolveAutocompleteMode({ autocompleteMode: 'off' })).toBe('off');
  });

  it('suggests same-cwd exit-0 history, skips failed/multiline/1-char inputs, and avoids trailing-space CLI noise', () => {
    const history: CommandHistoryRecord[] = [
      makeHist({ id: '1', command: 'cd /bad', cwd: '/root', exitCode: 1 }),
      makeHist({ id: '2', command: 'cd /opt/', cwd: '/opt', exitCode: 0 }),
      makeHist({ id: '3', command: 'cd .ssh/', cwd: '/root', exitCode: 0 }),
      makeHist({ id: '4', command: 'echo "a\nb"', cwd: '/root', exitCode: 0 }),
    ];

    // Never flickers on empty or 1-char input
    expect(computeGhostSuggestion('', history, { currentCwd: '/root' })).toBeNull();
    expect(computeGhostSuggestion('c', history, { currentCwd: '/root' })).toBeNull();

    // Picks same-cwd exit-0 history over other-cwd and skips exit-1
    expect(computeGhostSuggestion('cd ', history, { currentCwd: '/root' })).toEqual({
      insertText: '.ssh/',
      fullText: 'cd .ssh/',
      kind: 'hist',
    });

    // Skips multiline history commands
    expect(computeGhostSuggestion('echo ', history, { currentCwd: '/root' })).toBeNull();

    // No history + trailing space -> quiet (does not invent arbitrary flags/args)
    expect(computeGhostSuggestion('cd ', [], { currentCwd: '/root' })).toBeNull();
    expect(computeGhostSuggestion('git ', [], { currentCwd: '/root' })).toBeNull();

    // No history + mid-token (>= 2 chars) -> helpful CLI spec suffix
    expect(computeGhostSuggestion('git st', [], { currentCwd: '/root' })).toEqual({
      insertText: 'atus ',
      fullText: 'status',
      kind: 'sub',
    });
    expect(computeGhostSuggestion('kubectl get po', [], { currentCwd: '/root' })).toEqual({
      insertText: 'ds ',
      fullText: 'pods',
      kind: 'arg',
    });
  });

  it('extracts one word or path segment at a time for Alt+ArrowRight partial accept', () => {
    let rem = 'compose -f docker-compose.yml up -d';
    const words: string[] = [];
    while (rem) {
      const seg = extractNextGhostSegment(rem);
      words.push(seg);
      rem = rem.slice(seg.length);
    }
    expect(words).toEqual(['compose ', '-f ', 'docker-compose.yml ', 'up ', '-d']);

    let pathRem = '/var/log/nginx/error.log';
    const parts: string[] = [];
    while (pathRem) {
      const seg = extractNextGhostSegment(pathRem);
      parts.push(seg);
      pathRem = pathRem.slice(seg.length);
    }
    expect(parts).toEqual(['/var/', 'log/', 'nginx/', 'error.log']);

    expect(extractNextGhostSegment('  --follow -n 50')).toBe('  --follow ');
    expect(extractNextGhostSegment('')).toBe('');
  });
});
