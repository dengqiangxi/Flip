import { describe, expect, it } from 'vitest';
import type { CommandHistoryRecord } from '../types';
import { computeAutocompleteItems } from './autocomplete';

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
