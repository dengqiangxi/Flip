import { describe, expect, it } from 'vitest';
import {
  buildClusterLogCommand,
  filterClusterLogLines,
  parseLogTimestamp,
} from './clusterLogs';

describe('clusterLogs', () => {
  it('builds safe journalctl commands with optional time bounds', () => {
    expect(buildClusterLogCommand('')).toBe(
      'journalctl -q --no-pager --utc -o short-iso -n 400',
    );
    const cmd = buildClusterLogCommand(
      '',
      '2026-05-01T10:00:00Z',
      '2026-05-01T10:30:00Z',
    );
    expect(cmd).toContain('--since=@1777629600');
    expect(cmd).toContain('--until=@1777631400');
    // Inverted range must be rejected
    expect(
      buildClusterLogCommand('', '2026-05-01T11:00:00Z', '2026-05-01T10:00:00Z'),
    ).toBeNull();
  });

  it('validates absolute .log paths and rejects traversal or shell injection', () => {
    expect(buildClusterLogCommand('/var/log/nginx/error.log')).toBe(
      "test -f '/var/log/nginx/error.log' && tail -n 400 -- '/var/log/nginx/error.log'",
    );
    expect(buildClusterLogCommand('/var/log/app.log.1')).toBe(
      "test -f '/var/log/app.log.1' && tail -n 400 -- '/var/log/app.log.1'",
    );
    for (const bad of [
      'relative.log',
      '/etc/passwd',
      '/var/log/../etc/shadow.log',
      "/var/log/a.log'; rm -rf /",
      '/var/log/$(whoami).log',
    ]) {
      expect(buildClusterLogCommand(bad)).toBeNull();
    }
  });

  it('parses ISO and Nginx timestamps and merges multi-host lines chronologically', () => {
    expect(Number.isFinite(parseLogTimestamp('2026-05-01T10:01:00Z ERROR 502'))).toBe(true);
    expect(
      Number.isFinite(parseLogTimestamp('127.0.0.1 - [01/May/2026:10:02:00 +0000] "GET /" 502')),
    ).toBe(true);
    expect(Number.isNaN(parseLogTimestamp('plain undated warning'))).toBe(true);

    const batches = [
      {
        hostId: 'h2',
        hostLabel: 'app-02',
        sessionId: 's2',
        text: [
          '2026-05-01T10:03:00Z req=abc-123 status=502 upstream timeout',
          'plain undated 502 line req=abc-123',
        ].join('\n'),
      },
      {
        hostId: 'h1',
        hostLabel: 'app-01',
        sessionId: 's1',
        text: [
          '2026-05-01T10:01:00Z req=abc-123 status=502 bad gateway',
          '2026-05-01T10:02:00Z req=other status=200 ok',
        ].join('\n'),
      },
    ];

    const byReq = filterClusterLogLines(batches, '502', 'abc-123');
    expect(byReq.map((r) => r.hostLabel)).toEqual(['app-01', 'app-02', 'app-02']);

    // Adding a time filter excludes undated lines
    const windowed = filterClusterLogLines(
      batches,
      '502',
      'abc-123',
      '2026-05-01T10:00:00Z',
      '2026-05-01T10:05:00Z',
    );
    expect(windowed.map((r) => r.hostLabel)).toEqual(['app-01', 'app-02']);
  });
});
