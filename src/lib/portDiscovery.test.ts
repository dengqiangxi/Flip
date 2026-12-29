import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  discoverSessionListeners,
  getCommonPortHint,
  parseTcpListeners,
} from './portDiscovery';
import * as ipc from './ipc';
import type { ClusterTaskReport } from '../types';

vi.mock('./ipc', () => ({
  clusterRunTask: vi.fn(),
}));

describe('portDiscovery', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('parses forwardable IPv4 and IPv6 TCP listeners, deduplicates, sorts, and adds hints', () => {
    const sample = [
      'LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*',
      'LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*',
      'LISTEN 0 128 *:8080 *:*',
      'LISTEN 0 128 [::1]:6379 [::]:*',
      'LISTEN 0 128 [::]:3306 [::]:*',
      'LISTEN 0 128 10.0.0.5:9000 0.0.0.0:*',
      'ESTAB  0 0   127.0.0.1:5432 127.0.0.1:51234',
      'LISTEN 0 128 127.0.0.1:99999 0.0.0.0:*',
    ].join('\n');

    expect(parseTcpListeners(sample)).toEqual([
      { host: '::1', port: 3306, hint: 'MySQL' },
      { host: '127.0.0.1', port: 5432, hint: 'PostgreSQL' },
      { host: '::1', port: 6379, hint: 'Redis' },
      { host: '127.0.0.1', port: 8080, hint: 'HTTP' },
    ]);
    expect(getCommonPortHint(5432)).toBe('PostgreSQL');
    expect(getCommonPortHint(12345)).toBeUndefined();
  });

  it('discovers listeners via exec_only with omitHistory and validates target identity', async () => {
    vi.mocked(ipc.clusterRunTask).mockResolvedValueOnce({
      taskId: 't1',
      command: 'ss -H -ltn',
      createdAt: new Date().toISOString(),
      execModeRequested: 'exec_only',
      strategy: 'parallel',
      privateTask: true,
      summary: {
        total: 1,
        succeeded: 1,
        failed: 0,
        blocked: 0,
        timedOut: 0,
        cancelled: 0,
        unknownOutcome: 0,
        allComplete: true,
        allIdentical: true,
        consensus: 'identical',
        parseStatus: 'not_applicable',
        truncatedHosts: [],
        unknownOutcomeHosts: [],
        outliers: [],
      },
      results: [
        {
          targetKey: 's1',
          hostId: 'h1',
          sessionId: 's1',
          hostLabel: 'web-01',
          environment: 'staging',
          channelUsed: 'exec_only',
          status: 'succeeded',
          exitCode: 0,
          exitSignal: null,
          stdout: 'LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n',
          stderr: '',
          durationMs: 25,
          truncated: false,
          stdoutTruncated: false,
          stderrTruncated: false,
          error: null,
        },
      ],
      structured: null,
    } as unknown as ClusterTaskReport);

    const rows = await discoverSessionListeners('s1', 'h1');
    expect(rows).toEqual([{ host: '127.0.0.1', port: 5432, hint: 'PostgreSQL' }]);
    expect(ipc.clusterRunTask).toHaveBeenCalledWith(
      expect.objectContaining({
        sessionIds: ['s1'],
        command: 'ss -H -ltn',
        omitHistory: true,
        execMode: 'exec_only',
        allowPtyFallback: false,
        onDemandConnect: false,
      }),
    );
  });

  it('rejects mismatched targets or truncated outputs', async () => {
    vi.mocked(ipc.clusterRunTask).mockResolvedValueOnce({
      results: [
        {
          hostId: 'other-host',
          sessionId: 's1',
          status: 'succeeded',
          exitCode: 0,
          stdout: '',
          stderr: '',
          truncated: false,
          stdoutTruncated: false,
        },
      ],
    } as unknown as ClusterTaskReport);

    await expect(discoverSessionListeners('s1', 'h1')).rejects.toThrow(/target changed/i);
  });
});
