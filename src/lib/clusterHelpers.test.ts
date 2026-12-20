import { describe, expect, it } from 'vitest';
import type { ClusterHostResult, ClusterTaskReport, StructuredRow } from '../types';
import {
  diffClusterHostPair,
  filterAndSortStructuredRows,
  getManualRollbackStatusMeta,
  getPatchStatusMeta,
  pickDefaultDiffPair,
  sanitizeCsvCellClient,
  selectAnomalyHostResults,
} from './clusterHelpers';

function mkHost(overrides: Partial<ClusterHostResult>): ClusterHostResult {
  return {
    index: 0,
    targetKey: 'host:1',
    hostId: '1',
    sessionId: null,
    hostLabel: 'node-01',
    environment: 'prod',
    status: 'succeeded',
    channelUsed: 'exec',
    exitCode: 0,
    stdout: 'ok\n',
    stderr: '',
    stdoutTruncated: false,
    stderrTruncated: false,
    truncated: false,
    parseStatus: 'fallback_raw',
    durationMs: 25,
    ...overrides,
  };
}

function mkReport(overrides: Partial<ClusterTaskReport>): ClusterTaskReport {
  return {
    taskId: 'task-1',
    ownerWindow: 'main',
    createdAt: '2026-12-20T00:00:00Z',
    command: 'uptime',
    execMode: 'exec_only',
    privateTask: false,
    summary: {
      targetTotal: 2,
      succeeded: 2,
      failed: 0,
      timedOut: 0,
      truncated: 0,
      unknownOutcome: 0,
      missingExit: 0,
      cancelled: 0,
      skipped: 0,
      blockedByPolicy: 0,
      connectFailed: 0,
      allComplete: true,
      allIdentical: false,
      consensus: 'majority_with_outliers',
      parseStatus: 'fallback_raw',
      strategy: 'parallel',
      abortedByFailFast: false,
    },
    results: [],
    outputGroups: [],
    structured: null,
    outliers: [],
    truncatedHosts: [],
    unknownOutcomeHosts: [],
    ...overrides,
  };
}

describe('clusterHelpers', () => {
  it('selects strict outliers, failed/truncated hosts, and handles fair 2v2 splits', () => {
    const h1 = mkHost({ index: 0, targetKey: 'host:1', hostLabel: 'web-01', stdout: 'v1.2.3' });
    const h2 = mkHost({ index: 1, targetKey: 'host:2', hostLabel: 'web-02', stdout: 'v1.2.3' });
    const h3 = mkHost({ index: 2, targetKey: 'host:3', hostLabel: 'web-03', stdout: 'v1.2.2' });

    const majReport = mkReport({
      results: [h1, h2, h3],
      outliers: ['web-03'],
      outputGroups: [
        {
          count: 2,
          exitCode: 0,
          timedOut: false,
          truncated: false,
          channelUsed: 'exec',
          hosts: ['web-01', 'web-02'],
          sampleOutput: 'v1.2.3',
        },
        {
          count: 1,
          exitCode: 0,
          timedOut: false,
          truncated: false,
          channelUsed: 'exec',
          hosts: ['web-03'],
          sampleOutput: 'v1.2.2',
        },
      ],
    });
    expect(selectAnomalyHostResults(majReport).map((r) => r.hostLabel)).toEqual(['web-03']);

    // Fair 2v2 split: no arbitrary outlier accused; all diverging hosts surface for comparison
    const h4 = mkHost({ index: 3, targetKey: 'host:4', hostLabel: 'web-04', stdout: 'v1.2.2' });
    const splitReport = mkReport({
      summary: { ...majReport.summary, targetTotal: 4, succeeded: 4, consensus: 'split' },
      results: [h1, h2, h3, h4],
      outliers: [],
      outputGroups: [
        {
          count: 2,
          exitCode: 0,
          timedOut: false,
          truncated: false,
          channelUsed: 'exec',
          hosts: ['web-01', 'web-02'],
          sampleOutput: 'v1.2.3',
        },
        {
          count: 2,
          exitCode: 0,
          timedOut: false,
          truncated: false,
          channelUsed: 'exec',
          hosts: ['web-03', 'web-04'],
          sampleOutput: 'v1.2.2',
        },
      ],
    });
    expect(selectAnomalyHostResults(splitReport)).toHaveLength(4);
    const pair = pickDefaultDiffPair(splitReport);
    expect(pair).toEqual({ baseTargetKey: 'host:1', compareTargetKey: 'host:3' });

    const diff = diffClusterHostPair(h1, h3);
    expect(diff).not.toBeNull();
    expect(diff?.removed).toBe(1);
    expect(diff?.added).toBe(1);
  });

  it('sorts numeric units/percentages and filters anomalies on structured tables', () => {
    const rows: StructuredRow[] = [
      {
        hostLabel: 'prod-01',
        targetKey: 'host:1',
        environment: 'prod',
        severity: 'normal',
        cells: ['/', '512 MiB', '45%'],
      },
      {
        hostLabel: 'prod-02',
        targetKey: 'host:2',
        environment: 'prod',
        severity: 'danger',
        anomalyReason: 'Disk /data at 94%',
        cells: ['/data', '2.0 GiB', '94%'],
      },
      {
        hostLabel: 'prod-03',
        targetKey: 'host:3',
        environment: 'prod',
        severity: 'warn',
        anomalyReason: 'Disk /var at 82%',
        cells: ['/var', '100 MiB', '82%'],
      },
    ];

    const bySizeDesc = filterAndSortStructuredRows(rows, '', false, 1, 'desc', true);
    expect(bySizeDesc.map((r) => r.hostLabel)).toEqual(['prod-02', 'prod-01', 'prod-03']);

    const byPctAsc = filterAndSortStructuredRows(rows, '', true, 2, 'asc', true);
    expect(byPctAsc.map((r) => r.hostLabel)).toEqual(['prod-03', 'prod-02']);
  });

  it('neutralizes spreadsheet formula injection in CSV cells', () => {
    expect(sanitizeCsvCellClient("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(sanitizeCsvCellClient('+SUM(A1:A2)')).toBe("'+SUM(A1:A2)");
    expect(sanitizeCsvCellClient(' -1+1')).toBe("' -1+1");
    expect(sanitizeCsvCellClient('@evil')).toBe("'@evil");
    expect(sanitizeCsvCellClient('\t123')).toBe("'\t123");
    expect(sanitizeCsvCellClient('a,b"c')).toBe('"a,b""c"');
    expect(sanitizeCsvCellClient('prod-01')).toBe('prod-01');
  });

  it('maps M5 patch and manual rollback statuses accurately', () => {
    expect(getPatchStatusMeta('patched').tone).toBe('ok');
    expect(getPatchStatusMeta('replace_outcome_unknown').tone).toBe('danger');
    expect(getPatchStatusMeta('verify_outcome_unknown').tone).toBe('warn');
    expect(getPatchStatusMeta('rollback_aborted_conflict').tone).toBe('danger');
    expect(getManualRollbackStatusMeta('rolled_back').tone).toBe('ok');
    expect(getManualRollbackStatusMeta('rollback_aborted_conflict').tone).toBe('danger');
    expect(getManualRollbackStatusMeta('blocked_by_policy').tone).toBe('danger');
  });
});
