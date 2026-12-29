import { describe, expect, it } from 'vitest';
import type { ClusterBaselineRecord, ClusterTaskReport, StructuredTable } from '../types';
import {
  buildClusterBaselinePayload,
  diffClusterBaseline,
  formatClusterBaselineDiffMarkdown,
} from './clusterBaseline';

function makeDockerTable(rows: StructuredTable['rows'], skipped: string[] = []): StructuredTable {
  return {
    lens: 'docker_ps',
    title: 'Containers (docker ps)',
    columns: [
      { key: 'name', label: 'Name', align: 'left', numeric: false },
      { key: 'image', label: 'Image', align: 'left', numeric: false },
      { key: 'state', label: 'State', align: 'left', numeric: false },
      { key: 'status', label: 'Status', align: 'left', numeric: false },
    ],
    rows,
    parsedHostCount: 2,
    fallbackHostCount: 0,
    skippedIncompleteHosts: skipped,
    anomalyRowCount: 0,
  };
}

function makeReport(
  structured: StructuredTable,
  results: ClusterTaskReport['results'],
): ClusterTaskReport {
  return {
    taskId: 'task-1',
    ownerWindow: 'main',
    createdAt: '2026-12-29T10:00:00Z',
    command: "docker ps -a --format '{{json .}}'",
    execMode: 'exec_only',
    privateTask: false,
    summary: {
      targetTotal: results.length,
      succeeded: results.filter((r) => r.status === 'succeeded').length,
      failed: results.filter((r) => r.status !== 'succeeded').length,
      timedOut: 0,
      truncated: results.filter((r) => r.truncated).length,
      unknownOutcome: 0,
      missingExit: 0,
      cancelled: 0,
      skipped: 0,
      blockedByPolicy: 0,
      connectFailed: 0,
      allComplete: results.every((r) => r.status === 'succeeded' && !r.truncated),
      allIdentical: false,
      consensus: 'split',
      parseStatus: 'parsed',
      strategy: 'parallel',
      abortedByFailFast: false,
    },
    results,
    outputGroups: [],
    structured,
    outliers: [],
    truncatedHosts: [],
    unknownOutcomeHosts: [],
  };
}

function makeHostResult(
  hostId: string,
  hostLabel: string,
  overrides: Partial<ClusterTaskReport['results'][number]> = {},
): ClusterTaskReport['results'][number] {
  return {
    index: 0,
    targetKey: `host:${hostId}`,
    hostId,
    sessionId: null,
    hostLabel,
    environment: 'prod',
    status: 'succeeded',
    channelUsed: 'exec',
    exitCode: 0,
    stdout: '',
    stderr: '',
    stdoutTruncated: false,
    stderrTruncated: false,
    truncated: false,
    parseStatus: 'parsed',
    durationMs: 120,
    ...overrides,
  };
}

describe('clusterBaseline diff engine', () => {
  it('detects added, removed, changed (cell-level), and unchanged rows across hosts', () => {
    const baseReport = makeReport(
      makeDockerTable([
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'normal',
          cells: ['api', 'app:1.0.0', 'running', 'Up 5 days'],
        },
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'normal',
          cells: ['redis', 'redis:7', 'running', 'Up 5 days'],
        },
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'normal',
          cells: ['legacy-worker', 'worker:0.9', 'running', 'Up 5 days'],
        },
      ]),
      [makeHostResult('h1', 'web-01')],
    );

    const baseline: ClusterBaselineRecord = {
      id: 'base-1',
      name: 'Pre-Deploy Golden',
      command: baseReport.command,
      lensKind: 'docker_ps',
      hostCount: 1,
      rowCount: 3,
      createdAt: '2026-12-29T09:00:00Z',
      updatedAt: '2026-12-29T09:00:00Z',
      payload: buildClusterBaselinePayload(baseReport),
    };

    const currentReport = makeReport(
      makeDockerTable([
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'normal',
          cells: ['api', 'app:1.1.0', 'running', 'Up 2 minutes'],
        },
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'normal',
          cells: ['redis', 'redis:7', 'running', 'Up 5 days'],
        },
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'warn',
          cells: ['metrics-sidecar', 'prom:2.50', 'running', 'Up 1 minute'],
        },
      ]),
      [makeHostResult('h1', 'web-01')],
    );

    const diff = diffClusterBaseline(baseline, currentReport);
    expect(diff.lensMatch).toBe(true);
    expect(diff.summary).toEqual({
      comparedHosts: 1,
      added: 1,
      removed: 1,
      changed: 1,
      unchanged: 1,
      totalDrifts: 3,
    });

    const changedRow = diff.rows.find((r) => r.status === 'changed');
    expect(changedRow?.rowIdentity).toBe('api');
    expect(changedRow?.changedCells).toEqual([
      { colIndex: 1, columnKey: 'image', columnLabel: 'Image', before: 'app:1.0.0', after: 'app:1.1.0' },
      { colIndex: 3, columnKey: 'status', columnLabel: 'Status', before: 'Up 5 days', after: 'Up 2 minutes' },
    ]);

    const addedRow = diff.rows.find((r) => r.status === 'added');
    expect(addedRow?.rowIdentity).toBe('metrics-sidecar');

    const removedRow = diff.rows.find((r) => r.status === 'removed');
    expect(removedRow?.rowIdentity).toBe('legacy-worker');

    const md = formatClusterBaselineDiffMarkdown(diff);
    expect(md).toContain('# Cluster Baseline Drift Report: Pre-Deploy Golden');
    expect(md).toContain('app:1.0.0 -> app:1.1.0');
    expect(md).toContain('ADDED');
    expect(md).toContain('REMOVED');
  });

  it('excludes truncated/failed hosts so incomplete runs never fabricate false drift', () => {
    const baseReport = makeReport(
      makeDockerTable([
        {
          hostLabel: 'web-01',
          targetKey: 'host:h1',
          environment: 'prod',
          severity: 'normal',
          cells: ['api', 'app:1.0.0', 'running', 'Up 5 days'],
        },
        {
          hostLabel: 'web-02',
          targetKey: 'host:h2',
          environment: 'prod',
          severity: 'normal',
          cells: ['api', 'app:1.0.0', 'running', 'Up 5 days'],
        },
      ]),
      [makeHostResult('h1', 'web-01'), makeHostResult('h2', 'web-02')],
    );

    const baseline: ClusterBaselineRecord = {
      id: 'base-2',
      name: 'Two-Node Baseline',
      command: baseReport.command,
      lensKind: 'docker_ps',
      hostCount: 2,
      rowCount: 2,
      createdAt: '2026-12-29T09:00:00Z',
      updatedAt: '2026-12-29T09:00:00Z',
      payload: buildClusterBaselinePayload(baseReport),
    };

    // web-02 was truncated in current run and web-03 is newly added
    const currentReport = makeReport(
      makeDockerTable(
        [
          {
            hostLabel: 'web-01',
            targetKey: 'host:h1',
            environment: 'prod',
            severity: 'normal',
            cells: ['api', 'app:1.0.0', 'running', 'Up 5 days'],
          },
          {
            hostLabel: 'web-03',
            targetKey: 'host:h3',
            environment: 'prod',
            severity: 'normal',
            cells: ['api', 'app:1.0.0', 'running', 'Up 1 day'],
          },
        ],
        ['web-02'],
      ),
      [
        makeHostResult('h1', 'web-01'),
        makeHostResult('h2', 'web-02', { truncated: true, parseStatus: 'skipped_incomplete' }),
        makeHostResult('h3', 'web-03'),
      ],
    );

    const diff = diffClusterBaseline(baseline, currentReport);
    expect(diff.summary.comparedHosts).toBe(1);
    expect(diff.summary.totalDrifts).toBe(0);
    expect(diff.incompleteHosts).toEqual([
      { hostKey: 'host:h2', hostLabel: 'web-02', reason: 'incomplete_in_current' },
    ]);
    expect(diff.missingInBaselineHosts).toEqual(['web-03']);
  });

  it('rejects mismatched lenses cleanly', () => {
    const baseReport = makeReport(makeDockerTable([]), [makeHostResult('h1', 'web-01')]);
    const baseline: ClusterBaselineRecord = {
      id: 'base-3',
      name: 'Docker Base',
      command: baseReport.command,
      lensKind: 'docker_ps',
      hostCount: 1,
      rowCount: 0,
      createdAt: '2026-12-29T09:00:00Z',
      updatedAt: '2026-12-29T09:00:00Z',
      payload: buildClusterBaselinePayload(baseReport),
    };
    const diskReport = makeReport(
      {
        lens: 'disk_usage',
        title: 'Disk Usage (df)',
        columns: [{ key: 'mount', label: 'Mount', align: 'left', numeric: false }],
        rows: [],
        parsedHostCount: 1,
        fallbackHostCount: 0,
        skippedIncompleteHosts: [],
        anomalyRowCount: 0,
      },
      [makeHostResult('h1', 'web-01')],
    );
    const diff = diffClusterBaseline(baseline, diskReport);
    expect(diff.lensMatch).toBe(false);
  });

  it('aligns extra columns cleanly without bleeding values from adjacent columns', () => {
    const baseReport = makeReport(
      {
        lens: 'docker_ps',
        title: 'Docker Containers',
        columns: [
          { key: 'name', label: 'Name', align: 'left', numeric: false },
          { key: 'image', label: 'Image', align: 'left', numeric: false },
          { key: 'legacy_col', label: 'Legacy', align: 'left', numeric: false },
        ],
        rows: [
          {
            hostLabel: 'web-01',
            targetKey: 'host:h1',
            environment: 'prod',
            severity: 'normal',
            cells: ['api', 'app:1.0.0', 'old-meta'],
          },
        ],
        parsedHostCount: 1,
        fallbackHostCount: 0,
        skippedIncompleteHosts: [],
        anomalyRowCount: 0,
      },
      [makeHostResult('h1', 'web-01')],
    );

    const baseline: ClusterBaselineRecord = {
      id: 'base-4',
      name: 'Legacy Column Base',
      command: baseReport.command,
      lensKind: 'docker_ps',
      hostCount: 1,
      rowCount: 1,
      createdAt: '2026-12-29T09:00:00Z',
      updatedAt: '2026-12-29T09:00:00Z',
      payload: buildClusterBaselinePayload(baseReport),
    };

    const currentReport = makeReport(
      {
        lens: 'docker_ps',
        title: 'Docker Containers',
        columns: [
          { key: 'name', label: 'Name', align: 'left', numeric: false },
          { key: 'image', label: 'Image', align: 'left', numeric: false },
          { key: 'ports', label: 'Ports', align: 'left', numeric: false },
        ],
        rows: [
          {
            hostLabel: 'web-01',
            targetKey: 'host:h1',
            environment: 'prod',
            severity: 'normal',
            cells: ['api', 'app:1.0.0', '8080/tcp'],
          },
        ],
        parsedHostCount: 1,
        fallbackHostCount: 0,
        skippedIncompleteHosts: [],
        anomalyRowCount: 0,
      },
      [makeHostResult('h1', 'web-01')],
    );

    const diff = diffClusterBaseline(baseline, currentReport);
    expect(diff.columns.map((c) => c.key)).toEqual(['name', 'image', 'ports', 'legacy_col']);
    expect(diff.rows).toHaveLength(1);
    expect(diff.rows[0].beforeCells).toEqual(['api', 'app:1.0.0', '', 'old-meta']);
    expect(diff.rows[0].afterCells).toEqual(['api', 'app:1.0.0', '8080/tcp', '']);
  });
});
