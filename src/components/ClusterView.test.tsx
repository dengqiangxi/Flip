// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { ClusterTaskReport, GroupRecord, HostRecord, SessionInfo } from '../types';

vi.mock('../lib/ipc', () => ({
  buildFaultHandoff: vi.fn(),
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  clusterCancelTask: vi.fn().mockResolvedValue(undefined),
  clusterClearHistory: vi.fn().mockResolvedValue(undefined),
  clusterDeleteBaseline: vi.fn().mockResolvedValue(true),
  clusterExportCsv: vi.fn().mockResolvedValue(''),
  clusterGetBaseline: vi.fn(),
  clusterGetTaskSnapshot: vi.fn().mockResolvedValue(null),
  clusterHealthCheck: vi.fn(),
  clusterListBaselines: vi.fn().mockResolvedValue([]),
  clusterListHistory: vi.fn().mockResolvedValue([]),
  clusterListPresets: vi.fn().mockResolvedValue([]),
  clusterRunTask: vi.fn(),
  clusterSaveBaseline: vi.fn(),
  exportTextFile: vi.fn().mockResolvedValue(0),
  onClusterTaskProgress: vi.fn().mockResolvedValue(() => {}),
}));

import {
  clusterClearHistory,
  clusterGetBaseline,
  clusterListBaselines,
  clusterListHistory,
  clusterSaveBaseline,
} from '../lib/ipc';
import { ClusterView, MAX_CLUSTER_TARGETS } from './ClusterView';

const t = createTranslator('en');

function makeHost(idx: number, groupId: string | null = 'grp-all'): HostRecord {
  return {
    id: `host-${idx}`,
    label: `web-${String(idx).padStart(3, '0')}`,
    address: `10.0.0.${idx}`,
    port: 22,
    groupId,
    ipVersion: null,
    osName: null,
    sshConfig: {} as HostRecord['sshConfig'],
    hasProxyPassword: false,
    tags: [],
    createdAt: '2026-12-20T00:00:00Z',
    updatedAt: '2026-12-20T00:00:00Z',
    lastUsedAt: null,
  };
}

function makeGroup(id: string, label: string): GroupRecord {
  return {
    id,
    label,
    parentGroupId: null,
    sshConfig: {} as GroupRecord['sshConfig'],
    hasProxyPassword: false,
    createdAt: '2026-12-20T00:00:00Z',
    updatedAt: '2026-12-20T00:00:00Z',
  };
}

function makeSession(idx: number): SessionInfo {
  return {
    sessionId: `sess-${idx}`,
    kind: 'ssh',
    title: `ssh-${String(idx).padStart(3, '0')}`,
    shell: '/bin/zsh',
    cwd: null,
    hostId: `host-${idx}`,
    state: 'running',
    connectionStage: null,
    exitCode: null,
    error: null,
    errorPayload: null,
    negotiatedKex: null,
    autoReconnect: false,
    reconnectAttempt: 0,
    cols: 120,
    rows: 34,
    pid: null,
    shellIntegrationStatus: 'active',
    recordingLogId: null,
    createdAt: '2026-12-20T00:00:00Z',
  };
}

function makeHistoryReport(taskId: string): ClusterTaskReport {
  return {
    taskId,
    ownerWindow: 'main',
    command: 'uptime',
    execMode: 'exec_only',
    createdAt: '2026-12-20T12:00:00Z',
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
      allIdentical: true,
      consensus: 'identical',
      parseStatus: 'fallback_raw',
      strategy: 'parallel',
      abortedByFailFast: false,
    },
    results: [],
    outputGroups: [],
    outliers: [],
    truncatedHosts: [],
    unknownOutcomeHosts: [],
    structured: null,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(clusterListHistory).mockResolvedValue([]);
  vi.mocked(clusterClearHistory).mockResolvedValue(1);
});

afterEach(() => {
  cleanup();
});

describe('ClusterView target cap feedback and history clear error handling', () => {
  it('shows active/total counts and a status warning banner when all-hosts or a group exceeds MAX_CLUSTER_TARGETS hosts', () => {
    const groups: GroupRecord[] = [
      makeGroup('grp-large', 'Large Fleet'),
      makeGroup('grp-small', 'Small Fleet'),
    ];
    const largeCount = MAX_CLUSTER_TARGETS + 2;
    const totalCount = largeCount + 2;
    const hosts: HostRecord[] = [
      ...Array.from({ length: largeCount }, (_, i) => makeHost(i + 1, 'grp-large')),
      ...Array.from({ length: 2 }, (_, i) => makeHost(500 + i, 'grp-small')),
    ];

    render(
      <ClusterView
        hosts={hosts}
        groups={groups}
        sessions={{}}
        t={t}
        onConnectHost={vi.fn()}
      />,
    );

    // Default "All Groups" view has totalCount matching hosts -> capped at MAX_CLUSTER_TARGETS / totalCount
    expect(
      screen.getByText(`${t('cluster.selectedTargets')}: ${MAX_CLUSTER_TARGETS} / ${totalCount}`),
    ).toBeTruthy();
    const statusBanner = screen.getByRole('status');
    expect(statusBanner.textContent).toContain(String(MAX_CLUSTER_TARGETS));
    expect(statusBanner.textContent).toContain(String(totalCount));
    const preview = screen.getByRole('table', { name: t('cluster.noHealthYet') });
    expect(preview.querySelectorAll('tbody tr')).toHaveLength(MAX_CLUSTER_TARGETS);
    expect(preview.textContent).not.toContain('web-101');

    // Switch to grp-large (largeCount hosts) -> still capped at MAX_CLUSTER_TARGETS / largeCount
    const groupSelect = screen.getByLabelText(t('cluster.allGroups'));
    fireEvent.change(groupSelect, { target: { value: 'grp-large' } });
    expect(
      screen.getByText(`${t('cluster.selectedTargets')}: ${MAX_CLUSTER_TARGETS} / ${largeCount}`),
    ).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain(String(largeCount));

    // Switch to grp-small (2 hosts) -> uncapped, no status banner
    fireEvent.change(groupSelect, { target: { value: 'grp-small' } });
    expect(screen.getByText(`${t('cluster.selectedTargets')}: 2`)).toBeTruthy();
    expect(screen.queryByRole('status')).toBeNull();
    expect(preview.querySelectorAll('tbody tr')).toHaveLength(2);
    expect(preview.textContent).toContain('web-500');
    expect(preview.textContent).not.toContain('web-001');
  });

  it('guards host chip selection at MAX_CLUSTER_TARGETS items, disables extra chips, and shows a cap-reached banner', () => {
    const total = MAX_CLUSTER_TARGETS + 2;
    const hosts = Array.from({ length: total }, (_, i) => makeHost(i + 1));
    const over1 = String(MAX_CLUSTER_TARGETS + 1).padStart(3, '0');
    const over2 = String(MAX_CLUSTER_TARGETS + 2).padStart(3, '0');

    render(
      <ClusterView
        hosts={hosts}
        groups={[]}
        sessions={{}}
        t={t}
        onConnectHost={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: `${t('cluster.targetByHosts')} (0)` }));
    fireEvent.click(screen.getByRole('button', { name: t('cluster.selectAll') }));

    expect(
      screen.getByRole('button', {
        name: `${t('cluster.targetByHosts')} (${MAX_CLUSTER_TARGETS})`,
      }),
    ).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain(String(MAX_CLUSTER_TARGETS));

    const chipOver1 = screen.getByRole('button', { name: new RegExp(`web-${over1}`) }) as HTMLButtonElement;
    const chipOver2 = screen.getByRole('button', { name: new RegExp(`web-${over2}`) }) as HTMLButtonElement;
    expect(chipOver1.disabled).toBe(true);
    expect(chipOver2.disabled).toBe(true);

    // Attempt to click disabled chip -> count stays at MAX_CLUSTER_TARGETS
    fireEvent.click(chipOver1);
    expect(
      screen.getByRole('button', {
        name: `${t('cluster.targetByHosts')} (${MAX_CLUSTER_TARGETS})`,
      }),
    ).toBeTruthy();

    // Deselecting a selected chip re-enables chipOver1 and clears the cap banner
    const chip01 = screen.getByRole('button', { name: /web-001/ }) as HTMLButtonElement;
    expect(chip01.disabled).toBe(false);
    fireEvent.click(chip01);

    expect(
      screen.getByRole('button', { name: `${t('cluster.targetByHosts')} (${MAX_CLUSTER_TARGETS - 1})` }),
    ).toBeTruthy();
    expect(chipOver1.disabled).toBe(false);
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('guards session chip selection at MAX_CLUSTER_TARGETS items and shows a cap-reached banner', () => {
    const total = MAX_CLUSTER_TARGETS + 2;
    const over1 = String(MAX_CLUSTER_TARGETS + 1).padStart(3, '0');
    const sessions: Record<string, SessionInfo> = {};
    for (let i = 1; i <= total; i += 1) {
      const s = makeSession(i);
      sessions[s.sessionId] = s;
    }

    const { rerender } = render(
      <ClusterView
        hosts={[]}
        groups={[]}
        sessions={sessions}
        t={t}
        onConnectHost={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: `${t('cluster.targetBySessions')} (${total})` }));
    fireEvent.click(screen.getByRole('button', { name: t('cluster.selectAll') }));

    expect(screen.getByText(`${t('cluster.selectedTargets')}: ${MAX_CLUSTER_TARGETS}`)).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain(String(MAX_CLUSTER_TARGETS));

    const sessOver1 = screen.getByRole('button', { name: new RegExp(`ssh-${over1}`) }) as HTMLButtonElement;
    expect(sessOver1.disabled).toBe(true);

    // Deselecting one session re-enables sessOver1
    fireEvent.click(screen.getByRole('button', { name: /ssh-001/ }));
    expect(screen.getByText(`${t('cluster.selectedTargets')}: ${MAX_CLUSTER_TARGETS - 1}`)).toBeTruthy();
    expect(sessOver1.disabled).toBe(false);

    fireEvent.click(screen.getByRole('button', { name: /ssh-001/ }));
    expect(sessOver1.disabled).toBe(true);
    const remaining = { ...sessions };
    delete remaining[makeSession(1).sessionId];
    rerender(<ClusterView hosts={[]} groups={[]} sessions={remaining} t={t} onConnectHost={vi.fn()} />);
    expect(sessOver1.disabled).toBe(false);
  });

  it('keeps local history and notifies with danger tone when clusterClearHistory fails', async () => {
    vi.mocked(clusterListHistory).mockResolvedValue([makeHistoryReport('task-1')]);
    vi.mocked(clusterClearHistory).mockRejectedValueOnce({
      code: 'E_HISTORY',
      detail: 'Disk read-only',
    });
    const onNotify = vi.fn();

    render(
      <ClusterView
        hosts={[]}
        groups={[]}
        sessions={{}}
        t={t}
        onConnectHost={vi.fn()}
        onNotify={onNotify}
      />,
    );

    const historyToggle = await screen.findByRole('button', { name: `${t('cluster.history')} (1)` });
    fireEvent.click(historyToggle);
    expect(screen.getByRole('dialog', { name: t('cluster.history') })).toBeTruthy();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.activeElement).toBe(historyToggle);
    fireEvent.click(historyToggle);
    fireEvent.click(screen.getByRole('button', { name: t('cluster.clearHistory') }));
    expect(clusterClearHistory).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: t('confirm.clearAction') }));

    await waitFor(() => {
      expect(onNotify).toHaveBeenCalledWith('[E_HISTORY] Disk read-only', 'danger');
    });
    // Local history entry must remain intact
    expect(screen.getByRole('button', { name: `${t('cluster.history')} (1)` })).toBeTruthy();
    expect(screen.getByText('uptime')).toBeTruthy();

    // Retry succeeds -> local history clears
    vi.mocked(clusterClearHistory).mockResolvedValueOnce(1);
    fireEvent.click(screen.getByRole('button', { name: t('cluster.clearHistory') }));
    fireEvent.click(screen.getByRole('button', { name: t('confirm.clearAction') }));
    await waitFor(() => {
      expect(screen.getByRole('button', { name: `${t('cluster.history')} (0)` })).toBeTruthy();
    });
  });

  it('saves a structured Lens report as baseline and displays cell-level drift in Baseline Drift tab', async () => {
    const structuredReport: ClusterTaskReport = {
      ...makeHistoryReport('task-docker-1'),
      command: "docker ps -a --format '{{json .}}'",
      summary: {
        ...makeHistoryReport('task-docker-1').summary,
        targetTotal: 1,
        succeeded: 1,
        parseStatus: 'parsed',
      },
      results: [
        {
          index: 0,
          targetKey: 'host:host-1',
          hostId: 'host-1',
          sessionId: null,
          hostLabel: 'web-001',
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
          durationMs: 90,
        },
      ],
      structured: {
        lens: 'docker_ps',
        title: 'Containers (docker ps)',
        columns: [
          { key: 'name', label: 'Name', align: 'left', numeric: false },
          { key: 'image', label: 'Image', align: 'left', numeric: false },
        ],
        rows: [
          {
            hostLabel: 'web-001',
            targetKey: 'host:host-1',
            environment: 'prod',
            severity: 'normal',
            cells: ['api', 'app:2.0.0'],
          },
        ],
        parsedHostCount: 1,
        fallbackHostCount: 0,
        skippedIncompleteHosts: [],
        anomalyRowCount: 0,
      },
    };

    const existingBaselineMeta = {
      id: 'base-old',
      name: 'Golden v1',
      command: structuredReport.command,
      lensKind: 'docker_ps',
      hostCount: 1,
      rowCount: 1,
      createdAt: '2026-12-28T10:00:00Z',
      updatedAt: '2026-12-28T10:00:00Z',
    };

    vi.mocked(clusterListHistory).mockResolvedValue([structuredReport]);
    vi.mocked(clusterListBaselines).mockResolvedValue([existingBaselineMeta]);
    vi.mocked(clusterGetBaseline).mockResolvedValue({
      ...existingBaselineMeta,
      payload: {
        version: 1,
        capturedAt: '2026-12-28T10:00:00Z',
        command: structuredReport.command,
        hosts: [
          {
            targetKey: 'host:host-1',
            hostId: 'host-1',
            hostLabel: 'web-001',
            environment: 'prod',
            status: 'succeeded',
            complete: true,
            truncated: false,
          },
        ],
        structured: {
          ...structuredReport.structured!,
          rows: [
            {
              hostLabel: 'web-001',
              targetKey: 'host:host-1',
              environment: 'prod',
              severity: 'normal',
              cells: ['api', 'app:1.0.0'],
            },
          ],
        },
      },
    });
    vi.mocked(clusterSaveBaseline).mockResolvedValue({
      id: 'base-new',
      name: 'Post-Deploy v2',
      command: structuredReport.command,
      lensKind: 'docker_ps',
      hostCount: 1,
      rowCount: 1,
      createdAt: '2026-12-29T10:00:00Z',
      updatedAt: '2026-12-29T10:00:00Z',
    });

    render(
      <ClusterView
        hosts={[makeHost(1)]}
        groups={[]}
        sessions={{}}
        t={t}
        onConnectHost={vi.fn()}
      />,
    );

    // Switch to Batch tab so result bar is visible
    fireEvent.click(screen.getByRole('tab', { name: t('cluster.tabBatch') }));

    // Open Baseline Drift tab and confirm cell delta app:1.0.0 -> app:2.0.0
    const driftTab = await screen.findByRole('tab', {
      name: new RegExp(t('cluster.viewBaselineDiff')),
    });
    fireEvent.click(driftTab);
    expect(await screen.findByText('app:1.0.0')).toBeTruthy();
    expect(await screen.findByText(/→ app:2\.0\.0/)).toBeTruthy();

    // Save current table as a new encrypted baseline
    fireEvent.click(screen.getByRole('button', { name: t('cluster.baselineSaveBtn') }));
    const nameInput = screen.getByLabelText(t('cluster.baselineNameLabel'));
    fireEvent.change(nameInput, { target: { value: 'Post-Deploy v2' } });
    fireEvent.click(screen.getByRole('button', { name: t('cluster.baselineSaveConfirm') }));
    await waitFor(() => {
      expect(vi.mocked(clusterSaveBaseline)).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Post-Deploy v2',
          lensKind: 'docker_ps',
          privateTask: false,
        }),
      );
    });
  });
});
