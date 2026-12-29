// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { ClusterLogsTab } from './ClusterLogsTab';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import type { FaultHandoffBundle, HostRecord, SessionInfo } from '../types';

vi.mock('../lib/ipc', () => ({
  buildFaultHandoff: vi.fn(),
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  clusterRunTask: vi.fn(),
  redactCheckText: vi.fn(),
}));

const t = createTranslator('en');

const HOSTS: HostRecord[] = [
  {
    id: 'h1',
    label: 'web-01',
    address: '10.0.0.1',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: 'linux',
    sshConfig: {} as HostRecord['sshConfig'],
    hasProxyPassword: false,
    tags: [],
    environment: 'prod',
    effectiveEnvironment: 'prod',
    protectionMode: 'standard',
    effectiveProtectionMode: 'standard',
    isFavorite: false,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastUsedAt: null,
  },
  {
    id: 'h2',
    label: 'web-02',
    address: '10.0.0.2',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: 'linux',
    sshConfig: {} as HostRecord['sshConfig'],
    hasProxyPassword: false,
    tags: [],
    environment: 'prod',
    effectiveEnvironment: 'prod',
    protectionMode: 'standard',
    effectiveProtectionMode: 'standard',
    isFavorite: false,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastUsedAt: null,
  },
];

const SESSIONS: Record<string, SessionInfo> = {
  s1: {
    sessionId: 's1',
    kind: 'ssh',
    title: 'web-01',
    hostId: 'h1',
    state: 'running',
    privateMode: false,
  } as SessionInfo,
  s2: {
    sessionId: 's2',
    kind: 'ssh',
    title: 'web-02',
    hostId: 'h2',
    state: 'running',
    privateMode: false,
  } as SessionInfo,
};

describe('ClusterLogsTab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(ipc.redactCheckText).mockImplementation(async (text) => ({
      redactedText: text.replace(/secret=\S+/g, 'secret=[REDACTED]'),
      hadSecrets: text.includes('secret='),
      hits: [],
    }));
  });

  afterEach(() => {
    cleanup();
  });

  it('fetches logs with omitHistory, redacts output, filters locally, and hands off a line to AI', async () => {
    vi.mocked(ipc.clusterRunTask).mockResolvedValueOnce({
      results: [
        {
          hostId: 'h1',
          sessionId: 's1',
          status: 'succeeded',
          exitCode: 0,
          stdout: '2026-05-01T10:01:00Z req=r-42 status=502 secret=topsecret\n',
          stderr: '',
          truncated: false,
          stdoutTruncated: false,
        },
        {
          hostId: 'h2',
          sessionId: 's2',
          status: 'succeeded',
          exitCode: 0,
          stdout: '2026-05-01T10:00:30Z req=r-42 status=200 ok\n',
          stderr: '',
          truncated: false,
          stdoutTruncated: false,
        },
      ],
    } as never);

    const mockBundle = {
      sourceKind: 'terminal_selection',
      title: 'web-01',
      suggestedQuestion: 'Diagnose 502',
      contextText: '2026-05-01T10:01:00Z req=r-42 status=502 secret=[REDACTED]',
      markdown: '# Fault',
    } as FaultHandoffBundle;
    vi.mocked(ipc.buildFaultHandoff).mockResolvedValueOnce(mockBundle);

    const onFaultHandoff = vi.fn();
    const { container } = render(
      <ClusterLogsTab
        isActive
        targetMode="hosts"
        resolvedHosts={HOSTS}
        selectedSessionIds={[]}
        sessions={SESSIONS}
        hosts={HOSTS}
        t={t}
        onConnectHost={vi.fn()}
        onFaultHandoff={onFaultHandoff}
      />,
    );

    // Enter valid .log path and fetch
    const pathInput = screen.getByLabelText(t('cluster.logsPathLabel'));
    fireEvent.change(pathInput, { target: { value: '/var/log/nginx/error.log' } });
    fireEvent.click(screen.getByRole('button', { name: /Fetch Logs \(2\)/ }));

    await waitFor(() =>
      expect(ipc.clusterRunTask).toHaveBeenCalledWith(
        expect.objectContaining({
          sessionIds: ['s1', 's2'],
          omitHistory: true,
          execMode: 'exec_only',
          allowPtyFallback: false,
          onDemandConnect: false,
        }),
      ),
    );

    // Redacted output rendered without secret leakage
    expect(await screen.findByText(/secret=\[REDACTED\]/)).toBeTruthy();
    expect(screen.queryByText(/topsecret/)).toBeNull();

    // Filter by keyword 502
    fireEvent.change(screen.getByLabelText(t('cluster.logsKeywordLabel')), {
      target: { value: '502' },
    });
    expect(screen.getByText(/1 matching lines/)).toBeTruthy();

    // Hand off filtered line to native AI assistant
    fireEvent.click(screen.getByRole('button', { name: /AI Diagnose line \(web-01\)/ }));
    await waitFor(() =>
      expect(ipc.buildFaultHandoff).toHaveBeenCalledWith({
        kind: 'terminal_selection',
        sessionId: 's1',
        selection: '2026-05-01T10:01:00Z req=r-42 status=502 secret=[REDACTED]',
      }),
    );
    expect(onFaultHandoff).toHaveBeenCalledWith(mockBundle);

    // Verify zero axe-core name/label violations
    const a11y = await axe.run(container, {
      runOnly: { type: 'rule', values: ['button-name', 'select-name', 'label'] },
    });
    expect(a11y.violations).toEqual([]);
  });
});
