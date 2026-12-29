// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { ClusterLogsTab } from './ClusterLogsTab';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import type { FaultHandoffBundle, HostRecord, KubeLogChunkEvent, SessionInfo } from '../types';

vi.mock('../lib/ipc', () => ({
  buildFaultHandoff: vi.fn(),
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  clusterRunTask: vi.fn(),
  discoverContainers: vi.fn(),
  kubeLogsFetch: vi.fn(),
  kubeLogsStartStream: vi.fn(),
  kubeLogsStopStream: vi.fn().mockResolvedValue(true),
  listKubeContexts: vi.fn(),
  onKubeLogChunk: vi.fn().mockResolvedValue(() => {}),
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

  it('switches to Kubernetes Pods mode, streams redacted pod logs, and cleans up stream on unmount', async () => {
    const chunkRef: { current: ((ev: KubeLogChunkEvent) => void) | null } = { current: null };
    vi.mocked(ipc.onKubeLogChunk).mockImplementation(async (cb) => {
      chunkRef.current = cb;
      return () => {};
    });
    vi.mocked(ipc.listKubeContexts).mockResolvedValueOnce({
      kubectlAvailable: true,
      currentContext: 'prod-k8s',
      contexts: [{ name: 'prod-k8s', cluster: 'c1', user: 'u1', isCurrent: true }],
      warnings: [],
    });
    vi.mocked(ipc.discoverContainers).mockResolvedValueOnce({
      dockerAvailable: false,
      kubectlAvailable: true,
      activeKubeContext: 'prod-k8s',
      targets: [
        {
          id: 'k8s:prod-k8s:default:checkout-0',
          runtime: 'k8s',
          name: 'checkout-0',
          namespace: 'default',
          containerName: 'app',
          containers: ['app', 'sidecar'],
          ports: [8080],
          image: 'checkout:v1',
          status: 'Running',
          context: 'prod-k8s',
        },
      ],
      warnings: [],
    });
    vi.mocked(ipc.kubeLogsStartStream).mockResolvedValueOnce('klog-stream-1');

    const { unmount } = render(
      <ClusterLogsTab
        isActive
        targetMode="hosts"
        resolvedHosts={HOSTS}
        selectedSessionIds={[]}
        sessions={SESSIONS}
        hosts={HOSTS}
        t={t}
        onConnectHost={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('radio', { name: t('k8s.logsModePods') }));
    await screen.findByRole('option', { name: 'default/checkout-0' });

    fireEvent.click(screen.getByRole('button', { name: t('k8s.logsFollowStart') }));
    await waitFor(() =>
      expect(ipc.kubeLogsStartStream).toHaveBeenCalledWith(
        expect.objectContaining({
          context: 'prod-k8s',
          namespace: 'default',
          pod: 'checkout-0',
          container: 'app',
          follow: true,
        }),
      ),
    );

    await waitFor(() => expect(chunkRef.current).not.toBeNull());
    chunkRef.current?.({
      streamId: 'klog-stream-1',
      context: 'prod-k8s',
      namespace: 'default',
      pod: 'checkout-0',
      container: 'app',
      lines: ['2026-12-29T10:00:00Z ERROR payment timeout token=[REDACTED]'],
      redactedCount: 1,
      ended: false,
      error: null,
    });

    expect(await screen.findByText(/ERROR payment timeout token=\[REDACTED\]/)).toBeTruthy();
    expect(screen.getByText(/Redacted: 1/)).toBeTruthy();

    unmount();
    expect(ipc.kubeLogsStopStream).toHaveBeenCalledWith('klog-stream-1');
  });
});
