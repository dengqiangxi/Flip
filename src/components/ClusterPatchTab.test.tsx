// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { HostRecord } from '../types';
import { ClusterPatchTab } from './ClusterPatchTab';
import {
  clusterListPendingVerifies,
  clusterListRemoteBackups,
  clusterListRollbacks,
  clusterPreparePatch,
  clusterRestoreRemoteBackup,
} from '../lib/ipc';

vi.mock('../lib/ipc', () => ({
  clusterDiscardPreparedPatch: vi.fn().mockResolvedValue(undefined),
  clusterExecutePatch: vi.fn(),
  clusterListPendingVerifies: vi.fn().mockResolvedValue([]),
  clusterListRemoteBackups: vi.fn().mockResolvedValue([]),
  clusterListRollbacks: vi.fn().mockResolvedValue([]),
  clusterPreparePatch: vi.fn(),
  clusterRestoreRemoteBackup: vi.fn(),
  clusterRollbackPatch: vi.fn(),
  clusterVerifyUnknownPatch: vi.fn(),
}));

const t = createTranslator('en');

const sampleHost: HostRecord = {
  id: 'host-1',
  label: 'web-01',
  groupId: null,
  address: '10.0.0.10',
  port: 22,
  environment: 'dev',
  effectiveEnvironment: 'dev',
  protectionMode: 'standard',
  effectiveProtectionMode: 'standard',
  ipVersion: null,
  osName: 'linux',
  isFavorite: false,
  notes: null,
  owner: null,
  purpose: null,
  sshConfig: {},
  hasPassword: false,
  hasProxyPassword: false,
  tags: [],
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  lastUsedAt: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(clusterListPendingVerifies).mockResolvedValue([]);
  vi.mocked(clusterListRollbacks).mockResolvedValue([
    {
      rollbackId: 'rb-persisted-1',
      taskId: 'task-1',
      ownerWindow: 'main',
      createdAt: '2026-12-25T10:00:00Z',
      expiresAtMs: Date.now() + 60_000,
      remotePath: '/etc/nginx/nginx.conf',
      totalBytes: 512,
      hostCount: 1,
      remainingRollbackableCount: 1,
      hasInMemoryBytes: false,
      persisted: true,
      hosts: [
        {
          hostId: 'host-1',
          hostLabel: 'web-01',
          environment: 'dev',
          resolvedPath: '/etc/nginx/nginx.conf',
          originalSha256: 'abc',
          writtenSha256: 'def',
          originalSizeBytes: 512,
          backupPath: '/etc/nginx/.flip-bak.nginx.conf.1735100000.abcd1234',
          hasInMemoryBytes: false,
          rolledBack: false,
          rolledBackAt: null,
        },
      ],
    },
  ]);
});

afterEach(cleanup);

describe('ClusterPatchTab v0.7.x multi-hunk and remote backup recovery', () => {
  it('supports adding multiple ordered hunks and sends all hunks to clusterPreparePatch', async () => {
    vi.mocked(clusterPreparePatch).mockResolvedValue({
      patchId: 'patch-1',
      ownerWindow: 'main',
      remotePath: '/etc/nginx/nginx.conf',
      strategy: 'canary',
      failFast: true,
      backup: true,
      abortOnPrecheckFail: true,
      verifyCommand: null,
      rollbackOnVerifyFail: true,
      rollbackOnVerifyTimeout: false,
      expiresAtMs: Date.now() + 300_000,
      targetSetHash: 'hash-1',
      readyHosts: [],
      failedPrecheckHosts: [],
      diffGroups: [],
      totalRollbackBytes: 0,
      rollbackCapacity: { status: 'sufficient', requiredBytes: 0, availableBytes: 1024, maxBytes: 1024 },
      unifiedPreviewText: '',
    });

    render(
      <ClusterPatchTab
        targetMode="hosts"
        includeSubgroups={false}
        resolvedHosts={[sampleHost]}
        acceptNewHostKeys={false}
        onChangeAcceptNewHostKeys={vi.fn()}
        t={t}
        onSwitchToGroupMode={vi.fn()}
      />,
    );

    // Persisted rollback batch shows remote .flip-bak.* recovery badge
    expect(await screen.findByText(t('cluster.patchRollbackSourceBak'))).toBeTruthy();

    // Add a second hunk
    fireEvent.click(screen.getByRole('button', { name: t('cluster.patchAddHunk') }));

    const old1 = screen.getByLabelText(`${t('cluster.patchOldText')} #1`);
    const new1 = screen.getByLabelText(`${t('cluster.patchNewText')} #1`);
    const old2 = screen.getByLabelText(`${t('cluster.patchOldText')} #2`);
    const new2 = screen.getByLabelText(`${t('cluster.patchNewText')} #2`);

    fireEvent.change(old1, { target: { value: 'keepalive_timeout 30;' } });
    fireEvent.change(new1, { target: { value: 'keepalive_timeout 65;' } });
    fireEvent.change(old2, { target: { value: 'server_tokens on;' } });
    fireEvent.change(new2, { target: { value: 'server_tokens off;' } });

    fireEvent.click(screen.getByRole('button', { name: t('cluster.patchPrecheckBtn') }));

    await waitFor(() => expect(clusterPreparePatch).toHaveBeenCalledTimes(1));
    const arg = vi.mocked(clusterPreparePatch).mock.calls[0][0];
    expect(arg.patchSpec).toEqual({
      kind: 'hunks',
      hunks: [
        { oldText: 'keepalive_timeout 30;', newText: 'keepalive_timeout 65;', replaceAll: false },
        { oldText: 'server_tokens on;', newText: 'server_tokens off;', replaceAll: false },
      ],
    });
  });

  it('scans remote .flip-bak.* backups and restores after inline confirmation', async () => {
    vi.mocked(clusterListRemoteBackups).mockResolvedValue([
      {
        hostId: 'host-1',
        hostLabel: 'web-01',
        targetPath: '/etc/nginx/nginx.conf',
        backupPath: '/etc/nginx/.flip-bak.nginx.conf.1735100000.abcd1234',
        fileName: '.flip-bak.nginx.conf.1735100000.abcd1234',
        sizeBytes: 2048,
        mtime: 1735100000,
        permissions: 0o600,
      },
    ]);
    vi.mocked(clusterRestoreRemoteBackup).mockResolvedValue({
      hostId: 'host-1',
      hostLabel: 'web-01',
      targetPath: '/etc/nginx/nginx.conf',
      resolvedPath: '/etc/nginx/nginx.conf',
      backupPath: '/etc/nginx/.flip-bak.nginx.conf.1735100000.abcd1234',
      restoredSha256: 'deadbeef1234567890',
      bytesWritten: 2048,
      preRestoreBackupPath: '/etc/nginx/.flip-bak.nginx.conf.1735100099.9999aaaa',
    });

    render(
      <ClusterPatchTab
        targetMode="hosts"
        includeSubgroups={false}
        resolvedHosts={[sampleHost]}
        acceptNewHostKeys={false}
        onChangeAcceptNewHostKeys={vi.fn()}
        t={t}
        onSwitchToGroupMode={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: t('cluster.patchScanBackups') }));
    expect(await screen.findByText('.flip-bak.nginx.conf.1735100000.abcd1234')).toBeTruthy();

    // First click arms inline confirmation; second click executes restore
    fireEvent.click(screen.getByRole('button', { name: t('cluster.patchRestoreBackup') }));
    fireEvent.click(screen.getByRole('button', { name: t('cluster.patchRestoreBackup') }));

    await waitFor(() => expect(clusterRestoreRemoteBackup).toHaveBeenCalledTimes(1));
    expect(vi.mocked(clusterRestoreRemoteBackup).mock.calls[0][0]).toMatchObject({
      hostId: 'host-1',
      targetPath: '/etc/nginx/nginx.conf',
      backupPath: '/etc/nginx/.flip-bak.nginx.conf.1735100000.abcd1234',
      confirmedProtected: true,
    });
    expect(await screen.findByText(/Restored web-01:\/etc\/nginx\/nginx\.conf/)).toBeTruthy();
  });
});
