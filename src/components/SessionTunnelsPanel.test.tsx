// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { SessionTunnelsPanel } from './SessionTunnelsPanel';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import type { EphemeralForwardInfo, HostRecord, SessionInfo } from '../types';

vi.mock('../lib/ipc', () => ({
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  clusterRunTask: vi.fn(),
  listSessionEphemeralForwards: vi.fn().mockResolvedValue([]),
  onEphemeralPfChanged: vi.fn().mockResolvedValue(() => {}),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
  servicesDatabase: vi.fn().mockResolvedValue('public|orders'),
  startEphemeralLocalForward: vi.fn(),
  stopEphemeralLocalForward: vi.fn().mockResolvedValue(true),
}));

const t = createTranslator('en');

const HOSTS: HostRecord[] = [
  {
    id: 'host-1',
    label: 'staging-db',
    address: '10.0.1.10',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: 'linux',
    sshConfig: {} as HostRecord['sshConfig'],
    hasProxyPassword: false,
    tags: [],
    environment: 'staging',
    effectiveEnvironment: 'staging',
    protectionMode: 'standard',
    effectiveProtectionMode: 'standard',
    isFavorite: false,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastUsedAt: null,
  },
];

const SESSIONS: Record<string, SessionInfo> = {
  'sess-pub': {
    sessionId: 'sess-pub',
    kind: 'ssh',
    title: 'staging-db',
    hostId: 'host-1',
    state: 'running',
    privateMode: false,
    sshConnEpoch: 7,
  } as SessionInfo,
  'sess-priv': {
    sessionId: 'sess-priv',
    kind: 'ssh',
    title: 'private-host',
    hostId: 'host-1',
    state: 'running',
    privateMode: true,
    sshConnEpoch: 8,
  } as SessionInfo,
};

const FORWARD: EphemeralForwardInfo = {
  ruleId: 'eph-1',
  sessionId: 'sess-pub',
  hostId: 'host-1',
  sshConnEpoch: 7,
  localPort: 54321,
  remoteHost: '127.0.0.1',
  remotePort: 5432,
  activeConnections: 0,
  createdAtMs: 1700000000000,
};

describe('SessionTunnelsPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(ipc.listSessionEphemeralForwards).mockResolvedValue([]);
    vi.mocked(ipc.onEphemeralPfChanged).mockResolvedValue(() => {});
  });

  afterEach(() => {
    cleanup();
  });

  it('scans remote listeners, excludes private sessions, opens tunnels, and runs read-only DB inspection', async () => {
    vi.mocked(ipc.clusterRunTask).mockResolvedValueOnce({
      results: [
        {
          hostId: 'host-1',
          sessionId: 'sess-pub',
          status: 'succeeded',
          exitCode: 0,
          stdout: 'LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n',
          stderr: '',
          truncated: false,
          stdoutTruncated: false,
        },
      ],
    } as never);
    vi.mocked(ipc.startEphemeralLocalForward).mockResolvedValueOnce(FORWARD);

    const { container } = render(
      <SessionTunnelsPanel hosts={HOSTS} sessions={SESSIONS} t={t} />,
    );

    // Private session must not appear in the picker
    const select = screen.getByLabelText(t('pf.selectSession')) as HTMLSelectElement;
    expect(select.options).toHaveLength(1);
    expect(select.options[0].value).toBe('sess-pub');

    // Scan listeners
    fireEvent.click(screen.getByRole('button', { name: t('pf.scanListeners') }));
    const forwardBtn = await screen.findByRole('button', { name: /Forward 5432/i });

    // Open ephemeral forward
    vi.mocked(ipc.listSessionEphemeralForwards).mockResolvedValue([FORWARD]);
    fireEvent.click(forwardBtn);
    await waitFor(() =>
      expect(ipc.startEphemeralLocalForward).toHaveBeenCalledWith('sess-pub', '127.0.0.1', 5432),
    );
    expect(await screen.findByText('127.0.0.1:54321')).toBeTruthy();

    // Expand read-only DB inspector and run check (password must be cleared after submit)
    fireEvent.click(screen.getByRole('button', { name: t('pf.inspectDb') }));
    const userInput = screen.getByLabelText(t('pf.dbUsername')) as HTMLInputElement;
    const dbInput = screen.getByLabelText(t('pf.dbName')) as HTMLInputElement;
    const passInput = screen.getByLabelText(t('pf.dbPassword')) as HTMLInputElement;

    fireEvent.change(userInput, { target: { value: 'readonly' } });
    fireEvent.change(dbInput, { target: { value: 'shop' } });
    fireEvent.change(passInput, { target: { value: 'one-time-pass' } });

    fireEvent.click(screen.getByRole('button', { name: t('pf.dbRunInspect') }));

    await waitFor(() =>
      expect(ipc.servicesDatabase).toHaveBeenCalledWith({
        sessionId: 'sess-pub',
        ruleId: 'eph-1',
        engine: 'postgres',
        view: 'catalog',
        username: 'readonly',
        database: 'shop',
        password: 'one-time-pass',
      }),
    );
    expect(passInput.value).toBe('');
    expect(await screen.findByText('public|orders')).toBeTruthy();

    // Verify zero axe-core name/label violations
    const a11y = await axe.run(container, {
      runOnly: { type: 'rule', values: ['button-name', 'select-name', 'label'] },
    });
    expect(a11y.violations).toEqual([]);
  });
});
