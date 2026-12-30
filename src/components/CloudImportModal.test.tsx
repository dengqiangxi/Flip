// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { CloudImportModal } from './CloudImportModal';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';

vi.mock('../lib/ipc', () => ({
  cloudCliStatus: vi.fn(),
  installCloudCli: vi.fn(),
  openExternalUrl: vi.fn(),
  clipboardWriteText: vi.fn(),
  cloudDiscoverInstances: vi.fn(),
  cloudImportInstances: vi.fn(),
}));

const t = createTranslator('en');

describe('CloudImportModal', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(ipc.cloudCliStatus).mockImplementation(async (provider) => ({
      provider,
      cliBinary: 'aws',
      installed: true,
      installCommand: null,
    }));
  });

  afterEach(() => {
    cleanup();
  });

  it('discovers AWS SSM instances, renders env/proxy preview, imports selected hosts, and passes a11y', async () => {
    vi.mocked(ipc.cloudDiscoverInstances).mockResolvedValueOnce({
      provider: 'aws_ssm',
      cliBinary: 'aws',
      cliAvailable: true,
      warnings: [],
      instances: [
        {
          provider: 'aws_ssm',
          instanceId: 'i-0abc1234',
          name: 'prod-payments-01',
          address: 'i-0abc1234',
          privateIp: '10.0.1.12',
          publicIp: null,
          regionOrZone: 'ap-southeast-1a',
          state: 'running',
          osName: 'linux',
          inferredEnvironment: 'prod',
          tags: ['cloud:aws_ssm:i-0abc1234', 'env:prod'],
          recommendedProxyCommand:
            "aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p' --region ap-southeast-1",
          recommendedUsername: 'ec2-user',
        },
      ],
    });
    vi.mocked(ipc.cloudImportInstances).mockResolvedValueOnce({
      groupId: 'grp-1',
      groupName: 'AWS EC2',
      groupsCreated: 2,
      hostsAdded: 1,
      hostsUpdated: 0,
      skipped: 0,
    });

    const onImported = vi.fn();
    const onClose = vi.fn();
    const { container } = render(
      <CloudImportModal open onClose={onClose} onImported={onImported} t={t} />,
    );

    fireEvent.change(await screen.findByLabelText(t('cloud.regionLabel')), {
      target: { value: 'ap-southeast-1' },
    });
    fireEvent.click(screen.getByRole('button', { name: t('cloud.discoverBtn') }));

    await waitFor(() =>
      expect(ipc.cloudDiscoverInstances).toHaveBeenCalledWith({
        provider: 'aws_ssm',
        region: 'ap-southeast-1',
        profile: null,
        project: null,
        usePrivateTunnel: true,
      }),
    );

    expect(await screen.findByText('prod-payments-01')).toBeTruthy();
    expect(screen.getByText('PROD')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Sync Selected Hosts \(1\)/ }));
    await waitFor(() =>
      expect(ipc.cloudImportInstances).toHaveBeenCalledWith(
        expect.objectContaining({
          provider: 'aws_ssm',
          groupName: 'AWS EC2',
          groupByEnvironment: true,
          applyRecommendedProxyCommand: true,
        }),
      ),
    );
    expect(onImported).toHaveBeenCalledWith(
      expect.objectContaining({ hostsAdded: 1, groupsCreated: 2 }),
    );
    expect(onClose).toHaveBeenCalled();

    const a11y = await axe.run(container, {
      runOnly: { type: 'rule', values: ['button-name', 'select-name', 'label'] },
    });
    expect(a11y.violations).toEqual([]);
  });

  const missing = {
    provider: 'aliyun_ecs' as const,
    installed: false,
    cliBinary: 'aliyun',
    installCommand: 'brew install aliyun-cli',
  };
  const chooseAliyun = () =>
    fireEvent.change(screen.getByLabelText(t('cloud.providerLabel')), {
      target: { value: 'aliyun_ecs' },
    });

  it('does not check while closed and refreshes the selected tool on reopen', async () => {
    const modal = (open: boolean) => (
      <CloudImportModal open={open} onClose={vi.fn()} onImported={vi.fn()} t={t} />
    );
    const { rerender } = render(modal(false));
    expect(ipc.cloudCliStatus).not.toHaveBeenCalled();
    rerender(modal(true));
    chooseAliyun();
    await screen.findByLabelText(t('cloud.regionLabel'));
    rerender(modal(false));
    vi.mocked(ipc.cloudCliStatus).mockResolvedValueOnce(missing);
    rerender(modal(true));
    await screen.findByText(missing.installCommand);
    expect(ipc.cloudCliStatus).toHaveBeenLastCalledWith('aliyun_ecs');
    expect(ipc.installCloudCli).not.toHaveBeenCalled();
    expect(ipc.cloudDiscoverInstances).not.toHaveBeenCalled();
  });

  it('checks locally, installs only on demand and leaves login and discovery to the user', async () => {
    vi.mocked(ipc.cloudCliStatus).mockImplementation(async (provider) => ({
      ...missing,
      provider,
    }));
    let finish!: () => void;
    vi.mocked(ipc.installCloudCli).mockImplementation(
      () =>
        new Promise((resolve) => {
          finish = () => resolve({ ...missing, installed: true, installCommand: null });
        }),
    );
    render(<CloudImportModal open onClose={vi.fn()} onImported={vi.fn()} t={t} />);
    chooseAliyun();
    expect(await screen.findByText(missing.installCommand)).toBeTruthy();
    expect(ipc.installCloudCli).not.toHaveBeenCalled();
    expect(screen.queryByLabelText(t('cloud.regionLabel'))).toBeNull();
    const install = screen.getByRole('button', { name: /Install Alibaba Cloud CLI/i });
    fireEvent.click(install);
    fireEvent.click(install);
    expect(ipc.installCloudCli).toHaveBeenCalledTimes(1);
    expect(ipc.installCloudCli).toHaveBeenCalledWith('aliyun_ecs');
    expect((screen.getByLabelText(t('cloud.providerLabel')) as HTMLSelectElement).disabled).toBe(
      true,
    );
    finish();
    expect(await screen.findByLabelText(t('cloud.regionLabel'))).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: t('ai.copyCommand') }));
    expect(ipc.clipboardWriteText).toHaveBeenCalledWith(
      'aliyun configure --mode OAuth --profile flip',
    );
    expect(ipc.cloudDiscoverInstances).not.toHaveBeenCalled();
    expect(ipc.cloudImportInstances).not.toHaveBeenCalled();
  });

  it('keeps install failures actionable and re-checks after a manual installation', async () => {
    vi.mocked(ipc.cloudCliStatus)
      .mockResolvedValueOnce({ ...missing, provider: 'aws_ssm' })
      .mockResolvedValueOnce(missing)
      .mockResolvedValueOnce({ ...missing, installed: true, installCommand: null });
    vi.mocked(ipc.installCloudCli).mockRejectedValueOnce({ message: 'Homebrew unavailable' });
    render(<CloudImportModal open onClose={vi.fn()} onImported={vi.fn()} t={t} />);
    chooseAliyun();
    fireEvent.click(await screen.findByRole('button', { name: /Install Alibaba Cloud CLI/i }));
    expect(await screen.findByText(/Homebrew unavailable/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: t('cloud.recheck') }));
    await screen.findByLabelText(t('cloud.regionLabel'));
    expect(screen.queryByText(/Homebrew unavailable/)).toBeNull();
  });

  it('offers official instructions without Homebrew, ignoring stale checks', async () => {
    let late!: () => void;
    vi.mocked(ipc.cloudCliStatus)
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            late = () =>
              resolve({ ...missing, provider: 'aws_ssm', installed: true, installCommand: null });
          }),
      )
      .mockResolvedValueOnce({ ...missing, installCommand: null });
    render(<CloudImportModal open onClose={vi.fn()} onImported={vi.fn()} t={t} />);
    chooseAliyun();
    const guide = await screen.findByRole('button', { name: t('cloud.installGuide') });
    late();
    fireEvent.click(guide);
    await waitFor(() =>
      expect(ipc.openExternalUrl).toHaveBeenCalledWith(
        expect.stringMatching(/^https:\/\/help\.aliyun\.com\//),
      ),
    );
    expect(screen.queryByRole('button', { name: /Install Alibaba Cloud CLI/i })).toBeNull();
    expect(screen.queryByLabelText(t('cloud.regionLabel'))).toBeNull();
  });

  it('previews a specific region, skips existing machines and invalidates results on account changes', async () => {
    vi.mocked(ipc.cloudDiscoverInstances).mockResolvedValueOnce({
      provider: 'aliyun_ecs',
      cliBinary: 'aliyun',
      cliAvailable: true,
      warnings: [],
      instances: ['existing', 'new'].map((instanceId) => ({
        provider: 'aliyun_ecs',
        instanceId,
        name: instanceId,
        state: 'Running',
        address: '203.0.113.2',
        tags: [],
        inferredEnvironment: 'dev',
      })),
    });
    render(
      <CloudImportModal
        open
        hosts={[{ tags: ['cloud:aliyun_ecs:existing'], address: '203.0.113.1' }]}
        onClose={vi.fn()}
        onImported={vi.fn()}
        t={t}
      />,
    );
    chooseAliyun();
    fireEvent.change(await screen.findByLabelText(t('cloud.regionLabel')), {
      target: { value: 'cn-hangzhou' },
    });
    fireEvent.click(screen.getByRole('button', { name: t('cloud.discoverBtn') }));
    await screen.findByText(t('cloud.changedHost'));
    expect(ipc.cloudDiscoverInstances).toHaveBeenCalledWith(
      expect.objectContaining({
        region: 'cn-hangzhou',
        provider: 'aliyun_ecs',
      }),
    );
    expect((screen.getByRole('checkbox', { name: /existing/i }) as HTMLInputElement).checked).toBe(
      false,
    );
    expect((screen.getByRole('checkbox', { name: /new/i }) as HTMLInputElement).checked).toBe(true);
    fireEvent.change(screen.getByLabelText(t('cloud.profileLabel')), {
      target: { value: 'personal' },
    });
    expect(screen.queryByText(t('cloud.changedHost'))).toBeNull();
    expect(screen.queryByRole('button', { name: /Sync Selected Hosts/ })).toBeNull();
  });
});
