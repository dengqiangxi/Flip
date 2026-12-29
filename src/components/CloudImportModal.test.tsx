// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { CloudImportModal } from './CloudImportModal';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';

vi.mock('../lib/ipc', () => ({
  cloudDiscoverInstances: vi.fn(),
  cloudImportInstances: vi.fn(),
}));

const t = createTranslator('en');

describe('CloudImportModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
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

    fireEvent.change(screen.getByLabelText(t('cloud.regionLabel')), {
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
});
