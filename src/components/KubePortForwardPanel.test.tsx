// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { KubePortForwardPanel } from './KubePortForwardPanel';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';

vi.mock('../lib/ipc', () => ({
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  discoverContainers: vi.fn(),
  kubePfList: vi.fn(),
  kubePfStart: vi.fn(),
  kubePfStop: vi.fn(),
  listKubeContexts: vi.fn(),
  onKubePfChanged: vi.fn().mockResolvedValue(() => {}),
  openExternalUrl: vi.fn().mockResolvedValue(undefined),
}));

const t = createTranslator('en');

describe('KubePortForwardPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(ipc.onKubePfChanged).mockResolvedValue(() => {});
    vi.mocked(ipc.listKubeContexts).mockResolvedValue({
      kubectlAvailable: true,
      currentContext: 'prod-eks',
      contexts: [
        { name: 'prod-eks', cluster: 'eks-1', user: 'ops', namespace: 'payments', isCurrent: true },
        { name: 'dev-k3s', cluster: 'k3s', user: 'dev', namespace: 'default', isCurrent: false },
      ],
      warnings: [],
    });
    vi.mocked(ipc.kubePfList).mockResolvedValue([]);
    vi.mocked(ipc.discoverContainers).mockResolvedValue({
      dockerAvailable: false,
      kubectlAvailable: true,
      activeKubeContext: 'prod-eks',
      targets: [
        {
          id: 'k8s:prod-eks:payments:api-0',
          runtime: 'k8s',
          name: 'api-0',
          namespace: 'payments',
          containerName: 'api',
          containers: ['api', 'envoy'],
          ports: [8443, 9090],
          image: 'payments/api:v2',
          status: 'Running',
          context: 'prod-eks',
        },
      ],
      warnings: [],
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('populates pod ports, starts a managed kubectl port-forward, stops it, and passes axe a11y', async () => {
    vi.mocked(ipc.kubePfStart).mockResolvedValueOnce({
      id: 'kpf-1',
      context: 'prod-eks',
      namespace: 'payments',
      resource: 'pod/api-0',
      bindAddress: '127.0.0.1',
      localPort: 54321,
      remotePort: 8443,
      status: 'running',
      nonLoopbackWarning: false,
      error: null,
      startedAt: '2026-12-29T00:00:00Z',
    });
    vi.mocked(ipc.kubePfStop).mockResolvedValueOnce(true);

    const { container } = render(<KubePortForwardPanel t={t} />);

    // Wait for Pod list to populate
    await screen.findByRole('option', { name: 'payments/api-0' });

    // Select the Pod -> auto-fills namespace, resource, and first container port (8443)
    const podSelect = screen.getByLabelText(t('k8s.pfPodSelect'), { selector: 'select' });
    fireEvent.change(podSelect, { target: { value: 'k8s:prod-eks:payments:api-0' } });

    expect((screen.getByLabelText(t('k8s.pfNamespace')) as HTMLInputElement).value).toBe('payments');
    expect((screen.getByLabelText(t('k8s.pfRemotePort')) as HTMLInputElement).value).toBe('8443');

    // Start forward
    fireEvent.click(screen.getByRole('button', { name: t('k8s.pfStart') }));
    await waitFor(() =>
      expect(ipc.kubePfStart).toHaveBeenCalledWith({
        context: 'prod-eks',
        namespace: 'payments',
        resource: 'pod/api-0',
        bindAddress: '127.0.0.1',
        localPort: 0,
        remotePort: 8443,
      }),
    );

    expect(await screen.findByText('Local 127.0.0.1:54321')).toBeTruthy();

    // Stop forward
    fireEvent.click(screen.getByRole('button', { name: t('k8s.pfStop') }));
    await waitFor(() => expect(ipc.kubePfStop).toHaveBeenCalledWith('kpf-1'));

    const a11y = await axe.run(container, {
      runOnly: { type: 'rule', values: ['button-name', 'select-name', 'label'] },
    });
    expect(a11y.violations).toEqual([]);
  });
});
