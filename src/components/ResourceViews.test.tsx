// @vitest-environment jsdom
import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import { KeychainView } from './KeychainView';
import { KnownHostsView } from './KnownHostsView';
import { PortForwardView } from './PortForwardView';
import { SnippetsView } from './SnippetsView';

vi.mock('../lib/ipc', () => ({
  clipboardWriteText: vi.fn(),
  listSshAgents: vi.fn().mockResolvedValue([]),
  listSshCertificateSummaries: vi.fn().mockResolvedValue([]),
  previewKnownHostsImport: vi.fn(),
  listPfRules: vi.fn(),
  listPfStates: vi.fn().mockResolvedValue([]),
  listKubeContexts: vi.fn().mockResolvedValue({ kubectlAvailable: false }),
  kubePfList: vi.fn().mockResolvedValue([]),
  onKubePfChanged: vi.fn().mockResolvedValue(() => {}),
}));

const t = createTranslator('en');
const change = (input: HTMLElement, value: string) => fireEvent.change(input, { target: { value } });
afterEach(cleanup);

it('filters keys by fingerprint and clears the search when changing tabs by keyboard', async () => {
  const key = {
    id: 'key', label: 'Work', keyType: 'ed25519', storageMode: 'file_ref' as const,
    publicKey: 'public', fingerprint: 'SHA256:ABCD', privateKeyPath: null,
    hasPrivateKey: true, hasPassphrase: false, isEncrypted: false, createdAt: '', updatedAt: '',
  };
  render(<KeychainView t={t} sshKeys={[key]} identities={[]} onRefresh={vi.fn()} />);
  const search = screen.getByRole('searchbox');
  change(search, 'other');
  expect(screen.queryByRole('listitem')).toBeNull();
  change(search, 'abcd');
  expect(screen.getByRole('listitem').textContent).toContain('Work');
  expect(screen.queryByText(t('keychain.exportPrivateKey'))).toBeNull();
  vi.mocked(ipc.clipboardWriteText).mockRejectedValueOnce({ detail: 'Clipboard unavailable' });
  fireEvent.click(screen.getByText(t('keychain.copyPub')));
  await screen.findByText('Clipboard unavailable');
  expect(screen.queryByText(t('keychain.copied'))).toBeNull();
  fireEvent.keyDown(screen.getByRole('radio', { checked: true }), { key: 'ArrowRight' });
  expect((screen.getByRole('searchbox') as HTMLInputElement).value).toBe('');
  await screen.findByText(t('keychain.emptyCerts'));
});

it('keeps system records read-only and requires a fresh preview after a path change', async () => {
  vi.mocked(ipc.previewKnownHostsImport).mockResolvedValue({
    sourcePath: '/old', entries: [], totalEntries: 1, newEntries: 1, duplicateEntries: 0,
  });
  render(<KnownHostsView t={t} records={[{
    id: 'system-1', hostnames: 'server', marker: '@revoked', keyType: 'ssh-ed25519',
    publicKey: 'public', fingerprint: 'test', addedAt: '', source: 'system', overridesSystem: false,
  }]} onRefresh={vi.fn()} />);
  change(screen.getByRole('searchbox'), '@revoked');
  expect(screen.getByText('server')).toBeTruthy();
  expect(screen.queryByText(t('hosts.delete'))).toBeNull();
  fireEvent.click(screen.getByText(t('knownHosts.importBtn')));
  fireEvent.click(screen.getByText(t('knownHosts.importPreview')));
  const apply = screen.getByText(t('knownHosts.importApply')) as HTMLButtonElement;
  await waitFor(() => expect(apply.disabled).toBe(false));
  change(screen.getByRole('textbox'), '/new');
  expect(apply.disabled).toBe(true);
});

it('keeps non-loopback warnings and the SSH filter across port forwarding panels', async () => {
  vi.mocked(ipc.listPfRules).mockResolvedValue([{
    id: 'rule', hostId: 'server', ruleType: 'local', bindAddress: '0.0.0.0', localPort: 1234,
    targetHost: '127.0.0.1', targetPort: 5432, enabled: true, autoStart: false,
  }]);
  render(<PortForwardView t={t} hosts={[]} sessions={{}} pfStates={{}} onStatesLoaded={vi.fn()} />);
  await screen.findByText(t('pf.nonLoopbackWarn'));
  change(screen.getByRole('searchbox'), '5432');
  fireEvent.click(screen.getByRole('radio', { name: t('resources.tunnels') }));
  expect(screen.queryByRole('listitem')).toBeNull();
  expect(screen.getByText(t('pf.noActiveSessions'))).toBeTruthy();
  fireEvent.click(screen.getByRole('radio', { name: /SSH rules/ }));
  expect((screen.getByRole('searchbox') as HTMLInputElement).value).toBe('5432');
  expect(screen.getByRole('listitem').textContent).toContain(t('pf.nonLoopbackWarn'));
});

it('filters by folder including a literal ALL and preserves confirmation and terminal guards', () => {
  const item = { id: 'a', label: 'Alpha', script: 'pwd', tags: [], createdAt: '', updatedAt: '' };
  render(<SnippetsView t={t} hasActiveTerminal={false} activeContext={{}} onRefresh={vi.fn()}
    onSendSnippet={vi.fn()} snippets={[item, {
      ...item, id: 'b', label: 'Beta', folder: 'ALL', confirmBeforeRun: true,
    }]} />);
  change(screen.getByRole('combobox'), 'ALL');
  expect(screen.queryByText('Alpha')).toBeNull();
  expect(screen.getByText(t('resources.confirm'))).toBeTruthy();
  expect((screen.getByText(t('snippets.run')) as HTMLButtonElement).disabled).toBe(true);
});
