// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor, within } from '@testing-library/react';
import axe from 'axe-core';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import type { AppSettings, HostRecord, ThemeDefinition, VaultStatus } from '../types';

if (typeof Element !== 'undefined' && !Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = vi.fn();
}

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === 'sftp_list_local' || cmd === 'sftp_list_remote') {
      return { path: '/tmp', entries: [] };
    }
    if (cmd.includes('resolve')) {
      return null;
    }
    if (cmd.includes('status') || cmd.includes('Status') || cmd.includes('check') || cmd.includes('Check')) {
      return {
        available: false,
        configured: false,
        running: false,
        installed: false,
        hasApiKey: false,
        currentVersion: '0.4.0',
        socketPath: '/tmp/flip.sock',
        activeClients: 0,
        tokenHint: null,
        folderPath: '',
        lastSyncAt: null,
        lastSyncStatus: null,
        codeSign: {
          mode: 'adhoc',
          keychainAclStable: false,
          identifier: 'dev.flip.app',
          teamId: null,
        },
        systemTarget: { path: '/usr/local/bin/flip', exists: false, isSymlink: false, pointsToUs: false },
        userTarget: { path: '/tmp/bin/flip', exists: false, isSymlink: false, pointsToUs: false },
      };
    }
    if (cmd.includes('home') || cmd.includes('Home')) {
      return '/tmp';
    }
    return [];
  }),
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));

vi.mock('@tauri-apps/api/webview', () => ({
  getCurrentWebview: vi.fn(() => ({
    onDragDropEvent: vi.fn().mockResolvedValue(() => {}),
  })),
}));

vi.mock('@xterm/xterm', () => ({
  Terminal: class MockTerminal {
    options: Record<string, unknown> = { theme: {} };
    open = vi.fn();
    write = vi.fn();
    reset = vi.fn();
    resize = vi.fn();
    dispose = vi.fn();
    loadAddon = vi.fn();
  },
}));

vi.mock('@xterm/addon-fit', () => ({
  FitAddon: class MockFitAddon {
    fit = vi.fn();
  },
}));

import { invoke } from '@tauri-apps/api/core';
import { McpApprovalModal } from './McpApprovalModal';
import { PasteConfirmModal } from './PasteConfirmModal';
import { Dialog, Drawer } from './ui/Dialog';
import { PortForwardView } from './PortForwardView';
import { SettingsModal, type SettingsTab } from './SettingsModal';
import { CommandPalette } from './CommandPalette';
import { LiveBlockSearchModal } from './LiveBlockSearchModal';
import { ClusterView } from './ClusterView';
import { AiOpsCenterView } from './AiOpsCenterView';
import { SftpView } from './SftpView';
import { HostsView } from './HostsView';
import { SessionLogsView } from './SessionLogsView';

afterEach(() => {
  cleanup();
});

const t = createTranslator('en');

const TEST_THEME: ThemeDefinition = {
  id: 'obsidian',
  name: 'Obsidian',
  isBuiltin: true,
  colors: {
    uiBg: '#0b0d12',
    uiSurface: '#13161f',
    uiSurfaceAlt: '#1a1e2a',
    uiBorder: '#2a3040',
    uiText: '#e6eaf2',
    uiTextMuted: '#8d96a8',
    uiAccent: '#3b82f6',
    uiDanger: '#ef4444',
    termBackground: '#0b0d12',
    termForeground: '#e6eaf2',
    termCursor: '#3b82f6',
    termSelection: '#264f78',
    ansi: [
      '#000000', '#cd3131', '#0dbc79', '#e5e510',
      '#2472c8', '#bc3fbc', '#11a8cd', '#e5e5e5',
      '#666666', '#f14c4c', '#23d18b', '#f5f543',
      '#3b8eea', '#d670d6', '#29b8db', '#ffffff',
    ],
  },
};

const TEST_SETTINGS: AppSettings = {
  terminal: {
    fontFamily: 'JetBrains Mono',
    fontSize: 13,
    lineHeight: 1.4,
    scrollback: 10000,
    cursorStyle: 'bar',
    cursorBlink: true,
    bell: false,
    renderer: 'webgl',
    customShell: null,
    rightClickPaste: true,
    macOptionIsMeta: false,
    osc52Clipboard: true,
    pasteConfirmBytes: 4096,
    shellIntegrationEnabled: true,
    skipRuntimeShells: true,
    paddingPx: 10,
    autocompleteEnabled: true,
    autocompleteMode: 'ghost',
    copyOnSelect: false,
    confirmOnClose: true,
    notifyBackgroundCommand: true,
    oscNotificationsEnabled: true,
    keepAliveInTray: true,
    closePrivateOnHide: false,
  },
  appearance: {
    themeId: 'obsidian',
    language: 'en',
    sidebarCollapsed: false,
    uiStyle: 'obsidian',
    uiDensity: 'comfortable',
    uiFontFamily: 'Inter',
    uiFontSize: 13,
    tabStyle: 'auto',
    showStatusBar: true,
    reduceMotion: false,
  },
  ssh: {
    strictHostKeyChecking: true,
    syncSystemKnownHosts: true,
    keepaliveIntervalSecs: 30,
    keepaliveCountMax: 3,
    autoReconnect: true,
    remoteShellIntegration: true,
  },
  sftp: {
    defaultLocalDir: '/tmp',
    followCwd: true,
    maxConcurrentTransfers: 4,
    editorCommand: 'code',
    autoBackupOnEdit: 'prod_and_unknown',
    maxRemoteBackupsPerFile: 5,
  },
  recording: {
    enabled: false,
    recordInput: false,
    encrypt: false,
    retentionDays: 30,
    maxTotalMib: 512,
    confirmedFirstEnable: false,
  },
  shortcuts: {
    newTab: 'Cmd+T',
    closeTab: 'Cmd+W',
    commandPalette: 'Cmd+K',
    terminalSearch: 'Cmd+F',
    settings: 'Cmd+,',
    toggleSidebar: 'Cmd+B',
    splitVertical: 'Cmd+D',
    splitHorizontal: 'Cmd+Shift+D',
    historySearch: 'Cmd+R',
    nextTab: 'Cmd+Shift+]',
    prevTab: 'Cmd+Shift+[',
  },
  mcp: {
    serverEnabled: true,
    autoLaunch: false,
    approvalTimeoutSecs: 60,
    maxOutputLines: 200,
    maxOutputBytes: 65536,
    maxSftpReadBytes: 65536,
    commandTimeoutSecs: 30,
    exposeConfigTools: false,
    approvalPolicy: 'smart',
    autoSplitSameGroup: true,
    approvalPresentation: 'hybrid',
  },
  highlight: {
    enabled: true,
    rules: [
      {
        id: 'hl-1',
        name: 'Error',
        pattern: 'ERROR',
        color: '#ef4444',
        bold: true,
        enabled: true,
      },
    ],
  },
  icloudSync: {
    enabled: false,
    folderPath: '',
    autoSync: false,
    includeSecrets: false,
    includeHistory: false,
    lastSyncAt: null,
    lastSyncStatus: null,
    lastBundleSha256: null,
  },
  updates: {
    enabled: true,
    autoCheckOnLaunch: true,
    endpointUrl: 'https://updates.example.com/latest.json',
    publicKey: '',
    skippedVersion: null,
    lastCheckedAt: null,
    lastKnownVersion: null,
  },
  ai: {
    enabled: true,
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o',
    apiKeySecretName: 'ai_api_key',
    enableExternalMcpTools: false,
  },
  customLenses: [],
};

const TEST_VAULT: VaultStatus = {
  unlocked: true,
  mode: 'keychain',
  keyVersion: 1,
  keychainAvailable: true,
  warning: null,
};

const TEST_HOSTS: HostRecord[] = [
  {
    id: 'host-1',
    label: 'prod-web-01',
    address: '10.0.0.10',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: 'Linux',
    isFavorite: true,
    notes: '',
    sshConfig: { username: 'deploy' },
    environment: 'prod',
    effectiveEnvironment: 'prod',
    hasProxyPassword: false,
    tags: ['prod'],
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastUsedAt: null,
  },
];

async function expectNoNameOrLabelViolations(container: HTMLElement) {
  const results = await axe.run(container, {
    runOnly: {
      type: 'rule',
      values: ['button-name', 'select-name', 'label'],
    },
  });
  const summary = results.violations.map((v) => ({
    id: v.id,
    nodes: v.nodes.map((n) => n.html),
  }));
  expect(summary).toEqual([]);
}

describe('Core workspace views axe-core accessibility (button-name, select-name, label)', () => {
  const settingsTabs: SettingsTab[] = [
    'terminal',
    'appearance',
    'shortcuts',
    'security',
    'sftp',
    'logs',
    'ssh',
    'highlights',
    'data',
    'sync',
    'app',
    'mcp',
    'ai',
    'lenses',
  ];

  const renderSettings = (tab: SettingsTab) => render(
    <SettingsModal
      open={true}
      initialTab={tab}
      settings={TEST_SETTINGS}
      themes={[TEST_THEME]}
      hosts={TEST_HOSTS}
      vault={TEST_VAULT}
      dataDir="/tmp/flip"
      defaultShell="/bin/zsh"
      availableShells={['/bin/zsh', '/bin/bash']}
      t={t}
      onClose={vi.fn()}
      onSaveSettings={vi.fn().mockResolvedValue(undefined)}
      onVaultUpdated={vi.fn()}
      onThemesReloaded={vi.fn().mockResolvedValue(undefined)}
      onDataImported={vi.fn().mockResolvedValue(undefined)}
    />,
  );

  it('keeps the current settings section identified when filtering and clearing navigation', () => {
    const ui = renderSettings('terminal');
    const search = ui.getByRole('searchbox', { name: t('settings.filter') });
    fireEvent.change(search, { target: { value: ' KeepAlive ' } });
    const title = t('settings.tab.ssh');
    expect(ui.getByRole('button', { current: 'page', name: title })).toBeTruthy();
    expect(ui.getByRole('region', { name: title })).toBeTruthy();
    fireEvent.change(search, { target: { value: '__none__' } });
    expect(ui.getByText(t('settings.noResults'))).toBeTruthy();
    fireEvent.change(search, { target: { value: '' } });
    expect(ui.getByRole('button', { current: 'page', name: title })).toBeTruthy();
    fireEvent.click(ui.getByRole('button', { name: t('settings.tab.terminal') }));
    expect(ui.getByRole('region', { name: t('settings.tab.terminal') })).toBeTruthy();
  });

  for (const tab of settingsTabs) {
    it(`SettingsModal (${tab} tab) has zero button-name, select-name, and label violations`, async () => {
      const { container } = renderSettings(tab);
      await waitFor(() => expect(container.querySelector('[role="dialog"], .settings-modal, .modal-backdrop')).toBeTruthy());
      await expectNoNameOrLabelViolations(container);
    });
  }

  it('CommandPalette has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <CommandPalette
        open={true}
        commands={[
          {
            id: 'cmd-1',
            label: 'New Local Terminal',
            category: 'action',
            run: vi.fn(),
          },
        ]}
        t={t}
        onClose={vi.fn()}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });

  it('LiveBlockSearchModal has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <LiveBlockSearchModal
        open={true}
        parkedSessionIds={new Set()}
        pipSessionId={null}
        t={t}
        onJumpToHit={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });

  it('ClusterView has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <ClusterView
        isActive={true}
        hosts={TEST_HOSTS}
        groups={[{ id: 'g-1', label: 'Production', parentGroupId: null, sshConfig: {}, hasProxyPassword: false, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' }]}
        sessions={{}}
        t={t}
        onConnectHost={vi.fn()}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });

  it('AiOpsCenterView has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <AiOpsCenterView
        isActive={true}
        pendingQueue={[]}
        hosts={TEST_HOSTS}
        t={t}
        onInspectApproval={vi.fn()}
        onRespondApproval={vi.fn().mockResolvedValue(undefined)}
        onDenyAllApprovals={vi.fn().mockResolvedValue(undefined)}
        onOpenMcpSettings={vi.fn()}
        onToast={vi.fn()}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });

  it('SftpView has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <SftpView
        hosts={TEST_HOSTS}
        sessions={{}}
        activeSessionId={null}
        transfers={{}}
        settings={TEST_SETTINGS}
        pendingOpenRequest={null}
        t={t}
        onConsumePendingOpen={vi.fn()}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });

  it('HostsView (including serial mode) has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <HostsView
        hosts={TEST_HOSTS}
        groups={[]}
        identities={[]}
        sshKeys={[]}
        snippets={[]}
        hostChains={[]}
        lastQuickConnect={null}
        t={t}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onConnectHost={vi.fn()}
        onOpenSftpHost={vi.fn()}
        onQuickConnect={vi.fn()}
        onDismissQuickBanner={vi.fn()}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });

  it('SessionLogsView has zero button-name, select-name, and label violations', async () => {
    const { container } = render(
      <SessionLogsView
        dataDir="/tmp/flip"
        theme={TEST_THEME}
        t={t}
      />,
    );

    await expectNoNameOrLabelViolations(container);
  });
});

it('does not reload port forwarding data when a parent replaces its callback', async () => {
  vi.mocked(invoke).mockClear();
  const onLoaded = vi.fn();
  const props = { hosts: [], pfStates: {}, t };
  const { rerender } = render(<PortForwardView {...props} onStatesLoaded={onLoaded} />);
  await waitFor(() => expect(onLoaded).toHaveBeenCalledTimes(1));
  rerender(<PortForwardView {...props} onStatesLoaded={vi.fn()} />);
  const commands = vi.mocked(invoke).mock.calls.map(([command]) => command);
  expect(commands.filter((cmd) => cmd === 'list_pf_rules')).toHaveLength(1);
  expect(commands.filter((cmd) => cmd === 'list_pf_states')).toHaveLength(1);
});

it('keeps the SFTP directory draft when Escape dismisses an IME candidate', async () => {
  const list = vi.spyOn(ipc, 'sftpListSessions').mockResolvedValueOnce([{
    sftpId: 'test', hostId: null, label: 'test', cwd: '/tmp',
    usedIndependentFallback: false, fallbackReason: null,
  }]);
  const { findByRole, getByRole } = render(
    <SftpView
      hosts={TEST_HOSTS} sessions={{}} activeSessionId={null} transfers={{}}
      settings={TEST_SETTINGS} pendingOpenRequest={null} t={t} onConsumePendingOpen={vi.fn()}
    />,
  );
  list.mockRestore();
  fireEvent.click(await findByRole('button', { name: t('sftp.mkdir') }));
  const dialog = getByRole('dialog', { name: t('sftp.mkdir') });
  const input = within(dialog).getByRole<HTMLInputElement>('textbox');
  fireEvent.change(input, { target: { value: '目录' } });
  fireEvent.keyDown(input, { key: 'Escape', isComposing: true });
  fireEvent.keyDown(input, { key: 'Escape', keyCode: 229 });
  expect(dialog.isConnected).toBe(true);
  expect(input.value).toBe('目录');
  fireEvent.keyDown(input, { key: 'Escape' });
  expect(dialog.isConnected).toBe(false);
});

it('leaves Enter to the focused button and never confirms paste from another dialog', async () => {
  const onCancel = vi.fn();
  const onConfirm = vi.fn();
  const paste = (
    <PasteConfirmModal
      request={{ sessionId: 'term', text: 'first\nsecond', byteLength: 12, lineCount: 2, bracketed: false }}
      t={t} onCancel={onCancel} onConfirm={onConfirm}
    />
  );
  const { getByRole, rerender } = render(<>{paste}</>);
  const cancel = getByRole('button', { name: t('paste.cancel') });
  expect(getByRole('button', { name: 'Paste' })).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(cancel));
  // jsdom does not synthesize the button click after an uncancelled Enter.
  if (fireEvent.keyDown(cancel, { key: 'Enter' })) fireEvent.click(cancel);
  expect(onConfirm).not.toHaveBeenCalled();
  expect(onCancel).toHaveBeenCalledOnce();
  rerender(<>{paste}<Dialog open ariaLabel="Search"><input aria-label="Query" /></Dialog></>);
  const input = getByRole('textbox');
  fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
  fireEvent.keyDown(input, { key: 'Enter' });
  expect(onConfirm).not.toHaveBeenCalled();
  rerender(<>{paste}</>);
  fireEvent.click(getByRole('button', { name: t('paste.confirm') }));
  expect(onConfirm).toHaveBeenCalledOnce();
});

it('returns an MCP approval to the queue on Escape without making a decision', () => {
  const onRespond = vi.fn();
  const onMinimizeToQueue = vi.fn();
  const { getByRole } = render(
    <McpApprovalModal
      t={t}
      queueLength={1}
      onDismissExpired={vi.fn()}
      onMinimizeToQueue={onMinimizeToQueue}
      onRespond={onRespond}
      request={{
        requestId: 'pending',
        timeoutSecs: 60,
        detail: {
          kind: 'toolConfirm', clientId: 'test', clientName: 'Test', tool: 'run_command',
          targetLabel: 'Local', sessionId: null, summary: 'test', dangerous: false,
          hasMetacharacters: false, canAllowSessionPrefix: false, suggestedPrefix: null,
        },
      }}
    />,
  );
  expect(getByRole('button', { name: 'Deny' })).toBeTruthy();
  fireEvent.keyDown(window, { key: 'Escape', isComposing: true });
  expect(onMinimizeToQueue).not.toHaveBeenCalled();
  fireEvent.keyDown(window, { key: 'Escape' });
  expect(onMinimizeToQueue).toHaveBeenCalledWith('pending');
  expect(onRespond).not.toHaveBeenCalled();
});

it('keeps focus in the active dialog when a drawer below it closes', () => {
  const layers = (drawerOpen: boolean, dialogOpen: boolean) => (
    <>
      <button type="button">Trigger</button>
      <Drawer open={drawerOpen} ariaLabel="Queue"><button type="button">Back</button></Drawer>
      <Dialog open={dialogOpen} ariaLabel="Details"><button type="button">Inspect</button></Dialog>
    </>
  );
  const { getByText, rerender } = render(layers(false, false));
  getByText('Trigger').focus();
  rerender(layers(true, false));
  getByText('Back').focus();
  rerender(layers(true, true));
  const inspect = getByText('Inspect');
  inspect.focus();
  rerender(layers(false, true));
  expect(document.activeElement).toBe(inspect);
});
