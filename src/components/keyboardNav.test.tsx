// @vitest-environment jsdom
import React, { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor, within } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import type {
  AppSettings,
  CommandBlock,
  HostRecord,
  ParkedPaneEntry,
  RecordingGroupRecord,
  SessionLogRecord,
  SplitNode,
  TabState,
  ThemeDefinition,
} from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  Channel: class MockChannel {
    onmessage: unknown = null;
  },
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === 'sftp_list_local' || cmd === 'sftp_list_remote') {
      return { path: '/tmp', entries: [] };
    }
    if (cmd === 'session_attach') {
      return { sessionId: 's1', bufferedBytes: [] };
    }
    if (cmd.includes('home') || cmd.includes('Home')) return '/tmp';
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
    element = document.createElement('div');
    open = vi.fn();
    write = vi.fn();
    writeln = vi.fn();
    reset = vi.fn();
    clear = vi.fn();
    resize = vi.fn();
    focus = vi.fn();
    dispose = vi.fn();
    loadAddon = vi.fn();
    attachCustomKeyEventHandler = vi.fn();
    onData = vi.fn(() => ({ dispose: vi.fn() }));
    onBinary = vi.fn(() => ({ dispose: vi.fn() }));
    onResize = vi.fn(() => ({ dispose: vi.fn() }));
    onBell = vi.fn(() => ({ dispose: vi.fn() }));
    onTitleChange = vi.fn(() => ({ dispose: vi.fn() }));
    onScroll = vi.fn(() => ({ dispose: vi.fn() }));
    onSelectionChange = vi.fn(() => ({ dispose: vi.fn() }));
    getSelection = vi.fn(() => '');
    hasSelection = vi.fn(() => false);
    scrollToBottom = vi.fn();
    registerLinkProvider = vi.fn(() => ({ dispose: vi.fn() }));
    parser = {
      registerOscHandler: vi.fn(() => ({ dispose: vi.fn() })),
      registerCsiHandler: vi.fn(() => ({ dispose: vi.fn() })),
    };
    buffer = {
      active: {
        baseY: 0,
        viewportY: 0,
        length: 0,
        cursorY: 0,
        getLine: vi.fn(() => null),
      },
    };
  },
}));

vi.mock('@xterm/addon-fit', () => ({
  FitAddon: class MockFitAddon {
    fit = vi.fn();
    proposeDimensions = vi.fn(() => ({ cols: 80, rows: 24 }));
  },
}));

vi.mock('@xterm/addon-search', () => ({
  SearchAddon: class MockSearchAddon {
    findNext = vi.fn(() => false);
    findPrevious = vi.fn(() => false);
    clearDecorations = vi.fn();
    onDidChangeResults = vi.fn(() => ({ dispose: vi.fn() }));
  },
}));

vi.mock('@xterm/addon-webgl', () => ({
  WebglAddon: class MockWebglAddon {
    onContextLoss = vi.fn();
    dispose = vi.fn();
  },
}));

import { TabBar } from './TabBar';
import { Segmented } from './ui/Controls';
import { SplitView } from './SplitView';
import { PipTerminalOverlay } from './PipTerminalOverlay';
import { SessionLogsView } from './SessionLogsView';
import { HostsView } from './HostsView';
import { InlineSftpDrawer } from './InlineSftpDrawer';
import { SftpView } from './SftpView';
import { TerminalPane } from './TerminalPane';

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
    rules: [],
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
    enabled: false,
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o',
    apiKeySecretName: 'ai_api_key',
    enableExternalMcpTools: false,
  },
  customLenses: [],
};

const makeTab = (id: string, title: string): TabState => ({
  id,
  title,
  root: { kind: 'pane', id: `pane-${id}`, sessionId: `sess-${id}`, title },
  activePaneId: `pane-${id}`,
});

const makeHost = (id: string, label: string): HostRecord => ({
  id,
  label,
  address: `${id}.example.com`,
  port: 22,
  ipVersion: 'auto',
  osName: 'linux',
  groupId: null,
  tags: [],
  isFavorite: false,
  useCount: 0,
  lastUsedAt: null,
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  hasProxyPassword: false,
  sshConfig: {
    host: `${id}.example.com`,
    port: 22,
    username: 'root',
    authMethod: 'key',
    keyId: null,
    identityId: null,
    hasPassword: false,
    hostChainId: null,
    keepaliveSecs: 30,
    strictHostKey: false,
    compression: false,
    forwardAgent: false,
    x11Forward: false,
    proxyCommand: null,
    charset: null,
    envVars: {},
    startupCommand: null,
  },
} as unknown as HostRecord);

let scrollIntoViewSpy: ReturnType<typeof vi.fn>;

beforeEach(() => {
  scrollIntoViewSpy = vi.fn();
  Element.prototype.scrollIntoView = scrollIntoViewSpy as unknown as typeof Element.prototype.scrollIntoView;
  if (typeof ResizeObserver === 'undefined') {
    (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = class {
      observe() {}
      disconnect() {}
    };
  }
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('Keyboard navigation standardization', () => {
  it('TabBar supports roving tabIndex, arrow/Home/End navigation, Alt+Shift+Arrow reorder, and passes dragTabId in onDrop', () => {
    const onSelectTab = vi.fn();
    const onReorderTabs = vi.fn();
    const onTabDragEnd = vi.fn();
    const onCloseTab = vi.fn();
    const tabs = [makeTab('t1', 'One'), makeTab('t2', 'Two'), makeTab('t3', 'Three')];

    const { getAllByRole } = render(
      <TabBar
        tabs={tabs}
        activeTabId="t2"
        sessions={{}}
        sidebarCollapsed={false}
        isActiveTabSplit={false}
        isActivePaneZoomed={false}
        t={t}
        onSelectTab={onSelectTab}
        onCloseTab={onCloseTab}
        onCloseOtherTabs={vi.fn()}
        onReorderTabs={onReorderTabs}
        onRenameTab={vi.fn()}
        onNewTab={vi.fn()}
        onSplitRight={vi.fn()}
        onSplitDown={vi.fn()}
        onToggleSidebar={vi.fn()}
        onToggleZoom={vi.fn()}
        onOpenPalette={vi.fn()}
        onTabDragEnd={onTabDragEnd}
      />,
    );

    const tabEls = getAllByRole('tab');
    expect(tabEls[0].getAttribute('tabindex')).toBe('-1');
    expect(tabEls[1].getAttribute('tabindex')).toBe('0');
    expect(tabEls[2].getAttribute('tabindex')).toBe('-1');

    // ArrowRight moves to t3 and focuses it
    tabEls[1].focus();
    fireEvent.keyDown(tabEls[1], { key: 'ArrowRight' });
    expect(onSelectTab).toHaveBeenCalledWith('t3');
    expect(document.activeElement).toBe(tabEls[2]);

    // ArrowLeft from t2 moves to t1
    tabEls[1].focus();
    fireEvent.keyDown(tabEls[1], { key: 'ArrowLeft' });
    expect(onSelectTab).toHaveBeenCalledWith('t1');
    expect(document.activeElement).toBe(tabEls[0]);

    // Home / End
    fireEvent.keyDown(tabEls[1], { key: 'Home' });
    expect(onSelectTab).toHaveBeenCalledWith('t1');
    fireEvent.keyDown(tabEls[1], { key: 'End' });
    expect(onSelectTab).toHaveBeenCalledWith('t3');

    // Alt+Shift+ArrowLeft / ArrowRight reorders
    fireEvent.keyDown(tabEls[1], { key: 'ArrowLeft', altKey: true, shiftKey: true });
    expect(onReorderTabs).toHaveBeenCalledWith('t2', 't1');
    fireEvent.keyDown(tabEls[1], { key: 'ArrowRight', altKey: true, shiftKey: true });
    expect(onReorderTabs).toHaveBeenCalledWith('t2', 't3');

    // Nested close button Enter does not trigger tab selection
    onSelectTab.mockClear();
    const closeBtn = tabEls[1].querySelector('button.tab-close-btn') as HTMLButtonElement;
    fireEvent.keyDown(closeBtn, { key: 'Enter' });
    expect(onSelectTab).not.toHaveBeenCalled();

    // Drag t1 and drop on t3 passes 't1' (dragTabId) to onTabDragEnd
    const dataTransfer = { effectAllowed: '', setData: vi.fn() };
    fireEvent.dragStart(tabEls[0], { dataTransfer });
    fireEvent.drop(tabEls[2], { dataTransfer });
    expect(onReorderTabs).toHaveBeenCalledWith('t1', 't3');
    expect(onTabDragEnd).toHaveBeenCalledWith('t1', true);
  });

  it('TabBar renders pending approval pill inside tabbar-actions and toggles drawer cleanly', () => {
    const onToggleApprovalDrawer = vi.fn();
    const { container, getByRole } = render(
      <TabBar
        tabs={[makeTab('t1', 'One')]}
        activeTabId="t1"
        sessions={{}}
        sidebarCollapsed={false}
        isActiveTabSplit={false}
        isActivePaneZoomed={false}
        pendingApprovalCount={3}
        pendingApprovalUrgent
        approvalDrawerOpen={false}
        onToggleApprovalDrawer={onToggleApprovalDrawer}
        t={t}
        onSelectTab={vi.fn()}
        onCloseTab={vi.fn()}
        onCloseOtherTabs={vi.fn()}
        onReorderTabs={vi.fn()}
        onRenameTab={vi.fn()}
        onNewTab={vi.fn()}
        onSplitRight={vi.fn()}
        onSplitDown={vi.fn()}
        onToggleSidebar={vi.fn()}
        onToggleZoom={vi.fn()}
        onOpenPalette={vi.fn()}
      />,
    );

    const header = container.querySelector('header.tabbar');
    expect(header?.className).toContain('has-pending-approvals');
    const actions = container.querySelector('.tabbar-actions');
    const pill = actions?.querySelector('button.tabbar-approval-pill') as HTMLButtonElement | null;
    expect(pill).not.toBeNull();
    expect(pill?.className).toContain('has-urgent');
    expect(pill?.getAttribute('aria-expanded')).toBe('false');
    expect(getByRole('button', { name: /Pending 3/ })).toBe(pill);
    fireEvent.click(pill!);
    expect(onToggleApprovalDrawer).toHaveBeenCalledTimes(1);
  });

  it('Segmented supports roving tabIndex and Arrow/Home/End selection with focus movement', () => {
    const Wrapper: React.FC = () => {
      const [val, setVal] = useState<'a' | 'b' | 'c'>('b');
      return (
        <Segmented
          ariaLabel="Mode"
          value={val}
          onChange={setVal}
          options={[
            { value: 'a', label: 'Alpha' },
            { value: 'b', label: 'Beta' },
            { value: 'c', label: 'Gamma' },
          ]}
        />
      );
    };

    const { getAllByRole } = render(<Wrapper />);
    const radios = getAllByRole('radio');
    expect(radios[0].getAttribute('tabindex')).toBe('-1');
    expect(radios[1].getAttribute('tabindex')).toBe('0');
    expect(radios[2].getAttribute('tabindex')).toBe('-1');

    radios[1].focus();
    fireEvent.keyDown(radios[1], { key: 'ArrowRight' });
    expect(radios[2].getAttribute('aria-checked')).toBe('true');
    expect(radios[2].getAttribute('tabindex')).toBe('0');
    expect(document.activeElement).toBe(radios[2]);

    fireEvent.keyDown(radios[2], { key: 'ArrowLeft' });
    expect(radios[1].getAttribute('aria-checked')).toBe('true');
    expect(document.activeElement).toBe(radios[1]);

    fireEvent.keyDown(radios[1], { key: 'Home' });
    expect(radios[0].getAttribute('aria-checked')).toBe('true');
    expect(document.activeElement).toBe(radios[0]);

    fireEvent.keyDown(radios[0], { key: 'End' });
    expect(radios[2].getAttribute('aria-checked')).toBe('true');
    expect(document.activeElement).toBe(radios[2]);
  });

  it('SplitView divider exposes separator ARIA attributes, resizes with arrows, and resets on Home/Enter', () => {
    const onResizeSplit = vi.fn();
    const hNode: SplitNode = {
      kind: 'split',
      id: 'split-1',
      direction: 'horizontal',
      ratio: 0.5,
      first: { kind: 'pane', id: 'p1', sessionId: 's1', title: 'Pane 1' },
      second: { kind: 'pane', id: 'p2', sessionId: 's2', title: 'Pane 2' },
    };

    const { getByRole, rerender } = render(
      <SplitView
        node={hNode}
        activePaneId="p1"
        isTabActive={true}
        searchOpen={false}
        sessions={{}}
        connectionLogs={{}}
        commandBlocks={{}}
        settings={TEST_SETTINGS}
        theme={TEST_THEME}
        t={t}
        onFocusPane={vi.fn()}
        onResizeSplit={onResizeSplit}
        onCloseSearch={vi.fn()}
        onRequestPasteConfirm={vi.fn()}
        onReopenPane={vi.fn()}
        onReconnectSsh={vi.fn()}
        onClosePane={vi.fn()}
      />,
    );

    const sep = getByRole('separator');
    expect(sep.getAttribute('tabindex')).toBe('0');
    expect(sep.getAttribute('aria-orientation')).toBe('vertical');
    expect(sep.getAttribute('aria-valuemin')).toBe('15');
    expect(sep.getAttribute('aria-valuemax')).toBe('85');
    expect(sep.getAttribute('aria-valuenow')).toBe('50');

    fireEvent.keyDown(sep, { key: 'ArrowRight' });
    expect(onResizeSplit).toHaveBeenLastCalledWith('split-1', 0.55);

    fireEvent.keyDown(sep, { key: 'ArrowLeft', shiftKey: true });
    expect(onResizeSplit).toHaveBeenLastCalledWith('split-1', 0.49);

    fireEvent.keyDown(sep, { key: 'Enter' });
    expect(onResizeSplit).toHaveBeenLastCalledWith('split-1', 0.5);

    fireEvent.keyDown(sep, { key: 'Home' });
    expect(onResizeSplit).toHaveBeenLastCalledWith('split-1', 0.5);

    // Vertical split responds to ArrowUp / ArrowDown
    const vNode: SplitNode = {
      kind: 'split',
      id: 'split-1',
      direction: 'vertical',
      ratio: 0.84,
      first: { kind: 'pane', id: 'p1', sessionId: 's1', title: 'Pane 1' },
      second: { kind: 'pane', id: 'p2', sessionId: 's2', title: 'Pane 2' },
    };
    rerender(
      <SplitView
        node={vNode}
        activePaneId="p1"
        isTabActive={true}
        searchOpen={false}
        sessions={{}}
        connectionLogs={{}}
        commandBlocks={{}}
        settings={TEST_SETTINGS}
        theme={TEST_THEME}
        t={t}
        onFocusPane={vi.fn()}
        onResizeSplit={onResizeSplit}
        onCloseSearch={vi.fn()}
        onRequestPasteConfirm={vi.fn()}
        onReopenPane={vi.fn()}
        onReconnectSsh={vi.fn()}
        onClosePane={vi.fn()}
      />,
    );
    const vSep = getByRole('separator');
    expect(vSep.getAttribute('aria-orientation')).toBe('horizontal');
    fireEvent.keyDown(vSep, { key: 'ArrowDown' });
    expect(onResizeSplit).toHaveBeenLastCalledWith('split-1', 0.85);
  });

  it('PipTerminalOverlay moves and resizes via keyboard within viewport bounds', () => {
    const pipPane: ParkedPaneEntry = {
      paneId: 'p1',
      sessionId: 's1',
      title: 'Prod Shell',
      parkedAt: Date.now(),
    } as unknown as ParkedPaneEntry;

    const { container } = render(
      <PipTerminalOverlay
        pipPane={pipPane}
        hosts={[]}
        connectionLogs={[]}
        commandBlocks={[]}
        settings={TEST_SETTINGS}
        theme={TEST_THEME}
        t={t}
        onRestoreToTab={vi.fn()}
        onPark={vi.fn()}
        onCloseSession={vi.fn()}
        onRequestPasteConfirm={vi.fn()}
        onReconnectSsh={vi.fn()}
      />,
    );

    const overlay = container.querySelector('.pip-overlay') as HTMLDivElement;
    const header = container.querySelector('.pip-header') as HTMLDivElement;
    const handle = container.querySelector('.pip-resize-handle') as HTMLDivElement;

    expect(header.getAttribute('tabindex')).toBe('0');
    expect(header.getAttribute('aria-label')).toContain('Prod Shell');
    expect(handle.getAttribute('tabindex')).toBe('0');
    expect(handle.getAttribute('aria-label')).toContain('Prod Shell');

    // Initial right=18px, bottom=20px
    fireEvent.keyDown(header, { key: 'ArrowLeft' });
    expect(overlay.style.right).toBe('38px');

    fireEvent.keyDown(header, { key: 'ArrowUp', shiftKey: true });
    expect(overlay.style.bottom).toBe('80px');

    // Nested button inside header does not move overlay
    const nestedBtn = header.querySelector('button') as HTMLButtonElement;
    fireEvent.keyDown(nestedBtn, { key: 'ArrowLeft' });
    expect(overlay.style.right).toBe('38px');

    // Initial width=540px, height=330px
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    expect(overlay.style.width).toBe('560px');

    fireEvent.keyDown(handle, { key: 'ArrowUp', shiftKey: true });
    expect(overlay.style.height).toBe('390px');
  });

  it('SessionLogsView supports arrow navigation, group expand/collapse, and Enter/Space activation', async () => {
    const pane1 = {
      id: 'log-p1',
      sessionId: 's1',
      sessionKind: 'ssh',
      hostLabel: 'web-1',
      startedAt: '2026-01-01T10:00:00Z',
      endedAt: '2026-01-01T10:05:00Z',
      size: 1024,
      commandCount: 3,
      commandPreview: 'ls -la',
      encrypted: false,
      status: 'completed',
      lastCwd: '/var/www',
      groupId: 'grp-1',
    } as unknown as SessionLogRecord;
    const singleLog = {
      id: 'log-single',
      sessionId: 's2',
      sessionKind: 'local',
      hostLabel: 'localhost',
      startedAt: '2026-01-01T09:00:00Z',
      endedAt: '2026-01-01T09:02:00Z',
      size: 512,
      commandCount: 1,
      commandPreview: 'pwd',
      encrypted: false,
      status: 'completed',
      lastCwd: '/tmp',
      groupId: null,
    } as unknown as SessionLogRecord;
    const group = {
      id: 'grp-1',
      title: 'Deploy Split',
      startedAt: '2026-01-01T10:00:00Z',
      endedAt: '2026-01-01T10:05:00Z',
      paneCount: 1,
      totalSize: 1024,
      totalCommandCount: 3,
      encrypted: false,
      status: 'completed',
      layout: { kind: 'pane', logId: 'log-p1', title: 'web-1' },
      panes: [pane1],
    } as unknown as RecordingGroupRecord;

    vi.spyOn(ipc, 'listSessionLogs').mockResolvedValue([singleLog]);
    vi.spyOn(ipc, 'listRecordingGroups').mockResolvedValue([group]);
    const readSpy = vi.spyOn(ipc, 'readSessionLogEvents').mockResolvedValue({
      events: [],
      incomplete: false,
      nextFrameSeq: null,
    } as never);
    vi.spyOn(ipc, 'readSessionLogIndex').mockResolvedValue({
      header: { term: { cols: 80, rows: 24 } },
      markers: [],
      durationMs: 0,
    } as never);

    const { container } = render(<SessionLogsView dataDir="/tmp" theme={TEST_THEME} t={t} />);
    await waitFor(() => {
      expect(container.querySelectorAll('[data-log-row="true"]').length).toBe(2);
    });

    const rows = Array.from(container.querySelectorAll<HTMLElement>('[data-log-row="true"]'));
    expect(rows[0].getAttribute('tabindex')).toBe('0');
    expect(rows[1].getAttribute('tabindex')).toBe('-1');

    // ArrowRight expands the group
    rows[0].focus();
    fireEvent.keyDown(rows[0], { key: 'ArrowRight' });
    await waitFor(() => {
      expect(container.querySelectorAll('[data-log-row="true"]').length).toBe(3);
    });

    // ArrowDown moves focus into the expanded subitem
    fireEvent.keyDown(rows[0], { key: 'ArrowDown' });
    const subitem = container.querySelector<HTMLElement>('.logs-group-subitem')!;
    expect(document.activeElement).toBe(subitem);

    // Enter loads the subitem log
    fireEvent.keyDown(subitem, { key: 'Enter' });
    await waitFor(() => {
      expect(readSpy).toHaveBeenCalledWith('log-p1', null, null, 32);
    });

    // ArrowLeft from subitem returns focus to parent group, and ArrowLeft again collapses it
    fireEvent.keyDown(subitem, { key: 'ArrowLeft' });
    expect(document.activeElement).toBe(rows[0]);
    fireEvent.keyDown(rows[0], { key: 'ArrowLeft' });
    await waitFor(() => {
      expect(container.querySelectorAll('[data-log-row="true"]').length).toBe(2);
    });
  });

  it('keeps the host delete dialog open for retry after a failed request', async () => {
    vi.spyOn(ipc, 'resolveHostConfig').mockRejectedValue(new Error('No inspector preview'));
    const remove = vi.spyOn(ipc, 'deleteHost')
      .mockRejectedValueOnce({ detail: 'Host is busy' })
      .mockResolvedValueOnce(undefined);
    const hosts = [makeHost('h1', 'Alpha Server')];
    const { getByRole, queryByRole, container } = render(
      <HostsView
        hosts={hosts}
        groups={[]}
        sshKeys={[]}
        identities={[]}
        hostChains={[]}
        snippets={[]}
        lastQuickConnect={null}
        t={t}
        onConnectHost={vi.fn()}
        onOpenSftpHost={vi.fn()}
        onQuickConnect={vi.fn()}
        onDismissQuickBanner={vi.fn()}
        onRefresh={vi.fn()}
      />,
    );
    fireEvent.click(container.querySelector('.host-row-item')!);
    fireEvent.click(getByRole('button', { name: t('hosts.delete') }));
    const dialog = within(getByRole('alertdialog'));
    const confirm = dialog.getByRole('button', { name: t('hosts.delete') });
    fireEvent.click(confirm);
    await waitFor(() => expect(dialog.getByRole('alert').textContent).toBe('Host is busy'));
    fireEvent.click(confirm);
    await waitFor(() => expect(queryByRole('alertdialog')).toBeNull());
    expect(remove).toHaveBeenCalledTimes(2);
    expect(remove).toHaveBeenLastCalledWith('h1');
  });

  it('HostsView supports host row keyboard navigation, scrollIntoView, and suppresses keys when modals open', async () => {
    const hosts = [makeHost('h1', 'Alpha Server'), makeHost('h2', 'Beta Server')];
    const onConnectHost = vi.fn();

    const { container, getByRole, getByLabelText, getByText, queryByRole } = render(
      <HostsView
        hosts={hosts}
        groups={[]}
        sshKeys={[]}
        identities={[]}
        hostChains={[]}
        snippets={[]}
        lastQuickConnect={null}
        t={t}
        onConnectHost={onConnectHost}
        onOpenSftpHost={vi.fn()}
        onQuickConnect={vi.fn()}
        onDismissQuickBanner={vi.fn()}
        onRefresh={vi.fn()}
      />,
    );

    const rows = Array.from(container.querySelectorAll<HTMLElement>('.host-row-item'));
    expect(rows.length).toBe(2);
    expect(rows[0].getAttribute('tabindex')).toBe('0');
    expect(rows[1].getAttribute('tabindex')).toBe('-1');

    // ArrowDown on row moves selection, focus, and scrolls into view
    rows[0].focus();
    fireEvent.keyDown(rows[0], { key: 'ArrowDown' });
    expect(document.activeElement).toBe(rows[1]);
    expect(scrollIntoViewSpy).toHaveBeenCalledWith({ block: 'nearest' });

    // Enter on focused host row connects
    fireEvent.keyDown(rows[1], { key: 'Enter' });
    expect(onConnectHost).toHaveBeenCalledWith(hosts[1]);
    fireEvent.keyDown(rows[1], { key: 'Enter', repeat: true });
    fireEvent.keyDown(rows[1], { key: 'Enter', isComposing: true });
    fireEvent.keyDown(rows[1], { key: 'Enter', metaKey: true });
    expect(onConnectHost).toHaveBeenCalledTimes(1);

    // Window keydown also scrolls into view
    scrollIntoViewSpy.mockClear();
    fireEvent.keyDown(window, { key: 'ArrowUp' });
    expect(scrollIntoViewSpy).toHaveBeenCalledWith({ block: 'nearest' });

    fireEvent.click(getByRole('button', { name: '+ ' + t('hosts.newHost') }));
    const address = getByLabelText(t('hosts.address')) as HTMLInputElement;
    fireEvent.change(address, { target: { value: 'example.test' } });
    fireEvent.keyDown(window, { key: 'Enter' });
    expect(onConnectHost).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.click(getByText(t('dialog.keepEditing')));
    expect(address.value).toBe('example.test');
    fireEvent.change(address, { target: { value: '' } });
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(queryByRole('dialog')).toBeNull();
  });

  it('InlineSftpDrawer supports arrow navigation, Enter, Backspace, and keyboard-activatable directory name', async () => {
    vi.spyOn(ipc, 'sftpOpen').mockResolvedValue({
      sftpId: 'sftp-1',
      hostId: 'h1',
      label: 'h1',
      cwd: '/var/app',
      usedIndependentFallback: false,
      fallbackReason: null,
    });
    const listRemoteSpy = vi.spyOn(ipc, 'sftpListRemote').mockResolvedValue({
      path: '/var/app',
      entries: [
        { name: 'logs', path: '/var/app/logs', isDir: true, isSymlink: false, linkTarget: null, size: 0, permissions: 0o755, modifiedTs: null },
        { name: 'index.ts', path: '/var/app/index.ts', isDir: false, isSymlink: false, linkTarget: null, size: 120, permissions: 0o644, modifiedTs: null },
      ],
    });

    const { container } = render(
      <InlineSftpDrawer
        hostId="h1"
        sessionId="s1"
        remoteCwd="/var/app"
        t={t}
        onPopOutFull={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(container.querySelectorAll('.inline-sftp-row').length).toBe(2);
    });

    const rows = Array.from(container.querySelectorAll<HTMLElement>('.inline-sftp-row'));
    expect(rows[0].getAttribute('tabindex')).toBe('0');
    expect(rows[1].getAttribute('tabindex')).toBe('-1');

    // ArrowDown moves focus to second row
    rows[0].focus();
    fireEvent.keyDown(rows[0], { key: 'ArrowDown' });
    expect(document.activeElement).toBe(rows[1]);

    // Directory .sftp-name has role=button and tabIndex=0 and activates on Enter
    const dirName = rows[0].querySelector('.sftp-name') as HTMLElement;
    expect(dirName.getAttribute('role')).toBe('button');
    expect(dirName.getAttribute('tabindex')).toBe('0');
    fireEvent.keyDown(dirName, { key: 'Enter' });
    await waitFor(() => {
      expect(listRemoteSpy).toHaveBeenCalledWith('sftp-1', '/var/app/logs');
    });

    // Wait for rows to re-render, then Backspace navigates up to /var
    await waitFor(() => {
      expect(container.querySelectorAll('.inline-sftp-row').length).toBe(2);
    });
    const refreshedRows = Array.from(container.querySelectorAll<HTMLElement>('.inline-sftp-row'));
    refreshedRows[1].focus();
    fireEvent.keyDown(refreshedRows[1], { key: 'Backspace' });
    await waitFor(() => {
      expect(listRemoteSpy).toHaveBeenCalledWith('sftp-1', '/var');
    });
  });

  it('SftpView supports session pill keyboard switching and local/remote file list keyboard navigation', async () => {
    vi.spyOn(ipc, 'sftpListSessions').mockResolvedValue([
      { sftpId: 's1', hostId: 'h1', label: 'prod-1', cwd: '/srv/app', usedIndependentFallback: false, fallbackReason: null },
      { sftpId: 's2', hostId: 'h2', label: 'prod-2', cwd: '/etc', usedIndependentFallback: false, fallbackReason: null },
    ]);
    const listLocalSpy = vi.spyOn(ipc, 'sftpListLocal').mockResolvedValue({
      path: '/tmp/work',
      entries: [
        { name: 'src', path: '/tmp/work/src', isDir: true, isSymlink: false, linkTarget: null, size: 0, permissions: 0o755, modifiedTs: null },
        { name: 'README.md', path: '/tmp/work/README.md', isDir: false, isSymlink: false, linkTarget: null, size: 42, permissions: 0o644, modifiedTs: null },
      ],
    });
    const listRemoteSpy = vi.spyOn(ipc, 'sftpListRemote').mockResolvedValue({
      path: '/srv/app',
      entries: [
        { name: 'bin', path: '/srv/app/bin', isDir: true, isSymlink: false, linkTarget: null, size: 0, permissions: 0o755, modifiedTs: null },
        { name: 'app.conf', path: '/srv/app/app.conf', isDir: false, isSymlink: false, linkTarget: null, size: 100, permissions: 0o644, modifiedTs: null },
      ],
    });

    const { container } = render(
      <SftpView
        hosts={[makeHost('h1', 'prod-1'), makeHost('h2', 'prod-2')]}
        sessions={{}}
        activeSessionId={null}
        transfers={{}}
        settings={TEST_SETTINGS}
        pendingOpenRequest={null}
        t={t}
        onConsumePendingOpen={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(container.querySelectorAll('.sftp-session-pill').length).toBe(2);
      expect(container.querySelectorAll('.sftp-file-list').length).toBe(2);
    });

    // Session pills keyboard navigation
    const pills = Array.from(container.querySelectorAll<HTMLElement>('.sftp-session-pill'));
    expect(pills[0].getAttribute('role')).toBe('tab');
    expect(pills[0].getAttribute('tabindex')).toBe('0');
    pills[0].focus();
    fireEvent.keyDown(pills[0], { key: 'ArrowRight' });
    expect(document.activeElement).toBe(pills[1]);
    await waitFor(() => {
      expect(listRemoteSpy).toHaveBeenCalledWith('s2', '/etc');
    });

    // Local file list keyboard navigation
    const lists = container.querySelectorAll('.sftp-file-list');
    const localRows = Array.from(lists[0].querySelectorAll<HTMLElement>('.sftp-row'));
    expect(localRows.length).toBe(2);
    localRows[0].focus();
    fireEvent.keyDown(localRows[0], { key: 'ArrowDown' });
    expect(document.activeElement).toBe(localRows[1]);
    fireEvent.keyDown(localRows[0], { key: 'Enter' });
    await waitFor(() => {
      expect(listLocalSpy).toHaveBeenCalledWith('/tmp/work/src');
    });
    fireEvent.keyDown(localRows[1], { key: 'Backspace' });
    await waitFor(() => {
      expect(listLocalSpy).toHaveBeenCalledWith('/tmp');
    });

    // Remote file list keyboard navigation
    const remoteRows = Array.from(lists[1].querySelectorAll<HTMLElement>('.sftp-row'));
    expect(remoteRows.length).toBe(2);
    remoteRows[0].focus();
    fireEvent.keyDown(remoteRows[0], { key: 'ArrowDown' });
    expect(document.activeElement).toBe(remoteRows[1]);
    fireEvent.keyDown(remoteRows[0], { key: 'Enter' });
    await waitFor(() => {
      expect(listRemoteSpy).toHaveBeenCalledWith('s2', '/srv/app/bin');
    });
  });

  it('TerminalPane compare-mode timeline row is focusable and activates on Enter/Space without firing on nested buttons', async () => {
    const blocks: CommandBlock[] = [
      {
        id: 'b1',
        sessionId: 's1',
        command: 'echo hello',
        cwd: '/tmp',
        exitCode: 0,
        startedAt: Date.now() - 1000,
        endedAt: Date.now(),
        durationMs: 12,
        outputPreview: 'hello',
        hasCapturedOutput: true,
      } as unknown as CommandBlock,
    ];

    const { container, getByRole } = render(
      <TerminalPane
        paneId="p1"
        sessionId="s1"
        connectionLogs={[]}
        commandBlocks={blocks}
        isTabActive={true}
        isPaneFocused={true}
        isSplitPane={false}
        searchOpen={false}
        settings={TEST_SETTINGS}
        theme={TEST_THEME}
        t={t}
        onFocusPane={vi.fn()}
        onCloseSearch={vi.fn()}
        onRequestPasteConfirm={vi.fn()}
        onReopenPane={vi.fn()}
        onReconnectSsh={vi.fn()}
        onClosePane={vi.fn()}
      />,
    );

    // Open timeline drawer
    const timelineBtn = getByRole('button', { name: /Blocks/i });
    fireEvent.click(timelineBtn);

    await waitFor(() => {
      expect(container.querySelector('.timeline-row')).toBeTruthy();
    });

    // Enable compare mode
    const buttons = Array.from(container.querySelectorAll<HTMLButtonElement>('.pane-blocks-drawer button'));
    const cmp = buttons.find((b) => b.textContent?.includes(t('block.compareToggle')));
    expect(cmp).toBeTruthy();
    fireEvent.click(cmp!);

    const row = container.querySelector<HTMLElement>('.timeline-row')!;
    expect(row.getAttribute('tabindex')).toBe('0');
    expect(row.getAttribute('role')).toBe('listitem');

    // Space toggles compare selection (shows 'A' badge)
    row.focus();
    fireEvent.keyDown(row, { key: ' ' });
    await waitFor(() => {
      expect(row.querySelector('.mini-tag')?.textContent).toBe('A');
    });

    // Pressing Enter on nested button does not toggle compare selection off
    const nestedBtn = row.querySelector<HTMLButtonElement>('button')!;
    fireEvent.keyDown(nestedBtn, { key: 'Enter' });
    expect(row.querySelector('.mini-tag')?.textContent).toBe('A');

    // Pressing Enter on the row itself toggles compare selection off
    fireEvent.keyDown(row, { key: 'Enter' });
    await waitFor(() => {
      expect(row.querySelector('.mini-tag')?.textContent).toBe('·');
    });
  });
});
