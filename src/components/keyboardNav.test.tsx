// @vitest-environment jsdom
import { TEST_SETTINGS, TEST_THEME } from './terminalTestSetup';
import React, { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor, within } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import * as ipc from '../lib/ipc';
import type {
  CommandBlock,
  HostRecord,
  MergedHostConfig,
  ParkedPaneEntry,
  RecordingGroupRecord,
  SessionLogRecord,
  SplitNode,
  TabState,
} from '../types';

import { TabBar } from './TabBar';
import { NotificationCenterDrawer } from './NotificationCenterDrawer';
import { Segmented } from './ui/Controls';
import { SplitView } from './SplitView';
import { PipTerminalOverlay } from './PipTerminalOverlay';
import { SessionLogsView } from './SessionLogsView';
import { HostsView } from './HostsView';
import { InlineSftpDrawer } from './InlineSftpDrawer';
import { SftpView } from './SftpView';
import { TerminalPane } from './TerminalPane';

const t = createTranslator('en');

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
    tabs[1].envTag = 'prod';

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
        onTabDragEnd={onTabDragEnd}
      />,
    );

    const tabEls = getAllByRole('tab');
    expect(tabEls[1].textContent).toContain('PROD');
    expect(tabEls[1].querySelector('.status-running')).toBeTruthy();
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

  it('filters notifications by keyboard without losing focus or clearing other entries', () => {
    const common = { source: 'SSH', read: false, timestamp: Date.now() };
    const ui = render(
      <NotificationCenterDrawer
        open
        t={t}
        entries={[
          { ...common, id: 'a', text: 'Disconnected', tone: 'danger' },
          { ...common, id: 'b', text: 'Slow connection', tone: 'warn' },
        ]}
        onClose={vi.fn()}
        onClearAll={vi.fn()}
      />,
    );
    const tabs = ui.getAllByRole('tab');
    fireEvent.keyDown(tabs[0], { key: 'ArrowRight' });
    expect(document.activeElement).toBe(tabs[1]);
    expect(tabs[1].getAttribute('aria-selected')).toBe('true');
    expect(ui.queryByText('Slow connection')).toBeNull();
    expect(ui.getByText('Disconnected')).toBeTruthy();
    fireEvent.keyDown(tabs[1], { key: 'Home' });
    expect(ui.getByText('Slow connection')).toBeTruthy();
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

  it('keeps search, filters, management actions and quick connect separate', async () => {
    const hosts = [
      { ...makeHost('h1', 'Alpha'), tags: ['web'], isFavorite: true },
      { ...makeHost('h2', 'Beta'), tags: ['db'] },
    ];
    const onConnectHost = vi.fn();
    const onQuickConnect = vi.fn();
    const ui = render(<HostsView hosts={hosts} groups={[]} sshKeys={[]} identities={[]}
      hostChains={[]} snippets={[]} lastQuickConnect={null} t={t} onConnectHost={onConnectHost}
      onOpenSftpHost={vi.fn()} onQuickConnect={onQuickConnect} onDismissQuickBanner={vi.fn()} onRefresh={vi.fn()} />);
    const button = (name: string) => ui.getByRole('button', { name });
    fireEvent.click(button(t('hosts.manageMore')));
    for (const key of ['hosts.importConfig', 'hosts.importTermiusCsv', 'cloud.importBtn', 'hosts.exportHosts'] as const) {
      expect(button(t(key))).toBeTruthy();
    }
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(ui.queryByRole('dialog')).toBeNull();
    fireEvent.click(button(t('hosts.filters')));
    fireEvent.change(ui.getByLabelText(t('hosts.filterTags')), { target: { value: 'db' } });
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(ui.getByRole('listitem').textContent).toContain('Beta');
    fireEvent.click(button('#db'));
    expect(ui.getAllByRole('listitem')).toHaveLength(2);
    fireEvent.click(button(t('hosts.viewOptions')));
    fireEvent.click(button(t('hosts.selectMode')));
    fireEvent.click(ui.getByLabelText('Alpha'));
    expect(ui.container.querySelector('.hosts-batch-bar')?.textContent).toContain('Selected 1');
    fireEvent.click(button(t('sftp.clearSelection')));
    fireEvent.keyDown(ui.getByRole('searchbox'), { key: 'Enter' });
    fireEvent.click(button(t('nav.quickConnect')));
    const input = await ui.findByPlaceholderText(t('hosts.quickPlaceholder'));
    fireEvent.change(input, { target: { value: ' ops@example.test:2222 ' } });
    fireEvent.submit(input.closest('form')!);
    expect(onQuickConnect).toHaveBeenCalledWith('ops@example.test:2222');
    expect(onConnectHost).not.toHaveBeenCalled();
  });

  it('keeps host actions on the selected target while its config is loading', async () => {
    const hosts = [makeHost('h1', 'Alpha'), makeHost('h2', 'Beta')];
    vi.spyOn(ipc, 'resolveHostConfig')
      .mockResolvedValueOnce({hostId: 'h1', username: 'first', fieldSources: {}} as MergedHostConfig)
      .mockImplementation(() => new Promise(() => {}));
    const onConnectHost = vi.fn();
    const onOpenHostInSplit = vi.fn();
    const ui = render(<HostsView hosts={hosts} groups={[]} sshKeys={[]} identities={[]}
      hostChains={[]} snippets={[]} lastQuickConnect={null} t={t} onConnectHost={onConnectHost}
      onOpenHostInSplit={onOpenHostInSplit} onOpenSftpHost={vi.fn()} onQuickConnect={vi.fn()}
      onDismissQuickBanner={vi.fn()} onRefresh={vi.fn()} />);
    const details = () => ui.getByRole('complementary');
    await waitFor(() => expect(details().textContent).toContain('first@h1.example.com'));
    fireEvent.keyDown(ui.getByText(t('hosts.detailConfig')), { key: 'Enter' });
    const row = ui.getAllByRole('listitem')[1];
    const more = within(row).getByRole('button', {name: t('hosts.rowMore') + ' · Beta'});
    more.focus();
    fireEvent.click(more);
    expect(details().textContent).toContain('root@h2.example.com');
    expect(details().textContent).not.toContain('first@');
    const menu = await ui.findByRole('dialog', {name: 'Beta'});
    await waitFor(() => expect(menu.contains(document.activeElement)).toBe(true));
    fireEvent.keyDown(row, {key: 'Enter'});
    expect(onConnectHost).not.toHaveBeenCalled();
    fireEvent.keyDown(window, {key: 'Escape'});
    expect(document.activeElement).toBe(more);
    fireEvent.click(more);
    fireEvent.click(within(await ui.findByRole('dialog', {name: 'Beta'})).getByText(t('hosts.openInSplitRight')));
    expect(onOpenHostInSplit).toHaveBeenCalledWith(hosts[1], 'horizontal');
  });

  it('keeps keyboard focus, range selection and search across 500 virtualized hosts', async () => {
    vi.spyOn(ipc, 'resolveHostConfig').mockRejectedValue(new Error('No inspector preview'));
    const hosts = Array.from({length: 500}, (_,i) => makeHost('h'+i, 'server-'+String(i).padStart(3,'0')));
    const onConnectHost = vi.fn();
    const {container} = render(<HostsView hosts={hosts} groups={[]} sshKeys={[]} identities={[]}
      hostChains={[]} snippets={[]} lastQuickConnect={null} t={t} onConnectHost={onConnectHost}
      onOpenSftpHost={vi.fn()} onQuickConnect={vi.fn()} onDismissQuickBanner={vi.fn()} onRefresh={vi.fn()} />);
    const rows = () => container.querySelectorAll('.host-row-item');
    expect(rows().length).toBeLessThan(80);
    fireEvent.click(rows()[0]);
    fireEvent.keyDown(rows()[0], { key: 'End' });
    await waitFor(() => expect(document.activeElement?.textContent).toContain('server-499'));
    fireEvent.keyDown(document.activeElement!, {key:'Enter'});
    expect(onConnectHost).toHaveBeenCalledWith(hosts[499]);
    fireEvent.click(document.activeElement!, { shiftKey: true });
    expect(container.querySelector('.hosts-batch-bar')?.textContent).toContain('Selected 500');
    fireEvent.keyDown(document.activeElement!, { key: 'Home' });
    await waitFor(() => expect(document.activeElement?.textContent).toContain('server-000'));
    const search = within(container).getByPlaceholderText(t('hosts.searchPlaceholder'));
    fireEvent.change(search, { target: { value: 'server-247' } });
    await waitFor(() => expect(rows()).toHaveLength(1));
    expect(rows()[0].textContent).toContain('server-247');
    expect(rows()[0].classList.contains('is-checked')).toBe(true);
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

  it('reopens pending external edits for the matching SFTP session only', async () => {
    const core = await import('@tauri-apps/api/core');
    vi.spyOn(core, 'invoke').mockImplementation((async (command: string, args?: {sftpId: string}) => {
      if (command === 'sftp_list_edits' && args?.sftpId === 'A') {
        return [{editId:'unsaved',sftpId:'A',localTempPath:'/draft',remotePath:'/config'}];
      }
      if (command === 'sftp_list_remote' || command === 'sftp_list_local') return {path:'/',entries:[]};
      return [];
    }) as typeof core.invoke);
    vi.spyOn(ipc, 'sftpListSessions').mockResolvedValue(['A','B'].map(id => ({
      sftpId:id,hostId:id,label:id,cwd:'/',usedIndependentFallback:false,fallbackReason:null,
    })));
    const ui = render(<SftpView hosts={[makeHost('A','A'), makeHost('B','B')]} sessions={{}}
      activeSessionId={null} transfers={{}} settings={TEST_SETTINGS} pendingOpenRequest={null}
      t={t} onConsumePendingOpen={vi.fn()} />);
    await ui.findByText('/draft');
    fireEvent.click(ui.container.querySelectorAll('.sftp-session-pill')[1]);
    expect(ui.queryByText('/draft')).toBeNull();
  });

  it('keeps the selected SFTP host and ignores late directory results', async () => {
    const sessions = ['A', 'B'].map(id => ({
      sftpId: id, hostId: id, label: id, cwd: '/' + id, usedIndependentFallback: false, fallbackReason: null,
    }));
    const files = (id: string) => ({
      path: '/' + id,
      entries: [{ name: id + '-item', path: '/' + id + '/' + id + '-item', isDir: false,
        isSymlink: false, linkTarget: null, size: 1, permissions: 0o644, modifiedTs: null }],
    });
    let finish!: (value: ReturnType<typeof files>) => void;
    const late = new Promise<ReturnType<typeof files>>(resolve => { finish = resolve; });
    vi.spyOn(ipc, 'sftpListSessions').mockResolvedValue(sessions);
    vi.spyOn(ipc, 'sftpListLocal').mockResolvedValue({ path: '/', entries: [] });
    vi.spyOn(ipc, 'sftpListRemote').mockImplementation(async id => id === 'A' ? late : files(id));
    const ui = render(<SftpView hosts={[makeHost('A','A'), makeHost('B','B')]} sessions={{}}
      activeSessionId={null} transfers={{}} settings={TEST_SETTINGS} pendingOpenRequest={null}
      t={t} onConsumePendingOpen={vi.fn()} />);
    const pills = () => ui.container.querySelectorAll('.sftp-session-pill');
    await waitFor(() => expect(pills()).toHaveLength(2));
    const upload = () => ui.getByTitle(t('sftp.uploadPick')) as HTMLButtonElement;
    expect(upload().disabled).toBe(true);
    fireEvent.click(pills()[1]);
    await ui.findByText('B-item');
    expect(upload().disabled).toBe(false);
    await act(async () => { finish(files('A')); });
    expect(ui.queryByText('A-item')).toBeNull();
    fireEvent.contextMenu(ui.getByText('B-item'));
    fireEvent.click(await waitFor(() => {
      const button = document.querySelector('.ui-ctx-item.is-danger');
      expect(button).toBeTruthy();
      return button!;
    }));
    expect((await ui.findByRole('alertdialog')).textContent).toContain('B');
    fireEvent.click(pills()[0]);
    expect(ui.queryByRole('alertdialog')).toBeNull();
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
