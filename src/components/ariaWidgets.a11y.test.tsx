// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { createTranslator, syncDocumentLanguage } from '../lib/i18n';
import type {
  ClusterTaskReport,
  CommandBlockDetail,
  HostRecord,
  SessionInfo,
  TabState,
} from '../types';

if (typeof Element !== 'undefined' && !Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = vi.fn();
}

const mockClusterReport: ClusterTaskReport = {
  taskId: 'task-1',
  ownerWindow: 'main',
  createdAt: '2026-01-01T00:00:00Z',
  command: 'df -h',
  execMode: 'exec_only',
  privateTask: false,
  summary: {
    targetTotal: 2,
    succeeded: 2,
    failed: 0,
    timedOut: 0,
    truncated: 0,
    unknownOutcome: 0,
    missingExit: 0,
    cancelled: 0,
    skipped: 0,
    blockedByPolicy: 0,
    connectFailed: 0,
    allComplete: true,
    allIdentical: true,
    consensus: 'identical',
    parseStatus: 'parsed',
    strategy: 'parallel',
    abortedByFailFast: false,
  },
  results: [
    {
      index: 0,
      targetKey: 'host-1',
      hostId: 'h1',
      sessionId: null,
      hostLabel: 'web-01',
      environment: 'prod',
      status: 'succeeded',
      channelUsed: 'exec',
      exitCode: 0,
      stdout: '/ 40%',
      stderr: '',
      stdoutTruncated: false,
      stderrTruncated: false,
      truncated: false,
      parseStatus: 'parsed',
      durationMs: 60,
      error: null,
    },
    {
      index: 1,
      targetKey: 'host-2',
      hostId: 'h2',
      sessionId: null,
      hostLabel: 'web-02',
      environment: 'prod',
      status: 'succeeded',
      channelUsed: 'exec',
      exitCode: 0,
      stdout: '/ 85%',
      stderr: '',
      stdoutTruncated: false,
      stderrTruncated: false,
      truncated: false,
      parseStatus: 'parsed',
      durationMs: 70,
      error: null,
    },
  ],
  outputGroups: [
    {
      count: 2,
      exitCode: 0,
      timedOut: false,
      truncated: false,
      channelUsed: 'exec',
      hosts: ['web-01', 'web-02'],
      sampleOutput: '/ 40%',
    },
  ],
  structured: {
    lens: 'disk_usage',
    title: 'Disk Usage',
    columns: [
      { key: 'mount', label: 'Mount', align: 'left', numeric: false },
      { key: 'usePct', label: 'Use%', align: 'right', numeric: true },
    ],
    rows: [
      {
        targetKey: 'host-1',
        hostLabel: 'web-01',
        environment: 'prod',
        severity: 'normal',
        cells: ['/', '40%'],
        anomalyReason: null,
      },
      {
        targetKey: 'host-2',
        hostLabel: 'web-02',
        environment: 'prod',
        severity: 'warn',
        cells: ['/', '85%'],
        anomalyReason: 'High usage',
      },
    ],
    parsedHostCount: 2,
    fallbackHostCount: 0,
    skippedIncompleteHosts: [],
    anomalyRowCount: 1,
  },
  outliers: [],
  truncatedHosts: [],
  unknownOutcomeHosts: [],
};

vi.mock('@tauri-apps/api/core', () => ({
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === 'cluster_list_presets_cmd') return [];
    if (cmd === 'cluster_list_history_cmd') return [mockClusterReport];
    if (cmd === 'cluster_run_task_cmd') return mockClusterReport;
    if (cmd === 'list_batch_command_history') return [];
    return [];
  }),
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));

import { StatusBar } from './StatusBar';
import { BatchCommandBar } from './BatchCommandBar';
import { CommandPalette, type PaletteCommand } from './CommandPalette';
import { AutocompletePopup, getAutocompleteOptionId } from './AutocompletePopup';
import { PathCompletionPopup, getPathCompletionOptionId } from './PathCompletionPopup';
import { CommandLensCard } from './CommandLensCard';
import { ClusterView } from './ClusterView';

afterEach(() => {
  cleanup();
});

const tEn = createTranslator('en');
const tZh = createTranslator('zh-CN');

const ARIA_AXE_RULES = [
  'aria-roles',
  'aria-required-children',
  'aria-required-parent',
  'aria-valid-attr',
  'aria-valid-attr-value',
  'button-name',
  'label',
];

async function runAriaAxe(container: HTMLElement) {
  return axe.run(container, {
    runOnly: {
      type: 'rule',
      values: ARIA_AXE_RULES,
    },
  });
}

describe('ARIA widgets, StatusBar, sortable tables, and locale sync', () => {
  it('StatusBar announces localized unread counts in English and Chinese with zero axe violations', async () => {
    const onToggle = vi.fn();
    const { container, getByRole, rerender } = render(
      <StatusBar
        connectionLabel="prod-web-01"
        connectionOnline={true}
        unreadCount={3}
        unreadErrorCount={1}
        drawerOpen={false}
        t={tEn}
        onToggleDrawer={onToggle}
      />,
    );

    const enBtn = getByRole('button', { name: 'Toggle Notifications (3 unread)' });
    expect(enBtn.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('.status-notif-badge')?.getAttribute('aria-hidden')).toBe('true');
    expect((await runAriaAxe(container)).violations).toEqual([]);

    rerender(
      <StatusBar
        connectionLabel="prod-web-01"
        connectionOnline={true}
        unreadCount={2}
        unreadErrorCount={0}
        drawerOpen={true}
        t={tZh}
        onToggleDrawer={onToggle}
      />,
    );

    const zhBtn = getByRole('button', { name: '切换通知中心（2 条未读）' });
    expect(zhBtn.getAttribute('aria-expanded')).toBe('true');
    expect((await runAriaAxe(container)).violations).toEqual([]);
  });

  it('syncDocumentLanguage updates document.documentElement.lang between zh-CN and en', () => {
    syncDocumentLanguage('en');
    expect(document.documentElement.lang).toBe('en');

    syncDocumentLanguage('zh-CN');
    expect(document.documentElement.lang).toBe('zh-CN');
  });

  it('BatchCommandBar exposes tablist label, tab roles, aria-selected state, and zero axe violations', async () => {
    const tabs: TabState[] = [
      {
        id: 'tab-1',
        title: 'Main',
        root: { kind: 'pane', id: 'p1', sessionId: 's1', title: 'zsh' },
        activePaneId: 'p1',
      },
    ];
    const sessions: Record<string, SessionInfo> = {
      s1: {
        sessionId: 's1',
        kind: 'local',
        title: 'zsh',
        cwd: '/tmp',
        state: 'running',
        cols: 80,
        rows: 24,
        privateMode: false,
      } as SessionInfo,
    };

    const { container, getByRole, getAllByRole } = render(
      <BatchCommandBar
        open={true}
        tabs={tabs}
        activeTabId="tab-1"
        sessions={sessions}
        broadcastByTab={{}}
        hosts={[]}
        groups={[]}
        snippets={[]}
        t={tEn}
        onSendBatch={vi.fn(async () => ({ ok: 1, failed: 0 }))}
        onClose={vi.fn()}
      />,
    );

    const tablist = getByRole('tablist', { name: 'Batch target scope' });
    expect(tablist).toBeTruthy();
    const scopeTabs = getAllByRole('tab');
    expect(scopeTabs).toHaveLength(4);
    expect(scopeTabs[0].getAttribute('aria-selected')).toBe('true');
    expect(scopeTabs[1].getAttribute('aria-selected')).toBe('false');

    fireEvent.click(scopeTabs[3]);
    expect(scopeTabs[3].getAttribute('aria-selected')).toBe('true');
    expect(scopeTabs[0].getAttribute('aria-selected')).toBe('false');

    expect((await runAriaAxe(container)).violations).toEqual([]);
  });

  it('CommandPalette exposes combobox, listbox, option, aria-activedescendant, and zero axe violations', async () => {
    const commands: PaletteCommand[] = [
      { id: 'cmd-1', label: 'New Tab', category: 'action', run: vi.fn() },
      { id: 'cmd-2', label: 'Open Settings', category: 'action', run: vi.fn() },
    ];

    const { container, getByRole, getAllByRole } = render(
      <CommandPalette
        open={true}
        commands={commands}
        t={tEn}
        onClose={vi.fn()}
      />,
    );

    const combobox = getByRole('combobox');
    const listbox = getByRole('listbox');
    const options = getAllByRole('option');

    expect(combobox.getAttribute('aria-expanded')).toBe('true');
    expect(combobox.getAttribute('aria-controls')).toBe(listbox.id);
    expect(options).toHaveLength(2);
    expect(combobox.getAttribute('aria-activedescendant')).toBe(options[0].id);
    expect(options[0].getAttribute('aria-selected')).toBe('true');
    expect(options[1].getAttribute('aria-selected')).toBe('false');

    fireEvent.keyDown(combobox, { key: 'ArrowDown' });
    expect(combobox.getAttribute('aria-activedescendant')).toBe(options[1].id);
    expect(options[1].getAttribute('aria-selected')).toBe('true');

    expect((await runAriaAxe(container)).violations).toEqual([]);
  });

  it('AutocompletePopup exposes listbox, option, aria-selected, stable IDs, and zero axe violations', async () => {
    const items = [
      { id: '1', kind: 'cmd' as const, label: 'git status', insertText: 'git status', description: 'Show tree status' },
      { id: '2', kind: 'sub' as const, label: 'git diff', insertText: 'git diff', description: 'Show changes' },
    ];

    const { container, getByRole, getAllByRole } = render(
      <AutocompletePopup
        items={items}
        selectedIndex={1}
        left={10}
        top={20}
        placeAbove={false}
        idPrefix="pane-ac"
        listboxId="pane-ac-listbox"
        t={tEn}
        onSelect={vi.fn()}
        onHover={vi.fn()}
      />,
    );

    const listbox = getByRole('listbox', { name: 'Command suggestions' });
    expect(listbox.id).toBe('pane-ac-listbox');
    const options = getAllByRole('option');
    expect(options).toHaveLength(2);
    expect(options[0].id).toBe(getAutocompleteOptionId('pane-ac', 0));
    expect(options[1].id).toBe(getAutocompleteOptionId('pane-ac', 1));
    expect(options[0].getAttribute('aria-selected')).toBe('false');
    expect(options[1].getAttribute('aria-selected')).toBe('true');

    expect((await runAriaAxe(container)).violations).toEqual([]);
  });

  it('PathCompletionPopup exposes listbox, option, aria-selected, stable IDs, and zero axe violations', async () => {
    const entries = [
      { name: 'src', isDir: true, isSymlink: false, isExecutable: false, size: 0 },
      { name: 'README.md', isDir: false, isSymlink: false, isExecutable: false, size: 1024 },
    ];

    const { container, getByRole, getAllByRole } = render(
      <PathCompletionPopup
        entries={entries}
        totalMatchedCount={2}
        selectedIndex={0}
        rawToken="./"
        rawBasePrefix=""
        filterInput=""
        truncated={true}
        left={10}
        top={20}
        placeAbove={false}
        idPrefix="pane-path"
        listboxId="pane-path-listbox"
        t={tEn}
        onSelect={vi.fn()}
        onHover={vi.fn()}
      />,
    );

    const listbox = getByRole('listbox', { name: 'Path completion suggestions' });
    expect(listbox.id).toBe('pane-path-listbox');
    const options = getAllByRole('option');
    expect(options).toHaveLength(2);
    expect(options[0].id).toBe(getPathCompletionOptionId('pane-path', 0));
    expect(options[1].id).toBe(getPathCompletionOptionId('pane-path', 1));
    expect(options[0].getAttribute('aria-selected')).toBe('true');
    expect(options[1].getAttribute('aria-selected')).toBe('false');

    expect((await runAriaAxe(container)).violations).toEqual([]);
  });

  it('CommandLensCard uses native sort buttons inside th with aria-sort and passes axe checks', async () => {
    const detail: CommandBlockDetail = {
      block: {
        id: 'blk-1',
        blockSeq: 1,
        sessionId: 's1',
        hostId: null,
        command: 'df -h',
        commandSource: 'osc1337',
        cwd: '/',
        exitCode: 0,
        startedAt: '2026-01-01T00:00:00Z',
        endedAt: '2026-01-01T00:00:01Z',
        durationMs: 120,
        shell: 'zsh',
        secretFiltered: false,
        outputBytes: 128,
      },
      capturedOutput: '/ 40%\n/var 85%',
      outputEvicted: false,
      outputTruncated: false,
      altScreen: false,
      parseStatus: 'parsed',
      structured: {
        lens: 'disk_usage',
        title: 'Disk Usage',
        columns: [
          { key: 'mount', label: 'Mount', align: 'left', numeric: false },
          { key: 'use', label: 'Use%', align: 'right', numeric: true },
        ],
        rows: [
          {
            targetKey: 'local',
            hostLabel: 'local',
            environment: 'dev',
            severity: 'normal',
            cells: ['/', '40%'],
            anomalyReason: null,
          },
          {
            targetKey: 'local',
            hostLabel: 'local',
            environment: 'dev',
            severity: 'warn',
            cells: ['/var', '85%'],
            anomalyReason: 'High usage',
          },
        ],
        parsedHostCount: 1,
        fallbackHostCount: 0,
        skippedIncompleteHosts: [],
        anomalyRowCount: 1,
      },
    };

    const { container, getByRole } = render(
      <CommandLensCard
        sessionId="s1"
        detail={detail}
        loading={false}
        t={tEn}
        onClose={vi.fn()}
      />,
    );

    const mountBtn = getByRole('button', { name: 'Mount' });
    const mountTh = mountBtn.closest('th');
    expect(mountTh?.getAttribute('aria-sort')).toBe('none');

    fireEvent.click(mountBtn);
    expect(mountTh?.getAttribute('aria-sort')).toBe('ascending');

    fireEvent.click(mountBtn);
    expect(mountTh?.getAttribute('aria-sort')).toBe('descending');

    expect((await runAriaAxe(container)).violations).toEqual([]);
  });

  it('ClusterView exposes aria-sort on structured table headers and passes axe checks', async () => {
    const hosts: HostRecord[] = [];
    const { container, getByRole } = render(
      <ClusterView
        hosts={hosts}
        groups={[]}
        sessions={{}}
        t={tEn}
        onConnectHost={vi.fn()}
      />,
    );

    // Switch to Batch Runner tab and wait for mocked history report with structured table
    fireEvent.click(getByRole('tab', { name: /Batch Runner/i }));
    await waitFor(() => {
      expect(container.querySelector('.cluster-table')).toBeTruthy();
    });

    const hostSortBtn = getByRole('button', { name: 'Host' });
    const hostTh = hostSortBtn.closest('th');
    expect(hostTh?.getAttribute('aria-sort')).toBe('none');

    fireEvent.click(hostSortBtn);
    expect(hostTh?.getAttribute('aria-sort')).toBe('ascending');

    fireEvent.click(hostSortBtn);
    expect(hostTh?.getAttribute('aria-sort')).toBe('descending');

    expect((await runAriaAxe(container)).violations).toEqual([]);
  });
});
