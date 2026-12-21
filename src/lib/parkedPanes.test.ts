import { describe, expect, it } from 'vitest';
import type {
  AuthPromptRequest,
  CommandBlock,
  McpApprovalRequest,
  ParkedPaneEntry,
  SessionInfo,
  TabState,
} from '../types';
import {
  derivePaneAttention,
  findDuplicateMountedSessionIds,
  selectNextWaitingTarget,
  sortParkedPanes,
} from './parkedPanes';

function makeSession(
  sessionId: string,
  overrides: Partial<SessionInfo> = {},
): SessionInfo {
  return {
    sessionId,
    kind: 'ssh',
    title: sessionId,
    shell: '10.0.0.1:22',
    cwd: '/srv/app',
    hostId: 'h1',
    state: 'running',
    connectionStage: 'connected',
    exitCode: null,
    error: null,
    errorPayload: null,
    negotiatedKex: null,
    autoReconnect: false,
    reconnectAttempt: 0,
    cols: 80,
    rows: 24,
    pid: null,
    shellIntegrationStatus: 'active',
    recordingLogId: null,
    privateMode: false,
    createdAt: '2026-12-21T00:00:00Z',
    ...overrides,
  };
}

function makeBlock(sessionId: string, overrides: Partial<CommandBlock> = {}): CommandBlock {
  return {
    id: `blk-${sessionId}`,
    blockSeq: 1,
    sessionId,
    hostId: 'h1',
    command: 'cargo test',
    commandSource: 'osc1337',
    cwd: '/srv/app',
    exitCode: 0,
    startedAt: '2026-12-21T00:00:00Z',
    endedAt: '2026-12-21T00:00:10Z',
    durationMs: 10000,
    shell: 'zsh',
    secretFiltered: false,
    ...overrides,
  };
}

describe('parkedPanes attention & sorting', () => {
  it('sorts parked panes by NeedsYou > Failed > Done > Working > Idle and longest waiting first', () => {
    const sessions: Record<string, SessionInfo> = {
      s_idle: makeSession('s_idle', { programStatus: 'idle', programStatusUpdatedAtMs: 1000 }),
      s_working: makeSession('s_working', { programStatus: 'working', programStatusUpdatedAtMs: 2000 }),
      s_done: makeSession('s_done', { programStatus: 'done', programStatusUpdatedAtMs: 3000 }),
      s_failed: makeSession('s_failed', { programStatus: 'failed', programStatusUpdatedAtMs: 4000 }),
      s_wait_newer: makeSession('s_wait_newer', {
        programStatus: 'waiting',
        programStatusMessage: 'Confirm migration?',
        programStatusUpdatedAtMs: 5000,
      }),
      s_wait_older: makeSession('s_wait_older', {
        programStatus: 'waiting',
        programStatusMessage: 'Approve rollout?',
        programStatusUpdatedAtMs: 2500,
      }),
    };

    const entries: ParkedPaneEntry[] = [
      { sessionId: 's_idle', title: 'idle', parkedAtMs: 100 },
      { sessionId: 's_working', title: 'working', parkedAtMs: 200 },
      { sessionId: 's_done', title: 'done', parkedAtMs: 300 },
      { sessionId: 's_failed', title: 'failed', parkedAtMs: 400 },
      { sessionId: 's_wait_newer', title: 'wait-new', parkedAtMs: 500 },
      { sessionId: 's_wait_older', title: 'wait-old', parkedAtMs: 600 },
    ];

    const sorted = sortParkedPanes(entries, sessions, {}, new Set());
    expect(sorted.map((x) => x.entry.sessionId)).toEqual([
      's_wait_older',
      's_wait_newer',
      's_failed',
      's_done',
      's_working',
      's_idle',
    ]);
    expect(sorted.map((x) => x.attention.bucket)).toEqual([
      'needs_you',
      'needs_you',
      'failed',
      'done',
      'working',
      'idle',
    ]);
  });

  it('masks summary text for private sessions', () => {
    const sess = makeSession('s_priv', {
      privateMode: true,
      programStatus: 'waiting',
      programStatusMessage: 'Secret message',
      programStatusUpdatedAtMs: 1000,
    });
    const att = derivePaneAttention({
      session: sess,
      blocks: [makeBlock('s_priv', { command: 'export TOKEN=xyz' })],
      fallbackTimestampMs: 1000,
    });
    expect(att.bucket).toBe('needs_you');
    expect(att.summary).toBeNull();
  });

  it('selectNextWaitingTarget prioritizes MCP approvals > AuthPrompts > NeedsYou > Failed > Done', () => {
    const approval = {
      requestId: 'apr-1',
      createdAtMs: 100,
      timeoutSecs: 60,
    } as unknown as McpApprovalRequest;
    const auth = {
      requestId: 'auth-1',
      sessionId: 's_park',
    } as unknown as AuthPromptRequest;

    const parked: ParkedPaneEntry[] = [
      { sessionId: 's_park', title: 'prod-1', parkedAtMs: 1000 },
    ];
    const tabs: TabState[] = [
      {
        id: 't1',
        title: 'active',
        activePaneId: 'p1',
        root: { kind: 'pane', id: 'p1', sessionId: 's_active', title: 'active' },
      },
      {
        id: 't2',
        title: 'bg',
        activePaneId: 'p2',
        root: { kind: 'pane', id: 'p2', sessionId: 's_bg', title: 'bg' },
      },
    ];
    const sessions: Record<string, SessionInfo> = {
      s_active: makeSession('s_active', { programStatus: 'waiting', programStatusUpdatedAtMs: 500 }),
      s_bg: makeSession('s_bg', { programStatus: 'failed', programStatusUpdatedAtMs: 800 }),
      s_park: makeSession('s_park', { programStatus: 'done', programStatusUpdatedAtMs: 600 }),
    };

    // 1. MCP approval wins first
    expect(
      selectNextWaitingTarget({
        mcpApprovals: [approval],
        authPrompts: [auth],
        parkedPanes: parked,
        tabs,
        activeTabId: 't1',
        activeSection: 'terminals',
        sessions,
        commandBlocks: {},
      }),
    ).toEqual({ kind: 'mcp_approval', requestId: 'apr-1', sinceMs: 100 });

    // 2. Auth prompt wins when no MCP approvals
    expect(
      selectNextWaitingTarget({
        mcpApprovals: [],
        authPrompts: [auth],
        parkedPanes: parked,
        tabs,
        activeTabId: 't1',
        activeSection: 'terminals',
        sessions,
        commandBlocks: {},
      }),
    ).toEqual({ kind: 'auth_prompt', requestId: 'auth-1', sessionId: 's_park', sinceMs: 0 });

    // 3. Background failed tab beats parked done pane, while currently focused pane is skipped
    expect(
      selectNextWaitingTarget({
        mcpApprovals: [],
        authPrompts: [],
        parkedPanes: parked,
        tabs,
        activeTabId: 't1',
        activeSection: 'terminals',
        sessions,
        commandBlocks: {},
      }),
    ).toEqual({
      kind: 'tab_pane',
      tabId: 't2',
      paneId: 'p2',
      sessionId: 's_bg',
      bucket: 'failed',
      sinceMs: 800,
    });

    // 4. Once failed bg tab is acknowledged, parked done pane is returned
    expect(
      selectNextWaitingTarget({
        mcpApprovals: [],
        authPrompts: [],
        parkedPanes: parked,
        tabs,
        activeTabId: 't1',
        activeSection: 'terminals',
        sessions,
        commandBlocks: {},
        acknowledgedAtBySession: { s_bg: 900 },
      }),
    ).toEqual({
      kind: 'parked_pane',
      sessionId: 's_park',
      bucket: 'done',
      sinceMs: 600,
    });
  });

  it('detects violations of single-mount sessionId invariant', () => {
    const tabs: TabState[] = [
      {
        id: 't1',
        title: 'tab1',
        activePaneId: 'p1',
        root: { kind: 'pane', id: 'p1', sessionId: 's1', title: 's1' },
      },
    ];
    expect(
      findDuplicateMountedSessionIds(
        tabs,
        [{ sessionId: 's2', title: 's2', parkedAtMs: 1 }],
        { sessionId: 's3', title: 's3', parkedAtMs: 2 },
      ),
    ).toEqual([]);

    expect(
      findDuplicateMountedSessionIds(
        tabs,
        [{ sessionId: 's1', title: 's1', parkedAtMs: 1 }],
        { sessionId: 's3', title: 's3', parkedAtMs: 2 },
      ),
    ).toEqual(['s1']);
  });
});
