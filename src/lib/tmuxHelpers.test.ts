import { describe, expect, it } from 'vitest';
import {
  formatTmuxRelativeTime,
  isTmuxAttachAllowed,
  isTmuxKillAllowed,
  isTmuxMutationAllowed,
  requiresTypedTmuxKillConfirm,
  summarizeSessionCommands,
  validateClientTmuxBinaryPath,
  validateClientTmuxSessionName,
  validateClientTmuxSocketName,
  validateClientTmuxStartDir,
  validateClientTmuxWindowName,
} from './tmuxHelpers';
import { parseWorkspaceLayout, serializeWorkspaceLayout } from '../state/workspace';
import type { TabState, TmuxSessionInfo } from '../types';

describe('tmuxHelpers', () => {
  it('enforces tmux-layer name, format, socket, and binary validators', () => {
    expect(validateClientTmuxSessionName('ops-deploy_01')).toBeNull();
    expect(validateClientTmuxSessionName('ops.deploy')).toBe('dot_disallowed');
    expect(validateClientTmuxSessionName('ops:1')).toBe('syntax_disallowed');
    expect(validateClientTmuxSessionName('ops#(id)')).toBe('syntax_disallowed');
    expect(validateClientTmuxSessionName('-flag')).toBe('invalid_chars');

    expect(validateClientTmuxWindowName('api-logs')).toBeNull();
    expect(validateClientTmuxWindowName('#(id)')).toBe('format_disallowed');
    expect(validateClientTmuxStartDir('/opt/app')).toBeNull();
    expect(validateClientTmuxStartDir('/tmp/#{pane_pid}')).toBe('format_disallowed');

    expect(validateClientTmuxSocketName('ops-sock')).toBeNull();
    expect(validateClientTmuxSocketName('../escape')).toBe('invalid_socket');
    expect(validateClientTmuxSocketName('-bad')).toBe('invalid_socket');

    expect(validateClientTmuxBinaryPath('tmux')).toBeNull();
    expect(validateClientTmuxBinaryPath('/opt/homebrew/bin/tmux')).toBeNull();
    expect(validateClientTmuxBinaryPath('/bin/sh')).toBe('invalid_binary');
    expect(validateClientTmuxBinaryPath('/usr/bin/../bin/tmux')).toBe('invalid_binary');
  });

  it('enforces D1=B StrictReadonly, incomplete kill block, and PROD/Guarded typed confirm', () => {
    expect(isTmuxAttachAllowed({ protectionMode: 'strict_readonly' })).toBe(false);
    expect(isTmuxMutationAllowed({ protectionMode: 'strict_readonly' })).toBe(false);
    expect(isTmuxKillAllowed({ protectionMode: 'strict_readonly', incomplete: false })).toBe(false);

    expect(isTmuxAttachAllowed({ protectionMode: 'guarded' })).toBe(true);
    expect(isTmuxKillAllowed({ protectionMode: 'standard', incomplete: true })).toBe(false);
    expect(isTmuxKillAllowed({ protectionMode: 'standard', incomplete: false })).toBe(true);

    expect(requiresTypedTmuxKillConfirm({ environment: 'prod', protectionMode: 'standard' })).toBe(true);
    expect(requiresTypedTmuxKillConfirm({ environment: 'dev', protectionMode: 'guarded' })).toBe(true);
    expect(requiresTypedTmuxKillConfirm({ environment: 'dev', protectionMode: 'standard' })).toBe(false);
  });

  it('formats relative time and summarizes active pane commands', () => {
    const now = 1_700_000_600_000;
    expect(formatTmuxRelativeTime(1_700_000_570, now, true)).toBe('30 秒前');
    expect(formatTmuxRelativeTime(1_700_000_000, now, false)).toBe('10m ago');

    const sess = {
      id: '$0',
      name: 'ops',
      windowsCount: 1,
      attachedClients: 0,
      identity: {
        connectionIdentityHash: 'h',
        sessionId: '$0',
        sessionName: 'ops',
        identityStrength: 'strong',
      },
      windows: [
        {
          id: '@0',
          index: 0,
          name: 'w0',
          active: true,
          panesCount: 2,
          panes: [
            { id: '%0', index: 0, active: true, currentCommand: 'vim', currentPath: '/etc', title: '', width: 80, height: 24, dead: false },
            { id: '%1', index: 1, active: false, currentCommand: 'tail', currentPath: '/var/log', title: '', width: 80, height: 24, dead: false },
          ],
        },
      ],
      clients: [],
      flipAttachedSessionIds: [],
    } satisfies TmuxSessionInfo;
    expect(summarizeSessionCommands(sess)).toEqual(['vim', 'tail']);
  });

  it('persists non-private tmuxRestore in workspace layout while excluding private tmux panes', () => {
    const tabs: TabState[] = [
      {
        id: 't1',
        title: 'prod-01 · tmux:deploy',
        activePaneId: 'p1',
        root: { kind: 'pane', id: 'p1', sessionId: 's1', title: 'prod-01' },
      },
      {
        id: 't2',
        title: 'priv-01 · tmux:secret',
        activePaneId: 'p2',
        root: { kind: 'pane', id: 'p2', sessionId: 's2', title: 'priv-01' },
      },
    ];
    const json = serializeWorkspaceLayout(tabs, 't1', {
      s1: {
        kind: 'ssh',
        hostId: 'h1',
        title: 'prod-01',
        privateMode: false,
        tmuxBinding: {
          sessionName: 'deploy',
          sessionId: '$0',
          socketName: 'ops',
          readOnly: false,
          postExitState: 'active',
          identity: {
            connectionIdentityHash: 'abc',
            socketName: 'ops',
            serverPid: 1234,
            serverStartTime: 1700000000,
            sessionId: '$0',
            sessionCreated: 1700000100,
            sessionName: 'deploy',
            identityStrength: 'strong',
          },
        },
      },
      s2: {
        kind: 'ssh',
        hostId: 'h2',
        title: 'priv-01',
        privateMode: true,
        tmuxBinding: {
          sessionName: 'secret',
          sessionId: '$1',
          readOnly: false,
          postExitState: 'active',
        },
      },
    });
    const parsed = parseWorkspaceLayout(json);
    expect(parsed).not.toBeNull();
    expect(parsed!.tabs).toHaveLength(1);
    expect(parsed!.tabs[0].root.tmuxRestore?.sessionName).toBe('deploy');
    expect(parsed!.tabs[0].root.tmuxRestore?.expectedIdentity?.serverPid).toBe(1234);
  });

  it('preserves pendingTmuxRestore placeholder metadata across consecutive restarts without user confirmation (CR P1-07)', () => {
    const initialTabs: TabState[] = [
      {
        id: 't1',
        title: 'prod-01 · tmux:deploy',
        activePaneId: 'p1',
        root: { kind: 'pane', id: 'p1', sessionId: 's1', title: 'prod-01' },
      },
    ];
    const jsonAfterRun1 = serializeWorkspaceLayout(initialTabs, 't1', {
      s1: {
        kind: 'ssh',
        hostId: 'h-prod-1',
        title: 'prod-01',
        privateMode: false,
        tmuxBinding: {
          sessionName: 'deploy',
          sessionId: '$7',
          socketName: 'ops',
          readOnly: true,
          postExitState: 'active',
          identity: {
            connectionIdentityHash: 'hash-prod-1',
            socketName: 'ops',
            serverPid: 4321,
            serverStartTime: 1700001234,
            sessionId: '$7',
            sessionCreated: 1700001300,
            sessionName: 'deploy',
            identityStrength: 'strong',
          },
        },
      },
    });
    const parsedRestart1 = parseWorkspaceLayout(jsonAfterRun1);
    expect(parsedRestart1).not.toBeNull();
    const restoreRef = parsedRestart1!.tabs[0].root.tmuxRestore;
    expect(restoreRef).toBeTruthy();

    // Simulate Restart #1 hydration: non-PTY placeholder pane with NO live backend session in `sessions`!
    const hydratedTabs: TabState[] = [
      {
        id: 't1-r1',
        title: 'prod-01 · tmux:deploy',
        activePaneId: 'p1-r1',
        root: {
          kind: 'pane',
          id: 'p1-r1',
          sessionId: 'pending-tmux-1',
          title: 'prod-01 · tmux:deploy',
          pendingTmuxRestore: restoreRef,
        },
      },
    ];

    // User does NOT click confirm; workspace auto-saves and Flip restarts a second time!
    const jsonAfterRun2 = serializeWorkspaceLayout(hydratedTabs, 't1-r1', {});
    const parsedRestart2 = parseWorkspaceLayout(jsonAfterRun2);
    expect(parsedRestart2).not.toBeNull();
    expect(parsedRestart2!.tabs).toHaveLength(1);
    expect(parsedRestart2!.tabs[0].root.hostId).toBe('h-prod-1');
    expect(parsedRestart2!.tabs[0].root.tmuxRestore).toEqual({
      hostId: 'h-prod-1',
      hostLabel: 'prod-01',
      sessionName: 'deploy',
      sessionId: '$7',
      socketName: 'ops',
      readOnly: true,
      expectedIdentity: {
        connectionIdentityHash: 'hash-prod-1',
        socketName: 'ops',
        serverPid: 4321,
        serverStartTime: 1700001234,
        sessionId: '$7',
        sessionCreated: 1700001300,
        sessionName: 'deploy',
        identityStrength: 'strong',
      },
    });
  });
});
