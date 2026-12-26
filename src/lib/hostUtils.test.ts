import { describe, expect, it } from 'vitest';
import type { GroupRecord, HostChainRecord, HostRecord, MergedHostConfig, SessionInfo } from '../types';
import {
  buildActiveSessionsByHost,
  buildGroupHostCounts,
  buildHostEndpointString,
  buildSshCliCommand,
  collectGroupDescendantIds,
  filterAndSortHosts,
  isGroupSelfOrDescendant,
  paginateHostsForSplit,
  selectHostRange,
} from './hostUtils';

const mkGroup = (id: string, label: string, parentGroupId: string | null = null): GroupRecord => ({
  id,
  label,
  parentGroupId,
  sshConfig: {},
  hasProxyPassword: false,
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
});

const mkHost = (overrides: Partial<HostRecord> & { id: string; label: string }): HostRecord => ({
  address: '10.0.0.1',
  port: 22,
  groupId: null,
  ipVersion: null,
  osName: null,
  sshConfig: {},
  hasProxyPassword: false,
  tags: [],
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  lastUsedAt: null,
  ...overrides,
});

describe('hostUtils', () => {
  it('collects descendant group IDs and detects cycles safely', () => {
    const groups = [
      mkGroup('g-root', 'Prod'),
      mkGroup('g-es', 'ES', 'g-root'),
      mkGroup('g-es-cn', 'CN', 'g-es'),
      mkGroup('g-other', 'Dev'),
    ];
    const desc = collectGroupDescendantIds(groups, 'g-root', true);
    expect(Array.from(desc).sort()).toEqual(['g-es', 'g-es-cn', 'g-root']);
    expect(isGroupSelfOrDescendant(groups, 'g-es-cn', 'g-root')).toBe(true);
    expect(isGroupSelfOrDescendant(groups, 'g-other', 'g-root')).toBe(false);
    expect(isGroupSelfOrDescendant(groups, null, 'g-root')).toBe(false);
  });

  it('computes direct and recursive host counts per group', () => {
    const groups = [mkGroup('g1', 'Root'), mkGroup('g2', 'Sub', 'g1')];
    const hosts = [
      mkHost({ id: 'h1', label: 'a', groupId: 'g1' }),
      mkHost({ id: 'h2', label: 'b', groupId: 'g2' }),
      mkHost({ id: 'h3', label: 'c', groupId: 'g2' }),
    ];
    const counts = buildGroupHostCounts(groups, hosts);
    expect(counts.get('g1')).toEqual({ direct: 1, total: 3 });
    expect(counts.get('g2')).toEqual({ direct: 2, total: 2 });
  });

  it('filters by subgroup rollup, quickFilter (connected/favorite/env), and sorts correctly', () => {
    const groups = [mkGroup('g1', 'Root'), mkGroup('g2', 'Sub', 'g1')];
    const hosts = [
      mkHost({ id: 'h1', label: 'zeta', groupId: 'g1', effectiveEnvironment: 'dev', lastUsedAt: '2026-05-01T00:00:00Z' }),
      mkHost({ id: 'h2', label: 'alpha', groupId: 'g2', isFavorite: true, effectiveEnvironment: 'prod', lastUsedAt: '2026-01-01T00:00:00Z' }),
      mkHost({ id: 'h3', label: 'beta', groupId: null, effectiveEnvironment: 'staging' }),
    ];

    const withSub = filterAndSortHosts(hosts, groups, {
      selectedGroupId: 'g1',
      includeSubgroups: true,
      selectedTag: '',
      quickFilter: 'all',
      search: '',
      sortMode: 'favorite_recent',
    });
    expect(withSub.map((h) => h.id)).toEqual(['h2', 'h1']);

    const directOnly = filterAndSortHosts(hosts, groups, {
      selectedGroupId: 'g1',
      includeSubgroups: false,
      selectedTag: '',
      quickFilter: 'all',
      search: '',
      sortMode: 'name',
    });
    expect(directOnly.map((h) => h.id)).toEqual(['h1']);

    const connectedOnly = filterAndSortHosts(hosts, groups, {
      selectedGroupId: 'ALL',
      includeSubgroups: true,
      selectedTag: '',
      quickFilter: 'connected',
      search: '',
      sortMode: 'name',
      activeHostIds: new Set(['h3']),
    });
    expect(connectedOnly.map((h) => h.id)).toEqual(['h3']);
  });

  it('selects inclusive host range for Shift+Click and paginates splits', () => {
    expect(selectHostRange(['a', 'b', 'c', 'd'], 'd', 'b')).toEqual(['b', 'c', 'd']);
    expect(selectHostRange(['a', 'b', 'c'], null, 'b')).toEqual(['b']);
    expect(paginateHostsForSplit([1, 2, 3, 4, 5, 6, 7, 8], 6)).toEqual([
      [1, 2, 3, 4, 5, 6],
      [7, 8],
    ]);
  });

  it('builds copyable SSH CLI commands with port, jump chain, agent forwarding, and endpoint', () => {
    const jump = mkHost({ id: 'j1', label: 'bastion', address: 'bastion.example.com', port: 2222, sshConfig: { username: 'jump' } });
    const target = mkHost({ id: 't1', label: 'es-1', address: '10.0.0.10', port: 2200, sshConfig: { username: 'root', agentForwarding: true, hostChainId: 'c1' } });
    const chain: HostChainRecord = {
      id: 'c1',
      label: 'Bastion',
      hopHostIds: ['j1'],
      createdAt: '',
      updatedAt: '',
    };
    const cmd = buildSshCliCommand(
      target,
      null as MergedHostConfig | null,
      new Map([
        ['j1', jump],
        ['t1', target],
      ]),
      new Map([['c1', chain]]),
    );
    expect(cmd).toBe('ssh -p 2200 -A -J jump@bastion.example.com:2222 root@10.0.0.10');
    expect(buildHostEndpointString(target, null)).toBe('root@10.0.0.10:2200');
  });

  it('tracks active running SSH sessions by hostId', () => {
    const mkSession = (partial: Partial<SessionInfo> & { sessionId: string }): SessionInfo => ({
      kind: 'ssh',
      state: 'running',
      title: 'es-1',
      shell: 'ssh',
      cwd: null,
      hostId: null,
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
      createdAt: '',
      ...partial,
    });
    const sessions: Record<string, SessionInfo> = {
      s1: mkSession({ sessionId: 's1', kind: 'ssh', state: 'running', hostId: 'h1' }),
      s2: mkSession({ sessionId: 's2', kind: 'ssh', state: 'exited', hostId: 'h1' }),
      s3: mkSession({ sessionId: 's3', kind: 'ssh', state: 'closed', hostId: 'h1' }),
      s4: mkSession({ sessionId: 's4', kind: 'ssh', state: 'failed', hostId: 'h1' }),
      s5: mkSession({ sessionId: 's5', kind: 'ssh', state: 'starting', hostId: 'h2' }),
      s6: mkSession({ sessionId: 's6', kind: 'local', state: 'running', title: 'zsh' }),
    };
    const map = buildActiveSessionsByHost(sessions);
    expect(map.get('h1')?.map((s) => s.sessionId)).toEqual(['s1']);
    expect(map.get('h2')?.map((s) => s.sessionId)).toEqual(['s5']);
    expect(map.size).toBe(2);
  });
});
