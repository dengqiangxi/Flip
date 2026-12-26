import type {
  GroupRecord,
  HostChainRecord,
  HostRecord,
  MergedHostConfig,
  SessionInfo,
} from '../types';
import { inferHostEnv } from '../components/Sidebar';

export type HostQuickFilter = 'all' | 'favorite' | 'connected' | 'prod' | 'staging' | 'dev';
export type HostSortMode = 'favorite_recent' | 'recent' | 'name' | 'env' | 'address';
export type GroupConnectLayout = 'grid' | 'horizontal' | 'vertical' | 'tabs';

const ENV_SORT_RANK: Record<string, number> = {
  prod: 0,
  staging: 1,
  dev: 2,
  local: 3,
  unknown: 4,
};

/** Collect `rootGroupId` and optionally all of its descendant group IDs (cycle-safe). */
export function collectGroupDescendantIds(
  groups: GroupRecord[],
  rootGroupId: string,
  includeSubgroups = true,
): Set<string> {
  const result = new Set<string>([rootGroupId]);
  if (!includeSubgroups) return result;
  let changed = true;
  while (changed) {
    changed = false;
    for (const g of groups) {
      if (g.parentGroupId && result.has(g.parentGroupId) && !result.has(g.id)) {
        result.add(g.id);
        changed = true;
      }
    }
  }
  return result;
}

/** Returns true if `candidateId` equals `ancestorId` or is a descendant of `ancestorId`. */
export function isGroupSelfOrDescendant(
  groups: GroupRecord[],
  candidateId: string | null,
  ancestorId: string,
): boolean {
  if (!candidateId) return false;
  if (candidateId === ancestorId) return true;
  const desc = collectGroupDescendantIds(groups, ancestorId, true);
  return desc.has(candidateId);
}

/** Compute direct and recursive (including descendants) host counts for every group. */
export function buildGroupHostCounts(
  groups: GroupRecord[],
  hosts: HostRecord[],
): Map<string, { direct: number; total: number }> {
  const directMap = new Map<string, number>();
  for (const h of hosts) {
    if (h.groupId) {
      directMap.set(h.groupId, (directMap.get(h.groupId) ?? 0) + 1);
    }
  }
  const out = new Map<string, { direct: number; total: number }>();
  for (const g of groups) {
    const desc = collectGroupDescendantIds(groups, g.id, true);
    let total = 0;
    for (const gid of desc) {
      total += directMap.get(gid) ?? 0;
    }
    out.set(g.id, { direct: directMap.get(g.id) ?? 0, total });
  }
  return out;
}

/** Map hostId -> active live SSH SessionInfo list (only starting / running sessions). */
export function buildActiveSessionsByHost(
  sessions: Record<string, SessionInfo>,
): Map<string, SessionInfo[]> {
  const map = new Map<string, SessionInfo[]>();
  for (const s of Object.values(sessions)) {
    if (s.kind !== 'ssh' || !s.hostId) continue;
    if (s.state !== 'running' && s.state !== 'starting') continue;
    const list = map.get(s.hostId) ?? [];
    list.push(s);
    map.set(s.hostId, list);
  }
  return map;
}

/** Collect all hosts belonging to `groupId` (optionally including descendant subgroups). */
export function getGroupMemberHosts(
  hosts: HostRecord[],
  groups: GroupRecord[],
  groupId: string,
  includeSubgroups = true,
): HostRecord[] {
  const allowed = collectGroupDescendantIds(groups, groupId, includeSubgroups);
  return hosts.filter((h) => Boolean(h.groupId && allowed.has(h.groupId)));
}

/** Filter and sort hosts for HostsView. */
export function filterAndSortHosts(
  hosts: HostRecord[],
  groups: GroupRecord[],
  opts: {
    selectedGroupId: 'ALL' | 'UNGROUPED' | string;
    includeSubgroups: boolean;
    selectedTag: string;
    quickFilter: HostQuickFilter;
    search: string;
    sortMode: HostSortMode;
    activeHostIds?: Set<string>;
  },
): HostRecord[] {
  const q = opts.search.trim().toLowerCase();
  const allowedGroupIds =
    opts.selectedGroupId !== 'ALL' && opts.selectedGroupId !== 'UNGROUPED'
      ? collectGroupDescendantIds(groups, opts.selectedGroupId, opts.includeSubgroups)
      : null;

  const filtered = hosts.filter((h) => {
    if (opts.selectedGroupId === 'UNGROUPED' && h.groupId) return false;
    if (allowedGroupIds && (!h.groupId || !allowedGroupIds.has(h.groupId))) return false;
    if (opts.selectedTag && !h.tags.includes(opts.selectedTag)) return false;

    if (opts.quickFilter === 'favorite' && !h.isFavorite) return false;
    if (opts.quickFilter === 'connected' && !opts.activeHostIds?.has(h.id)) return false;
    if (
      opts.quickFilter === 'prod' ||
      opts.quickFilter === 'staging' ||
      opts.quickFilter === 'dev'
    ) {
      if (inferHostEnv(h) !== opts.quickFilter) return false;
    }

    if (!q) return true;
    return (
      h.label.toLowerCase().includes(q) ||
      h.address.toLowerCase().includes(q) ||
      (h.sshConfig.username?.toLowerCase().includes(q) ?? false) ||
      h.tags.some((tg) => tg.toLowerCase().includes(q)) ||
      (h.owner?.toLowerCase().includes(q) ?? false) ||
      (h.purpose?.toLowerCase().includes(q) ?? false) ||
      (h.notes?.toLowerCase().includes(q) ?? false)
    );
  });

  const sorted = [...filtered];
  const cmpLastUsedDesc = (a: HostRecord, b: HostRecord) => {
    const ta = a.lastUsedAt ?? '';
    const tb = b.lastUsedAt ?? '';
    if (ta !== tb) return tb.localeCompare(ta);
    return a.label.localeCompare(b.label);
  };

  sorted.sort((a, b) => {
    switch (opts.sortMode) {
      case 'favorite_recent': {
        const fa = a.isFavorite ? 0 : 1;
        const fb = b.isFavorite ? 0 : 1;
        if (fa !== fb) return fa - fb;
        return cmpLastUsedDesc(a, b);
      }
      case 'recent':
        return cmpLastUsedDesc(a, b);
      case 'env': {
        const ra = ENV_SORT_RANK[inferHostEnv(a)] ?? 9;
        const rb = ENV_SORT_RANK[inferHostEnv(b)] ?? 9;
        if (ra !== rb) return ra - rb;
        return a.label.localeCompare(b.label);
      }
      case 'address': {
        const c = a.address.localeCompare(b.address);
        if (c !== 0) return c;
        return a.port - b.port;
      }
      case 'name':
      default:
        return a.label.localeCompare(b.label);
    }
  });
  return sorted;
}

/** Split an array of hosts into pages of at most `maxPerTab` panes (default 6) for readable tiled tabs. */
export function paginateHostsForSplit<T>(items: T[], maxPerTab = 6): T[][] {
  const limit = Math.max(1, maxPerTab);
  const pages: T[][] = [];
  for (let i = 0; i < items.length; i += limit) {
    pages.push(items.slice(i, i + limit));
  }
  return pages;
}

/** Compute inclusive range of host IDs between `anchorId` and `targetId` in current visual order. */
export function selectHostRange(
  orderedIds: string[],
  anchorId: string | null,
  targetId: string,
): string[] {
  const targetIdx = orderedIds.indexOf(targetId);
  if (targetIdx < 0) return [];
  const anchorIdx = anchorId ? orderedIds.indexOf(anchorId) : -1;
  if (anchorIdx < 0) return [targetId];
  const lo = Math.min(anchorIdx, targetIdx);
  const hi = Math.max(anchorIdx, targetIdx);
  return orderedIds.slice(lo, hi + 1);
}

function shellQuoteIfNeeded(value: string): string {
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** Build a clean copyable `ssh` CLI command for a host (resolving inherited user/chain/agentForwarding). */
export function buildSshCliCommand(
  host: HostRecord,
  resolved: MergedHostConfig | null,
  hostMap: Map<string, HostRecord>,
  chainMap: Map<string, HostChainRecord>,
): string {
  const parts: string[] = ['ssh'];
  const port = resolved?.port ?? host.port ?? 22;
  if (port !== 22) {
    parts.push('-p', String(port));
  }
  if (resolved?.agentForwarding ?? host.sshConfig.agentForwarding) {
    parts.push('-A');
  }
  const chainId = resolved?.hostChainId ?? host.sshConfig.hostChainId;
  if (chainId) {
    const chain = chainMap.get(chainId);
    if (chain && chain.hopHostIds.length > 0) {
      const hops = chain.hopHostIds
        .map((hid) => hostMap.get(hid))
        .filter((h): h is HostRecord => Boolean(h))
        .map((h) => {
          const u = h.sshConfig.username?.trim();
          const addr = h.address.includes(':') && !h.address.startsWith('[') ? `[${h.address}]` : h.address;
          const base = u ? `${u}@${addr}` : addr;
          return h.port !== 22 ? `${base}:${h.port}` : base;
        });
      if (hops.length > 0) {
        parts.push('-J', shellQuoteIfNeeded(hops.join(',')));
      }
    }
  }
  const proxyCommand = resolved?.proxyCommand ?? host.sshConfig.proxyCommand;
  if (proxyCommand && proxyCommand.trim()) {
    parts.push('-o', shellQuoteIfNeeded(`ProxyCommand=${proxyCommand.trim()}`));
  }
  const user = (resolved?.username ?? host.sshConfig.username)?.trim();
  const target = user ? `${user}@${host.address}` : host.address;
  parts.push(shellQuoteIfNeeded(target));
  return parts.join(' ');
}

/** Build a copyable `user@host:port` (or `host` when default port/no user) endpoint string. */
export function buildHostEndpointString(
  host: HostRecord,
  resolved?: MergedHostConfig | null,
): string {
  const user = (resolved?.username ?? host.sshConfig.username)?.trim();
  const port = resolved?.port ?? host.port ?? 22;
  const prefix = user ? `${user}@` : '';
  return port !== 22 ? `${prefix}${host.address}:${port}` : `${prefix}${host.address}`;
}
