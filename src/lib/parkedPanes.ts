import type {
  AuthPromptRequest,
  CommandBlock,
  McpApprovalRequest,
  ParkedPaneEntry,
  SessionInfo,
  TabState,
} from '../types';
import { collectPanes } from '../state/workspace';

export type PaneAttentionBucket = 'needs_you' | 'failed' | 'done' | 'working' | 'idle';

export const ATTENTION_PRIORITY: Record<PaneAttentionBucket, number> = {
  needs_you: 0,
  failed: 1,
  done: 2,
  working: 3,
  idle: 4,
};

export interface DerivedPaneAttention {
  bucket: PaneAttentionBucket;
  sinceMs: number;
  summary: string | null;
}

export interface SortedParkedPane {
  entry: ParkedPaneEntry;
  attention: DerivedPaneAttention;
}

export type PeekWaitingTarget =
  | { kind: 'mcp_approval'; requestId: string; sinceMs: number }
  | { kind: 'auth_prompt'; requestId: string; sessionId: string; sinceMs: number }
  | { kind: 'parked_pane'; sessionId: string; bucket: PaneAttentionBucket; sinceMs: number }
  | {
      kind: 'tab_pane';
      tabId: string;
      paneId: string;
      sessionId: string;
      bucket: PaneAttentionBucket;
      sinceMs: number;
    };

function parseIsoMs(iso?: string | null): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

export function derivePaneAttention(params: {
  session?: SessionInfo;
  blocks?: CommandBlock[];
  hasActiveAuthPrompt?: boolean;
  fallbackTimestampMs: number;
}): DerivedPaneAttention {
  const { session, blocks = [], hasActiveAuthPrompt = false, fallbackTimestampMs } = params;
  const lastBlock = blocks.length > 0 ? blocks[blocks.length - 1] : undefined;
  const isPrivate = Boolean(session?.privateMode);

  const summary = isPrivate
    ? null
    : session?.programStatusMessage ||
      (lastBlock?.command ? lastBlock.command : null) ||
      session?.cwd ||
      null;

  if (hasActiveAuthPrompt || session?.programStatus === 'waiting') {
    const sinceMs = session?.programStatusUpdatedAtMs ?? fallbackTimestampMs;
    return { bucket: 'needs_you', sinceMs, summary };
  }

  if (
    session?.state === 'failed' ||
    session?.programStatus === 'failed' ||
    (lastBlock?.exitCode != null && lastBlock.exitCode !== 0)
  ) {
    const sinceMs =
      session?.programStatusUpdatedAtMs ??
      parseIsoMs(lastBlock?.endedAt) ??
      fallbackTimestampMs;
    return { bucket: 'failed', sinceMs, summary };
  }

  if (
    session?.programStatus === 'done' ||
    (lastBlock?.exitCode === 0 && (lastBlock.durationMs ?? 0) >= 5000)
  ) {
    const sinceMs =
      session?.programStatusUpdatedAtMs ??
      parseIsoMs(lastBlock?.endedAt) ??
      fallbackTimestampMs;
    return { bucket: 'done', sinceMs, summary };
  }

  if (
    session?.programStatus === 'working' ||
    (lastBlock != null && lastBlock.exitCode == null)
  ) {
    const sinceMs =
      session?.programStatusUpdatedAtMs ??
      parseIsoMs(lastBlock?.startedAt) ??
      fallbackTimestampMs;
    return { bucket: 'working', sinceMs, summary };
  }

  return {
    bucket: 'idle',
    sinceMs:
      session?.programStatusUpdatedAtMs ??
      parseIsoMs(session?.createdAt) ??
      fallbackTimestampMs,
    summary,
  };
}

export function sortParkedPanes(
  entries: ParkedPaneEntry[],
  sessions: Record<string, SessionInfo>,
  commandBlocks: Record<string, CommandBlock[]>,
  activeAuthSessionIds: Set<string>,
): SortedParkedPane[] {
  return entries
    .map((entry) => ({
      entry,
      attention: derivePaneAttention({
        session: sessions[entry.sessionId],
        blocks: commandBlocks[entry.sessionId],
        hasActiveAuthPrompt: activeAuthSessionIds.has(entry.sessionId),
        fallbackTimestampMs: entry.parkedAtMs,
      }),
    }))
    .sort((a, b) => {
      const pDiff =
        ATTENTION_PRIORITY[a.attention.bucket] - ATTENTION_PRIORITY[b.attention.bucket];
      if (pDiff !== 0) return pDiff;
      if (a.attention.sinceMs !== b.attention.sinceMs) {
        return a.attention.sinceMs - b.attention.sinceMs;
      }
      return a.entry.parkedAtMs - b.entry.parkedAtMs;
    });
}

export function selectNextWaitingTarget(params: {
  mcpApprovals: McpApprovalRequest[];
  authPrompts: AuthPromptRequest[];
  parkedPanes: ParkedPaneEntry[];
  tabs: TabState[];
  activeTabId: string;
  activeSection: string;
  sessions: Record<string, SessionInfo>;
  commandBlocks: Record<string, CommandBlock[]>;
  acknowledgedAtBySession?: Record<string, number>;
}): PeekWaitingTarget | null {
  const {
    mcpApprovals,
    authPrompts,
    parkedPanes,
    tabs,
    activeTabId,
    activeSection,
    sessions,
    commandBlocks,
    acknowledgedAtBySession = {},
  } = params;

  if (mcpApprovals.length > 0) {
    const oldest = [...mcpApprovals].sort(
      (a, b) =>
        (a.createdAtMs ?? a.queueSeq ?? 0) - (b.createdAtMs ?? b.queueSeq ?? 0),
    )[0];
    return {
      kind: 'mcp_approval',
      requestId: oldest.requestId,
      sinceMs: oldest.createdAtMs ?? 0,
    };
  }

  if (authPrompts.length > 0) {
    const first = authPrompts[0];
    return {
      kind: 'auth_prompt',
      requestId: first.requestId,
      sessionId: first.sessionId,
      sinceMs: 0,
    };
  }

  const activeAuthSessionIds = new Set(authPrompts.map((p) => p.sessionId));
  const candidates: Array<
    | { kind: 'parked_pane'; sessionId: string; bucket: PaneAttentionBucket; sinceMs: number }
    | {
        kind: 'tab_pane';
        tabId: string;
        paneId: string;
        sessionId: string;
        bucket: PaneAttentionBucket;
        sinceMs: number;
      }
  > = [];

  const isActionableBucket = (b: PaneAttentionBucket) =>
    b === 'needs_you' || b === 'failed' || b === 'done';

  for (const entry of parkedPanes) {
    const att = derivePaneAttention({
      session: sessions[entry.sessionId],
      blocks: commandBlocks[entry.sessionId],
      hasActiveAuthPrompt: activeAuthSessionIds.has(entry.sessionId),
      fallbackTimestampMs: entry.parkedAtMs,
    });
    if (!isActionableBucket(att.bucket)) continue;
    const ackAt = acknowledgedAtBySession[entry.sessionId] ?? 0;
    if (att.bucket !== 'needs_you' && att.sinceMs <= ackAt) continue;
    candidates.push({
      kind: 'parked_pane',
      sessionId: entry.sessionId,
      bucket: att.bucket,
      sinceMs: att.sinceMs,
    });
  }

  for (const tab of tabs) {
    const isTabCurrentlyVisible = activeSection === 'terminals' && tab.id === activeTabId;
    for (const pane of collectPanes(tab.root)) {
      const isFocusedVisiblePane = isTabCurrentlyVisible && tab.activePaneId === pane.id;
      if (isFocusedVisiblePane) continue;
      const sess = sessions[pane.sessionId];
      const att = derivePaneAttention({
        session: sess,
        blocks: commandBlocks[pane.sessionId],
        hasActiveAuthPrompt: activeAuthSessionIds.has(pane.sessionId),
        fallbackTimestampMs: parseIsoMs(sess?.createdAt) ?? 0,
      });
      if (!isActionableBucket(att.bucket)) continue;
      const ackAt = acknowledgedAtBySession[pane.sessionId] ?? 0;
      if (att.bucket !== 'needs_you' && att.sinceMs <= ackAt) continue;
      candidates.push({
        kind: 'tab_pane',
        tabId: tab.id,
        paneId: pane.id,
        sessionId: pane.sessionId,
        bucket: att.bucket,
        sinceMs: att.sinceMs,
      });
    }
  }

  if (candidates.length === 0) return null;

  candidates.sort((a, b) => {
    const pDiff = ATTENTION_PRIORITY[a.bucket] - ATTENTION_PRIORITY[b.bucket];
    if (pDiff !== 0) return pDiff;
    return a.sinceMs - b.sinceMs;
  });

  return candidates[0];
}

/**
 * Verifies the single-mount invariant: every `sessionId` exists in at most one
 * location among tab split trees, parked panes, and the active PiP overlay.
 */
export function findDuplicateMountedSessionIds(
  tabs: TabState[],
  parkedPanes: ParkedPaneEntry[],
  pipPane: ParkedPaneEntry | null,
): string[] {
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  const mark = (sid: string) => {
    if (seen.has(sid)) duplicates.add(sid);
    else seen.add(sid);
  };
  for (const tb of tabs) {
    for (const p of collectPanes(tb.root)) {
      mark(p.sessionId);
    }
  }
  for (const p of parkedPanes) {
    mark(p.sessionId);
  }
  if (pipPane) {
    mark(pipPane.sessionId);
  }
  return Array.from(duplicates);
}

export function formatWaitDuration(sinceMs: number, nowMs: number = Date.now()): string {
  const diffSec = Math.max(0, Math.floor((nowMs - sinceMs) / 1000));
  if (diffSec < 60) return `${diffSec}s`;
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  if (mins < 60) return `${mins}m ${secs}s`;
  const hours = Math.floor(mins / 60);
  return `${hours}h ${mins % 60}m`;
}
