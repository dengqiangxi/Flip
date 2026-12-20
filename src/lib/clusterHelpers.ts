import type {
  ClusterConsensus,
  ClusterHealthStatus,
  ClusterHostResult,
  ClusterHostStatus,
  ClusterParseStatus,
  ClusterPatchHostStatus,
  ClusterTaskReport,
  ManualRollbackHostStatus,
  StructuredRow,
} from '../types';
import { computeLineDiff, type LineDiffResult } from './commandBlocks';

export type BadgeTone = 'ok' | 'warn' | 'danger' | 'muted' | 'info';

export function getHostStatusMeta(status: ClusterHostStatus): {
  label: string;
  tone: BadgeTone;
} {
  switch (status) {
    case 'succeeded':
      return { label: 'Succeeded', tone: 'ok' };
    case 'running':
      return { label: 'Running', tone: 'info' };
    case 'pending':
      return { label: 'Pending', tone: 'muted' };
    case 'failed':
      return { label: 'Failed', tone: 'danger' };
    case 'timed_out':
      return { label: 'Timed Out', tone: 'danger' };
    case 'completed_missing_exit':
      return { label: 'Missing Exit', tone: 'warn' };
    case 'outcome_unknown':
      return { label: 'Outcome Unknown', tone: 'danger' };
    case 'cancelled_before_start':
      return { label: 'Cancelled', tone: 'muted' };
    case 'cancelled_outcome_unknown':
      return { label: 'Cancelled (Unknown)', tone: 'danger' };
    case 'skipped_by_fail_fast':
      return { label: 'Skipped (Fail-Fast)', tone: 'muted' };
    case 'needs_manual_auth':
      return { label: 'Manual Auth', tone: 'warn' };
    case 'exec_rejected_before_send':
      return { label: 'Exec Restricted', tone: 'warn' };
    case 'blocked_by_policy':
      return { label: 'Blocked by Policy', tone: 'danger' };
    case 'connect_failed':
      return { label: 'Connect Failed', tone: 'danger' };
  }
}

export function getHealthStatusMeta(status: ClusterHealthStatus): {
  label: string;
  tone: BadgeTone;
} {
  switch (status) {
    case 'healthy':
      return { label: 'Healthy', tone: 'ok' };
    case 'warn':
      return { label: 'Warn', tone: 'warn' };
    case 'danger':
      return { label: 'Danger', tone: 'danger' };
    case 'unconnected':
      return { label: 'Unconnected', tone: 'muted' };
    case 'needs_manual_auth':
      return { label: 'Manual Auth', tone: 'warn' };
    case 'exec_restricted':
      return { label: 'Exec Restricted', tone: 'warn' };
    case 'blocked_by_policy':
      return { label: 'Blocked', tone: 'danger' };
    case 'failed':
      return { label: 'Failed', tone: 'danger' };
  }
}

export function getConsensusMeta(consensus: ClusterConsensus): {
  label: string;
  tone: BadgeTone;
} {
  switch (consensus) {
    case 'identical':
      return { label: 'Identical', tone: 'ok' };
    case 'majority_with_outliers':
      return { label: 'Majority + Outliers', tone: 'warn' };
    case 'split':
      return { label: 'Split (Multi-Group Diff)', tone: 'warn' };
    case 'single':
      return { label: 'Single Target', tone: 'info' };
    case 'incomplete':
      return { label: 'Incomplete', tone: 'danger' };
  }
}

export function getParseStatusMeta(status: ClusterParseStatus): {
  label: string;
  tone: BadgeTone;
} {
  switch (status) {
    case 'parsed':
      return { label: 'Structured', tone: 'ok' };
    case 'fallback_raw':
      return { label: 'Raw Fallback', tone: 'muted' };
    case 'skipped_incomplete':
      return { label: 'Skipped (Incomplete)', tone: 'warn' };
    case 'not_applicable':
      return { label: 'Raw', tone: 'muted' };
  }
}

export function getPatchStatusMeta(status: ClusterPatchHostStatus): {
  label: string;
  tone: BadgeTone;
} {
  switch (status) {
    case 'patched':
      return { label: 'Patched', tone: 'ok' };
    case 'rolled_back_single_host':
      return { label: 'Auto Rolled Back', tone: 'warn' };
    case 'rollback_aborted_conflict':
      return { label: 'Rollback Conflict', tone: 'danger' };
    case 'rollback_failed':
      return { label: 'Rollback Failed', tone: 'danger' };
    case 'verify_failed':
      return { label: 'Verify Failed', tone: 'danger' };
    case 'verify_outcome_unknown':
      return { label: 'Verify Unknown', tone: 'warn' };
    case 'replace_outcome_unknown':
      return { label: 'Replace Unknown', tone: 'danger' };
    case 'conflict_modified_during_approval':
      return { label: 'Modified During Approval', tone: 'danger' };
    case 'conflict_modified_before_replace':
      return { label: 'Modified Before Replace', tone: 'danger' };
    case 'post_verify_failed':
      return { label: 'Post-Verify Failed', tone: 'danger' };
    case 'atomic_replace_unsupported':
      return { label: 'Non-Atomic Blocked', tone: 'danger' };
    case 'ownership_preserve_failed':
      return { label: 'Ownership Blocked', tone: 'danger' };
    case 'blocked_by_policy':
      return { label: 'Blocked by Policy', tone: 'danger' };
    case 'skipped_by_fail_fast':
      return { label: 'Skipped (Fail-Fast)', tone: 'muted' };
    case 'integrity_check_failed':
      return { label: 'Integrity Failed', tone: 'danger' };
    case 'write_failed':
      return { label: 'Write Failed', tone: 'danger' };
    case 'precheck_failed':
      return { label: 'Precheck Failed', tone: 'warn' };
  }
}

export function getManualRollbackStatusMeta(status: ManualRollbackHostStatus): {
  label: string;
  tone: BadgeTone;
} {
  switch (status) {
    case 'rolled_back':
      return { label: 'Rolled Back', tone: 'ok' };
    case 'already_rolled_back':
      return { label: 'Already Rolled Back', tone: 'muted' };
    case 'rollback_aborted_conflict':
      return { label: 'Conflict (External Edit)', tone: 'danger' };
    case 'blocked_by_policy':
      return { label: 'Blocked by Policy', tone: 'danger' };
    case 'rollback_failed':
      return { label: 'Rollback Failed', tone: 'danger' };
  }
}

/**
 * Filter anomaly / outlier host results while respecting fair split semantics:
 * - Always includes failed, timed-out, unknown-outcome, missing-exit, truncated, blocked,
 *   connect-failed, or hosts with structured warn/danger rows.
 * - Includes strict minority outliers when `consensus === 'majority_with_outliers'`.
 * - On `consensus === 'split'` (e.g. 2 vs 2 tie), returns all diverging hosts so neither side
 *   is arbitrarily singled out as "wrong".
 */
export function selectAnomalyHostResults(report: ClusterTaskReport): ClusterHostResult[] {
  const outlierSet = new Set(report.outliers);
  const structuredAnomalyTargets = new Set<string>();
  if (report.structured) {
    for (const row of report.structured.rows) {
      if (row.severity === 'warn' || row.severity === 'danger') {
        structuredAnomalyTargets.add(row.targetKey);
      }
    }
  }
  const isSplit = report.summary.consensus === 'split';
  return report.results.filter((r) => {
    if (isSplit) return true;
    if (r.status !== 'succeeded') return true;
    if (r.truncated) return true;
    if (outlierSet.has(r.hostLabel)) return true;
    if (structuredAnomalyTargets.has(r.targetKey)) return true;
    return false;
  });
}

export interface DefaultDiffPair {
  baseTargetKey: string | null;
  compareTargetKey: string | null;
}

/**
 * Pick sensible default Host A (baseline) and Host B (comparison) for LCS Diff:
 * - Baseline A = first host of the top output group (`outputGroups[0]`), or first result.
 * - Compare B = first outlier host != A, or first host in `outputGroups[1]`, or second result.
 */
export function pickDefaultDiffPair(report: ClusterTaskReport): DefaultDiffPair {
  if (report.results.length === 0) {
    return { baseTargetKey: null, compareTargetKey: null };
  }
  const byLabel = new Map<string, ClusterHostResult>();
  for (const r of report.results) {
    if (!byLabel.has(r.hostLabel)) {
      byLabel.set(r.hostLabel, r);
    }
  }

  const topGroupHost = report.outputGroups[0]?.hosts[0];
  const base = (topGroupHost ? byLabel.get(topGroupHost) : undefined) ?? report.results[0];

  let compare: ClusterHostResult | undefined;
  for (const outlierLabel of report.outliers) {
    const candidate = byLabel.get(outlierLabel);
    if (candidate && candidate.targetKey !== base.targetKey) {
      compare = candidate;
      break;
    }
  }
  if (!compare && report.outputGroups.length > 1) {
    const secondGroupHost = report.outputGroups[1].hosts[0];
    const candidate = secondGroupHost ? byLabel.get(secondGroupHost) : undefined;
    if (candidate && candidate.targetKey !== base.targetKey) {
      compare = candidate;
    }
  }
  if (!compare) {
    compare = report.results.find((r) => r.targetKey !== base.targetKey);
  }

  return {
    baseTargetKey: base.targetKey,
    compareTargetKey: compare?.targetKey ?? null,
  };
}

export function buildHostOutputForDiff(r: ClusterHostResult): string {
  const parts: string[] = [];
  if (r.stdout) parts.push(r.stdout);
  if (r.stderr) parts.push(`--- stderr ---\n${r.stderr}`);
  if (parts.length === 0 && r.error) {
    parts.push(`[${r.status}] ${r.error}`);
  }
  return parts.join('\n');
}

export function diffClusterHostPair(
  a: ClusterHostResult | undefined,
  b: ClusterHostResult | undefined,
): LineDiffResult | null {
  if (!a || !b) return null;
  return computeLineDiff(buildHostOutputForDiff(a), buildHostOutputForDiff(b));
}

function parseSortableNumber(raw: string): number | null {
  const cleaned = raw.trim().replace(/%$/, '').replace(/,/g, '');
  if (!cleaned) return null;
  const m = cleaned.match(/^(-?\d+(?:\.\d+)?)\s*(kib|mib|gib|tib|kb|mb|gb|tb|k|m|g|t)?$/i);
  if (!m) return null;
  const val = Number(m[1]);
  if (!Number.isFinite(val)) return null;
  const unit = (m[2] ?? '').toLowerCase();
  const mult =
    unit === 'tib' || unit === 'tb' || unit === 't'
      ? 1024 ** 4
      : unit === 'gib' || unit === 'gb' || unit === 'g'
        ? 1024 ** 3
        : unit === 'mib' || unit === 'mb' || unit === 'm'
          ? 1024 ** 2
          : unit === 'kib' || unit === 'kb' || unit === 'k'
            ? 1024
            : 1;
  return val * mult;
}

export function filterAndSortStructuredRows(
  rows: StructuredRow[],
  query: string,
  anomaliesOnly: boolean,
  sortColIdx: number | 'host' | null,
  sortDir: 'asc' | 'desc',
  numericCol: boolean,
): StructuredRow[] {
  const q = query.trim().toLowerCase();
  const filtered = rows.filter((r) => {
    if (anomaliesOnly && r.severity !== 'warn' && r.severity !== 'danger') {
      return false;
    }
    if (!q) return true;
    if (r.hostLabel.toLowerCase().includes(q)) return true;
    if (r.anomalyReason && r.anomalyReason.toLowerCase().includes(q)) return true;
    return r.cells.some((c) => c.toLowerCase().includes(q));
  });

  if (sortColIdx === null) return filtered;
  const dir = sortDir === 'asc' ? 1 : -1;
  return [...filtered].sort((a, b) => {
    if (sortColIdx === 'host') {
      return a.hostLabel.localeCompare(b.hostLabel) * dir;
    }
    const ca = a.cells[sortColIdx] ?? '';
    const cb = b.cells[sortColIdx] ?? '';
    if (numericCol) {
      const na = parseSortableNumber(ca);
      const nb = parseSortableNumber(cb);
      if (na !== null && nb !== null) {
        return (na - nb) * dir;
      }
    }
    return ca.localeCompare(cb) * dir;
  });
}

/**
 * Mirror of Rust `sanitize_csv_cell` for formula-injection prevention on client exports.
 */
export function sanitizeCsvCellClient(raw: string): string {
  const trimmedStart = raw.replace(/^[ ]+/, '');
  const first = trimmedStart[0];
  const needsFormulaGuard =
    first === '=' ||
    first === '+' ||
    first === '-' ||
    first === '@' ||
    raw.startsWith('\t') ||
    raw.startsWith('\r');
  const guarded = needsFormulaGuard ? `'${raw}` : raw;
  if (/[,"\r\n]/.test(guarded)) {
    return `"${guarded.replace(/"/g, '""')}"`;
  }
  return guarded;
}
