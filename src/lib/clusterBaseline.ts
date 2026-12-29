import type {
  ClusterBaselineHostSnapshot,
  ClusterBaselinePayload,
  ClusterBaselineRecord,
  ClusterLensKind,
  ClusterTaskReport,
  EnvTag,
  StructuredColumn,
  StructuredRow,
  StructuredRowSeverity,
} from '../types';

export type BaselineDriftStatus = 'added' | 'removed' | 'changed' | 'unchanged';

export interface BaselineCellDelta {
  colIndex: number;
  columnKey: string;
  columnLabel: string;
  before: string;
  after: string;
}

export interface BaselineDiffRow {
  id: string;
  hostKey: string;
  hostLabel: string;
  environment: EnvTag;
  rowIdentity: string;
  status: BaselineDriftStatus;
  beforeSeverity?: StructuredRowSeverity | null;
  afterSeverity?: StructuredRowSeverity | null;
  beforeCells: string[];
  afterCells: string[];
  changedCells: BaselineCellDelta[];
}

export interface BaselineIncompleteHostNotice {
  hostKey: string;
  hostLabel: string;
  reason: 'incomplete_in_baseline' | 'incomplete_in_current' | 'incomplete_in_both';
}

export interface ClusterBaselineDiffResult {
  lensMatch: boolean;
  baselineLens: string;
  currentLens: string;
  baselineName: string;
  baselineCreatedAt: string;
  columns: StructuredColumn[];
  rows: BaselineDiffRow[];
  summary: {
    comparedHosts: number;
    added: number;
    removed: number;
    changed: number;
    unchanged: number;
    totalDrifts: number;
  };
  incompleteHosts: BaselineIncompleteHostNotice[];
  missingInCurrentHosts: string[];
  missingInBaselineHosts: string[];
}

function isHostResultComplete(r: ClusterTaskReport['results'][number]): boolean {
  return r.status === 'succeeded' && !r.truncated && r.parseStatus === 'parsed';
}

/** Build a clean, snapshot-ready payload from a non-private structured ClusterTaskReport. */
export function buildClusterBaselinePayload(report: ClusterTaskReport): ClusterBaselinePayload {
  if (!report.structured) {
    throw new Error('Cannot build baseline payload without structured table output');
  }
  const skippedSet = new Set(report.structured.skippedIncompleteHosts);
  const hosts: ClusterBaselineHostSnapshot[] = report.results.map((r) => ({
    targetKey: r.targetKey,
    hostId: r.hostId ?? null,
    hostLabel: r.hostLabel,
    environment: r.environment,
    status: r.status,
    complete: isHostResultComplete(r) && !skippedSet.has(r.hostLabel),
    truncated: r.truncated,
  }));

  return {
    version: 1,
    capturedAt: report.createdAt,
    command: report.command,
    structured: report.structured,
    hosts,
  };
}

/** Preferred identifying column keys per ClusterLensKind. */
const LENS_KEY_CANDIDATES: Partial<Record<ClusterLensKind, readonly (readonly string[])[]>> = {
  disk_usage: [['mount', 'filesystem'], ['mount']],
  docker_ps: [['name'], ['id']],
  kubectl_pods: [['namespace', 'name'], ['name']],
  kubectl_resources: [
    ['kind', 'namespace', 'name'],
    ['namespace', 'name'],
    ['name'],
  ],
  systemctl_services: [['unit']],
  listening_ports: [['proto', 'local'], ['local']],
  memory_usage: [['type']],
  process_list: [
    ['user', 'command'],
    ['uid', 'cmd'],
    ['pid'],
  ],
  open_files: [['command', 'type', 'node', 'name'], ['command', 'name']],
  journalctl_logs: [['unit', 'level', 'message'], ['unit', 'message']],
  git_status: [['path', 'area'], ['path']],
  git_log: [['hash']],
  git_diff: [['file']],
  terraform_plan: [['resource']],
  helm_releases: [['namespace', 'name'], ['name']],
  network_diag: [['target'], ['name', 'type']],
};

const GENERIC_ID_COL_KEYS = ['id', 'name', 'unit', 'key', 'path', 'mount', 'resource', 'file', 'target'];

/** Pick deterministic column indices to identify a row within a host for a given lens. */
export function resolveIdentityColumnIndices(
  lens: string,
  columns: StructuredColumn[],
): number[] {
  if (columns.length === 0) return [];
  const byKey = new Map<string, number>();
  columns.forEach((c, idx) => {
    byKey.set(c.key.toLowerCase(), idx);
  });

  const candidates = LENS_KEY_CANDIDATES[lens as ClusterLensKind];
  if (candidates) {
    for (const group of candidates) {
      const idxs = group
        .map((k) => byKey.get(k.toLowerCase()))
        .filter((v): v is number => v !== undefined);
      if (idxs.length === group.length) {
        return idxs;
      }
    }
  }

  for (const gk of GENERIC_ID_COL_KEYS) {
    const idx = byKey.get(gk);
    if (idx !== undefined) return [idx];
  }
  const firstNonNumeric = columns.findIndex((c) => !c.numeric);
  return [firstNonNumeric >= 0 ? firstNonNumeric : 0];
}

function canonicalHostKey(
  targetKey: string,
  hostId: string | null | undefined,
  hostLabel: string,
): string {
  if (hostId && hostId.trim()) return `host:${hostId.trim()}`;
  if (targetKey.startsWith('host:')) return targetKey;
  return `label:${hostLabel.trim().toLowerCase()}`;
}

interface HostIndexEntry {
  hostKey: string;
  hostLabel: string;
  environment: EnvTag;
  complete: boolean;
}

function indexHostsFromPayload(payload: ClusterBaselinePayload): Map<string, HostIndexEntry> {
  const map = new Map<string, HostIndexEntry>();
  if (payload.hosts && payload.hosts.length > 0) {
    for (const h of payload.hosts) {
      const key = canonicalHostKey(h.targetKey, h.hostId, h.hostLabel);
      map.set(key, {
        hostKey: key,
        hostLabel: h.hostLabel,
        environment: h.environment,
        complete: h.complete,
      });
    }
  } else {
    // Graceful fallback if older/synthetic payload omitted hosts array
    const skipped = new Set(payload.structured.skippedIncompleteHosts ?? []);
    for (const r of payload.structured.rows) {
      const key = canonicalHostKey(r.targetKey, null, r.hostLabel);
      if (!map.has(key)) {
        map.set(key, {
          hostKey: key,
          hostLabel: r.hostLabel,
          environment: r.environment,
          complete: !skipped.has(r.hostLabel),
        });
      }
    }
    for (const sk of skipped) {
      const key = `label:${sk.trim().toLowerCase()}`;
      if (!map.has(key)) {
        map.set(key, {
          hostKey: key,
          hostLabel: sk,
          environment: 'unknown',
          complete: false,
        });
      }
    }
  }
  return map;
}

function indexHostsFromReport(report: ClusterTaskReport): Map<string, HostIndexEntry> {
  const skipped = new Set(report.structured?.skippedIncompleteHosts ?? []);
  const map = new Map<string, HostIndexEntry>();
  for (const r of report.results) {
    const key = canonicalHostKey(r.targetKey, r.hostId, r.hostLabel);
    map.set(key, {
      hostKey: key,
      hostLabel: r.hostLabel,
      environment: r.environment,
      complete: isHostResultComplete(r) && !skipped.has(r.hostLabel),
    });
  }
  return map;
}

function buildRowMapForHost(
  rows: StructuredRow[],
  idColIndices: number[],
  alignCols: StructuredColumn[],
  sourceCols: StructuredColumn[],
): Map<string, { identity: string; row: StructuredRow; alignedCells: string[] }> {
  const sourceKeyToIdx = new Map<string, number>();
  sourceCols.forEach((c, idx) => sourceKeyToIdx.set(c.key, idx));

  const counts = new Map<string, number>();
  const out = new Map<string, { identity: string; row: StructuredRow; alignedCells: string[] }>();

  for (const row of rows) {
    const alignedCells = alignCols.map((col) => {
      const sIdx = sourceKeyToIdx.get(col.key);
      return sIdx !== undefined ? (row.cells[sIdx] ?? '') : '';
    });
    const baseIdentity = idColIndices
      .map((cIdx) => (alignedCells[cIdx] ?? '').trim())
      .join(' | ');
    const occ = (counts.get(baseIdentity) ?? 0) + 1;
    counts.set(baseIdentity, occ);
    const fullIdentity = occ === 1 ? baseIdentity : `${baseIdentity} #${occ}`;
    out.set(fullIdentity, { identity: fullIdentity, row, alignedCells });
  }
  return out;
}

function buildHostLookupMap(
  entries: Map<string, HostIndexEntry>,
  rows: StructuredRow[],
  hostIdByTargetKey: Map<string, string | null>,
): Map<string, StructuredRow[]> {
  const grouped = new Map<string, StructuredRow[]>();
  for (const row of rows) {
    const hid = hostIdByTargetKey.get(row.targetKey) ?? null;
    const hKey = canonicalHostKey(row.targetKey, hid, row.hostLabel);
    if (!entries.has(hKey)) continue;
    const arr = grouped.get(hKey);
    if (arr) arr.push(row);
    else grouped.set(hKey, [row]);
  }
  return grouped;
}

/**
 * Deterministically diff a saved encrypted cluster baseline against the current structured report.
 * Hosts that were incomplete/truncated in either snapshot are excluded from row-level diffing
 * and surfaced in `incompleteHosts` so partial runs never fabricate false drift.
 */
export function diffClusterBaseline(
  baseline: ClusterBaselineRecord,
  currentReport: ClusterTaskReport,
): ClusterBaselineDiffResult {
  const baseTable = baseline.payload?.structured;
  const curTable = currentReport.structured;

  if (!baseTable || !curTable) {
    return {
      lensMatch: false,
      baselineLens: baseline.lensKind,
      currentLens: curTable?.lens ?? 'none',
      baselineName: baseline.name,
      baselineCreatedAt: baseline.createdAt,
      columns: curTable?.columns ?? baseTable?.columns ?? [],
      rows: [],
      summary: {
        comparedHosts: 0,
        added: 0,
        removed: 0,
        changed: 0,
        unchanged: 0,
        totalDrifts: 0,
      },
      incompleteHosts: [],
      missingInCurrentHosts: [],
      missingInBaselineHosts: [],
    };
  }

  const lensMatch = baseTable.lens === curTable.lens;
  // Unify columns preserving current order + any extra baseline columns
  const columns: StructuredColumn[] = [...curTable.columns];
  const existingColKeys = new Set(columns.map((c) => c.key));
  for (const bc of baseTable.columns) {
    if (!existingColKeys.has(bc.key)) {
      columns.push(bc);
      existingColKeys.add(bc.key);
    }
  }

  if (!lensMatch) {
    return {
      lensMatch: false,
      baselineLens: baseTable.lens,
      currentLens: curTable.lens,
      baselineName: baseline.name,
      baselineCreatedAt: baseline.createdAt,
      columns,
      rows: [],
      summary: {
        comparedHosts: 0,
        added: 0,
        removed: 0,
        changed: 0,
        unchanged: 0,
        totalDrifts: 0,
      },
      incompleteHosts: [],
      missingInCurrentHosts: [],
      missingInBaselineHosts: [],
    };
  }

  const baseHosts = indexHostsFromPayload(baseline.payload);
  const curHosts = indexHostsFromReport(currentReport);

  const baseTargetToHostId = new Map<string, string | null>();
  for (const h of baseline.payload.hosts ?? []) {
    baseTargetToHostId.set(h.targetKey, h.hostId ?? null);
  }
  const curTargetToHostId = new Map<string, string | null>();
  for (const r of currentReport.results) {
    curTargetToHostId.set(r.targetKey, r.hostId ?? null);
  }

  const baseRowsByHost = buildHostLookupMap(baseHosts, baseTable.rows, baseTargetToHostId);
  const curRowsByHost = buildHostLookupMap(curHosts, curTable.rows, curTargetToHostId);

  const allHostKeys = Array.from(new Set([...baseHosts.keys(), ...curHosts.keys()])).sort((a, b) => {
    const la = curHosts.get(a)?.hostLabel ?? baseHosts.get(a)?.hostLabel ?? a;
    const lb = curHosts.get(b)?.hostLabel ?? baseHosts.get(b)?.hostLabel ?? b;
    return la.localeCompare(lb);
  });

  const idColIndices = resolveIdentityColumnIndices(curTable.lens, columns);
  const diffRows: BaselineDiffRow[] = [];
  const incompleteHosts: BaselineIncompleteHostNotice[] = [];
  const missingInCurrentHosts: string[] = [];
  const missingInBaselineHosts: string[] = [];
  let comparedHosts = 0;

  for (const hKey of allHostKeys) {
    const bh = baseHosts.get(hKey);
    const ch = curHosts.get(hKey);

    if (bh && !ch) {
      missingInCurrentHosts.push(bh.hostLabel);
      continue;
    }
    if (!bh && ch) {
      missingInBaselineHosts.push(ch.hostLabel);
      continue;
    }
    if (!bh || !ch) continue;

    if (!bh.complete || !ch.complete) {
      incompleteHosts.push({
        hostKey: hKey,
        hostLabel: ch.hostLabel,
        reason:
          !bh.complete && !ch.complete
            ? 'incomplete_in_both'
            : !bh.complete
              ? 'incomplete_in_baseline'
              : 'incomplete_in_current',
      });
      continue;
    }

    comparedHosts += 1;
    const baseMap = buildRowMapForHost(
      baseRowsByHost.get(hKey) ?? [],
      idColIndices,
      columns,
      baseTable.columns,
    );
    const curMap = buildRowMapForHost(
      curRowsByHost.get(hKey) ?? [],
      idColIndices,
      columns,
      curTable.columns,
    );

    const rowKeys = Array.from(new Set([...baseMap.keys(), ...curMap.keys()])).sort((a, b) =>
      a.localeCompare(b),
    );

    for (const rKey of rowKeys) {
      const bEntry = baseMap.get(rKey);
      const cEntry = curMap.get(rKey);

      if (!bEntry && cEntry) {
        diffRows.push({
          id: `${hKey}::${rKey}`,
          hostKey: hKey,
          hostLabel: ch.hostLabel,
          environment: ch.environment,
          rowIdentity: rKey,
          status: 'added',
          beforeSeverity: null,
          afterSeverity: cEntry.row.severity,
          beforeCells: columns.map(() => ''),
          afterCells: cEntry.alignedCells,
          changedCells: [],
        });
      } else if (bEntry && !cEntry) {
        diffRows.push({
          id: `${hKey}::${rKey}`,
          hostKey: hKey,
          hostLabel: ch.hostLabel,
          environment: ch.environment,
          rowIdentity: rKey,
          status: 'removed',
          beforeSeverity: bEntry.row.severity,
          afterSeverity: null,
          beforeCells: bEntry.alignedCells,
          afterCells: columns.map(() => ''),
          changedCells: [],
        });
      } else if (bEntry && cEntry) {
        const changedCells: BaselineCellDelta[] = [];
        for (let idx = 0; idx < columns.length; idx++) {
          const beforeVal = bEntry.alignedCells[idx] ?? '';
          const afterVal = cEntry.alignedCells[idx] ?? '';
          if (beforeVal !== afterVal) {
            changedCells.push({
              colIndex: idx,
              columnKey: columns[idx].key,
              columnLabel: columns[idx].label,
              before: beforeVal,
              after: afterVal,
            });
          }
        }
        const status: BaselineDriftStatus = changedCells.length > 0 ? 'changed' : 'unchanged';
        diffRows.push({
          id: `${hKey}::${rKey}`,
          hostKey: hKey,
          hostLabel: ch.hostLabel,
          environment: ch.environment,
          rowIdentity: rKey,
          status,
          beforeSeverity: bEntry.row.severity,
          afterSeverity: cEntry.row.severity,
          beforeCells: bEntry.alignedCells,
          afterCells: cEntry.alignedCells,
          changedCells,
        });
      }
    }
  }

  // Sort drifts before unchanged so operators spot anomalies immediately
  const statusOrder: Record<BaselineDriftStatus, number> = {
    changed: 0,
    added: 1,
    removed: 2,
    unchanged: 3,
  };
  diffRows.sort((a, b) => {
    const so = statusOrder[a.status] - statusOrder[b.status];
    if (so !== 0) return so;
    const ho = a.hostLabel.localeCompare(b.hostLabel);
    if (ho !== 0) return ho;
    return a.rowIdentity.localeCompare(b.rowIdentity);
  });

  let added = 0;
  let removed = 0;
  let changed = 0;
  let unchanged = 0;
  for (const r of diffRows) {
    if (r.status === 'added') added += 1;
    else if (r.status === 'removed') removed += 1;
    else if (r.status === 'changed') changed += 1;
    else unchanged += 1;
  }

  return {
    lensMatch: true,
    baselineLens: baseTable.lens,
    currentLens: curTable.lens,
    baselineName: baseline.name,
    baselineCreatedAt: baseline.createdAt,
    columns,
    rows: diffRows,
    summary: {
      comparedHosts,
      added,
      removed,
      changed,
      unchanged,
      totalDrifts: added + removed + changed,
    },
    incompleteHosts,
    missingInCurrentHosts,
    missingInBaselineHosts,
  };
}

function escapeMdCell(raw: string): string {
  return raw.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/** Render a concise Markdown drift report suitable for incident tickets or AI handoff. */
export function formatClusterBaselineDiffMarkdown(diff: ClusterBaselineDiffResult): string {
  const lines: string[] = [];
  lines.push(`# Cluster Baseline Drift Report: ${diff.baselineName}`);
  lines.push('');
  lines.push(
    `- **Lens**: \`${diff.currentLens}\` | **Baseline Captured**: ${diff.baselineCreatedAt}`,
  );
  lines.push(
    `- **Compared Hosts**: ${diff.summary.comparedHosts} | **Changed**: ${diff.summary.changed} | **Added**: ${diff.summary.added} | **Removed**: ${diff.summary.removed} | **Unchanged**: ${diff.summary.unchanged}`,
  );

  if (diff.incompleteHosts.length > 0) {
    lines.push(
      `- **Skipped Incomplete Hosts**: ${diff.incompleteHosts.map((h) => `${h.hostLabel} (${h.reason})`).join(', ')}`,
    );
  }
  if (diff.missingInCurrentHosts.length > 0) {
    lines.push(`- **Missing in Current Run**: ${diff.missingInCurrentHosts.join(', ')}`);
  }
  if (diff.missingInBaselineHosts.length > 0) {
    lines.push(`- **New Hosts (Not in Baseline)**: ${diff.missingInBaselineHosts.join(', ')}`);
  }

  const drifted = diff.rows.filter((r) => r.status !== 'unchanged');
  lines.push('');
  if (drifted.length === 0) {
    lines.push('No drift detected across completely sampled hosts.');
    return lines.join('\n');
  }

  const header = ['Host', 'Drift', ...diff.columns.map((c) => escapeMdCell(c.label))];
  lines.push(`| ${header.join(' | ')} |`);
  lines.push(`| ${header.map(() => '---').join(' | ')} |`);

  for (const row of drifted) {
    const deltaByCol = new Map(row.changedCells.map((d) => [d.colIndex, d]));
    const cells = diff.columns.map((_, idx) => {
      if (row.status === 'added') return escapeMdCell(row.afterCells[idx] ?? '');
      if (row.status === 'removed') return escapeMdCell(row.beforeCells[idx] ?? '');
      const delta = deltaByCol.get(idx);
      if (delta) {
        return `${escapeMdCell(delta.before)} -> ${escapeMdCell(delta.after)}`;
      }
      return escapeMdCell(row.afterCells[idx] ?? '');
    });
    lines.push(
      `| ${escapeMdCell(row.hostLabel)} | ${row.status.toUpperCase()} | ${cells.join(' | ')} |`,
    );
  }

  return lines.join('\n');
}
