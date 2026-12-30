import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpDown,
  BookmarkPlus,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Download,
  EyeOff,
  GitCompare,
  History,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
  Square,
  Table2,
  Terminal,
  Trash2,
} from 'lucide-react';
import type {
  BuiltInClusterPreset,
  ClusterBaselineMeta,
  ClusterBaselineRecord,
  ClusterExecMode,
  ClusterHealthHostRow,
  ClusterHealthReport,
  ClusterHostResult,
  ClusterStrategy,
  ClusterTaskProgressEvent,
  ClusterTaskReport,
  FaultHandoffBundle,
  GroupRecord,
  HostRecord,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { useArmedAction } from '../lib/actionGuard';
import {
  buildFaultHandoff,
  clipboardWriteText,
  clusterCancelTask,
  clusterClearHistory,
  clusterDeleteBaseline,
  clusterExportCsv,
  clusterGetBaseline,
  clusterGetTaskSnapshot,
  clusterHealthCheck,
  clusterListBaselines,
  clusterListHistory,
  clusterListPresets,
  clusterRunTask,
  clusterSaveBaseline,
  exportTextFile,
  onClusterTaskProgress,
} from '../lib/ipc';
import {
  diffClusterHostPair,
  filterAndSortStructuredRows,
  getConsensusMeta,
  getHealthStatusMeta,
  getHostStatusMeta,
  getParseStatusMeta,
  pickDefaultDiffPair,
  selectAnomalyHostResults,
} from '../lib/clusterHelpers';
import { buildClusterBaselinePayload } from '../lib/clusterBaseline';
import { isDangerousSnippet } from '../lib/highlighter';
import { ClusterBaselineDiffView } from './ClusterBaselineDiffView';
import { ClusterLogsTab } from './ClusterLogsTab';
import { ClusterPatchTab } from './ClusterPatchTab';
import { EnvironmentBadge, InlineBanner, Segmented } from './ui/Controls';
import { Drawer } from './ui/Dialog';
import { inferHostEnv } from './Sidebar';

export const MAX_CLUSTER_TARGETS = 100;

export interface ClusterWorkbenchInitialDraft {
  command?: string;
  sessionIds?: string[];
  hostIds?: string[];
  groupId?: string | null;
}

interface ClusterViewProps {
  isActive?: boolean;
  hosts: HostRecord[];
  groups: GroupRecord[];
  sessions: Record<string, SessionInfo>;
  initialDraft?: ClusterWorkbenchInitialDraft | null;
  t: (key: I18nKey) => string;
  onConsumeInitialDraft?: () => void;
  onConnectHost: (host: HostRecord) => void;
  onFaultHandoff?: (bundle: FaultHandoffBundle) => void;
  onNotify?: (message: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

type ClusterSubTab = 'health' | 'batch' | 'patch' | 'logs';
type TargetSelectionMode = 'group' | 'hosts' | 'sessions';
type ResultViewMode = 'terminal' | 'aggregated' | 'anomaly' | 'baseline';

function buildGroupPathList(groups: GroupRecord[]): Array<{ id: string; path: string }> {
  const byId = new Map(groups.map((g) => [g.id, g]));
  return groups
    .map((g) => {
      const parts = [g.label];
      let cur = g.parentGroupId;
      let depth = 0;
      while (cur && depth < 10) {
        const p = byId.get(cur);
        if (!p) break;
        parts.push(p.label);
        cur = p.parentGroupId;
        depth += 1;
      }
      parts.reverse();
      return { id: g.id, path: parts.join('/') };
    })
    .sort((a, b) => a.path.localeCompare(b.path));
}

function collectDescendantGroupIds(
  groups: GroupRecord[],
  rootId: string,
  includeSubgroups: boolean,
): Set<string> {
  const allowed = new Set<string>([rootId]);
  if (!includeSubgroups) return allowed;
  let changed = true;
  while (changed) {
    changed = false;
    for (const g of groups) {
      if (g.parentGroupId && allowed.has(g.parentGroupId) && !allowed.has(g.id)) {
        allowed.add(g.id);
        changed = true;
      }
    }
  }
  return allowed;
}

function formatDurationMs(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

function makeClientTaskId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `cluster-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

function extractErrorMessage(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err && typeof err === 'object') {
    const e = err as { code?: string; detail?: string; message?: string; title?: string };
    const msg = e.detail || e.message || e.title;
    if (e.code && msg) return `[${e.code}] ${msg}`;
    if (msg) return msg;
  }
  return String(err);
}

export const ClusterView: React.FC<ClusterViewProps> = ({
  isActive = true,
  hosts,
  groups,
  sessions,
  initialDraft,
  t,
  onConsumeInitialDraft,
  onConnectHost,
  onFaultHandoff,
  onNotify,
}) => {
  const [subTab, setSubTab] = useState<ClusterSubTab>('health');
  const [patchTabMounted, setPatchTabMounted] = useState(false);
  const [logsTabMounted, setLogsTabMounted] = useState(false);
  const [targetMode, setTargetMode] = useState<TargetSelectionMode>('group');
  const [selectedGroupId, setSelectedGroupId] = useState<string>('');
  const [includeSubgroups, setIncludeSubgroups] = useState(true);
  const [selectedHostIds, setSelectedHostIds] = useState<string[]>([]);
  const [selectedSessionIds, setSelectedSessionIds] = useState<string[]>([]);
  const [targetFilter, setTargetFilter] = useState('');

  // Health tab state (GUI defaults to on-demand probing + GUI-only TOFU for unseen keys; MCP stays strict false)
  const [healthOnDemand, setHealthOnDemand] = useState(true);
  const [acceptNewHostKeys, setAcceptNewHostKeys] = useState(true);
  const [sampleTrueCpu, setSampleTrueCpu] = useState(false);
  const [healthLoading, setHealthLoading] = useState(false);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [healthReport, setHealthReport] = useState<ClusterHealthReport | null>(null);
  const [healthAnomaliesOnly, setHealthAnomaliesOnly] = useState(false);

  // Batch runner state
  const [presets, setPresets] = useState<BuiltInClusterPreset[]>([]);
  const [command, setCommand] = useState('df -Pk');
  const [execMode, setExecMode] = useState<ClusterExecMode>('exec_only');
  const [allowPtyFallback, setAllowPtyFallback] = useState(false);
  const [batchOnDemand, setBatchOnDemand] = useState(true);
  const [strategy, setStrategy] = useState<ClusterStrategy>('parallel');
  const [failFast, setFailFast] = useState(false);
  const [timeoutSecs, setTimeoutSecs] = useState(30);
  const [runningTaskId, setRunningTaskId] = useState<string | null>(null);
  const [taskCancelling, setTaskCancelling] = useState(false);
  const [taskError, setTaskError] = useState<string | null>(null);
  const [progressByKey, setProgressByKey] = useState<Record<string, ClusterTaskProgressEvent>>({});
  const [progressTotals, setProgressTotals] = useState<{ done: number; total: number } | null>(
    null,
  );
  const [pendingConfirmKey, setPendingConfirmKey] = useState<string | null>(null);

  // Results & three views
  const [activeReport, setActiveReport] = useState<ClusterTaskReport | null>(null);
  const [resultView, setResultView] = useState<ResultViewMode>('aggregated');
  const [history, setHistory] = useState<ClusterTaskReport[]>([]);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [tableFilter, setTableFilter] = useState('');
  const [tableAnomaliesOnly, setTableAnomaliesOnly] = useState(false);
  const [sortCol, setSortCol] = useState<number | 'host' | null>(null);
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [diffBaseKey, setDiffBaseKey] = useState<string>('');
  const [diffCompareKey, setDiffCompareKey] = useState<string>('');
  const [copiedFlag, setCopiedFlag] = useState<'csv' | 'json' | 'handoff' | null>(null);

  // Encrypted Structured Lens Baseline snapshots & drift comparison state
  const [baselines, setBaselines] = useState<ClusterBaselineMeta[]>([]);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>('');
  const [selectedBaseline, setSelectedBaseline] = useState<ClusterBaselineRecord | null>(null);
  const [loadingBaseline, setLoadingBaseline] = useState(false);
  const [saveBaselineOpen, setSaveBaselineOpen] = useState(false);
  const [baselineNameDraft, setBaselineNameDraft] = useState('');
  const [savingBaseline, setSavingBaseline] = useState(false);

  const runningTaskIdRef = useRef<string | null>(null);
  const lastSeqRef = useRef<number>(0);

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const groupPathList = useMemo(() => buildGroupPathList(groups), [groups]);

  const runningSessions = useMemo(
    () =>
      Object.values(sessions)
        .filter((s) => s.state === 'running')
        .sort((a, b) => a.title.localeCompare(b.title)),
    [sessions],
  );

  useEffect(() => {
    setSelectedHostIds(prev => prev.every(id => hostMap.has(id)) ? prev : prev.filter(id => hostMap.has(id)));
  }, [hostMap]);
  useEffect(() => {
    setSelectedSessionIds(prev => {
      const live = prev.filter(id => sessions[id]?.state === 'running');
      return live.length === prev.length ? prev : live;
    });
  }, [sessions]);

  useEffect(() => {
    if (subTab === 'patch') {
      setPatchTabMounted(true);
    } else if (subTab === 'logs') {
      setLogsTabMounted(true);
    }
  }, [subTab]);

  useEffect(() => {
    if (!isActive) {
      setHistoryOpen(false);
    }
  }, [isActive]);

  // Load built-in presets & window-scoped history on mount
  useEffect(() => {
    void clusterListPresets()
      .then(setPresets)
      .catch(() => {});
    void clusterListHistory()
      .then((list) => {
        setHistory(list);
        if (list.length > 0) {
          setActiveReport((prev) => prev ?? list[0]);
        }
      })
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Consume optional handoff draft from BatchCommandBar / HostsView
  useEffect(() => {
    if (!initialDraft) return;
    setSubTab('batch');
    if (initialDraft.command !== undefined) {
      setCommand(initialDraft.command);
    }
    if (initialDraft.sessionIds && initialDraft.sessionIds.length > 0) {
      setTargetMode('sessions');
      setSelectedSessionIds(initialDraft.sessionIds);
      setExecMode('interactive_pty');
    } else if (initialDraft.hostIds && initialDraft.hostIds.length > 0) {
      setTargetMode('hosts');
      setSelectedHostIds(initialDraft.hostIds);
    } else if (initialDraft.groupId) {
      setTargetMode('group');
      setSelectedGroupId(initialDraft.groupId);
    }
    onConsumeInitialDraft?.();
  }, [initialDraft, onConsumeInitialDraft]);

  // Subscribe to window-isolated cluster progress events (monotonic seq deduplication)
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let disposed = false;
    void onClusterTaskProgress((ev) => {
      if (disposed) return;
      if (!runningTaskIdRef.current || ev.taskId !== runningTaskIdRef.current) return;
      if (ev.seq <= lastSeqRef.current) return;
      lastSeqRef.current = ev.seq;
      setProgressByKey((prev) => ({ ...prev, [ev.targetKey]: ev }));
      setProgressTotals({ done: ev.doneCount, total: ev.totalCount });
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, []);

  // Apply report defaults before a first interaction can change the sort or filters.
  useLayoutEffect(() => {
    if (!activeReport) return;
    const pair = pickDefaultDiffPair(activeReport);
    setDiffBaseKey(pair.baseTargetKey ?? '');
    setDiffCompareKey(pair.compareTargetKey ?? '');
    setSortCol(null);
    setTableFilter('');
    if (activeReport.structured) {
      setResultView('aggregated');
    } else if (
      activeReport.summary.failed > 0 ||
      activeReport.summary.unknownOutcome > 0 ||
      activeReport.outliers.length > 0 ||
      activeReport.summary.consensus === 'split'
    ) {
      setResultView('anomaly');
    } else {
      setResultView('terminal');
    }
  }, [activeReport]);

  // Resolve target hosts/sessions for display & confirmation guards
  const matchingHosts = useMemo<HostRecord[]>(() => {
    if (targetMode === 'sessions') return [];
    if (targetMode === 'hosts') {
      const picked = new Set(selectedHostIds);
      return hosts.filter((h) => picked.has(h.id));
    }
    if (!selectedGroupId) {
      return hosts;
    }
    const allowed = collectDescendantGroupIds(groups, selectedGroupId, includeSubgroups);
    return hosts.filter((h) => h.groupId && allowed.has(h.groupId));
  }, [targetMode, selectedHostIds, selectedGroupId, includeSubgroups, hosts, groups]);

  const resolvedHosts = useMemo<HostRecord[]>(
    () => matchingHosts.slice(0, MAX_CLUSTER_TARGETS),
    [matchingHosts],
  );

  const matchingSessions = useMemo<SessionInfo[]>(() => {
    if (targetMode !== 'sessions') return [];
    const picked = new Set(selectedSessionIds);
    return runningSessions.filter((s) => picked.has(s.sessionId));
  }, [targetMode, selectedSessionIds, runningSessions]);

  const resolvedSessions = useMemo<SessionInfo[]>(
    () => matchingSessions.slice(0, MAX_CLUSTER_TARGETS),
    [matchingSessions],
  );

  const totalMatchingTargets =
    targetMode === 'sessions' ? matchingSessions.length : matchingHosts.length;
  const targetCount = targetMode === 'sessions' ? resolvedSessions.length : resolvedHosts.length;
  const isTargetCapped = totalMatchingTargets > MAX_CLUSTER_TARGETS;
  const isHostPickerAtCap =
    targetMode === 'hosts' &&
    selectedHostIds.length >= MAX_CLUSTER_TARGETS &&
    hosts.length > MAX_CLUSTER_TARGETS;
  const isSessionPickerAtCap =
    targetMode === 'sessions' &&
    selectedSessionIds.length >= MAX_CLUSTER_TARGETS &&
    runningSessions.length > MAX_CLUSTER_TARGETS;
  const showCapBanner = isTargetCapped || isHostPickerAtCap || isSessionPickerAtCap;
  const capBannerMessage = isTargetCapped
    ? t('cluster.targetCapTruncated')
        .replace(/\{limit\}/g, String(MAX_CLUSTER_TARGETS))
        .replace(/\{total\}/g, String(totalMatchingTargets))
    : t('cluster.targetCapReached').replace(/\{limit\}/g, String(MAX_CLUSTER_TARGETS));

  const hasMixedPrivacySessions = useMemo(() => {
    if (targetMode !== 'sessions' || resolvedSessions.length < 2) return false;
    const priv = resolvedSessions.filter((s) => s.privateMode).length;
    return priv > 0 && priv < resolvedSessions.length;
  }, [targetMode, resolvedSessions]);

  const prodTargets = useMemo(() => {
    if (targetMode === 'sessions') {
      return resolvedSessions.filter((s) => {
        const h = s.hostId ? hostMap.get(s.hostId) : undefined;
        return h ? inferHostEnv(h) === 'prod' : false;
      });
    }
    return resolvedHosts.filter((h) => inferHostEnv(h) === 'prod');
  }, [targetMode, resolvedSessions, resolvedHosts, hostMap]);

  const protectedHostTargets = useMemo(() => {
    if (targetMode === 'sessions') return [];
    return resolvedHosts.filter(
      (h) =>
        h.effectiveProtectionMode === 'guarded' ||
        h.effectiveProtectionMode === 'strict_readonly',
    );
  }, [targetMode, resolvedHosts]);

  const trimmedCommand = command.trim();
  const isDangerous = trimmedCommand.length > 0 && isDangerousSnippet(trimmedCommand);
  const needsConfirmation =
    prodTargets.length > 0 || protectedHostTargets.length > 0 || isDangerous;
  const currentConfirmKey = `${targetMode}|${resolvedHosts.map((h) => h.id).join(',')}|${resolvedSessions.map((s) => s.sessionId).join(',')}|${execMode}|${allowPtyFallback ? 1 : 0}|${batchOnDemand ? 1 : 0}|${acceptNewHostKeys ? 1 : 0}|${strategy}|${failFast ? 1 : 0}|${trimmedCommand}`;

  const visibleHostPickerList = useMemo(() => {
    const q = targetFilter.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter(
      (h) =>
        h.label.toLowerCase().includes(q) ||
        h.address.toLowerCase().includes(q) ||
        h.tags.some((tg) => tg.toLowerCase().includes(q)),
    );
  }, [hosts, targetFilter]);

  const handleRunHealthCheck = async (overrideOnDemand?: boolean) => {
    if (healthLoading || targetCount === 0 || hasMixedPrivacySessions) return;
    const effectiveOnDemand = overrideOnDemand ?? healthOnDemand;
    if (overrideOnDemand !== undefined) {
      setHealthOnDemand(overrideOnDemand);
    }
    setHealthLoading(true);
    setHealthError(null);
    try {
      const report = await clusterHealthCheck({
        groupId: null,
        hostIds: targetMode !== 'sessions' ? resolvedHosts.map((h) => h.id) : null,
        sessionIds: targetMode === 'sessions' ? resolvedSessions.map((s) => s.sessionId) : null,
        includeSubgroups,
        onDemandConnect: effectiveOnDemand,
        acceptNewHostKeys,
        sampleTrueCpu,
      });
      setHealthReport(report);
    } catch (err) {
      setHealthError(extractErrorMessage(err));
    } finally {
      setHealthLoading(false);
    }
  };

  const executeBatchTask = async (confirmProtected: boolean) => {
    if (runningTaskId || !trimmedCommand || targetCount === 0 || hasMixedPrivacySessions) return;
    const tid = makeClientTaskId();
    runningTaskIdRef.current = tid;
    lastSeqRef.current = 0;
    setRunningTaskId(tid);
    setTaskCancelling(false);
    setTaskError(null);
    setPendingConfirmKey(null);
    setProgressByKey({});
    setProgressTotals({ done: 0, total: targetCount });

    try {
      const report = await clusterRunTask({
        taskId: tid,
        groupId: null,
        hostIds: targetMode !== 'sessions' ? resolvedHosts.map((h) => h.id) : null,
        sessionIds: targetMode === 'sessions' ? resolvedSessions.map((s) => s.sessionId) : null,
        includeSubgroups,
        command: trimmedCommand,
        execMode,
        allowPtyFallback: execMode === 'auto' ? allowPtyFallback : false,
        onDemandConnect: batchOnDemand,
        acceptNewHostKeys,
        strategy,
        failFast,
        perHostTimeoutSecs: Math.max(2, Math.min(300, timeoutSecs || 30)),
        confirmedProtectedHostIds:
          confirmProtected && protectedHostTargets.length > 0
            ? protectedHostTargets.map((h) => h.id)
            : null,
      });
      setActiveReport(report);
      void clusterListHistory()
        .then(setHistory)
        .catch(() => {});
    } catch (err) {
      setTaskError(extractErrorMessage(err));
    } finally {
      runningTaskIdRef.current = null;
      setRunningTaskId(null);
      setTaskCancelling(false);
    }
  };

  const handleRunClick = () => {
    if (runningTaskId || !trimmedCommand || targetCount === 0 || hasMixedPrivacySessions) return;
    if (needsConfirmation && pendingConfirmKey !== currentConfirmKey) {
      setPendingConfirmKey(currentConfirmKey);
      return;
    }
    void executeBatchTask(true);
  };

  const handleCancelRunningTask = async () => {
    if (!runningTaskId) return;
    setTaskCancelling(true);
    try {
      await clusterCancelTask(runningTaskId);
      const snap = await clusterGetTaskSnapshot(runningTaskId).catch(() => null);
      if (snap) {
        setProgressTotals({ done: snap.doneCount, total: snap.totalCount });
      }
    } catch {
      // Ignore if task just finished
    }
  };

  const handleExportCsv = async () => {
    if (!activeReport) return;
    try {
      const mode = activeReport.structured ? 'structured' : 'raw_summary';
      const csv = await clusterExportCsv({
        taskId: activeReport.privateTask ? null : activeReport.taskId,
        mode,
        report: activeReport,
      });
      const dest = `~/Downloads/flip-cluster-${activeReport.taskId.slice(0, 8)}.csv`;
      const bytes = await exportTextFile(dest, csv);
      onNotify?.(`${t('cluster.exported')}: ${dest} (${bytes} B)`, 'ok');
      setCopiedFlag('csv');
      window.setTimeout(() => setCopiedFlag(null), 1800);
    } catch (err) {
      onNotify?.(extractErrorMessage(err), 'danger');
    }
  };

  const handleCopyJson = async () => {
    if (!activeReport) return;
    try {
      await clipboardWriteText(JSON.stringify(activeReport, null, 2));
      onNotify?.(t('cluster.copied'), 'ok');
      setCopiedFlag('json');
      window.setTimeout(() => setCopiedFlag(null), 1800);
    } catch (err) {
      onNotify?.(extractErrorMessage(err), 'danger');
    }
  };

  const handleClusterFaultHandoff = async (action: 'ai' | 'copy') => {
    if (!activeReport || activeReport.privateTask) return;
    try {
      const hostTargetKeys = anomalyResults.map((r) => r.targetKey);
      const bundle = await buildFaultHandoff({
        kind: 'cluster_task',
        taskId: activeReport.taskId,
        hostTargetKeys,
      });
      if (action === 'copy') {
        await clipboardWriteText(bundle.markdown);
        onNotify?.(t('ai.faultContextCopied'), 'ok');
        setCopiedFlag('handoff');
        window.setTimeout(() => setCopiedFlag(null), 1800);
      } else {
        onFaultHandoff?.(bundle);
      }
    } catch (err) {
      onNotify?.(extractErrorMessage(err), 'danger');
    }
  };

  const handleClearHistory = async () => {
    try {
      await clusterClearHistory();
      setHistory([]);
      setHistoryOpen(false);
    } catch (err) {
      onNotify?.(extractErrorMessage(err), 'danger');
    }
  };

  const clearHistoryGuard = useArmedAction({
    timeoutMs: 4000,
    onConfirm: handleClearHistory,
  });
  const { disarm: disarmClearHistory } = clearHistoryGuard;

  useEffect(() => {
    if (!historyOpen) {
      disarmClearHistory();
    }
  }, [historyOpen, disarmClearHistory]);

  const visibleHealthRows = useMemo<ClusterHealthHostRow[]>(() => {
    if (!healthReport) return [];
    if (!healthAnomaliesOnly) return healthReport.rows;
    return healthReport.rows.filter((r) => r.status !== 'healthy');
  }, [healthReport, healthAnomaliesOnly]);

  const sortedStructuredRows = useMemo(() => {
    if (!activeReport?.structured) return [];
    const colMeta =
      typeof sortCol === 'number' ? activeReport.structured.columns[sortCol] : undefined;
    return filterAndSortStructuredRows(
      activeReport.structured.rows,
      tableFilter,
      tableAnomaliesOnly,
      sortCol,
      sortDir,
      Boolean(colMeta?.numeric),
    );
  }, [activeReport, tableFilter, tableAnomaliesOnly, sortCol, sortDir]);

  const anomalyResults = useMemo<ClusterHostResult[]>(
    () => (activeReport ? selectAnomalyHostResults(activeReport) : []),
    [activeReport],
  );

  const diffResult = useMemo(() => {
    if (!activeReport || !diffBaseKey || !diffCompareKey) return null;
    const a = activeReport.results.find((r) => r.targetKey === diffBaseKey);
    const b = activeReport.results.find((r) => r.targetKey === diffCompareKey);
    return diffClusterHostPair(a, b);
  }, [activeReport, diffBaseKey, diffCompareKey]);

  const handleHeaderSort = (colIdx: number | 'host') => {
    if (sortCol === colIdx) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(colIdx);
      setSortDir('asc');
    }
  };

  const openHostInTerminal = (hostId: string | null) => {
    if (!hostId) return;
    const host = hostMap.get(hostId);
    if (host) onConnectHost(host);
  };

  const activeLensKind = activeReport?.structured?.lens ?? null;

  useEffect(() => {
    setSaveBaselineOpen(false);
    if (!activeLensKind) {
      setBaselines([]);
      setSelectedBaselineId('');
      setSelectedBaseline(null);
      setResultView((prev) => (prev === 'baseline' ? 'terminal' : prev));
      return;
    }
    let cancelled = false;
    void clusterListBaselines(activeLensKind)
      .then((list) => {
        if (cancelled) return;
        setBaselines(list);
        setSelectedBaselineId((prev) =>
          prev && list.some((b) => b.id === prev) ? prev : (list[0]?.id ?? ''),
        );
      })
      .catch(() => {
        if (!cancelled) setBaselines([]);
      });
    return () => {
      cancelled = true;
    };
  }, [activeLensKind]);

  useEffect(() => {
    if (!selectedBaselineId) {
      setSelectedBaseline(null);
      setLoadingBaseline(false);
      return;
    }
    let cancelled = false;
    setLoadingBaseline(true);
    void clusterGetBaseline(selectedBaselineId)
      .then((rec) => {
        if (!cancelled) setSelectedBaseline(rec);
      })
      .catch((err) => {
        if (!cancelled) {
          setSelectedBaseline(null);
          setTaskError(extractErrorMessage(err));
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingBaseline(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedBaselineId]);

  const handleOpenSaveBaseline = () => {
    if (!activeReport?.structured) return;
    if (activeReport.privateTask) {
      onNotify?.(t('cluster.baselinePrivateBlocked'), 'warn');
      return;
    }
    const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');
    setBaselineNameDraft(`${activeReport.structured.title} — ${stamp}`);
    setSaveBaselineOpen(true);
  };

  const handleConfirmSaveBaseline = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeReport?.structured || savingBaseline) return;
    const trimmed = baselineNameDraft.trim();
    if (!trimmed) return;
    setSavingBaseline(true);
    setTaskError(null);
    try {
      const payload = buildClusterBaselinePayload(activeReport);
      const meta = await clusterSaveBaseline({
        name: trimmed,
        command: activeReport.command,
        lensKind: activeReport.structured.lens,
        hostCount: activeReport.results.length,
        rowCount: activeReport.structured.rows.length,
        privateTask: activeReport.privateTask,
        payload,
      });
      setSaveBaselineOpen(false);
      setBaselines((prev) => [meta, ...prev.filter((b) => b.id !== meta.id)]);
      setSelectedBaselineId(meta.id);
      onNotify?.(`${t('cluster.baselineSavedMsg')}: ${meta.name}`, 'ok');
    } catch (err) {
      setTaskError(extractErrorMessage(err));
    } finally {
      setSavingBaseline(false);
    }
  };

  const handleDeleteBaseline = async (id: string) => {
    setTaskError(null);
    try {
      await clusterDeleteBaseline(id);
      setBaselines((prev) => {
        const next = prev.filter((b) => b.id !== id);
        setSelectedBaselineId((cur) => (cur === id ? (next[0]?.id ?? '') : cur));
        return next;
      });
      onNotify?.(t('cluster.baselineDeletedMsg'), 'info');
    } catch (err) {
      setTaskError(extractErrorMessage(err));
    }
  };

  const handleCopyBaselineMarkdown = async (markdown: string): Promise<boolean> => {
    try {
      await clipboardWriteText(markdown);
      onNotify?.(t('cluster.copied'), 'ok');
      return true;
    } catch (err) {
      setTaskError(extractErrorMessage(err));
      return false;
    }
  };

  return (
    <div
      className="page-shell workbench-page cluster-view"
      style={isActive ? undefined : { display: 'none' }}
    >
      <div className="page-header">
        <h2 title={t('cluster.subtitle')}>{t('cluster.title')}</h2>
        <Segmented<ClusterSubTab>
          role="tablist"
          ariaLabel={t('cluster.title')}
          value={subTab}
          onChange={setSubTab}
          options={[
            { value: 'health', label: t('cluster.tabHealth') },
            { value: 'batch', label: t('cluster.tabBatch') },
            { value: 'patch', label: t('cluster.tabPatch') },
            { value: 'logs', label: t('cluster.tabLogs') },
          ]}
        />
        <div className="page-header-actions cluster-history-wrap">
          <button
            type="button"
            className="btn-secondary"
            aria-haspopup="dialog"
            aria-expanded={historyOpen}
            onMouseDown={(e) => { if (historyOpen) e.stopPropagation(); }}
            onClick={(e) => {
              e.currentTarget.focus();
              setHistoryOpen((open) => !open);
            }}
          >
            <History size={14} />
            {t('cluster.history')} ({history.length})
          </button>
          <Drawer
            open={isActive && historyOpen}
            onClose={() => setHistoryOpen(false)}
            closeOnClickOutside
            animated={false}
            ariaLabel={t('cluster.history')}
            className="cluster-history-popover"
          >
            <div className="cluster-history-head">
              <span>{t('cluster.history')}</span>
              {history.length > 0 && (
                <button
                  type="button"
                  className={clearHistoryGuard.armed ? 'btn-danger btn-xs' : 'btn-ghost btn-xs'}
                  disabled={clearHistoryGuard.busy}
                  onClick={() => void clearHistoryGuard.trigger()}
                  onBlur={() => clearHistoryGuard.disarm()}
                >
                  <Trash2 size={11} />
                  <span>
                    {clearHistoryGuard.busy
                      ? t('confirm.clearing')
                      : clearHistoryGuard.armed
                        ? t('confirm.clearAction')
                        : t('cluster.clearHistory')}
                  </span>
                </button>
              )}
            </div>
            {history.length === 0 ? (
              <div className="cluster-history-empty">{t('cluster.noHistory')}</div>
            ) : (
              <div className="cluster-history-list">
                {history.map((item) => (
                  <button
                    key={item.taskId}
                    type="button"
                    className={`cluster-history-item ${activeReport?.taskId === item.taskId ? 'active' : ''}`}
                    onClick={() => {
                      setActiveReport(item);
                      setSubTab('batch');
                      setHistoryOpen(false);
                    }}
                  >
                    <div className="cluster-history-cmd">{item.command}</div>
                    <div className="cluster-history-meta">
                      <span>
                        {item.summary.succeeded}/{item.summary.targetTotal} OK
                      </span>
                      <span>{item.execMode}</span>
                      <span>{item.createdAt.slice(11, 19)}</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </Drawer>
        </div>
      </div>

      {/* Shared Target Selector */}
      <div className="cluster-target-bar">
        <div className="cluster-target-top">
          <div className="cluster-seg-group">
            <button
              type="button"
              aria-pressed={targetMode === 'group'}
              className={`cluster-seg-btn ${targetMode === 'group' ? 'active' : ''}`}
              onClick={() => setTargetMode('group')}
            >
              {t('cluster.targetByGroup')}
            </button>
            <button
              type="button"
              aria-pressed={targetMode === 'hosts'}
              className={`cluster-seg-btn ${targetMode === 'hosts' ? 'active' : ''}`}
              onClick={() => setTargetMode('hosts')}
            >
              {t('cluster.targetByHosts')} ({selectedHostIds.length})
            </button>
            <button
              type="button"
              aria-pressed={targetMode === 'sessions'}
              className={`cluster-seg-btn ${targetMode === 'sessions' ? 'active' : ''}`}
              onClick={() => {
                setTargetMode('sessions');
                setExecMode('interactive_pty');
              }}
            >
              {t('cluster.targetBySessions')} ({runningSessions.length})
            </button>
          </div>

          {targetMode === 'group' && (
            <div className="cluster-group-controls">
              <select
                className="ui-select ui-select-sm"
                aria-label={t('cluster.allGroups')}
                value={selectedGroupId}
                onChange={(e) => setSelectedGroupId(e.target.value)}
              >
                <option value="">{t('cluster.allGroups')}</option>
                {groupPathList.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.path}
                  </option>
                ))}
              </select>
              <label className="cluster-check">
                <input
                  type="checkbox"
                  checked={includeSubgroups}
                  onChange={(e) => setIncludeSubgroups(e.target.checked)}
                />
                <span>{t('cluster.includeSubgroups')}</span>
              </label>
            </div>
          )}

          <div className="cluster-target-summary">
            <span className={`cluster-pill ${isTargetCapped ? 'tone-warn' : 'tone-info'}`}>
              <Server size={11} />
              <span>
                {t('cluster.selectedTargets')}:{' '}
                {isTargetCapped ? `${targetCount} / ${totalMatchingTargets}` : targetCount}
              </span>
            </span>
            {prodTargets.length > 0 && (
              <span className="cluster-pill tone-danger">PROD ×{prodTargets.length}</span>
            )}
            {protectedHostTargets.length > 0 && (
              <span className="cluster-pill tone-warn">
                <ShieldAlert size={11} />
                <span>{t('cluster.protected')} ×{protectedHostTargets.length}</span>
              </span>
            )}
          </div>
        </div>

        {targetMode === 'hosts' && (
          <div className="cluster-picker-box">
            <div className="cluster-picker-toolbar">
              <div className="workbench-search">
                <Search size={12} />
                <input
                  type="search"
                  aria-label={t('cluster.filterTargets')}
                  value={targetFilter}
                  onChange={(e) => setTargetFilter(e.target.value)}
                  placeholder={t('cluster.filterTargets')}
                />
              </div>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() =>
                  setSelectedHostIds(
                    visibleHostPickerList.slice(0, MAX_CLUSTER_TARGETS).map((h) => h.id),
                  )
                }
              >
                {t('cluster.selectAll')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setSelectedHostIds([])}
              >
                {t('cluster.clearSel')}
              </button>
            </div>
            <div className="cluster-chip-list">
              {!visibleHostPickerList.length && <span className="muted-text">{t('hosts.noMatches')}</span>}
              {visibleHostPickerList.map((h) => {
                const checked = selectedHostIds.includes(h.id);
                const disabled = !checked && selectedHostIds.length >= MAX_CLUSTER_TARGETS;
                const env = inferHostEnv(h);
                return (
                  <button
                    key={h.id}
                    type="button"
                    disabled={disabled}
                    aria-pressed={checked}
                    className={`cluster-target-chip ${checked ? 'selected' : ''} env-${env}`}
                    onClick={() =>
                      setSelectedHostIds((prev) => {
                        if (prev.includes(h.id)) return prev.filter((id) => id !== h.id);
                        if (prev.length >= MAX_CLUSTER_TARGETS) return prev;
                        return [...prev, h.id];
                      })
                    }
                  >
                    <span className="chip-dot">{checked && <Check size={12} />}</span>
                    <span className="truncate" title={h.label}>{h.label}</span>
                    {env !== 'unknown' && <EnvironmentBadge env={env} t={t} />}
                    {h.effectiveProtectionMode && h.effectiveProtectionMode !== 'standard' && (
                      <ShieldAlert size={11} />
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {targetMode === 'sessions' && (
          <div className="cluster-picker-box">
            <div className="cluster-picker-toolbar">
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() =>
                  setSelectedSessionIds(
                    runningSessions
                      .filter((s) => !s.privateMode)
                      .slice(0, MAX_CLUSTER_TARGETS)
                      .map((s) => s.sessionId),
                  )
                }
              >
                {t('cluster.selectAll')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setSelectedSessionIds([])}
              >
                {t('cluster.clearSel')}
              </button>
            </div>
            <div className="cluster-chip-list">
              {!runningSessions.length && <span className="muted-text">{t('cluster.emptySessions')}</span>}
              {runningSessions.map((s) => {
                const checked = selectedSessionIds.includes(s.sessionId);
                const disabled = !checked && selectedSessionIds.length >= MAX_CLUSTER_TARGETS;
                return (
                  <button
                    key={s.sessionId}
                    type="button"
                    disabled={disabled}
                    aria-pressed={checked}
                    className={`cluster-target-chip ${checked ? 'selected' : ''}`}
                    onClick={() =>
                      setSelectedSessionIds((prev) => {
                        if (prev.includes(s.sessionId)) {
                          return prev.filter((id) => id !== s.sessionId);
                        }
                        if (prev.length >= MAX_CLUSTER_TARGETS) return prev;
                        return [...prev, s.sessionId];
                      })
                    }
                  >
                    <span className="chip-dot">{checked && <Check size={12} />}</span>
                    <span className="truncate" title={s.title}>{s.title}</span>
                    <span className="chip-env">{s.kind.toUpperCase()}</span>
                    {s.privateMode && <EyeOff size={11} />}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {showCapBanner && (
          <div className="cluster-warn-banner" role="status">
            <AlertTriangle size={13} />
            <span>{capBannerMessage}</span>
          </div>
        )}

        {hasMixedPrivacySessions && (
          <InlineBanner tone="error" className="error-banner">{t('cluster.privateMixedError')}</InlineBanner>
        )}
      </div>

      {/* SUB-TAB 1: HEALTH CHECK */}
      {subTab === 'health' && (
        <div className="cluster-body">
          <div className="cluster-action-strip">
            <label className="cluster-check" title={t('cluster.onDemandHint')}>
              <input
                type="checkbox"
                checked={healthOnDemand}
                disabled={targetMode === 'sessions'}
                onChange={(e) => setHealthOnDemand(e.target.checked)}
              />
              <span>{t('cluster.onDemandConnect')}</span>
            </label>
            <label className="cluster-check" title={t('cluster.acceptNewHostKeysHint')}>
              <input
                type="checkbox"
                checked={acceptNewHostKeys}
                disabled={targetMode === 'sessions' || !healthOnDemand}
                onChange={(e) => setAcceptNewHostKeys(e.target.checked)}
              />
              <span>{t('cluster.acceptNewHostKeys')}</span>
            </label>
            <label className="cluster-check" title={t('cluster.sampleTrueCpuHint')}>
              <input
                type="checkbox"
                checked={sampleTrueCpu}
                onChange={(e) => setSampleTrueCpu(e.target.checked)}
              />
              <span>{t('cluster.sampleTrueCpu')}</span>
            </label>
            <label className="cluster-check">
              <input
                type="checkbox"
                checked={healthAnomaliesOnly}
                onChange={(e) => setHealthAnomaliesOnly(e.target.checked)}
              />
              <span>{t('cluster.anomaliesOnly')}</span>
            </label>
            <button
              type="button"
              className="btn-primary btn-sm"
              disabled={healthLoading || targetCount === 0 || hasMixedPrivacySessions}
              onClick={() => void handleRunHealthCheck()}
            >
              <RefreshCw size={13} className={healthLoading ? 'spin' : ''} />
              <span>{healthLoading ? t('cluster.runningHealth') : t('cluster.runHealth')}</span>
            </button>
          </div>

          {healthError && <InlineBanner tone="error" className="error-banner">{healthError}</InlineBanner>}

          {!healthReport && targetMode === 'group' && resolvedHosts.length > 0 ? (
            <div className="cluster-table-wrap">
              <table className="cluster-table cluster-preview">
                <caption>{t('cluster.noHealthYet')}</caption>
                <thead>
                  <tr>
                    <th>{t('cluster.targetPreview')}</th>
                    <th>{t('cluster.address')}</th>
                    <th>{t('env.label')}</th>
                    <th>{t('protect.label')}</th>
                  </tr>
                </thead>
                <tbody>
                  {resolvedHosts.map((host) => (
                    <tr key={host.id}>
                      <td><strong>{host.label}</strong></td>
                      <td><code>{host.address}:{host.port}</code></td>
                      <td><EnvironmentBadge env={inferHostEnv(host)} t={t} /></td>
                      <td>
                        {(host.effectiveProtectionMode ?? host.protectionMode) === 'strict_readonly' ? (
                          <span className="protection-pill is-strict">{t('protect.badgeStrict')}</span>
                        ) : (host.effectiveProtectionMode ?? host.protectionMode) === 'guarded' ? (
                          <span className="protection-pill is-guarded">{t('protect.badgeGuarded')}</span>
                        ) : t('hosts.detailStandard')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : !healthReport ? (
            <div className="cluster-empty-state">
              <Activity size={28} strokeWidth={1.4} />
              <p>{t('cluster.noHealthYet')}</p>
            </div>
          ) : (
            <>
              <div className="cluster-kpi-strip">
                <div className="cluster-kpi">
                  <span className="kpi-label">{t('cluster.collected')}</span>
                  <span className="kpi-val">
                    {healthReport.summary.collectedCount}/{healthReport.summary.matchedHosts}
                  </span>
                </div>
                <div className="cluster-kpi tone-ok">
                  <span className="kpi-label">{t('cluster.health.healthy')}</span>
                  <span className="kpi-val">{healthReport.summary.healthyCount}</span>
                </div>
                <div className="cluster-kpi tone-warn">
                  <span className="kpi-label">{t('cluster.health.warn')}</span>
                  <span className="kpi-val">{healthReport.summary.warnCount}</span>
                </div>
                <div className="cluster-kpi tone-danger">
                  <span className="kpi-label">{t('cluster.health.danger')}</span>
                  <span className="kpi-val">{healthReport.summary.dangerCount}</span>
                </div>
                <div className="cluster-kpi">
                  <span className="kpi-label">{t('cluster.health.unconnected')}</span>
                  <span className="kpi-val">{healthReport.summary.unconnectedCount}</span>
                </div>
                <div className="cluster-kpi">
                  <span className="kpi-label">{t('cluster.peakLoad')}</span>
                  <span className="kpi-val">
                    {healthReport.summary.maxLoadRatioPct != null
                      ? `${healthReport.summary.maxLoadRatioPct.toFixed(1)}%`
                      : '-'}
                  </span>
                  {healthReport.summary.maxLoadRatioHost && (
                    <span className="kpi-sub">{healthReport.summary.maxLoadRatioHost}</span>
                  )}
                </div>
                <div className="cluster-kpi">
                  <span className="kpi-label">{t('cluster.peakDisk')}</span>
                  <span className="kpi-val">
                    {healthReport.summary.maxMountDiskPct != null
                      ? `${healthReport.summary.maxMountDiskPct}%`
                      : '-'}
                  </span>
                  {healthReport.summary.maxMountDiskTarget && (
                    <span className="kpi-sub">{healthReport.summary.maxMountDiskTarget}</span>
                  )}
                </div>
              </div>

              {healthReport.summary.unconnectedCount > 0 &&
                targetMode !== 'sessions' &&
                !healthOnDemand && (
                  <div className="cluster-info-note" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span>{t('cluster.unconnectedBanner')}</span>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      style={{ marginLeft: 'auto' }}
                      disabled={healthLoading}
                      onClick={() => void handleRunHealthCheck(true)}
                    >
                      <RefreshCw size={11} className={healthLoading ? 'spin' : ''} />
                      <span>{t('cluster.retryWithOnDemand')}</span>
                    </button>
                  </div>
                )}

              <div className="cluster-table-wrap">
                <table className="cluster-table">
                  <thead>
                    <tr>
                      <th>{t('cluster.host')}</th>
                      <th>{t('cluster.status')}</th>
                      <th className="num">{t('cluster.load')} (1/5/15m)</th>
                      <th className="num">{t('cluster.loadCore')}</th>
                      <th className="num">
                        {healthReport.sampleTrueCpu ? 'CPU (/proc/stat)' : t('cluster.estimatedCpu')}
                      </th>
                      <th className="num">{t('cluster.memory')}</th>
                      <th>{t('cluster.disk')}</th>
                      <th>{t('cluster.alerts')}</th>
                      <th aria-label={t('cluster.actions')} />
                    </tr>
                  </thead>
                  <tbody>
                    {visibleHealthRows.map((row) => {
                      const meta = getHealthStatusMeta(row.status);
                      const st = row.stats;
                      return (
                        <tr key={row.targetKey} className={`row-tone-${meta.tone}`}>
                          <td>
                            <div className="cell-host">
                              <strong>{row.hostLabel}</strong>
                              <EnvironmentBadge env={row.environment} t={t} />
                            </div>
                            {row.address && <div className="cell-sub">{row.address}</div>}
                          </td>
                          <td>
                            <span className={`cluster-pill tone-${meta.tone}`}>{t(`cluster.health.${row.status}`)}</span>
                            {row.onDemandConnected && (
                              <span className="cell-sub">{t('cluster.onDemandConnect')}</span>
                            )}
                          </td>
                          <td className="num mono">
                            {st?.loadAvg1m != null
                              ? `${st.loadAvg1m.toFixed(2)} / ${st.loadAvg5m?.toFixed(2) ?? '-'} / ${st.loadAvg15m?.toFixed(2) ?? '-'}`
                              : '-'}
                          </td>
                          <td className="num mono">
                            {st?.loadRatioPct != null ? (
                              <span
                                className={
                                  st.loadRatioPct >= 100
                                    ? 'text-danger'
                                    : st.loadRatioPct >= 80
                                      ? 'text-warn'
                                      : ''
                                }
                              >
                                {st.loadRatioPct.toFixed(1)}%
                              </span>
                            ) : (
                              '-'
                            )}
                          </td>
                          <td className="num mono">
                            {st?.cpuSamplePct != null
                              ? `${st.cpuSamplePct.toFixed(1)}%`
                              : st?.cpuUsagePct != null
                                ? `${st.cpuUsagePct.toFixed(1)}%`
                                : '-'}
                          </td>
                          <td className="num mono">
                            {row.memUsagePct != null ? (
                              <div>
                                <div>{row.memUsagePct.toFixed(1)}%</div>
                                {st?.memUsedMib != null && st?.memTotalMib != null && (
                                  <div className="cell-sub">
                                    {st.memUsedMib}/{st.memTotalMib} MiB
                                  </div>
                                )}
                              </div>
                            ) : (
                              '-'
                            )}
                          </td>
                          <td>
                            {st?.disks && st.disks.length > 0 ? (
                              <div className="mount-pills">
                                {st.disks.map((d) => (
                                  <span
                                    key={d.mountPoint}
                                    className={`cluster-pill ${
                                      d.usedPct >= 90
                                        ? 'tone-danger'
                                        : d.usedPct >= 80
                                          ? 'tone-warn'
                                          : 'tone-muted'
                                    }`}
                                    title={d.filesystem}
                                  >
                                    {d.mountPoint} {d.usedPct}%
                                  </span>
                                ))}
                              </div>
                            ) : st?.diskRootPct != null ? (
                              <span className="mono">/ {st.diskRootPct}%</span>
                            ) : (
                              '-'
                            )}
                          </td>
                          <td>
                            {row.alerts.length > 0 ? (
                              <div className="alert-list">
                                {row.alerts.map((a, idx) => (
                                  <div
                                    key={`${a.metric}-${idx}`}
                                    className={`alert-line tone-${a.level}`}
                                  >
                                    {a.message}
                                  </div>
                                ))}
                              </div>
                            ) : row.status === 'unconnected' ? (
                              <span className="cell-sub">{t('cluster.unconnectedHint')}</span>
                            ) : row.error ? (
                              <InlineBanner tone="error" className="cell-error">{row.error}</InlineBanner>
                            ) : (
                              <span className="cell-sub">OK ({formatDurationMs(row.durationMs)})</span>
                            )}
                          </td>
                          <td>
                            {row.hostId &&
                              (row.status === 'unconnected' ||
                                row.status === 'needs_manual_auth' ||
                                row.status === 'exec_restricted') && (
                                <button
                                  type="button"
                                  className="btn-secondary btn-xs"
                                  onClick={() => openHostInTerminal(row.hostId)}
                                >
                                  {t('cluster.connectHost')}
                                </button>
                              )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {/* SUB-TAB 2: BATCH COMMAND RUNNER + THREE VIEWS */}
      {subTab === 'batch' && (
        <div className="cluster-body">
          {/* Built-in Presets */}
          {presets.length > 0 && (
            <div className="cluster-presets-row">
              <span className="presets-label">{t('cluster.presets')}:</span>
              {presets.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`cluster-preset-chip ${trimmedCommand === p.command ? 'active' : ''}`}
                  title={`${p.description}\n${p.command}`}
                  onClick={() => {
                    setCommand(p.command);
                    if (targetMode !== 'sessions') {
                      setExecMode('exec_only');
                    }
                    setPendingConfirmKey(null);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          )}

          {/* Command Composer */}
          <div className="cluster-composer">
            <textarea
              className="cluster-cmd-input"
              rows={2}
              value={command}
              onChange={(e) => {
                setCommand(e.target.value);
                setPendingConfirmKey(null);
              }}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                  e.preventDefault();
                  handleRunClick();
                }
              }}
              placeholder={t('cluster.commandPlaceholder')}
              aria-label={t('cluster.commandPlaceholder')}
            />
            <div className="cluster-composer-controls">
              <label className="cluster-field">
                <span>{t('cluster.channelMode')}</span>
                <select
                  className="ui-select ui-select-sm"
                  value={execMode}
                  onChange={(e) => setExecMode(e.target.value as ClusterExecMode)}
                >
                  <option value="exec_only">{t('cluster.channelExecOnly')}</option>
                  <option value="auto">{t('cluster.channelAuto')}</option>
                  <option value="interactive_pty">{t('cluster.channelPty')}</option>
                </select>
              </label>

              <label className="cluster-field">
                <span>{t('cluster.strategy')}</span>
                <select
                  className="ui-select ui-select-sm"
                  value={strategy}
                  onChange={(e) => setStrategy(e.target.value as ClusterStrategy)}
                >
                  <option value="parallel">{t('cluster.strategyParallel')}</option>
                  <option value="canary">{t('cluster.strategyCanary')}</option>
                  <option value="serial">{t('cluster.strategySerial')}</option>
                </select>
              </label>

              <label className="cluster-field">
                <span>{t('cluster.timeoutSec')}</span>
                <input
                  type="number"
                  className="cluster-num-input"
                  min={2}
                  max={300}
                  value={timeoutSecs}
                  onChange={(e) => setTimeoutSecs(Number(e.target.value) || 30)}
                />
              </label>

              <label className="cluster-check">
                <input
                  type="checkbox"
                  checked={failFast}
                  onChange={(e) => setFailFast(e.target.checked)}
                />
                <span>{t('cluster.failFast')}</span>
              </label>

              {targetMode !== 'sessions' && (
                <>
                  <label className="cluster-check" title={t('cluster.onDemandHint')}>
                    <input
                      type="checkbox"
                      checked={batchOnDemand}
                      onChange={(e) => setBatchOnDemand(e.target.checked)}
                    />
                    <span>{t('cluster.onDemandConnect')}</span>
                  </label>
                  <label className="cluster-check" title={t('cluster.acceptNewHostKeysHint')}>
                    <input
                      type="checkbox"
                      checked={acceptNewHostKeys}
                      disabled={!batchOnDemand}
                      onChange={(e) => setAcceptNewHostKeys(e.target.checked)}
                    />
                    <span>{t('cluster.acceptNewHostKeys')}</span>
                  </label>
                </>
              )}

              {execMode === 'auto' && (
                <label className="cluster-check">
                  <input
                    type="checkbox"
                    checked={allowPtyFallback}
                    onChange={(e) => setAllowPtyFallback(e.target.checked)}
                  />
                  <span>{t('cluster.allowPtyFallback')}</span>
                </label>
              )}

              <div className="cluster-run-actions">
                {runningTaskId ? (
                  <button
                    type="button"
                    className="btn-danger btn-sm"
                    disabled={taskCancelling}
                    onClick={() => void handleCancelRunningTask()}
                  >
                    <Square size={12} />
                    <span>{t('cluster.cancelTask')}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn-primary btn-sm"
                    disabled={!trimmedCommand || targetCount === 0 || hasMixedPrivacySessions}
                    onClick={handleRunClick}
                  >
                    <Play size={12} />
                    <span>{t('cluster.runCommand')}</span>
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Inline PROD / Protected / Dangerous Confirmation */}
          {pendingConfirmKey === currentConfirmKey && !runningTaskId && (
            <div className="cluster-confirm-banner">
              <div className="confirm-head">
                <AlertTriangle size={15} />
                <strong>{t('cluster.confirmProtectedTitle')}</strong>
              </div>
              <div className="confirm-meta">
                <span>
                  {t('cluster.selectedTargets')}: {targetCount}
                  {prodTargets.length > 0 ? ` (PROD ×${prodTargets.length})` : ''}
                  {protectedHostTargets.length > 0
                    ? ` (${t('cluster.protected')}: ${protectedHostTargets.map((h) => h.label).join(', ')})`
                    : ''}
                  {isDangerous ? ' [Dangerous Command]' : ''}
                </span>
                <code className="confirm-cmd">{trimmedCommand}</code>
              </div>
              <div className="confirm-actions">
                <button
                  type="button"
                  className="btn-danger btn-xs"
                  onClick={() => void executeBatchTask(true)}
                >
                  {t('cluster.confirmProtectedProceed')}
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => setPendingConfirmKey(null)}
                >
                  {t('cluster.confirmCancel')}
                </button>
              </div>
            </div>
          )}

          {/* Live Window-Isolated Progress Strip */}
          {runningTaskId && progressTotals && (
            <div className="cluster-progress-panel">
              <div className="progress-head">
                <span>
                  <Clock size={12} /> {t('cluster.runningTask')} ({progressTotals.done}/
                  {progressTotals.total})
                </span>
                <span className="mono">{runningTaskId.slice(0, 8)}</span>
              </div>
              <div className="progress-bar-track">
                <div
                  className="progress-bar-fill"
                  style={{
                    width: `${
                      progressTotals.total > 0
                        ? Math.round((progressTotals.done / progressTotals.total) * 100)
                        : 0
                    }%`,
                  }}
                />
              </div>
              <div className="progress-chips">
                {Object.values(progressByKey)
                  .sort((a, b) => a.hostIndex - b.hostIndex)
                  .map((ev) => {
                    const m = getHostStatusMeta(ev.status);
                    return (
                      <span key={ev.targetKey} className={`cluster-pill tone-${m.tone}`}>
                        {ev.hostLabel}: {m.label}
                      </span>
                    );
                  })}
              </div>
            </div>
          )}

          {taskError && <InlineBanner tone="error" className="error-banner">{taskError}</InlineBanner>}

          {/* Results Area: Four-Layer Status + Three-View Switcher */}
          {!activeReport ? (
            <div className="cluster-empty-state">
              <Terminal size={28} strokeWidth={1.4} />
              <p>{t('cluster.noTaskYet')}</p>
            </div>
          ) : (
            <>
              <div className="cluster-result-bar">
                <div className="cluster-view-tabs" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={resultView === 'terminal'}
                    className={`cluster-seg-btn ${resultView === 'terminal' ? 'active' : ''}`}
                    onClick={() => setResultView('terminal')}
                  >
                    <Terminal size={12} />
                    <span>
                      {t('cluster.viewTerminal')} ({activeReport.results.length})
                    </span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={resultView === 'aggregated'}
                    className={`cluster-seg-btn ${resultView === 'aggregated' ? 'active' : ''}`}
                    onClick={() => setResultView('aggregated')}
                  >
                    <Table2 size={12} />
                    <span>
                      {t('cluster.viewAggregated')}
                      {activeReport.structured
                        ? ` (${activeReport.structured.rows.length})`
                        : ` (${activeReport.outputGroups.length})`}
                    </span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={resultView === 'anomaly'}
                    className={`cluster-seg-btn ${resultView === 'anomaly' ? 'active' : ''}`}
                    onClick={() => setResultView('anomaly')}
                  >
                    <AlertTriangle size={12} />
                    <span>
                      {t('cluster.viewAnomaly')} ({anomalyResults.length})
                    </span>
                  </button>
                  {activeReport.structured && (
                    <button
                      type="button"
                      role="tab"
                      aria-selected={resultView === 'baseline'}
                      className={`cluster-seg-btn ${resultView === 'baseline' ? 'active' : ''}`}
                      onClick={() => setResultView('baseline')}
                    >
                      <GitCompare size={12} />
                      <span>
                        {t('cluster.viewBaselineDiff')} ({baselines.length})
                      </span>
                    </button>
                  )}
                </div>

                {/* Four-Layer Decoupled Status Pills */}
                <div className="cluster-status-badges">
                  <span className="cluster-pill tone-ok">
                    OK {activeReport.summary.succeeded}/{activeReport.summary.targetTotal}
                  </span>
                  {activeReport.summary.failed > 0 && (
                    <span className="cluster-pill tone-danger">
                      {t('cluster.health.failed')} {activeReport.summary.failed}
                    </span>
                  )}
                  {activeReport.summary.unknownOutcome > 0 && (
                    <span className="cluster-pill tone-danger">
                      {t('aiOps.unknown')} {activeReport.summary.unknownOutcome}
                    </span>
                  )}
                  <span
                    className={`cluster-pill tone-${activeReport.summary.allComplete ? 'ok' : 'danger'}`}
                  >
                    {activeReport.summary.allComplete ? 'Complete' : 'Incomplete'}
                  </span>
                  <span
                    className={`cluster-pill tone-${getConsensusMeta(activeReport.summary.consensus).tone}`}
                  >
                    {getConsensusMeta(activeReport.summary.consensus).label}
                  </span>
                  <span
                    className={`cluster-pill tone-${getParseStatusMeta(activeReport.summary.parseStatus).tone}`}
                  >
                    {getParseStatusMeta(activeReport.summary.parseStatus).label}
                  </span>
                  {activeReport.privateTask && (
                    <span className="cluster-pill tone-muted">
                      <EyeOff size={11} /> {t('aiOps.private')}
                    </span>
                  )}
                </div>

                <div className="cluster-export-actions">
                  {activeReport.structured && !activeReport.privateTask && (
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={handleOpenSaveBaseline}
                    >
                      <BookmarkPlus size={12} />
                      <span>{t('cluster.baselineSaveBtn')}</span>
                    </button>
                  )}
                  {!activeReport.privateTask && onFaultHandoff && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      onClick={() => void handleClusterFaultHandoff('ai')}
                    >
                      <Sparkles size={12} />
                      <span>{t('ai.handoffBtn')}</span>
                    </button>
                  )}
                  {!activeReport.privateTask && (
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => void handleClusterFaultHandoff('copy')}
                    >
                      {copiedFlag === 'handoff' ? <Check size={12} /> : <Copy size={12} />}
                      <span>{t('ai.copyFaultContext')}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => void handleExportCsv()}
                  >
                    {copiedFlag === 'csv' ? <Check size={12} /> : <Download size={12} />}
                    <span>{t('cluster.exportCsv')}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => void handleCopyJson()}
                  >
                    {copiedFlag === 'json' ? <Check size={12} /> : <Copy size={12} />}
                    <span>{t('cluster.copyJson')}</span>
                  </button>
                </div>
              </div>

              {saveBaselineOpen && activeReport.structured && !activeReport.privateTask && (
                <form
                  className="info-card"
                  onSubmit={(e) => void handleConfirmSaveBaseline(e)}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                    flexWrap: 'wrap',
                    padding: '8px 12px',
                  }}
                >
                  <label
                    htmlFor="cluster-baseline-name-input"
                    className="muted-text"
                    style={{ fontSize: 12 }}
                  >
                    {t('cluster.baselineNameLabel')}
                  </label>
                  <input
                    id="cluster-baseline-name-input"
                    type="text"
                    value={baselineNameDraft}
                    maxLength={120}
                    placeholder={t('cluster.baselineNamePlaceholder')}
                    onChange={(e) => setBaselineNameDraft(e.target.value)}
                    style={{ flex: '1 1 240px', minWidth: 200, height: 28, fontSize: 12 }}
                  />
                  <button
                    type="submit"
                    className="btn-primary btn-xs"
                    disabled={savingBaseline || !baselineNameDraft.trim()}
                  >
                    <BookmarkPlus size={12} />
                    <span>{t('cluster.baselineSaveConfirm')}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => setSaveBaselineOpen(false)}
                  >
                    {t('cluster.confirmCancel')}
                  </button>
                </form>
              )}

              {/* VIEW 1: TERMINAL VIEW */}
              {resultView === 'terminal' && (
                <div className="cluster-terminal-grid">
                  {activeReport.results.map((r) => {
                    const sm = getHostStatusMeta(r.status);
                    return (
                      <div key={r.targetKey} className={`cluster-host-card tone-${sm.tone}`}>
                        <div className="host-card-head">
                          <div className="cell-host">
                            <strong>{r.hostLabel}</strong>
                            <EnvironmentBadge env={r.environment} t={t} />
                            <span className={`cluster-pill tone-${sm.tone}`}>{sm.label}</span>
                            <span className="cluster-pill tone-muted">{r.channelUsed}</span>
                            {r.exitCode != null && (
                              <span className="mono cell-sub">exit {r.exitCode}</span>
                            )}
                            {r.exitSignal && (
                              <span className="cluster-pill tone-danger">{r.exitSignal}</span>
                            )}
                            {r.truncated && (
                              <span className="cluster-pill tone-warn">TRUNCATED</span>
                            )}
                          </div>
                          <div className="row-actions">
                            <span className="cell-sub mono">{formatDurationMs(r.durationMs)}</span>
                            {r.hostId &&
                              (r.status === 'needs_manual_auth' ||
                                r.status === 'connect_failed' ||
                                r.status === 'exec_rejected_before_send') && (
                                <button
                                  type="button"
                                  className="btn-secondary btn-xs"
                                  onClick={() => openHostInTerminal(r.hostId)}
                                >
                                  {t('cluster.connectHost')}
                                </button>
                              )}
                          </div>
                        </div>
                        {r.error && <InlineBanner tone="error" className="cell-error">{r.error}</InlineBanner>}
                        {r.stdout && <pre className="cluster-pre">{r.stdout}</pre>}
                        {r.stderr && (
                          <pre className="cluster-pre cluster-pre-stderr">{r.stderr}</pre>
                        )}
                        {!r.stdout && !r.stderr && !r.error && (
                          <div className="cell-sub">(empty output)</div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}

              {/* VIEW 2: AGGREGATED VIEW */}
              {resultView === 'aggregated' && (
                <div className="cluster-aggregated">
                  {activeReport.structured ? (
                    <>
                      <div className="cluster-table-controls">
                        <strong className="lens-title">{activeReport.structured.title}</strong>
                        <div className="workbench-search">
                          <Search size={12} />
                          <input
                            type="search"
                            aria-label={t('cluster.filterTargets')}
                            value={tableFilter}
                            onChange={(e) => setTableFilter(e.target.value)}
                            placeholder={t('cluster.filterTargets')}
                          />
                        </div>
                        <label className="cluster-check">
                          <input
                            type="checkbox"
                            checked={tableAnomaliesOnly}
                            onChange={(e) => setTableAnomaliesOnly(e.target.checked)}
                          />
                          <span>
                            {t('cluster.anomaliesOnly')} ({activeReport.structured.anomalyRowCount})
                          </span>
                        </label>
                      </div>

                      {activeReport.structured.skippedIncompleteHosts.length > 0 && (
                        <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={13} />}>
                          <span>
                            {t('cluster.skippedIncompleteNotice')}:{' '}
                            {activeReport.structured.skippedIncompleteHosts.join(', ')}
                          </span>
                        </InlineBanner>
                      )}

                      <div className="cluster-table-wrap">
                        <table className="cluster-table">
                          <thead>
                            <tr>
                              <th
                                aria-sort={
                                  sortCol === 'host'
                                    ? sortDir === 'asc'
                                      ? 'ascending'
                                      : 'descending'
                                    : 'none'
                                }
                              >
                                <button
                                  type="button"
                                  className="th-sort-btn"
                                  onClick={() => handleHeaderSort('host')}
                                >
                                  <span>{t('cluster.host')}</span>
                                  <ArrowUpDown size={11} aria-hidden="true" />
                                </button>
                              </th>
                              <th>{t('cluster.status')}</th>
                              {activeReport.structured.columns.map((c, idx) => (
                                <th
                                  key={c.key}
                                  className={c.numeric ? 'num' : ''}
                                  aria-sort={
                                    sortCol === idx
                                      ? sortDir === 'asc'
                                        ? 'ascending'
                                        : 'descending'
                                      : 'none'
                                  }
                                >
                                  <button
                                    type="button"
                                    className="th-sort-btn"
                                    onClick={() => handleHeaderSort(idx)}
                                  >
                                    <span>{c.label}</span>
                                    <ArrowUpDown size={11} aria-hidden="true" />
                                  </button>
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {sortedStructuredRows.map((row, idx) => (
                              <tr
                                key={`${row.targetKey}-${idx}`}
                                className={`row-tone-${row.severity === 'normal' ? 'ok' : row.severity}`}
                              >
                                <td>
                                  <div className="cell-host">
                                    <strong>{row.hostLabel}</strong>
                                    <EnvironmentBadge env={row.environment} t={t} />
                                  </div>
                                </td>
                                <td>
                                  {row.severity === 'danger' ? (
                                    <span
                                      className="cluster-pill tone-danger"
                                      title={row.anomalyReason ?? undefined}
                                    >
                                      Danger
                                    </span>
                                  ) : row.severity === 'warn' ? (
                                    <span
                                      className="cluster-pill tone-warn"
                                      title={row.anomalyReason ?? undefined}
                                    >
                                      Warn
                                    </span>
                                  ) : row.severity === 'muted' ? (
                                    <span className="cluster-pill tone-muted">Inactive</span>
                                  ) : (
                                    <span className="cluster-pill tone-ok">OK</span>
                                  )}
                                </td>
                                {row.cells.map((cell, cIdx) => {
                                  const isNum =
                                    activeReport.structured?.columns[cIdx]?.numeric ?? false;
                                  return (
                                    <td
                                      key={cIdx}
                                      className={`${isNum ? 'num mono' : ''} cell-trunc`}
                                      title={cell}
                                    >
                                      {cell}
                                    </td>
                                  );
                                })}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  ) : (
                    <div className="cluster-info-note">{t('cluster.fallbackRawNotice')}</div>
                  )}

                  {/* Output Cluster Groups */}
                  {activeReport.outputGroups.length > 0 && (
                    <div className="cluster-groups-section">
                      <h4>Output Clusters ({activeReport.outputGroups.length})</h4>
                      {activeReport.summary.consensus === 'split' && (
                        <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={13} />}>
                          <span>{t('cluster.splitNotice')}</span>
                        </InlineBanner>
                      )}
                      <div className="cluster-groups-list">
                        {activeReport.outputGroups.map((g, idx) => (
                          <div key={idx} className="cluster-group-card">
                            <div className="host-card-head">
                              <div className="cell-host">
                                <span className="cluster-pill tone-info">
                                  Group #{idx + 1} · {g.count} host(s)
                                </span>
                                <span className="cluster-pill tone-muted">{g.channelUsed}</span>
                                {g.exitCode != null && (
                                  <span className="mono cell-sub">exit {g.exitCode}</span>
                                )}
                                {g.truncated && (
                                  <span className="cluster-pill tone-warn">TRUNCATED</span>
                                )}
                                {g.timedOut && (
                                  <span className="cluster-pill tone-danger">TIMED OUT</span>
                                )}
                              </div>
                            </div>
                            <div className="group-hosts-row">
                              {g.hosts.map((h) => (
                                <span key={h} className="cluster-pill tone-muted">
                                  {h}
                                </span>
                              ))}
                            </div>
                            {g.sampleOutput && <pre className="cluster-pre">{g.sampleOutput}</pre>}
                            {g.sampleStderr && (
                              <pre className="cluster-pre cluster-pre-stderr">{g.sampleStderr}</pre>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* VIEW 3: ANOMALY & LCS DIFF VIEW */}
              {resultView === 'anomaly' && (
                <div className="cluster-anomaly-view">
                  {activeReport.summary.consensus === 'split' && (
                    <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={13} />}>
                      <span>{t('cluster.splitNotice')}</span>
                    </InlineBanner>
                  )}

                  {anomalyResults.length === 0 ? (
                    <div className="cluster-empty-state">
                      <CheckCircle2 size={28} strokeWidth={1.5} />
                      <p>{t('cluster.noAnomalies')}</p>
                    </div>
                  ) : (
                    <div className="cluster-terminal-grid">
                      {anomalyResults.map((r) => {
                        const sm = getHostStatusMeta(r.status);
                        return (
                          <div key={r.targetKey} className={`cluster-host-card tone-${sm.tone}`}>
                            <div className="host-card-head">
                              <div className="cell-host">
                                <strong>{r.hostLabel}</strong>
                                <span className={`cluster-pill tone-${sm.tone}`}>{sm.label}</span>
                                {r.truncated && (
                                  <span className="cluster-pill tone-warn">TRUNCATED</span>
                                )}
                                {activeReport.outliers.includes(r.hostLabel) && (
                                  <span className="cluster-pill tone-warn">OUTLIER</span>
                                )}
                              </div>
                              <button
                                type="button"
                                className="btn-ghost btn-xs"
                                onClick={() => setDiffCompareKey(r.targetKey)}
                              >
                                Diff vs A
                              </button>
                            </div>
                            {r.error && <InlineBanner tone="error" className="cell-error">{r.error}</InlineBanner>}
                            {r.stdout && <pre className="cluster-pre">{r.stdout}</pre>}
                            {r.stderr && (
                              <pre className="cluster-pre cluster-pre-stderr">{r.stderr}</pre>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}

                  {/* Interactive LCS Diff Panel */}
                  {activeReport.results.length >= 2 && (
                    <div className="cluster-diff-panel">
                      <div className="cluster-diff-head">
                        <label className="cluster-field">
                          <span>{t('cluster.diffBase')}</span>
                          <select
                            className="ui-select ui-select-sm"
                            value={diffBaseKey}
                            onChange={(e) => setDiffBaseKey(e.target.value)}
                          >
                            {activeReport.results.map((r) => (
                              <option key={r.targetKey} value={r.targetKey}>
                                {r.hostLabel} ({getHostStatusMeta(r.status).label})
                              </option>
                            ))}
                          </select>
                        </label>
                        <label className="cluster-field">
                          <span>{t('cluster.diffCompare')}</span>
                          <select
                            className="ui-select ui-select-sm"
                            value={diffCompareKey}
                            onChange={(e) => setDiffCompareKey(e.target.value)}
                          >
                            {activeReport.results.map((r) => (
                              <option key={r.targetKey} value={r.targetKey}>
                                {r.hostLabel} ({getHostStatusMeta(r.status).label})
                              </option>
                            ))}
                          </select>
                        </label>
                        {diffResult && (
                          <div className="diff-stats mono">
                            <span className="diff-stat-add">+{diffResult.added}</span>
                            <span className="diff-stat-del">-{diffResult.removed}</span>
                            <span className="cell-sub">={diffResult.unchanged}</span>
                          </div>
                        )}
                      </div>
                      {diffResult && diffResult.added === 0 && diffResult.removed === 0 ? (
                        <div className="cluster-info-note">{t('cluster.diffIdentical')}</div>
                      ) : diffResult ? (
                        <div className="cluster-diff-body mono">
                          {diffResult.lines.map((ln, idx) => (
                            <div key={idx} className={`diff-line diff-${ln.kind}`}>
                              <span className="diff-ln">{ln.lineA ?? ''}</span>
                              <span className="diff-ln">{ln.lineB ?? ''}</span>
                              <span className="diff-sig">
                                {ln.kind === 'add' ? '+' : ln.kind === 'del' ? '-' : ' '}
                              </span>
                              <span className="diff-txt">{ln.text}</span>
                            </div>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  )}
                </div>
              )}

              {/* VIEW 4: BASELINE DRIFT COMPARISON VIEW */}
              {resultView === 'baseline' && (
                <ClusterBaselineDiffView
                  activeReport={activeReport}
                  baselines={baselines}
                  selectedBaselineId={selectedBaselineId}
                  selectedBaseline={selectedBaseline}
                  loadingBaseline={loadingBaseline}
                  onSelectBaseline={(id) => setSelectedBaselineId(id)}
                  onDeleteBaseline={(id) => void handleDeleteBaseline(id)}
                  onCopyMarkdown={handleCopyBaselineMarkdown}
                  t={t}
                />
              )}
            </>
          )}
        </div>
      )}

      {/* SUB-TAB 3: UNIFIED CONFIG PATCH & DUAL-LIFECYCLE ROLLBACK (kept mounted once opened) */}
      {(patchTabMounted || subTab === 'patch') && (
        <ClusterPatchTab
          isActive={subTab === 'patch'}
          targetMode={targetMode}
          includeSubgroups={includeSubgroups}
          resolvedHosts={resolvedHosts}
          acceptNewHostKeys={acceptNewHostKeys}
          onChangeAcceptNewHostKeys={setAcceptNewHostKeys}
          t={t}
          onSwitchToGroupMode={() => setTargetMode('group')}
          onNotify={onNotify}
        />
      )}

      {/* SUB-TAB 4: CROSS-HOST LOG SEARCH (kept mounted once opened) */}
      {(logsTabMounted || subTab === 'logs') && (
        <ClusterLogsTab
          isActive={subTab === 'logs'}
          targetMode={targetMode}
          resolvedHosts={resolvedHosts}
          selectedSessionIds={selectedSessionIds}
          sessions={sessions}
          hosts={hosts}
          t={t}
          onConnectHost={onConnectHost}
          onFaultHandoff={onFaultHandoff}
          onNotify={onNotify}
        />
      )}
    </div>
  );
};
