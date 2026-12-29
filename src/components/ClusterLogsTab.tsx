import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Play,
  RefreshCw,
  ScrollText,
  Sparkles,
  Square,
} from 'lucide-react';
import type {
  ContainerTarget,
  FaultHandoffBundle,
  HostRecord,
  KubeContextInfo,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { extractIpcErrorMessage, useAsyncAction } from '../lib/actionGuard';
import {
  buildFaultHandoff,
  clipboardWriteText,
  clusterRunTask,
  discoverContainers,
  kubeLogsFetch,
  kubeLogsStartStream,
  kubeLogsStopStream,
  listKubeContexts,
  onKubeLogChunk,
  redactCheckText,
} from '../lib/ipc';
import {
  buildClusterLogCommand,
  filterClusterLogLines,
  MAX_CLUSTER_LOG_BYTES_PER_HOST,
  MAX_CLUSTER_LOG_HOSTS,
  type ClusterLogBatch,
  type FilteredClusterLogLine,
} from '../lib/clusterLogs';
import { InlineBanner, Segmented } from './ui/Controls';

interface ClusterLogsTabProps {
  isActive?: boolean;
  targetMode: 'group' | 'hosts' | 'sessions';
  resolvedHosts: HostRecord[];
  selectedSessionIds: string[];
  sessions: Record<string, SessionInfo>;
  hosts: HostRecord[];
  t: (key: I18nKey) => string;
  onConnectHost: (host: HostRecord) => void;
  onFaultHandoff?: (bundle: FaultHandoffBundle) => void;
  onNotify?: (message: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

interface LogTarget {
  hostId: string;
  hostLabel: string;
  sessionId: string;
}

const MAX_KUBE_STREAM_LINES = 2000;

export const ClusterLogsTab: React.FC<ClusterLogsTabProps> = ({
  isActive = true,
  targetMode,
  resolvedHosts,
  selectedSessionIds,
  sessions,
  hosts,
  t,
  onConnectHost,
  onFaultHandoff,
  onNotify,
}) => {
  const baseId = useId();
  const [sourceMode, setSourceMode] = useState<'ssh' | 'k8s'>('ssh');
  const [logPath, setLogPath] = useState('');
  const [fromTime, setFromTime] = useState('');
  const [toTime, setToTime] = useState('');
  const [keyword, setKeyword] = useState('');
  const [requestId, setRequestId] = useState('');
  const [batches, setBatches] = useState<ClusterLogBatch[]>([]);
  const [hasFetched, setHasFetched] = useState(false);
  const [copied, setCopied] = useState(false);
  const { pending, error, run } = useAsyncAction();
  const handoffAction = useAsyncAction();

  // Kubernetes Pod log streaming state (lazily initialized only when user switches to 'k8s' mode)
  const kubeLoadedRef = useRef(false);
  const [kubectlAvailable, setKubectlAvailable] = useState(true);
  const [kubeContexts, setKubeContexts] = useState<KubeContextInfo[]>([]);
  const [kubeContext, setKubeContext] = useState('');
  const [kubePods, setKubePods] = useState<ContainerTarget[]>([]);
  const [kubePodsLoading, setKubePodsLoading] = useState(false);
  const [selectedPodId, setSelectedPodId] = useState('');
  const [selectedContainer, setSelectedContainer] = useState('');
  const [kubeTailLines, setKubeTailLines] = useState<number>(200);
  const [kubeSince, setKubeSince] = useState<string>('1h');
  const [kubeLines, setKubeLines] = useState<string[]>([]);
  const [kubeRedactedCount, setKubeRedactedCount] = useState<number>(0);
  const [kubeStreamId, setKubeStreamId] = useState<string | null>(null);
  const [kubeError, setKubeError] = useState<string | null>(null);
  const [kubeFetched, setKubeFetched] = useState(false);
  const kubeAction = useAsyncAction({ key: 'kube-logs-action' });
  const activeStreamRef = useRef<string | null>(null);

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  const stopActiveKubeStream = useCallback(async () => {
    const sid = activeStreamRef.current;
    activeStreamRef.current = null;
    setKubeStreamId(null);
    if (sid) {
      try {
        await kubeLogsStopStream(sid);
      } catch {
        // best-effort cleanup
      }
    }
  }, []);

  // Ensure any running `kubectl logs -f` process is terminated on unmount.
  useEffect(() => {
    return () => {
      const sid = activeStreamRef.current;
      activeStreamRef.current = null;
      if (sid) {
        void kubeLogsStopStream(sid).catch(() => {});
      }
    };
  }, []);

  const refreshKubePods = useCallback(async (ctx: string) => {
    setKubePodsLoading(true);
    setKubeError(null);
    try {
      const res = await discoverContainers(ctx || null);
      setKubectlAvailable(res.kubectlAvailable);
      const onlyPods = res.targets.filter((ct) => ct.runtime === 'k8s');
      setKubePods(onlyPods);
      setSelectedPodId((prev) => {
        if (onlyPods.some((p) => p.id === prev)) return prev;
        return onlyPods[0]?.id ?? '';
      });
    } catch (err) {
      setKubeError(extractIpcErrorMessage(err));
    } finally {
      setKubePodsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (sourceMode !== 'k8s' || kubeLoadedRef.current) return;
    kubeLoadedRef.current = true;
    let active = true;
    void listKubeContexts()
      .then((res) => {
        if (!active) return;
        setKubectlAvailable(res.kubectlAvailable);
        setKubeContexts(res.contexts);
        const initialCtx = res.currentContext ?? '';
        setKubeContext(initialCtx);
        if (res.kubectlAvailable) {
          void refreshKubePods(initialCtx);
        }
      })
      .catch((err) => {
        if (!active) return;
        setKubeError(extractIpcErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, [sourceMode, refreshKubePods]);

  // Subscribe to redacted K8s log chunks while a live follow stream is running
  useEffect(() => {
    if (!kubeStreamId) return;
    let active = true;
    let unlisten: (() => void) | null = null;
    void onKubeLogChunk((ev) => {
      if (!active || ev.streamId !== activeStreamRef.current) return;
      if (ev.lines.length > 0) {
        setKubeLines((prev) => {
          const combined = [...prev, ...ev.lines];
          return combined.length > MAX_KUBE_STREAM_LINES
            ? combined.slice(combined.length - MAX_KUBE_STREAM_LINES)
            : combined;
        });
        setKubeFetched(true);
      }
      if (ev.redactedCount > 0) {
        setKubeRedactedCount((prev) => prev + ev.redactedCount);
      }
      if (ev.error) {
        setKubeError(ev.error);
      }
      if (ev.ended) {
        activeStreamRef.current = null;
        setKubeStreamId(null);
      }
    })
      .then((fn) => {
        if (!active) fn();
        else unlisten = fn;
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, [kubeStreamId]);

  const selectedPod = useMemo(
    () => kubePods.find((p) => p.id === selectedPodId) ?? null,
    [kubePods, selectedPodId],
  );

  const podContainers = useMemo(() => {
    if (!selectedPod) return [];
    if (selectedPod.containers && selectedPod.containers.length > 0) {
      return selectedPod.containers;
    }
    return selectedPod.containerName ? [selectedPod.containerName] : [];
  }, [selectedPod]);

  const effectiveContainer = useMemo(() => {
    if (podContainers.length === 0) return '';
    return podContainers.includes(selectedContainer) ? selectedContainer : podContainers[0];
  }, [podContainers, selectedContainer]);

  const handleSwitchSourceMode = (next: 'ssh' | 'k8s') => {
    if (next !== 'k8s' && activeStreamRef.current) {
      void stopActiveKubeStream();
    }
    setSourceMode(next);
  };

  const handleKubeFetchOnce = () => {
    if (!selectedPod || kubeAction.pending) return;
    setKubeError(null);
    void kubeAction.run(async () => {
      await stopActiveKubeStream();
      const snap = await kubeLogsFetch({
        context: kubeContext || selectedPod.context || null,
        namespace: selectedPod.namespace || 'default',
        pod: selectedPod.name,
        container: effectiveContainer || null,
        tailLines: kubeTailLines,
        since: kubeSince || null,
        timestamps: true,
        follow: false,
      });
      setKubeLines(snap.lines);
      setKubeRedactedCount(snap.redactedCount);
      setKubeFetched(true);
    });
  };

  const handleKubeToggleFollow = () => {
    if (kubeStreamId) {
      void stopActiveKubeStream();
      return;
    }
    if (!selectedPod || kubeAction.pending) return;
    setKubeError(null);
    void kubeAction.run(async () => {
      await stopActiveKubeStream();
      setKubeLines([]);
      setKubeRedactedCount(0);
      const sid = await kubeLogsStartStream({
        context: kubeContext || selectedPod.context || null,
        namespace: selectedPod.namespace || 'default',
        pod: selectedPod.name,
        container: effectiveContainer || null,
        tailLines: kubeTailLines,
        since: kubeSince || null,
        timestamps: true,
        follow: true,
      });
      activeStreamRef.current = sid;
      setKubeStreamId(sid);
      setKubeFetched(true);
    });
  };

  const { targets, cappedCount, disconnectedHosts } = useMemo(() => {
    const allTargets: LogTarget[] = [];
    const seenSessions = new Set<string>();
    const missing: HostRecord[] = [];

    if (targetMode === 'sessions') {
      for (const sid of selectedSessionIds) {
        const s = sessions[sid];
        if (!s || s.kind !== 'ssh' || s.state !== 'running' || s.privateMode || !s.hostId) {
          continue;
        }
        if (seenSessions.has(s.sessionId)) continue;
        seenSessions.add(s.sessionId);
        const host = hostMap.get(s.hostId);
        allTargets.push({
          hostId: s.hostId,
          hostLabel: host?.label ?? s.title,
          sessionId: s.sessionId,
        });
      }
    } else {
      const runningSsh = Object.values(sessions).filter(
        (s) => s.kind === 'ssh' && s.state === 'running' && !s.privateMode && Boolean(s.hostId),
      );
      for (const host of resolvedHosts) {
        const match = runningSsh.find((s) => s.hostId === host.id);
        if (!match) {
          missing.push(host);
          continue;
        }
        if (seenSessions.has(match.sessionId)) continue;
        seenSessions.add(match.sessionId);
        allTargets.push({
          hostId: host.id,
          hostLabel: host.label,
          sessionId: match.sessionId,
        });
      }
    }

    return {
      targets: allTargets.slice(0, MAX_CLUSTER_LOG_HOSTS),
      cappedCount: Math.max(0, allTargets.length - MAX_CLUSTER_LOG_HOSTS),
      disconnectedHosts: missing.slice(0, 6),
    };
  }, [targetMode, selectedSessionIds, sessions, resolvedHosts, hostMap]);

  const command = useMemo(
    () => buildClusterLogCommand(logPath, fromTime, toTime),
    [logPath, fromTime, toTime],
  );

  const activeBatches = useMemo<ClusterLogBatch[]>(() => {
    if (sourceMode === 'ssh') return batches;
    if (!selectedPod || kubeLines.length === 0) return [];
    const label = `${selectedPod.namespace || 'default'}/${selectedPod.name}${
      effectiveContainer ? `:${effectiveContainer}` : ''
    }`;
    return [
      {
        hostId: `k8s:${selectedPod.id}`,
        hostLabel: label,
        sessionId: `k8s:${selectedPod.id}`,
        text: kubeLines.join('\n'),
      },
    ];
  }, [sourceMode, batches, selectedPod, effectiveContainer, kubeLines]);

  const filteredLines = useMemo(
    () =>
      filterClusterLogLines(
        activeBatches,
        keyword,
        requestId,
        sourceMode === 'ssh' ? fromTime : '',
        sourceMode === 'ssh' ? toTime : '',
      ),
    [activeBatches, keyword, requestId, sourceMode, fromTime, toTime],
  );

  const handleFetch = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!command || targets.length === 0 || pending) return;

    void run(async () => {
      setBatches([]);
      const report = await clusterRunTask({
        sessionIds: targets.map((tgt) => tgt.sessionId),
        command,
        execMode: 'exec_only',
        allowPtyFallback: false,
        onDemandConnect: false,
        acceptNewHostKeys: false,
        omitHistory: true,
        maxBytesPerHost: MAX_CLUSTER_LOG_BYTES_PER_HOST,
        perHostTimeoutSecs: 12,
        stripAnsi: true,
        maxConcurrency: 4,
      });

      const nextBatches = await Promise.all(
        targets.map(async (tgt): Promise<ClusterLogBatch> => {
          const row = report.results.find(
            (r) => r.sessionId === tgt.sessionId && r.hostId === tgt.hostId,
          );
          if (!row || row.status !== 'succeeded' || row.exitCode !== 0) {
            return {
              ...tgt,
              text: '',
              warning:
                row?.error || row?.stderr?.trim() || row?.status || t('cluster.logsMissingResult'),
            };
          }
          const clipped = row.truncated || row.stdoutTruncated;
          const raw = clipped
            ? row.stdout.slice(0, Math.max(0, row.stdout.lastIndexOf('\n')))
            : row.stdout;
          const safe = await redactCheckText(raw);
          return {
            ...tgt,
            text: safe.redactedText,
            warning: clipped ? t('cluster.logsPartialOutput') : undefined,
          };
        }),
      );

      setBatches(nextBatches);
      setHasFetched(true);
    });
  };

  const handleCopyFiltered = async () => {
    if (filteredLines.length === 0) return;
    try {
      const text = filteredLines.map((item) => `[${item.hostLabel}] ${item.line}`).join('\n');
      await clipboardWriteText(text);
      setCopied(true);
      onNotify?.(t('cluster.logsCopied'), 'ok');
      window.setTimeout(() => setCopied(false), 1600);
    } catch (err) {
      onNotify?.(extractIpcErrorMessage(err), 'danger');
    }
  };

  const handleDiagnoseLine = (entry: FilteredClusterLogLine) => {
    if (!onFaultHandoff) return;
    if (sourceMode === 'k8s') {
      const markdown = `### Kubernetes Pod Log (${entry.hostLabel})\n\n\`\`\`text\n${entry.line}\n\`\`\``;
      onFaultHandoff({
        sourceKind: 'terminal_selection',
        title: `K8s Pod ${entry.hostLabel}`,
        suggestedQuestion: `Analyze this Kubernetes pod log line from ${entry.hostLabel} and suggest next troubleshooting steps.`,
        contextText: entry.line,
        markdown,
        hostLabel: entry.hostLabel,
        environment: null,
        exactOsc: false,
        outputTruncated: false,
        outputEvicted: false,
        altScreen: false,
        privateSession: false,
        includedOpsKnowledge: false,
        redactionHits: [],
        byteLen: entry.line.length,
      });
      return;
    }
    void handoffAction.run(async () => {
      const bundle = await buildFaultHandoff({
        kind: 'terminal_selection',
        sessionId: entry.sessionId,
        selection: entry.line,
      });
      onFaultHandoff(bundle);
    });
  };

  const commandHelpId = `${baseId}-cmd-help`;
  const effectiveFetched = sourceMode === 'ssh' ? hasFetched : kubeFetched;

  return (
    <div className="cluster-body" style={isActive ? undefined : { display: 'none' }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
          marginBottom: 8,
        }}
      >
        <Segmented<'ssh' | 'k8s'>
          value={sourceMode}
          options={[
            { value: 'ssh', label: t('k8s.logsModeSsh') },
            { value: 'k8s', label: t('k8s.logsModePods') },
          ]}
          onChange={handleSwitchSourceMode}
        />
        {sourceMode === 'k8s' && kubeStreamId && (
          <span className="cluster-pill tone-ok" role="status">
            ● {t('k8s.logsStreaming')}
          </span>
        )}
        {sourceMode === 'k8s' && kubeRedactedCount > 0 && (
          <span className="cluster-pill tone-warn">
            {t('k8s.logsRedactedBadge')}: {kubeRedactedCount}
          </span>
        )}
      </div>

      <p className="muted-text cluster-logs-subtitle">
        {sourceMode === 'ssh' ? t('cluster.logsSubtitle') : t('k8s.logsSubtitle')}
      </p>

      {sourceMode === 'ssh' ? (
        <>
          {cappedCount > 0 && (
            <InlineBanner tone="warn" icon={<AlertTriangle size={13} />}>
              {t('cluster.logsCapWarn')}
            </InlineBanner>
          )}

          {targets.length === 0 && (
            <InlineBanner tone="warn" icon={<AlertTriangle size={13} />}>
              <span>{t('cluster.logsNoConnectedHosts')}</span>
              {disconnectedHosts.length > 0 && (
                <span className="cluster-logs-connect-strip">
                  {disconnectedHosts.map((host) => (
                    <button
                      key={host.id}
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => onConnectHost(host)}
                    >
                      {t('cluster.connectHost')} · {host.label}
                    </button>
                  ))}
                </span>
              )}
            </InlineBanner>
          )}

          <form className="cluster-logs-form" onSubmit={handleFetch}>
            <div className="cluster-logs-query-row">
              <div className="cluster-logs-field cluster-logs-path-field">
                <label htmlFor={`${baseId}-path`}>{t('cluster.logsPathLabel')}</label>
                <input
                  id={`${baseId}-path`}
                  name="logPath"
                  type="text"
                  className="ui-input ui-input-sm"
                  value={logPath}
                  disabled={pending}
                  maxLength={512}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={!command}
                  aria-describedby={commandHelpId}
                  placeholder={t('cluster.logsPathPlaceholder')}
                  onChange={(e) => setLogPath(e.target.value)}
                />
              </div>

              <div className="cluster-logs-field">
                <label htmlFor={`${baseId}-from`}>{t('cluster.logsFromLabel')}</label>
                <input
                  id={`${baseId}-from`}
                  name="fromTime"
                  type="datetime-local"
                  step="1"
                  className="ui-input ui-input-sm"
                  value={fromTime}
                  disabled={pending}
                  aria-invalid={!command}
                  onChange={(e) => setFromTime(e.target.value)}
                />
              </div>

              <div className="cluster-logs-field">
                <label htmlFor={`${baseId}-to`}>{t('cluster.logsToLabel')}</label>
                <input
                  id={`${baseId}-to`}
                  name="toTime"
                  type="datetime-local"
                  step="1"
                  className="ui-input ui-input-sm"
                  value={toTime}
                  disabled={pending}
                  aria-invalid={!command}
                  onChange={(e) => setToTime(e.target.value)}
                />
              </div>

              <div className="cluster-logs-fetch-wrap">
                <button
                  type="submit"
                  className="btn-primary btn-sm"
                  disabled={pending || !command || targets.length === 0}
                >
                  <RefreshCw size={13} className={pending ? 'spin' : ''} aria-hidden="true" />
                  <span>
                    {pending
                      ? t('cluster.logsFetching')
                      : `${t('cluster.logsFetch')} (${targets.length})`}
                  </span>
                </button>
              </div>
            </div>

            <div id={commandHelpId} className="cluster-logs-cmd-row">
              {command ? (
                <>
                  <span className="muted-text">{t('cluster.logsCommandPreview')}:</span>
                  <code className="mono-xs">{command}</code>
                </>
              ) : (
                <span className="text-danger" role="alert">
                  {t('cluster.logsInvalidInput')}
                </span>
              )}
            </div>
          </form>
        </>
      ) : (
        <div className="cluster-logs-form">
          {!kubectlAvailable && (
            <InlineBanner tone="warn" icon={<AlertTriangle size={13} />}>
              {t('k8s.kubectlMissing')}
            </InlineBanner>
          )}
          {kubectlAvailable && !kubePodsLoading && kubePods.length === 0 && (
            <InlineBanner tone="warn" icon={<AlertTriangle size={13} />}>
              {t('k8s.logsNoPods')}
            </InlineBanner>
          )}
          <div className="cluster-logs-query-row">
            <div className="cluster-logs-field">
              <label htmlFor={`${baseId}-kctx`}>{t('k8s.contextLabel')}</label>
              <select
                id={`${baseId}-kctx`}
                className="ui-select ui-select-sm"
                value={kubeContext}
                disabled={!kubectlAvailable || kubeAction.pending}
                onChange={(e) => {
                  const next = e.target.value;
                  void stopActiveKubeStream();
                  setKubeContext(next);
                  void refreshKubePods(next);
                }}
              >
                <option value="">{t('k8s.contextDefault')}</option>
                {kubeContexts.map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.name}
                    {c.isCurrent ? ' *' : ''}
                  </option>
                ))}
              </select>
            </div>

            <div className="cluster-logs-field">
              <label htmlFor={`${baseId}-kpod`}>{t('k8s.logsPodLabel')}</label>
              <select
                id={`${baseId}-kpod`}
                className="ui-select ui-select-sm"
                value={selectedPodId}
                disabled={!kubectlAvailable || kubePodsLoading || kubePods.length === 0}
                onChange={(e) => {
                  void stopActiveKubeStream();
                  setSelectedPodId(e.target.value);
                }}
              >
                {kubePods.length === 0 && <option value="">—</option>}
                {kubePods.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.namespace ? `${p.namespace}/` : ''}
                    {p.name}
                  </option>
                ))}
              </select>
            </div>

            {podContainers.length > 1 && (
              <div className="cluster-logs-field">
                <label htmlFor={`${baseId}-kcontainer`}>{t('k8s.logsContainerLabel')}</label>
                <select
                  id={`${baseId}-kcontainer`}
                  className="ui-select ui-select-sm"
                  value={effectiveContainer}
                  disabled={!kubectlAvailable || kubeAction.pending}
                  onChange={(e) => {
                    void stopActiveKubeStream();
                    setSelectedContainer(e.target.value);
                  }}
                >
                  {podContainers.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div className="cluster-logs-field">
              <label htmlFor={`${baseId}-ktail`}>{t('k8s.logsTailLabel')}</label>
              <select
                id={`${baseId}-ktail`}
                className="ui-select ui-select-sm"
                value={kubeTailLines}
                onChange={(e) => setKubeTailLines(Number(e.target.value))}
              >
                <option value={100}>100</option>
                <option value={200}>200</option>
                <option value={500}>500</option>
                <option value={1000}>1000</option>
              </select>
            </div>

            <div className="cluster-logs-field">
              <label htmlFor={`${baseId}-ksince`}>{t('k8s.logsSinceLabel')}</label>
              <select
                id={`${baseId}-ksince`}
                className="ui-select ui-select-sm"
                value={kubeSince}
                onChange={(e) => setKubeSince(e.target.value)}
              >
                <option value="">{t('k8s.logsSinceAll')}</option>
                <option value="10m">10m</option>
                <option value="1h">1h</option>
                <option value="6h">6h</option>
                <option value="24h">24h</option>
              </select>
            </div>

            <div className="cluster-logs-fetch-wrap" style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="btn-secondary btn-sm"
                disabled={!kubectlAvailable || kubePodsLoading}
                onClick={() => void refreshKubePods(kubeContext)}
                title={t('k8s.pfRefreshPods')}
                aria-label={t('k8s.pfRefreshPods')}
              >
                <RefreshCw size={13} className={kubePodsLoading ? 'spin' : ''} aria-hidden="true" />
              </button>
              <button
                type="button"
                className="btn-secondary btn-sm"
                disabled={!selectedPod || kubeAction.pending}
                onClick={handleKubeFetchOnce}
              >
                {t('k8s.logsFetchOnce')}
              </button>
              <button
                type="button"
                className={kubeStreamId ? 'btn-danger btn-sm' : 'btn-primary btn-sm'}
                disabled={!selectedPod || kubeAction.pending}
                onClick={handleKubeToggleFollow}
              >
                {kubeStreamId ? (
                  <>
                    <Square size={12} aria-hidden="true" />
                    <span style={{ marginLeft: 4 }}>{t('k8s.logsFollowStop')}</span>
                  </>
                ) : (
                  <>
                    <Play size={12} aria-hidden="true" />
                    <span style={{ marginLeft: 4 }}>{t('k8s.logsFollowStart')}</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </div>
      )}

      {(error || handoffAction.error || kubeError || kubeAction.error) && (
        <InlineBanner tone="error">
          {error || handoffAction.error || kubeError || kubeAction.error}
        </InlineBanner>
      )}

      {sourceMode === 'ssh' && batches.some((b) => b.warning) && (
        <div className="cluster-logs-warnings">
          {batches
            .filter((b) => b.warning)
            .map((b) => (
              <InlineBanner key={b.sessionId} tone="warn" icon={<AlertTriangle size={13} />}>
                <strong>{b.hostLabel}</strong>: {b.warning}
              </InlineBanner>
            ))}
        </div>
      )}

      <search className="cluster-logs-filter-bar">
        <div className="cluster-logs-field">
          <label htmlFor={`${baseId}-keyword`}>{t('cluster.logsKeywordLabel')}</label>
          <input
            id={`${baseId}-keyword`}
            type="search"
            className="ui-input ui-input-sm"
            value={keyword}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder={t('cluster.logsKeywordPlaceholder')}
            onChange={(e) => setKeyword(e.target.value)}
          />
        </div>

        <div className="cluster-logs-field">
          <label htmlFor={`${baseId}-reqid`}>{t('cluster.logsRequestIdLabel')}</label>
          <input
            id={`${baseId}-reqid`}
            type="text"
            className="ui-input ui-input-sm"
            value={requestId}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder={t('cluster.logsRequestIdPlaceholder')}
            onChange={(e) => setRequestId(e.target.value)}
          />
        </div>

        <div className="cluster-logs-filter-meta">
          {effectiveFetched && (
            <span className="cluster-pill tone-muted" role="status">
              {filteredLines.length} {t('cluster.logsMatches')}
            </span>
          )}
          <button
            type="button"
            className="btn-secondary btn-xs"
            disabled={filteredLines.length === 0}
            onClick={() => void handleCopyFiltered()}
          >
            {copied ? (
              <Check size={12} aria-hidden="true" />
            ) : (
              <Copy size={12} aria-hidden="true" />
            )}
            <span>{t('cluster.logsCopyFiltered')}</span>
          </button>
        </div>
      </search>

      {sourceMode === 'ssh' && (
        <p className="muted-text cluster-logs-filter-hint">{t('cluster.logsFilterHint')}</p>
      )}

      {!effectiveFetched ? (
        <div className="cluster-empty-state">
          <ScrollText size={28} strokeWidth={1.4} aria-hidden="true" />
          <p>{sourceMode === 'ssh' ? t('cluster.logsEmpty') : t('k8s.logsSelectPodPrompt')}</p>
        </div>
      ) : filteredLines.length === 0 ? (
        <div className="cluster-empty-state">
          <ScrollText size={24} strokeWidth={1.4} aria-hidden="true" />
          <p>{t('cluster.logsNoMatches')}</p>
        </div>
      ) : (
        <div className="cluster-logs-list" role="log" aria-live="off">
          {filteredLines.map((entry) => (
            <div key={`${entry.sessionId}:${entry.lineIndex}`} className="cluster-log-row">
              <span className="cluster-pill tone-muted cluster-log-host">{entry.hostLabel}</span>
              <code className="cluster-log-text">{entry.line}</code>
              {onFaultHandoff && (
                <button
                  type="button"
                  className="btn-ghost btn-xs cluster-log-ai-btn"
                  disabled={handoffAction.pending}
                  title={t('cluster.logsDiagnoseLine')}
                  aria-label={`${t('cluster.logsDiagnoseLine')} (${entry.hostLabel})`}
                  onClick={() => handleDiagnoseLine(entry)}
                >
                  <Sparkles size={11} aria-hidden="true" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
