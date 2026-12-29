import React, { useId, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  RefreshCw,
  ScrollText,
  Sparkles,
} from 'lucide-react';
import type {
  FaultHandoffBundle,
  HostRecord,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { extractIpcErrorMessage, useAsyncAction } from '../lib/actionGuard';
import {
  buildFaultHandoff,
  clipboardWriteText,
  clusterRunTask,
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
import { InlineBanner } from './ui/Controls';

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

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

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

  const filteredLines = useMemo(
    () => filterClusterLogLines(batches, keyword, requestId, fromTime, toTime),
    [batches, keyword, requestId, fromTime, toTime],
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
              warning: row?.error || row?.stderr?.trim() || row?.status || t('cluster.logsMissingResult'),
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

  return (
    <div className="cluster-body" style={isActive ? undefined : { display: 'none' }}>
      <p className="muted-text cluster-logs-subtitle">{t('cluster.logsSubtitle')}</p>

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
                {pending ? t('cluster.logsFetching') : `${t('cluster.logsFetch')} (${targets.length})`}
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

      {(error || handoffAction.error) && (
        <InlineBanner tone="error">{error || handoffAction.error}</InlineBanner>
      )}

      {batches.some((b) => b.warning) && (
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
          {hasFetched && (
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
            {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
            <span>{t('cluster.logsCopyFiltered')}</span>
          </button>
        </div>
      </search>

      <p className="muted-text cluster-logs-filter-hint">{t('cluster.logsFilterHint')}</p>

      {!hasFetched ? (
        <div className="cluster-empty-state">
          <ScrollText size={28} strokeWidth={1.4} aria-hidden="true" />
          <p>{t('cluster.logsEmpty')}</p>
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
