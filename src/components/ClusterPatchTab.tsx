import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  ClusterPatchExecutionReport,
  ClusterStrategy,
  HostRecord,
  ManualRollbackReport,
  PendingVerifyRecord,
  PreparedPatchPreview,
  RollbackBatchSummary,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  clusterDiscardPreparedPatch,
  clusterExecutePatch,
  clusterListPendingVerifies,
  clusterListRollbacks,
  clusterPreparePatch,
  clusterRollbackPatch,
  clusterVerifyUnknownPatch,
} from '../lib/ipc';
import { getManualRollbackStatusMeta, getPatchStatusMeta } from '../lib/clusterHelpers';
import { InlineBanner } from './ui/Controls';

interface ClusterPatchTabProps {
  isActive?: boolean;
  targetMode: 'group' | 'hosts' | 'sessions';
  includeSubgroups: boolean;
  resolvedHosts: HostRecord[];
  acceptNewHostKeys: boolean;
  onChangeAcceptNewHostKeys: (val: boolean) => void;
  t: (key: I18nKey) => string;
  onSwitchToGroupMode: () => void;
  onNotify?: (message: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function extractErr(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err && typeof err === 'object') {
    const e = err as { code?: string; detail?: string; message?: string };
    const msg = e.detail || e.message || String(err);
    return e.code ? `[${e.code}] ${msg}` : msg;
  }
  return String(err);
}

export const ClusterPatchTab: React.FC<ClusterPatchTabProps> = ({
  isActive = true,
  targetMode,
  includeSubgroups,
  resolvedHosts,
  acceptNewHostKeys,
  onChangeAcceptNewHostKeys,
  t,
  onSwitchToGroupMode,
  onNotify,
}) => {
  const [remotePath, setRemotePath] = useState('/etc/nginx/nginx.conf');
  const [patchMode, setPatchMode] = useState<'hunks' | 'full_content'>('hunks');
  const [oldText, setOldText] = useState('');
  const [newText, setNewText] = useState('');
  const [replaceAll, setReplaceAll] = useState(false);
  const [fullContent, setFullContent] = useState('');
  const [strategy, setStrategy] = useState<ClusterStrategy>('canary');
  const [failFast, setFailFast] = useState(true);
  const [backup, setBackup] = useState(true);
  const [abortOnPrecheckFail, setAbortOnPrecheckFail] = useState(true);
  const [verifyCommand, setVerifyCommand] = useState('');
  const [rollbackOnVerifyFail, setRollbackOnVerifyFail] = useState(true);
  const [rollbackOnVerifyTimeout, setRollbackOnVerifyTimeout] = useState(false);

  const [prechecking, setPrechecking] = useState(false);
  const [applying, setApplying] = useState(false);
  const [patchError, setPatchError] = useState<string | null>(null);
  const [prepared, setPrepared] = useState<PreparedPatchPreview | null>(null);
  const [allowNoFullRollback, setAllowNoFullRollback] = useState(false);
  const [confirmProtectedPatch, setConfirmProtectedPatch] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [execReport, setExecReport] = useState<ClusterPatchExecutionReport | null>(null);
  const [rollbacks, setRollbacks] = useState<RollbackBatchSummary[]>([]);
  const [pendingVerifies, setPendingVerifies] = useState<PendingVerifyRecord[]>([]);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);
  const [confirmRollbackId, setConfirmRollbackId] = useState<string | null>(null);
  const [lastRollbackReport, setLastRollbackReport] = useState<ManualRollbackReport | null>(null);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const preparedIdRef = useRef<string | null>(null);

  useEffect(() => {
    preparedIdRef.current = prepared?.patchId ?? null;
  }, [prepared]);

  // Discard any unconsumed server-side PreparedPatch when leaving this tab to free memory immediately
  useEffect(() => {
    return () => {
      if (preparedIdRef.current) {
        void clusterDiscardPreparedPatch(preparedIdRef.current).catch(() => {});
      }
    };
  }, []);

  const refreshPostRunLists = async () => {
    const [rbs, pvs] = await Promise.all([
      clusterListRollbacks().catch(() => []),
      clusterListPendingVerifies().catch(() => []),
    ]);
    setRollbacks(rbs);
    setPendingVerifies(pvs);
  };

  useEffect(() => {
    void refreshPostRunLists();
  }, []);

  // Tick TTL countdown while a PreparedPatch preview is open
  useEffect(() => {
    if (!prepared) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [prepared]);

  const remainingTtlSecs = prepared
    ? Math.max(0, Math.ceil((prepared.expiresAtMs - nowMs) / 1000))
    : 0;
  const preparedExpired = prepared !== null && remainingTtlSecs === 0;

  const canPrecheck =
    targetMode !== 'sessions' &&
    resolvedHosts.length > 0 &&
    remotePath.trim().length > 0 &&
    (patchMode === 'hunks' ? oldText.length > 0 : fullContent.length > 0);

  const preparedProdHosts = prepared
    ? prepared.readyHosts.filter((h) => h.environment === 'prod')
    : [];
  const preparedProtectedHosts = prepared
    ? prepared.readyHosts.filter(
        (h) => h.protectionMode === 'guarded' || h.protectionMode === 'strict_readonly',
      )
    : [];
  const preparedNeedsExplicitConfirm =
    preparedProdHosts.length > 0 || preparedProtectedHosts.length > 0;

  const handlePrecheck = async () => {
    if (!canPrecheck || prechecking) return;
    setPrechecking(true);
    setPatchError(null);
    setAllowNoFullRollback(false);
    setConfirmProtectedPatch(false);
    try {
      if (prepared) {
        await clusterDiscardPreparedPatch(prepared.patchId).catch(() => {});
      }
      const preview = await clusterPreparePatch({
        groupId: null,
        hostIds: resolvedHosts.map((h) => h.id),
        includeSubgroups,
        remotePath: remotePath.trim(),
        patchSpec:
          patchMode === 'hunks'
            ? { kind: 'hunks', hunks: [{ oldText, newText, replaceAll }] }
            : { kind: 'full_content', content: fullContent },
        strategy,
        failFast,
        backup,
        abortOnPrecheckFail,
        verifyCommand: verifyCommand.trim() || null,
        rollbackOnVerifyFail,
        rollbackOnVerifyTimeout,
        acceptNewHostKeys,
      });
      setPrepared(preview);
      setExecReport(null);
      setLastRollbackReport(null);
    } catch (err) {
      setPatchError(extractErr(err));
    } finally {
      setPrechecking(false);
    }
  };

  const handleDiscardPrepared = async () => {
    if (!prepared) return;
    await clusterDiscardPreparedPatch(prepared.patchId).catch(() => {});
    setPrepared(null);
    setAllowNoFullRollback(false);
    setConfirmProtectedPatch(false);
  };

  const handleApplyPrepared = async () => {
    if (!prepared || applying || preparedExpired) return;
    const capInsufficient = prepared.rollbackCapacity.status === 'insufficient';
    if (capInsufficient && !allowNoFullRollback) return;
    if (preparedNeedsExplicitConfirm && !confirmProtectedPatch) return;

    setApplying(true);
    setPatchError(null);
    try {
      const protectedIds = preparedProtectedHosts.map((h) => h.hostId);
      const report = await clusterExecutePatch({
        patchId: prepared.patchId,
        expectedRemotePath: prepared.remotePath,
        expectedTargetSetHash: prepared.targetSetHash,
        allowWithoutFullRollback: capInsufficient && allowNoFullRollback,
        confirmedProtectedHostIds:
          confirmProtectedPatch && protectedIds.length > 0 ? protectedIds : null,
      });
      setPrepared(null);
      setConfirmProtectedPatch(false);
      setExecReport(report);
      await refreshPostRunLists();
      onNotify?.(
        `Config patch ${report.rolloutStatus}: ${report.succeeded}/${report.totalTargets} succeeded`,
        report.failed === 0 && report.unknownReplaceCount === 0 ? 'ok' : 'warn',
      );
    } catch (err) {
      setPatchError(extractErr(err));
    } finally {
      setApplying(false);
    }
  };

  const handleManualRollback = async (batch: RollbackBatchSummary, singleHostId?: string) => {
    if (rollingBackId) return;
    setConfirmRollbackId(null);
    setRollingBackId(batch.rollbackId);
    setPatchError(null);
    try {
      const targetHostIds = singleHostId
        ? [singleHostId]
        : batch.hosts.filter((h) => !h.rolledBack).map((h) => h.hostId);
      const report = await clusterRollbackPatch({
        rollbackId: batch.rollbackId,
        hostIds: singleHostId ? [singleHostId] : null,
        confirmedProtectedHostIds: targetHostIds,
      });
      setLastRollbackReport(report);
      await refreshPostRunLists();
      onNotify?.(
        `Rollback: ${report.succeeded} ok, ${report.conflicted} conflict, ${report.blocked} blocked`,
        report.conflicted > 0 || report.failed > 0 || report.blocked > 0 ? 'warn' : 'ok',
      );
    } catch (err) {
      setPatchError(extractErr(err));
    } finally {
      setRollingBackId(null);
    }
  };

  const handleReverifyUnknown = async (verifyId: string) => {
    if (verifyingId) return;
    setVerifyingId(verifyId);
    setPatchError(null);
    try {
      const updated = await clusterVerifyUnknownPatch(verifyId);
      setPendingVerifies((prev) =>
        prev.map((item) => (item.verifyId === verifyId ? updated : item)),
      );
    } catch (err) {
      setPatchError(extractErr(err));
    } finally {
      setVerifyingId(null);
    }
  };

  return (
    <div className="cluster-body" style={isActive ? undefined : { display: 'none' }}>
      {targetMode === 'sessions' && (
        <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={14} />}>
          <span>{t('cluster.patchHostModeHint')}</span>
          <button
            type="button"
            className="btn-secondary btn-xs"
            style={{ marginLeft: 'auto' }}
            onClick={onSwitchToGroupMode}
          >
            {t('cluster.targetByGroup')}
          </button>
        </InlineBanner>
      )}

      {/* Patch Form */}
      <div className="cluster-composer">
        <div className="cluster-patch-top">
          <label className="cluster-field" style={{ flex: 1, minWidth: 240 }}>
            <FileCode2 size={13} />
            <span>{t('cluster.patchRemotePath')}</span>
            <input
              type="text"
              className="cluster-select"
              style={{ flex: 1, fontFamily: 'SF Mono, Menlo, monospace' }}
              value={remotePath}
              onChange={(e) => setRemotePath(e.target.value)}
              placeholder="/etc/nginx/nginx.conf"
            />
          </label>
          <div className="cluster-seg-group">
            <button
              type="button"
              className={`cluster-seg-btn ${patchMode === 'hunks' ? 'active' : ''}`}
              onClick={() => setPatchMode('hunks')}
            >
              {t('cluster.patchModeHunk')}
            </button>
            <button
              type="button"
              className={`cluster-seg-btn ${patchMode === 'full_content' ? 'active' : ''}`}
              onClick={() => setPatchMode('full_content')}
            >
              {t('cluster.patchModeFull')}
            </button>
          </div>
        </div>

        {patchMode === 'hunks' ? (
          <div className="cluster-patch-grid">
            <div className="cluster-patch-col">
              <div className="cell-sub">{t('cluster.patchOldText')}</div>
              <textarea
                className="cluster-cmd-input"
                rows={4}
                value={oldText}
                onChange={(e) => setOldText(e.target.value)}
                placeholder="keepalive_timeout 30;"
              />
            </div>
            <div className="cluster-patch-col">
              <div className="cell-sub">{t('cluster.patchNewText')}</div>
              <textarea
                className="cluster-cmd-input"
                rows={4}
                value={newText}
                onChange={(e) => setNewText(e.target.value)}
                placeholder="keepalive_timeout 65;"
              />
            </div>
          </div>
        ) : (
          <div className="cluster-patch-col">
            <div className="cell-sub">{t('cluster.patchFullContent')}</div>
            <textarea
              className="cluster-cmd-input"
              rows={6}
              value={fullContent}
              onChange={(e) => setFullContent(e.target.value)}
            />
          </div>
        )}

        <div className="cluster-composer-controls">
          <label className="cluster-field">
            <span>{t('cluster.strategy')}</span>
            <select
              className="ui-select ui-select-sm"
              value={strategy}
              onChange={(e) => {
                const next = e.target.value as ClusterStrategy;
                setStrategy(next);
                setFailFast(next !== 'parallel');
              }}
            >
              <option value="canary">{t('cluster.strategyCanary')}</option>
              <option value="serial">{t('cluster.strategySerial')}</option>
              <option value="parallel">{t('cluster.strategyParallel')}</option>
            </select>
          </label>

          <input
            type="text"
            className="cluster-select"
            style={{ minWidth: 210, fontFamily: 'SF Mono, Menlo, monospace' }}
            value={verifyCommand}
            onChange={(e) => setVerifyCommand(e.target.value)}
            placeholder={t('cluster.patchVerifyCmd')}
          />

          {patchMode === 'hunks' && (
            <label className="cluster-check">
              <input
                type="checkbox"
                checked={replaceAll}
                onChange={(e) => setReplaceAll(e.target.checked)}
              />
              <span>{t('cluster.patchReplaceAll')}</span>
            </label>
          )}
          <label className="cluster-check">
            <input
              type="checkbox"
              checked={failFast}
              onChange={(e) => setFailFast(e.target.checked)}
            />
            <span>{t('cluster.failFast')}</span>
          </label>
          <label className="cluster-check">
            <input
              type="checkbox"
              checked={backup}
              onChange={(e) => setBackup(e.target.checked)}
            />
            <span>{t('cluster.patchBackup')}</span>
          </label>
          <label className="cluster-check">
            <input
              type="checkbox"
              checked={abortOnPrecheckFail}
              onChange={(e) => setAbortOnPrecheckFail(e.target.checked)}
            />
            <span>{t('cluster.patchAbortPrecheck')}</span>
          </label>
          <label className="cluster-check" title={t('cluster.acceptNewHostKeysHint')}>
            <input
              type="checkbox"
              checked={acceptNewHostKeys}
              onChange={(e) => onChangeAcceptNewHostKeys(e.target.checked)}
            />
            <span>{t('cluster.acceptNewHostKeys')}</span>
          </label>
          {verifyCommand.trim().length > 0 && (
            <>
              <label className="cluster-check">
                <input
                  type="checkbox"
                  checked={rollbackOnVerifyFail}
                  onChange={(e) => setRollbackOnVerifyFail(e.target.checked)}
                />
                <span>{t('cluster.patchRollbackOnFail')}</span>
              </label>
              <label className="cluster-check">
                <input
                  type="checkbox"
                  checked={rollbackOnVerifyTimeout}
                  onChange={(e) => setRollbackOnVerifyTimeout(e.target.checked)}
                />
                <span>{t('cluster.patchRollbackOnTimeout')}</span>
              </label>
            </>
          )}

          <div className="cluster-run-actions">
            <button
              type="button"
              className="btn-primary btn-sm"
              disabled={!canPrecheck || prechecking || applying}
              onClick={() => void handlePrecheck()}
            >
              <RefreshCw size={12} className={prechecking ? 'spin' : ''} />
              <span>
                {prechecking ? t('cluster.patchPrechecking') : t('cluster.patchPrecheckBtn')}
              </span>
            </button>
          </div>
        </div>
      </div>

      {patchError && <InlineBanner tone="error" className="error-banner">{patchError}</InlineBanner>}

      {/* STAGE 2: PREPARED PATCH PREVIEW & MULTI-DIFF APPROVAL */}
      {prepared && (
        <div className="cluster-host-card tone-warn">
          <div className="host-card-head">
            <div className="cell-host">
              <ShieldAlert size={15} />
              <strong>
                Precheck Ready · {prepared.remotePath} ({prepared.readyHosts.length} host(s),{' '}
                {prepared.diffGroups.length} diff variant(s))
              </strong>
              <span className={`cluster-pill ${preparedExpired ? 'tone-danger' : 'tone-info'}`}>
                {preparedExpired ? 'EXPIRED' : `TTL ${remainingTtlSecs}s`}
              </span>
              {prepared.rollbackCapacity.status === 'sufficient' ? (
                <span className="cluster-pill tone-ok">
                  <ShieldCheck size={11} />
                  <span>
                    Rollback Reserved: {formatBytes(prepared.rollbackCapacity.requiredBytes)} /{' '}
                    {formatBytes(prepared.rollbackCapacity.maxBytes)}
                  </span>
                </span>
              ) : (
                <span className="cluster-pill tone-danger">
                  Rollback Capacity Exceeded ({formatBytes(prepared.rollbackCapacity.requiredBytes)})
                </span>
              )}
            </div>
            <div className="row-actions">
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => void handleDiscardPrepared()}
              >
                <X size={12} />
                <span>{t('cluster.patchDiscard')}</span>
              </button>
              <button
                type="button"
                className="btn-danger btn-xs"
                disabled={
                  applying ||
                  preparedExpired ||
                  (prepared.rollbackCapacity.status === 'insufficient' && !allowNoFullRollback) ||
                  (preparedNeedsExplicitConfirm && !confirmProtectedPatch)
                }
                onClick={() => void handleApplyPrepared()}
              >
                <span>
                  {applying ? t('cluster.patchApplying') : t('cluster.patchApplyBtn')}
                </span>
              </button>
            </div>
          </div>

          {preparedNeedsExplicitConfirm && (
            <div className="cluster-confirm-banner">
              <div className="confirm-head">
                <ShieldAlert size={14} />
                <strong>
                  {preparedProdHosts.length > 0
                    ? `PROD ×${preparedProdHosts.length}`
                    : ''}
                  {preparedProdHosts.length > 0 && preparedProtectedHosts.length > 0 ? ' · ' : ''}
                  {preparedProtectedHosts.length > 0
                    ? `Protected: ${preparedProtectedHosts.map((h) => `${h.hostLabel} (${h.protectionMode})`).join(', ')}`
                    : ''}
                </strong>
              </div>
              <label className="cluster-check">
                <input
                  type="checkbox"
                  checked={confirmProtectedPatch}
                  onChange={(e) => setConfirmProtectedPatch(e.target.checked)}
                />
                <span>{t('cluster.patchConfirmProtected')}</span>
              </label>
            </div>
          )}

          {prepared.rollbackCapacity.status === 'insufficient' && (
            <div className="cluster-confirm-banner">
              <div>{prepared.rollbackCapacity.message}</div>
              <label className="cluster-check">
                <input
                  type="checkbox"
                  checked={allowNoFullRollback}
                  onChange={(e) => setAllowNoFullRollback(e.target.checked)}
                />
                <span>{t('cluster.patchAllowNoFullRollback')}</span>
              </label>
            </div>
          )}

          {prepared.failedPrecheckHosts.length > 0 && (
            <InlineBanner tone="warn" className="cluster-warn-banner" icon={<AlertTriangle size={13} />}>
              <span>
                Skipped precheck failures ({prepared.failedPrecheckHosts.length}):{' '}
                {prepared.failedPrecheckHosts.map((f) => `${f.hostLabel} (${f.error})`).join('; ')}
              </span>
            </InlineBanner>
          )}

          {/* Diff Groups */}
          <div className="cluster-groups-list">
            {prepared.diffGroups.map((g) => (
              <div key={g.groupIndex} className="cluster-group-card">
                <div className="host-card-head">
                  <span className="cluster-pill tone-info">
                    Diff Group #{g.groupIndex + 1} · {g.hosts.length} host(s)
                  </span>
                  <div className="group-hosts-row">
                    {g.hosts.map((hl) => (
                      <span key={hl} className="cluster-pill tone-muted">
                        {hl}
                      </span>
                    ))}
                  </div>
                </div>
                <pre className="cluster-pre">{g.diff}</pre>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* STAGE 3: EXECUTION REPORT */}
      {execReport && (
        <div className="cluster-host-card">
          <div className="host-card-head">
            <div className="cell-host">
              <CheckCircle2 size={15} />
              <strong>
                Patch Result · {execReport.remotePath} ({execReport.rolloutStatus})
              </strong>
              <span className="cluster-pill tone-ok">
                OK {execReport.succeeded}/{execReport.totalTargets}
              </span>
              {execReport.failed > 0 && (
                <span className="cluster-pill tone-danger">Failed {execReport.failed}</span>
              )}
              {execReport.unknownReplaceCount > 0 && (
                <span className="cluster-pill tone-danger">
                  Replace Unknown {execReport.unknownReplaceCount}
                </span>
              )}
              {execReport.unknownVerifyCount > 0 && (
                <span className="cluster-pill tone-warn">
                  Verify Unknown {execReport.unknownVerifyCount}
                </span>
              )}
            </div>
          </div>

          <div className="cluster-table-wrap">
            <table className="cluster-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Status</th>
                  <th>Resolved Path</th>
                  <th>Backup</th>
                  <th>Verify / Detail</th>
                </tr>
              </thead>
              <tbody>
                {[...execReport.results, ...execReport.skippedHosts].map((r, idx) => {
                  const m = getPatchStatusMeta(r.status);
                  return (
                    <tr key={`${r.hostId}-${r.resolvedPath}-${idx}`} className={`row-tone-${m.tone}`}>
                      <td>
                        <strong>{r.hostLabel}</strong>
                      </td>
                      <td>
                        <span className={`cluster-pill tone-${m.tone}`}>{m.label}</span>
                      </td>
                      <td className="mono cell-trunc" title={r.resolvedPath}>
                        {r.resolvedPath}
                      </td>
                      <td className="mono cell-trunc" title={r.backupPath ?? ''}>
                        {r.backupPath ?? '-'}
                      </td>
                      <td>
                        {r.error ? (
                          <InlineBanner tone="error" className="cell-error">{r.error}</InlineBanner>
                        ) : r.verifyExitCode != null ? (
                          <span className="mono cell-sub">verify exit {r.verifyExitCode}</span>
                        ) : (
                          <span className="cell-sub">{formatBytes(r.bytesWritten)}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* PENDING UNKNOWN VERIFY RECORDS (SFTP_REPLACE_OUTCOME_UNKNOWN) */}
      {pendingVerifies.length > 0 && (
        <div className="cluster-host-card tone-danger">
          <div className="host-card-head">
            <div className="cell-host">
              <AlertTriangle size={15} />
              <strong>
                {t('cluster.patchPendingVerifyTitle')} ({pendingVerifies.length})
              </strong>
            </div>
          </div>
          <div className="cluster-table-wrap">
            <table className="cluster-table">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Path</th>
                  <th>Original / Target SHA-256</th>
                  <th>Live Check</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {pendingVerifies.map((pv) => (
                  <tr key={pv.verifyId}>
                    <td>
                      <strong>{pv.hostLabel}</strong>
                    </td>
                    <td className="mono">{pv.resolvedPath}</td>
                    <td className="mono cell-sub">
                      orig: {pv.originalSha256.slice(0, 12)}… / target:{' '}
                      {pv.writtenSha256.slice(0, 12)}…
                    </td>
                    <td>
                      {pv.lastCheck ? (
                        <span
                          className={`cluster-pill ${
                            pv.lastCheck.state === 'verified_written'
                              ? 'tone-ok'
                              : pv.lastCheck.state === 'verified_unchanged'
                                ? 'tone-info'
                                : 'tone-danger'
                          }`}
                        >
                          {pv.lastCheck.state}
                        </span>
                      ) : (
                        <span className="cluster-pill tone-warn">Unverified</span>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={verifyingId === pv.verifyId}
                        onClick={() => void handleReverifyUnknown(pv.verifyId)}
                      >
                        <RefreshCw
                          size={11}
                          className={verifyingId === pv.verifyId ? 'spin' : ''}
                        />
                        <span>{t('cluster.patchReverifyBtn')}</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* INDEPENDENT ROLLBACK RECORDS */}
      {rollbacks.length > 0 && (
        <div className="cluster-host-card">
          <div className="host-card-head">
            <div className="cell-host">
              <RotateCcw size={14} />
              <strong>
                {t('cluster.patchRollbacksTitle')} ({rollbacks.length})
              </strong>
            </div>
          </div>

          {lastRollbackReport && (
            <div className="cluster-info-note">
              <strong>Last Rollback ({lastRollbackReport.remotePath}):</strong>{' '}
              {lastRollbackReport.results.map((r) => (
                <span
                  key={r.hostId}
                  className={`cluster-pill tone-${getManualRollbackStatusMeta(r.status).tone}`}
                  style={{ marginRight: 6 }}
                  title={r.error ?? undefined}
                >
                  {r.hostLabel}: {getManualRollbackStatusMeta(r.status).label}
                </span>
              ))}
            </div>
          )}

          <div className="cluster-groups-list">
            {rollbacks.map((b) => (
              <div key={b.rollbackId} className="cluster-group-card">
                <div className="host-card-head">
                  <div className="cell-host">
                    <strong className="mono">{b.remotePath}</strong>
                    <span className="cluster-pill tone-info">
                      {b.remainingRollbackableCount}/{b.hostCount} rollbackable
                    </span>
                    <span className="cell-sub">{formatBytes(b.totalBytes)}</span>
                    <span className="cell-sub">{b.createdAt.slice(11, 19)}</span>
                  </div>
                  <div className="row-actions">
                    {confirmRollbackId === b.rollbackId ? (
                      <>
                        <button
                          type="button"
                          className="btn-danger btn-xs"
                          disabled={rollingBackId === b.rollbackId}
                          onClick={() => void handleManualRollback(b)}
                        >
                          <RotateCcw size={11} />
                          <span>
                            {t('cluster.patchConfirmRollbackBtn')} ({b.remainingRollbackableCount})
                          </span>
                        </button>
                        <button
                          type="button"
                          className="btn-ghost btn-xs"
                          onClick={() => setConfirmRollbackId(null)}
                        >
                          {t('cluster.confirmCancel')}
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={
                          b.remainingRollbackableCount === 0 || rollingBackId === b.rollbackId
                        }
                        onClick={() => setConfirmRollbackId(b.rollbackId)}
                      >
                        <RotateCcw size={11} />
                        <span>
                          {rollingBackId === b.rollbackId
                            ? t('cluster.patchRollingBack')
                            : t('cluster.patchRollbackNow')}
                        </span>
                      </button>
                    )}
                  </div>
                </div>
                <div className="group-hosts-row">
                  {b.hosts.map((h) => (
                    <span
                      key={h.hostId}
                      className={`cluster-pill ${h.rolledBack ? 'tone-muted' : 'tone-ok'}`}
                    >
                      {h.hostLabel}
                      {h.rolledBack ? ' (rolled back)' : ''}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
