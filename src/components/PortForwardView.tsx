import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Copy, ExternalLink, Plus, Search, X } from 'lucide-react';
import type {
  FlipErrorPayload,
  HostRecord,
  PortForwardRuleRecord,
  PortForwardState,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { useAsyncAction, useDirtyFields } from '../lib/actionGuard';
import {
  clipboardWriteText,
  deletePfRule,
  listPfRules,
  listPfStates,
  openExternalUrl,
  savePfRule,
  startPfRule,
  stopPfRule,
} from '../lib/ipc';
import { IconButton, Segmented, SettingRow, Switch } from './ui/Controls';
import { SessionTunnelsPanel } from './SessionTunnelsPanel';
import { KubePortForwardPanel } from './KubePortForwardPanel';

interface PortForwardViewProps {
  hosts: HostRecord[];
  pfStates: Record<string, PortForwardState>;
  sessions?: Record<string, SessionInfo>;
  t: (key: I18nKey) => string;
  onStatesLoaded: (states: PortForwardState[]) => void;
}

function isLoopback(addr: string): boolean {
  const s = addr.trim().toLowerCase();
  return s === '' || s === '127.0.0.1' || s === '::1' || s === 'localhost';
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

export const PortForwardView: React.FC<PortForwardViewProps> = ({
  hosts,
  pfStates,
  sessions,
  t,
  onStatesLoaded,
}) => {
  const [section, setSection] = useState<'rules' | 'sessions' | 'kube'>('rules');
  const [query, setQuery] = useState('');
  const [rules, setRules] = useState<PortForwardRuleRecord[]>([]);
  const [modalOpen, setModalOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Rule form state
  const [editId, setEditId] = useState<string>('');
  const [hostId, setHostId] = useState<string>('');
  const [ruleType, setRuleType] = useState<'local' | 'remote' | 'dynamic'>('local');
  const [bindAddress, setBindAddress] = useState<string>('127.0.0.1');
  const [localPort, setLocalPort] = useState<number>(8080);
  const [targetHost, setTargetHost] = useState<string>('127.0.0.1');
  const [targetPort, setTargetPort] = useState<number>(80);
  const [autoStart, setAutoStart] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<PortForwardRuleRecord | null>(null);
  const saveAction = useAsyncAction({ key: 'save-pf-rule' });

  const isRuleDirty = useDirtyFields(modalOpen, [
    hostId,
    ruleType,
    bindAddress,
    localPort,
    targetHost,
    targetPort,
    autoStart,
  ]);

  // Optional memory-only SOCKS5 credentials keyed by ruleId
  const [socksAuth, setSocksAuth] = useState<Record<string, { user: string; pass: string }>>({});

  const onStatesLoadedRef = useRef(onStatesLoaded);
  onStatesLoadedRef.current = onStatesLoaded;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refresh = useCallback(async () => {
    try {
      const [r, st] = await Promise.all([listPfRules(), listPfStates()]);
      if (!mountedRef.current) return;
      setRules(r);
      onStatesLoadedRef.current(st);
    } catch (err) {
      if (!mountedRef.current) return;
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Refresh live active_connections / bytes_tx / bytes_rx every 2s while any rule is running
  const hasRunning = Object.values(pfStates).some((st) => st.status === 'running');
  useEffect(() => {
    if (!hasRunning) return;
    let cancelled = false;
    const timer = window.setInterval(() => {
      void listPfStates()
        .then((states) => {
          if (!cancelled) onStatesLoadedRef.current(states);
        })
        .catch(() => {});
    }, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [hasRunning]);

  const openNew = () => {
    const nextHostId = hosts[0]?.id ?? '';
    setErrorMsg(null);
    saveAction.clearError();
    setEditId('');
    setHostId(nextHostId);
    setRuleType('local');
    setBindAddress('127.0.0.1');
    setLocalPort(8080);
    setTargetHost('127.0.0.1');
    setTargetPort(80);
    setAutoStart(false);
    setModalOpen(true);
  };

  const openEdit = (r: PortForwardRuleRecord) => {
    const nextRuleType =
      r.ruleType === 'remote' || r.ruleType === 'dynamic' ? r.ruleType : 'local';
    const nextBind = r.bindAddress || '127.0.0.1';
    const nextTargetHost = r.targetHost ?? '127.0.0.1';
    const nextTargetPort = r.targetPort ?? 80;
    const nextAutoStart = Boolean(r.autoStart);
    setErrorMsg(null);
    saveAction.clearError();
    setEditId(r.id);
    setHostId(r.hostId);
    setRuleType(nextRuleType);
    setBindAddress(nextBind);
    setLocalPort(r.localPort);
    setTargetHost(nextTargetHost);
    setTargetPort(nextTargetPort);
    setAutoStart(nextAutoStart);
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!hostId) {
      setErrorMsg(t('pf.host'));
      return;
    }
    await saveAction.run(
      async () => {
        await savePfRule({
          id: editId,
          hostId,
          ruleType,
          bindAddress: bindAddress.trim() || '127.0.0.1',
          localPort: Number(localPort) || 0,
          targetHost: ruleType === 'dynamic' ? null : targetHost.trim() || '127.0.0.1',
          targetPort: ruleType === 'dynamic' ? null : Number(targetPort) || 80,
          enabled: true,
          autoStart,
        });
        setModalOpen(false);
        await refresh();
      },
      {
        onError: (msg) => setErrorMsg(msg),
      },
    );
  };

  const handleToggleAutoStart = async (r: PortForwardRuleRecord, nextAuto: boolean) => {
    try {
      await savePfRule({ ...r, autoStart: nextAuto });
      await refresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const handleStart = async (r: PortForwardRuleRecord) => {
    setBusyId(r.id);
    setErrorMsg(null);
    try {
      const auth = socksAuth[r.id];
      const st = await startPfRule(r.id, auth?.user || null, auth?.pass || null);
      onStatesLoaded([st]);
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleStop = async (r: PortForwardRuleRecord) => {
    setBusyId(r.id);
    setErrorMsg(null);
    try {
      const st = await stopPfRule(r.id);
      if (st) onStatesLoaded([st]);
      await refresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusyId(null);
    }
  };

  const hostMap = new Map(hosts.map((h) => [h.id, h]));

  const q = query.trim().toLowerCase();
  const visibleRules = q ? rules.filter((rule) => {
    const host = hostMap.get(rule.hostId);
    return [host?.label, host?.address, rule.ruleType, rule.bindAddress, rule.localPort,
      pfStates[rule.id]?.boundPort, rule.targetHost, rule.targetPort]
      .some((field) => field?.toString().toLowerCase().includes(q));
  }) : rules;

  return (
    <div className="page-shell workbench-page resources-page">
      <div className="page-header">
        <h2>{t('nav.portForwarding')}</h2>
        <Segmented<typeof section>
          ariaLabel={t('nav.portForwarding')}
          value={section}
          onChange={setSection}
          options={[
            { value: 'rules', label: `${t('resources.rules')} (${rules.length})` },
            ...(sessions ? [{ value: 'sessions' as const, label: t('resources.tunnels') }] : []),
            { value: 'kube', label: 'Kubernetes' },
          ]}
        />
        {section === 'rules' && (
          <div className="page-header-actions">
            <button className="btn-secondary" onClick={openNew} disabled={hosts.length === 0}>
              <Plus size={14} /> {t('pf.newRule')}
            </button>
          </div>
        )}
      </div>

      <div className="workbench-body" hidden={section !== 'rules'}>
        <div className="workbench-tools">
          <label className="workbench-search">
            <Search size={14} />
            <input
              type="search"
              value={query}
              aria-label={t('resources.ruleSearch')}
              placeholder={t('resources.ruleSearch')}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
          <span className="resource-count">{visibleRules.length} / {rules.length}</span>
        </div>
        {errorMsg && !modalOpen && <div className="err-box" role="alert">{errorMsg}</div>}

      {visibleRules.length === 0 ? (
        <div className="empty-state muted-text">{t(q ? 'resources.noMatches' : 'pf.empty')}</div>
      ) : (
        <div className="entity-grid" role="list">
          {visibleRules.map((r) => {
            const st = pfStates[r.id];
            const running = st?.status === 'running';
            const host = hostMap.get(r.hostId);
            const nonLoopback = !isLoopback(r.bindAddress);
            const effectivePort = st?.boundPort ?? r.localPort;
            const localDisplay = `${r.bindAddress}:${effectivePort}`;
            const copyAddr =
              r.ruleType === 'dynamic' ? `socks5h://${localDisplay}` : localDisplay;
            return (
              <div key={r.id} className="entity-card" role="listitem">
                <div className="entity-card-main">
                  <div className="entity-card-title">
                    <strong>{host ? `${host.label} (${host.address})` : r.hostId}</strong>
                    <span className="mini-tag">{r.ruleType.toUpperCase()}</span>
                    <span className={`resource-state is-${st?.status ?? 'stopped'}`}>
                      <span className="status-dot" />
                      {running ? t('mcp.running') : st?.status === 'starting' ? t('resources.starting')
                        : st?.status === 'error' ? t('resources.failed') : t('mcp.stopped')}
                    </span>
                  </div>
                  <div className="hop-topology" style={{ marginTop: 4 }}>
                    {r.ruleType === 'dynamic' ? (
                      <>
                        <span className="hop-pill">SOCKS5 {localDisplay}</span>
                        <span className="muted-text">→</span>
                        <span className="hop-pill">{host?.label ?? 'SSH Host'}</span>
                        <span className="muted-text">→</span>
                        <span className="hop-pill">{t('resources.dynamic')}</span>
                      </>
                    ) : r.ruleType === 'local' ? (
                      <>
                        <span className="hop-pill">{t('resources.local')} {localDisplay}</span>
                        <span className="muted-text">→</span>
                        <span className="hop-pill">{host?.label ?? 'SSH Host'}</span>
                        <span className="muted-text">→</span>
                        <span className="hop-pill">
                          {r.targetHost}:{r.targetPort}
                        </span>
                      </>
                    ) : (
                      <>
                        <span className="hop-pill">{t('resources.remote')} {localDisplay}</span>
                        <span className="muted-text">→</span>
                        <span className="hop-pill">{host?.label ?? 'SSH Host'}</span>
                        <span className="muted-text">→</span>
                        <span className="hop-pill">
                          {t('resources.local')} {r.targetHost}:{r.targetPort}
                        </span>
                      </>
                    )}
                  </div>
                  {nonLoopback && (
                    <div className="banner-danger-inline">{t('pf.nonLoopbackWarn')}</div>
                  )}
                  {running && st && (
                    <div className="muted-text mono-xs" style={{ marginTop: 2 }}>
                      {t('resources.connections')} {st.activeConnections} · ↑ {formatBytes(st.bytesTx)} · ↓{' '}
                      {formatBytes(st.bytesRx)}
                    </div>
                  )}
                  {st?.error && <div className="muted-text text-danger">{st.error}</div>}
                  {r.ruleType === 'dynamic' && !running && (
                    <div className="pf-socks-auth-row">
                      <input
                        aria-label={t('pf.socksUser')}
                        placeholder={t('pf.socksUser')}
                        value={socksAuth[r.id]?.user ?? ''}
                        onChange={(e) =>
                          setSocksAuth((prev) => ({
                            ...prev,
                            [r.id]: { user: e.target.value, pass: prev[r.id]?.pass ?? '' },
                          }))
                        }
                      />
                      <input
                        type="password"
                        aria-label={t('pf.socksPass')}
                        placeholder={t('pf.socksPass')}
                        value={socksAuth[r.id]?.pass ?? ''}
                        onChange={(e) =>
                          setSocksAuth((prev) => ({
                            ...prev,
                            [r.id]: { user: prev[r.id]?.user ?? '', pass: e.target.value },
                          }))
                        }
                      />
                    </div>
                  )}
                </div>

                <div className="entity-card-actions">
                  <span title={t('pf.autoStart')} className="resource-auto">
                    {t('resources.autoStart')}
                    <Switch
                      checked={Boolean(r.autoStart)}
                      ariaLabel={`${t('pf.autoStart')}: ${r.bindAddress}:${r.localPort}`}
                      onChange={(next) => void handleToggleAutoStart(r, next)}
                    />
                  </span>
                  <IconButton
                    className="btn-ghost btn-xs"
                    label={t('pf.copyAddr')}
                    title={t('pf.copyAddr')}
                    onClick={async () => {
                      try {
                        await clipboardWriteText(copyAddr);
                        setCopiedId(r.id);
                        window.setTimeout(() => setCopiedId((id) => id === r.id ? null : id), 1400);
                      } catch (err) {
                        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
                      }
                    }}
                  >
                    <Copy size={11} />
                    {copiedId === r.id ? ' ✓' : ''}
                  </IconButton>
                  {running && r.ruleType === 'local' && effectivePort > 0 && (
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      aria-label={t('pf.openBrowser')}
                      title={t('pf.openBrowser')}
                      onClick={() =>
                        void openExternalUrl(
                          `http://${r.bindAddress === '0.0.0.0' ? '127.0.0.1' : r.bindAddress}:${effectivePort}`,
                        )
                      }
                    >
                      <ExternalLink size={11} />
                    </button>
                  )}
                  {running ? (
                    <button
                      className="btn-ghost btn-xs text-danger"
                      disabled={busyId === r.id}
                      onClick={() => void handleStop(r)}
                    >
                      {t('pf.stop')}
                    </button>
                  ) : (
                    <button
                      className="btn-ghost btn-xs resource-action"
                      disabled={busyId === r.id || st?.status === 'starting'}
                      onClick={() => void handleStart(r)}
                    >
                      {t('pf.start')}
                    </button>
                  )}
                  <button className="btn-ghost btn-xs" onClick={() => openEdit(r)}>
                    {t('hosts.edit')}
                  </button>
                  <button
                    className="btn-danger-ghost btn-xs"
                    onClick={() => setDeleteTarget(r)}
                  >
                    {t('hosts.delete')}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      </div>
      {sessions && (
        <div className="workbench-body" hidden={section !== 'sessions'}>
          <SessionTunnelsPanel hosts={hosts} sessions={sessions} t={t} />
        </div>
      )}
      <div className="workbench-body" hidden={section !== 'kube'}>
        <KubePortForwardPanel t={t} />
      </div>

      {modalOpen && (
        <Dialog
          open
          dirty={isRuleDirty}
          closeOnBackdrop={!saveAction.pending}
          closeOnEscape={!saveAction.pending}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setModalOpen(false)}
          ariaLabelledBy="pf-new-rule-modal-title"
          cardClassName="modal-card"
        >
          {(_phase, requestClose) => (
            <>
              <div className="modal-header">
                <h3 id="pf-new-rule-modal-title">{t(editId ? 'resources.ruleEdit' : 'pf.newRule')}</h3>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={t('auth.cancel')}
                  disabled={saveAction.pending}
                  onClick={requestClose}
                >
                  <X size={14} />
                </button>
              </div>
              <form onSubmit={(e) => void handleSave(e)}>
                <div className="modal-body form-grid">
                  {errorMsg && <div className="err-box" role="alert">{errorMsg}</div>}
                  <label className="form-row">
                    <span>{t('pf.host')}</span>
                    <select value={hostId} onChange={(e) => setHostId(e.target.value)} required>
                      <option value="">—</option>
                      {hosts.map((h) => (
                        <option key={h.id} value={h.id}>
                          {h.label} ({h.address}:{h.port})
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="form-row">
                    <span>{t('pf.type')}</span>
                    <select
                      value={ruleType}
                      onChange={(e) =>
                        setRuleType(e.target.value as 'local' | 'remote' | 'dynamic')
                      }
                    >
                      <option value="local">{t('pf.typeLocal')}</option>
                      <option value="remote">{t('pf.typeRemote')}</option>
                      <option value="dynamic">{t('pf.typeDynamic')}</option>
                    </select>
                  </label>

                  <div className="form-split-2">
                    <label className="form-row">
                      <span>{t('pf.bindAddr')}</span>
                      <input
                        value={bindAddress}
                        onChange={(e) => setBindAddress(e.target.value)}
                        placeholder="127.0.0.1"
                      />
                    </label>
                    <label className="form-row">
                      <span>{t('pf.localPort')}</span>
                      <input
                        type="number"
                        min={0}
                        max={65535}
                        value={localPort}
                        onChange={(e) => setLocalPort(Number(e.target.value))}
                      />
                    </label>
                  </div>

                  {!isLoopback(bindAddress) && (
                    <div className="banner-danger-inline">{t('pf.nonLoopbackWarn')}</div>
                  )}

                  {ruleType !== 'dynamic' && (
                    <div className="form-split-2">
                      <label className="form-row">
                        <span>{t('pf.targetHost')}</span>
                        <input
                          value={targetHost}
                          onChange={(e) => setTargetHost(e.target.value)}
                          placeholder="127.0.0.1"
                          required
                        />
                      </label>
                      <label className="form-row">
                        <span>{t('pf.targetPort')}</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={targetPort}
                          onChange={(e) => setTargetPort(Number(e.target.value))}
                          required
                        />
                      </label>
                    </div>
                  )}

                  <SettingRow label={t('pf.autoStart')}>
                    {(labelId) => (
                      <Switch checked={autoStart} ariaLabelledBy={labelId} onChange={setAutoStart} />
                    )}
                  </SettingRow>
                </div>
                <div className="modal-footer">
                  <button
                    type="button"
                    className="btn-ghost"
                    disabled={saveAction.pending}
                    onClick={requestClose}
                  >
                    {t('auth.cancel')}
                  </button>
                  <button type="submit" className="btn-primary" disabled={saveAction.pending}>
                    {saveAction.pending ? t('common.saving') : t('settings.save')}
                  </button>
                </div>
              </form>
            </>
          )}
        </Dialog>
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('confirm.deleteTitle')}
        message={t('confirm.deleteIrreversible')}
        targetSummary={
          deleteTarget ? (
            <div className="diff-row mono-xs">
              <strong>
                {deleteTarget.ruleType.toUpperCase()} {deleteTarget.bindAddress}:{deleteTarget.localPort}
              </strong>
              <span className="muted-text">
                {hostMap.get(deleteTarget.hostId)?.label ?? deleteTarget.hostId}
              </span>
            </div>
          ) : null
        }
        confirmLabel={t('hosts.delete')}
        pendingLabel={t('confirm.deleting')}
        cancelLabel={t('auth.cancel')}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return;
          setErrorMsg(null);
          await deletePfRule(deleteTarget.id);
          setDeleteTarget(null);
          await refresh();
        }}
      />
    </div>
  );
};
