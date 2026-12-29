import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Database,
  ExternalLink,
  Radar,
  RefreshCw,
  X,
} from 'lucide-react';
import type {
  EphemeralForwardInfo,
  HostRecord,
  ServicesDatabaseEngine,
  ServicesDatabaseView,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { extractIpcErrorMessage, useAsyncAction } from '../lib/actionGuard';
import {
  clipboardWriteText,
  listSessionEphemeralForwards,
  onEphemeralPfChanged,
  openExternalUrl,
  servicesDatabase,
  startEphemeralLocalForward,
  stopEphemeralLocalForward,
} from '../lib/ipc';
import { discoverSessionListeners, type DiscoveredListener } from '../lib/portDiscovery';
import { IconButton, InlineBanner } from './ui/Controls';

interface SessionTunnelsPanelProps {
  hosts: HostRecord[];
  sessions: Record<string, SessionInfo>;
  t: (key: I18nKey) => string;
}

interface TunnelDbInspectorProps {
  forward: EphemeralForwardInfo;
  panelId: string;
  t: (key: I18nKey) => string;
}

const TunnelDbInspector: React.FC<TunnelDbInspectorProps> = ({ forward, panelId, t }) => {
  const defaultEngine: ServicesDatabaseEngine =
    forward.remotePort === 6379
      ? 'redis'
      : forward.remotePort === 3306
        ? 'mysql'
        : 'postgres';
  const [engine, setEngine] = useState<ServicesDatabaseEngine>(defaultEngine);
  const [view, setView] = useState<ServicesDatabaseView>('catalog');
  const [result, setResult] = useState<string | null>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const { pending, error, run, clearError } = useAsyncAction();
  const baseId = useId();
  const isWindows = typeof navigator !== 'undefined' && /^Win/i.test(navigator.platform);

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const password = passwordRef.current?.value ?? '';
    if (passwordRef.current) passwordRef.current.value = '';
    const username = isWindows ? '' : String(fields.get('username') ?? '');
    const database = isWindows || engine === 'redis' ? '' : String(fields.get('database') ?? '');

    void run(async () => {
      setResult(null);
      const output = await servicesDatabase({
        sessionId: forward.sessionId,
        ruleId: forward.ruleId,
        engine,
        view,
        username,
        database,
        password,
      });
      setResult(output);
    });
  };

  return (
    <div id={panelId} className="pf-db-inspector">
      <form className="pf-db-form" autoComplete="off" onSubmit={handleSubmit}>
        <div className="pf-db-controls">
          <div className="pf-db-field">
            <label htmlFor={`${baseId}-engine`}>{t('pf.dbEngine')}</label>
            <select
              id={`${baseId}-engine`}
              name="engine"
              className="ui-select ui-select-sm"
              value={engine}
              disabled={pending}
              onChange={(e) => {
                setEngine(e.target.value as ServicesDatabaseEngine);
                setResult(null);
                clearError();
              }}
            >
              <option value="postgres">PostgreSQL</option>
              <option value="mysql">MySQL</option>
              <option value="redis">Redis</option>
            </select>
          </div>

          <div className="pf-db-field">
            <label htmlFor={`${baseId}-view`}>{t('pf.dbView')}</label>
            <select
              id={`${baseId}-view`}
              name="view"
              className="ui-select ui-select-sm"
              value={view}
              disabled={pending}
              onChange={(e) => {
                setView(e.target.value as ServicesDatabaseView);
                setResult(null);
                clearError();
              }}
            >
              <option value="catalog">
                {engine === 'redis' ? t('pf.dbViewKeyspace') : t('pf.dbViewCatalog')}
              </option>
              <option value="status">
                {engine === 'redis' ? t('pf.dbViewMemory') : t('pf.dbViewStatus')}
              </option>
            </select>
          </div>

          {!isWindows && (
            <>
              <div className="pf-db-field">
                <label htmlFor={`${baseId}-user`}>{t('pf.dbUsername')}</label>
                <input
                  key={`${engine}-user`}
                  id={`${baseId}-user`}
                  name="username"
                  type="text"
                  className="ui-input ui-input-sm"
                  required={engine !== 'redis'}
                  disabled={pending}
                  maxLength={128}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
              </div>

              {engine !== 'redis' && (
                <div className="pf-db-field">
                  <label htmlFor={`${baseId}-db`}>{t('pf.dbName')}</label>
                  <input
                    key={`${engine}-db`}
                    id={`${baseId}-db`}
                    name="database"
                    type="text"
                    className="ui-input ui-input-sm"
                    required
                    disabled={pending}
                    maxLength={128}
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                  />
                </div>
              )}

              <div className="pf-db-field">
                <label htmlFor={`${baseId}-pass`}>{t('pf.dbPassword')}</label>
                <input
                  key={`${engine}-pass`}
                  ref={passwordRef}
                  id={`${baseId}-pass`}
                  name="password"
                  type="password"
                  className="ui-input ui-input-sm"
                  disabled={pending}
                  maxLength={1024}
                  autoComplete="new-password"
                />
              </div>
            </>
          )}

          <div className="pf-db-submit">
            <button type="submit" className="btn-primary btn-xs" disabled={pending}>
              {pending
                ? t('pf.dbRunning')
                : isWindows
                  ? t('pf.dbShowQuery')
                  : t('pf.dbRunInspect')}
            </button>
          </div>
        </div>

        <p className="muted-text pf-db-hint">
          {isWindows ? t('pf.dbWindowsHint') : t('pf.dbUnixHint')}
        </p>
      </form>

      {error && <InlineBanner tone="error">{error}</InlineBanner>}

      {result !== null && (
        <pre className="pf-db-output">{result || t('pf.dbEmptyResult')}</pre>
      )}
    </div>
  );
};

interface ActiveSessionDiscoveryProps {
  session: SessionInfo;
  hostId: string;
  t: (key: I18nKey) => string;
}

const ActiveSessionDiscovery: React.FC<ActiveSessionDiscoveryProps> = ({
  session,
  hostId,
  t,
}) => {
  const { sessionId, sshConnEpoch } = session;
  const [listeners, setListeners] = useState<DiscoveredListener[] | null>(null);
  const [forwards, setForwards] = useState<EphemeralForwardInfo[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [expandedRuleId, setExpandedRuleId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const { pending, error, run } = useAsyncAction();
  const baseId = useId();

  useEffect(() => {
    let active = true;
    const handleFail = (err: unknown) => {
      if (active) {
        setForwards([]);
        setLoadError(extractIpcErrorMessage(err));
      }
    };

    void listSessionEphemeralForwards(sessionId)
      .then((rows) => {
        if (!active) return;
        setForwards(
          rows.filter(
            (f) =>
              f.hostId === hostId &&
              f.sessionId === sessionId &&
              (sshConnEpoch == null || f.sshConnEpoch === sshConnEpoch),
          ),
        );
        setLoadError(null);
      })
      .catch(handleFail);

    const listenPromise = onEphemeralPfChanged((changedSessionId) => {
      if (active && changedSessionId === sessionId) {
        setRefreshTick((n) => n + 1);
      }
    }).catch(handleFail);

    return () => {
      active = false;
      void listenPromise.then((unlisten) => unlisten?.());
    };
  }, [hostId, sessionId, sshConnEpoch, refreshTick]);

  const handleScan = () => {
    void run(async () => {
      setListeners(null);
      const found = await discoverSessionListeners(sessionId, hostId);
      setListeners(found);
    });
  };

  const handleStartForward = (listener: DiscoveredListener) => {
    void run(async () => {
      await startEphemeralLocalForward(sessionId, listener.host, listener.port);
      setRefreshTick((n) => n + 1);
    });
  };

  const handleStopForward = (ruleId: string) => {
    void run(async () => {
      await stopEphemeralLocalForward(ruleId);
      setExpandedRuleId((cur) => (cur === ruleId ? null : cur));
      setRefreshTick((n) => n + 1);
    });
  };

  const activeError = error || loadError;

  return (
    <div className="pf-session-discovery-body">
      <div className="pf-discovery-actions">
        <button
          type="button"
          className="btn-primary btn-xs"
          disabled={pending}
          onClick={handleScan}
        >
          <Radar size={12} aria-hidden="true" />
          <span>{pending ? t('pf.scanningListeners') : t('pf.scanListeners')}</span>
        </button>
        <button
          type="button"
          className="btn-secondary btn-xs"
          disabled={pending}
          onClick={() => setRefreshTick((n) => n + 1)}
        >
          <RefreshCw size={12} aria-hidden="true" />
          <span>{t('pf.refreshTunnels')}</span>
        </button>
      </div>

      {activeError && <InlineBanner tone="error">{activeError}</InlineBanner>}

      {listeners !== null && (
        <div className="pf-listener-chips" role="group" aria-label={t('pf.scanListeners')}>
          {listeners.length === 0 ? (
            <span className="muted-text">{t('pf.noListenersFound')}</span>
          ) : (
            listeners.map((listener) => {
              const alreadyForwarded = forwards.some(
                (f) => f.remoteHost === listener.host && f.remotePort === listener.port,
              );
              const targetLabel = `${listener.host === '::1' ? '[::1]:' : ''}${listener.port}`;
              return (
                <button
                  key={`${listener.host}:${listener.port}`}
                  type="button"
                  className={`btn-secondary btn-xs pf-listener-chip ${alreadyForwarded ? 'is-forwarded' : ''}`}
                  disabled={pending || alreadyForwarded}
                  onClick={() => handleStartForward(listener)}
                >
                  {alreadyForwarded && <Check size={11} aria-hidden="true" />}
                  <span>
                    {alreadyForwarded ? t('pf.forwarded') : t('pf.forwardPort')} {targetLabel}
                  </span>
                  {listener.hint && <span className="pill-badge">{listener.hint}</span>}
                </button>
              );
            })
          )}
        </div>
      )}

      <div className="pf-ephemeral-section">
        <div className="pf-ephemeral-subhead">
          <span>
            {t('pf.activeEphemeralTitle')} ({forwards.length})
          </span>
        </div>

        {forwards.length === 0 ? (
          <div className="muted-text pf-ephemeral-empty">{t('pf.noEphemeralTunnels')}</div>
        ) : (
          <div className="pf-ephemeral-list">
            {forwards.map((fw) => {
              const localAddr = `127.0.0.1:${fw.localPort}`;
              const remoteAddr = `${fw.remoteHost === '::1' ? '[::1]' : fw.remoteHost}:${fw.remotePort}`;
              const dbOpen = expandedRuleId === fw.ruleId;
              const panelId = `${baseId}-db-${fw.ruleId}`;
              return (
                <div key={fw.ruleId} className="pf-ephemeral-card">
                  <div className="pf-ephemeral-row">
                    <div className="hop-topology">
                      <span className="status-dot dot-running" />
                      <span className="hop-pill mono-xs">{localAddr}</span>
                      <span className="muted-text" aria-hidden="true">
                        →
                      </span>
                      <span className="hop-pill mono-xs">{remoteAddr}</span>
                    </div>

                    <div className="entity-card-actions">
                      <IconButton
                        className="btn-ghost btn-xs"
                        label={`${t('pf.ephemeralCopy')}: ${localAddr}`}
                        title={t('pf.ephemeralCopy')}
                        onClick={() => {
                          void clipboardWriteText(localAddr).then(() => {
                            setCopiedId(fw.ruleId);
                            window.setTimeout(() => setCopiedId(null), 1400);
                          });
                        }}
                      >
                        {copiedId === fw.ruleId ? <Check size={11} /> : <Copy size={11} />}
                      </IconButton>

                      <IconButton
                        className="btn-secondary btn-xs"
                        label={`${t('pf.ephemeralOpen')}: ${localAddr}`}
                        title={t('pf.ephemeralOpen')}
                        onClick={() => void openExternalUrl(`http://${localAddr}`)}
                      >
                        <ExternalLink size={11} />
                      </IconButton>

                      <button
                        type="button"
                        className={`btn-secondary btn-xs ${dbOpen ? 'is-active' : ''}`}
                        aria-expanded={dbOpen}
                        aria-controls={panelId}
                        onClick={() => setExpandedRuleId(dbOpen ? null : fw.ruleId)}
                      >
                        <Database size={11} aria-hidden="true" />
                        <span>{t('pf.inspectDb')}</span>
                      </button>

                      <button
                        type="button"
                        className="btn-danger-ghost btn-xs"
                        disabled={pending}
                        aria-label={`${t('pf.ephemeralStop')}: ${localAddr}`}
                        onClick={() => handleStopForward(fw.ruleId)}
                      >
                        <X size={11} aria-hidden="true" />
                        <span>{t('pf.ephemeralStop')}</span>
                      </button>
                    </div>
                  </div>

                  {dbOpen && <TunnelDbInspector forward={fw} panelId={panelId} t={t} />}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

export const SessionTunnelsPanel: React.FC<SessionTunnelsPanelProps> = ({
  hosts,
  sessions,
  t,
}) => {
  const selectId = useId();
  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  const activeSshSessions = useMemo(
    () =>
      Object.values(sessions).filter(
        (s) =>
          s.kind === 'ssh' &&
          s.state === 'running' &&
          !s.privateMode &&
          typeof s.hostId === 'string' &&
          s.hostId.length > 0,
      ),
    [sessions],
  );

  const [selectedSessionId, setSelectedSessionId] = useState<string>('');
  const selectedSession =
    activeSshSessions.find((s) => s.sessionId === selectedSessionId) ??
    activeSshSessions[0] ??
    null;

  return (
    <section className="pf-discovery-panel">
      <div className="pf-discovery-head">
        <div>
          <h3>{t('pf.sessionDiscoveryTitle')}</h3>
          <p className="muted-text pf-discovery-desc">{t('pf.sessionDiscoveryDesc')}</p>
        </div>
        {activeSshSessions.length > 0 && (
          <div className="pf-session-picker">
            <label htmlFor={selectId}>{t('pf.selectSession')}</label>
            <select
              id={selectId}
              className="ui-select ui-select-sm"
              value={selectedSession?.sessionId ?? ''}
              onChange={(e) => setSelectedSessionId(e.target.value)}
            >
              {activeSshSessions.map((s) => {
                const host = s.hostId ? hostMap.get(s.hostId) : undefined;
                const label = host ? `${host.label} (${host.address})` : s.title;
                return (
                  <option key={s.sessionId} value={s.sessionId}>
                    {label} · {s.sessionId.slice(-6)}
                  </option>
                );
              })}
            </select>
          </div>
        )}
      </div>

      {!selectedSession || !selectedSession.hostId ? (
        <div className="muted-text pf-ephemeral-empty">{t('pf.noActiveSessions')}</div>
      ) : (
        <ActiveSessionDiscovery
          key={`${selectedSession.sessionId}:${selectedSession.sshConnEpoch ?? ''}`}
          session={selectedSession}
          hostId={selectedSession.hostId}
          t={t}
        />
      )}
    </section>
  );
};
