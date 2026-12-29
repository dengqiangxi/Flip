import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { Check, Copy, ExternalLink, RefreshCw, Server, Square } from 'lucide-react';
import type {
  ContainerTarget,
  KubeContextInfo,
  KubePortForwardInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { extractIpcErrorMessage, useAsyncAction } from '../lib/actionGuard';
import {
  clipboardWriteText,
  discoverContainers,
  kubePfList,
  kubePfStart,
  kubePfStop,
  listKubeContexts,
  onKubePfChanged,
  openExternalUrl,
} from '../lib/ipc';
import { IconButton, InlineBanner } from './ui/Controls';

interface KubePortForwardPanelProps {
  t: (key: I18nKey) => string;
  onNotify?: (message: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

export const KubePortForwardPanel: React.FC<KubePortForwardPanelProps> = ({
  t,
  onNotify,
}) => {
  const baseId = useId();
  const [kubectlAvailable, setKubectlAvailable] = useState<boolean>(true);
  const [contexts, setContexts] = useState<KubeContextInfo[]>([]);
  const [selectedContext, setSelectedContext] = useState<string>('');
  const [pods, setPods] = useState<ContainerTarget[]>([]);
  const [podsLoading, setPodsLoading] = useState(false);
  const [forwards, setForwards] = useState<KubePortForwardInfo[]>([]);
  const [selectedPodId, setSelectedPodId] = useState<string>('');
  const [namespace, setNamespace] = useState<string>('default');
  const [resource, setResource] = useState<string>('');
  const [localPort, setLocalPort] = useState<string>('0');
  const [remotePort, setRemotePort] = useState<string>('8080');
  const [bindAddress, setBindAddress] = useState<string>('127.0.0.1');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busyStopId, setBusyStopId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const startAction = useAsyncAction({ key: 'kube-pf-start' });
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refreshPods = useCallback(async (ctx: string) => {
    setPodsLoading(true);
    try {
      const res = await discoverContainers(ctx || null);
      if (!mountedRef.current) return;
      setKubectlAvailable(Boolean(res?.kubectlAvailable));
      const targets = Array.isArray(res?.targets) ? res.targets : [];
      setPods(targets.filter((ct) => ct.runtime === 'k8s'));
    } catch (err) {
      if (!mountedRef.current) return;
      setErrorMsg(extractIpcErrorMessage(err));
    } finally {
      if (mountedRef.current) setPodsLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;

    void Promise.all([listKubeContexts(), kubePfList()])
      .then(([ctxRes, list]) => {
        if (!active) return;
        setKubectlAvailable(Boolean(ctxRes?.kubectlAvailable));
        setContexts(Array.isArray(ctxRes?.contexts) ? ctxRes.contexts : []);
        const initialCtx = typeof ctxRes?.currentContext === 'string' ? ctxRes.currentContext : '';
        setSelectedContext(initialCtx);
        setForwards(Array.isArray(list) ? list : []);
        if (ctxRes?.kubectlAvailable) {
          void refreshPods(initialCtx);
        }
      })
      .catch((err) => {
        if (!active) return;
        setErrorMsg(extractIpcErrorMessage(err));
      });

    void onKubePfChanged((list) => {
      if (!active || !Array.isArray(list)) return;
      setForwards(list);
    })
      .then((fn) => {
        if (!active) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, [refreshPods]);

  const selectedPod = useMemo(
    () => pods.find((p) => p.id === selectedPodId) ?? null,
    [pods, selectedPodId],
  );

  const handleSelectPod = (podId: string) => {
    setSelectedPodId(podId);
    const pod = pods.find((p) => p.id === podId);
    if (!pod) return;
    setNamespace(pod.namespace || 'default');
    setResource(`pod/${pod.name}`);
    if (pod.ports && pod.ports.length > 0) {
      setRemotePort(String(pod.ports[0]));
    }
  };

  const handleContextChange = (nextCtx: string) => {
    setSelectedContext(nextCtx);
    setSelectedPodId('');
    void refreshPods(nextCtx);
  };

  const handleStart = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg(null);
    const resTrim = resource.trim();
    const nsTrim = namespace.trim() || 'default';
    const rPort = Number.parseInt(remotePort, 10);
    const lPort = localPort.trim() === '' ? 0 : Number.parseInt(localPort, 10);
    if (!resTrim || !Number.isFinite(rPort) || rPort < 1 || rPort > 65535) {
      setErrorMsg('Provide a valid Pod/Service resource and remote port (1–65535).');
      return;
    }
    if (!Number.isFinite(lPort) || lPort < 0 || lPort > 65535) {
      setErrorMsg('Local port must be 0 (auto) or 1–65535.');
      return;
    }
    void startAction.run(
      async () => {
        const started = await kubePfStart({
          context: selectedContext || null,
          namespace: nsTrim,
          resource: resTrim,
          bindAddress: bindAddress.trim() || '127.0.0.1',
          localPort: lPort,
          remotePort: rPort,
        });
        if (!mountedRef.current) return;
        setForwards((prev) => [started, ...prev.filter((item) => item.id !== started.id)]);
        onNotify?.(t('k8s.pfStartedToast'), 'ok');
      },
      { onError: (msg) => setErrorMsg(msg) },
    );
  };

  const handleStop = async (id: string) => {
    setBusyStopId(id);
    setErrorMsg(null);
    try {
      await kubePfStop(id);
      if (!mountedRef.current) return;
      setForwards((prev) => prev.filter((item) => item.id !== id));
      onNotify?.(t('k8s.pfStoppedToast'), 'info');
    } catch (err) {
      if (!mountedRef.current) return;
      setErrorMsg(extractIpcErrorMessage(err));
    } finally {
      if (mountedRef.current) setBusyStopId(null);
    }
  };

  const visibleForwards = forwards.filter((f) => f.status !== 'stopped');

  return (
    <section
      className="info-card"
      style={{ marginTop: 18, display: 'flex', flexDirection: 'column', gap: 12 }}
      aria-labelledby={`${baseId}-title`}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <h3
            id={`${baseId}-title`}
            style={{ margin: 0, fontSize: 14, display: 'flex', alignItems: 'center', gap: 6 }}
          >
            <Server size={14} aria-hidden="true" />
            <span>{t('k8s.pfTitle')}</span>
          </h3>
          <p className="muted-text" style={{ margin: '4px 0 0', fontSize: 12 }}>
            {t('k8s.pfSubtitle')}
          </p>
        </div>
        <button
          type="button"
          className="btn-secondary btn-xs"
          disabled={podsLoading || !kubectlAvailable}
          onClick={() => void refreshPods(selectedContext)}
        >
          <RefreshCw size={12} className={podsLoading ? 'spin' : ''} aria-hidden="true" />
          <span style={{ marginLeft: 4 }}>{t('k8s.pfRefreshPods')}</span>
        </button>
      </div>

      {!kubectlAvailable && (
        <InlineBanner tone="warn">{t('k8s.kubectlMissing')}</InlineBanner>
      )}
      {errorMsg && <InlineBanner tone="error">{errorMsg}</InlineBanner>}

      <form
        onSubmit={handleStart}
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
          gap: 8,
          alignItems: 'end',
        }}
      >
        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-ctx`}>{t('k8s.contextLabel')}</label>
          <select
            id={`${baseId}-ctx`}
            className="ui-select ui-select-sm"
            value={selectedContext}
            disabled={!kubectlAvailable || startAction.pending}
            onChange={(e) => handleContextChange(e.target.value)}
          >
            <option value="">{t('k8s.contextDefault')}</option>
            {contexts.map((c) => (
              <option key={c.name} value={c.name}>
                {c.name}
                {c.isCurrent ? ' *' : ''}
              </option>
            ))}
          </select>
        </div>

        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-pod`}>{t('k8s.pfPodSelect')}</label>
          <select
            id={`${baseId}-pod`}
            className="ui-select ui-select-sm"
            value={selectedPodId}
            disabled={!kubectlAvailable || podsLoading || startAction.pending}
            onChange={(e) => handleSelectPod(e.target.value)}
          >
            <option value="">—</option>
            {pods.map((p) => (
              <option key={p.id} value={p.id}>
                {p.namespace ? `${p.namespace}/` : ''}
                {p.name}
              </option>
            ))}
          </select>
        </div>

        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-ns`}>{t('k8s.pfNamespace')}</label>
          <input
            id={`${baseId}-ns`}
            className="ui-input ui-input-sm mono-xs"
            value={namespace}
            disabled={!kubectlAvailable || startAction.pending}
            onChange={(e) => setNamespace(e.target.value)}
            placeholder="default"
          />
        </div>

        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-res`}>{t('k8s.pfPodSelect')}</label>
          <input
            id={`${baseId}-res`}
            className="ui-input ui-input-sm mono-xs"
            value={resource}
            disabled={!kubectlAvailable || startAction.pending}
            onChange={(e) => setResource(e.target.value)}
            placeholder={t('k8s.pfResourcePlaceholder')}
          />
        </div>

        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-rport`}>{t('k8s.pfRemotePort')}</label>
          <input
            id={`${baseId}-rport`}
            type="number"
            min={1}
            max={65535}
            className="ui-input ui-input-sm mono-xs"
            value={remotePort}
            disabled={!kubectlAvailable || startAction.pending}
            onChange={(e) => setRemotePort(e.target.value)}
          />
        </div>

        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-lport`}>{t('k8s.pfLocalPort')}</label>
          <input
            id={`${baseId}-lport`}
            type="number"
            min={0}
            max={65535}
            className="ui-input ui-input-sm mono-xs"
            value={localPort}
            disabled={!kubectlAvailable || startAction.pending}
            onChange={(e) => setLocalPort(e.target.value)}
          />
        </div>

        <div className="form-row" style={{ margin: 0 }}>
          <label htmlFor={`${baseId}-bind`}>{t('k8s.pfBindAddr')}</label>
          <input
            id={`${baseId}-bind`}
            className="ui-input ui-input-sm mono-xs"
            value={bindAddress}
            disabled={!kubectlAvailable || startAction.pending}
            onChange={(e) => setBindAddress(e.target.value)}
          />
        </div>

        <div>
          <button
            type="submit"
            className="btn-primary btn-sm"
            style={{ width: '100%' }}
            disabled={!kubectlAvailable || startAction.pending || !resource.trim()}
          >
            {startAction.pending ? t('k8s.pfStarting') : t('k8s.pfStart')}
          </button>
        </div>
      </form>

      {selectedPod && selectedPod.ports && selectedPod.ports.length > 0 && (
        <div className="tag-filter-row" style={{ gap: 6 }}>
          <span className="muted-text" style={{ fontSize: 11 }}>
            {t('k8s.pfRemotePort')}:
          </span>
          {selectedPod.ports.map((p) => (
            <button
              key={p}
              type="button"
              className="btn-ghost btn-xs mono-xs"
              onClick={() => setRemotePort(String(p))}
            >
              :{p}
            </button>
          ))}
        </div>
      )}

      {visibleForwards.length === 0 ? (
        <div className="muted-text" style={{ fontSize: 12, padding: '6px 0' }}>
          {t('k8s.pfEmpty')}
        </div>
      ) : (
        <div className="entity-grid">
          {visibleForwards.map((fw) => {
            const running = fw.status === 'running';
            const localDisplay = `${fw.bindAddress}:${fw.localPort}`;
            return (
              <div key={fw.id} className="entity-card">
                <div className="entity-card-main">
                  <div className="entity-card-title">
                    <span
                      className={`status-dot ${running ? 'dot-running' : 'dot-stopped'}`}
                    />
                    <span className="pill-badge">K8S</span>
                    <strong className="mono-xs">
                      {fw.namespace}/{fw.resource}
                    </strong>
                    {fw.context && <span className="mini-tag">ctx: {fw.context}</span>}
                  </div>
                  <div className="hop-topology" style={{ marginTop: 4 }}>
                    <span className="hop-pill">Local {localDisplay}</span>
                    <span className="muted-text">→</span>
                    <span className="hop-pill">
                      {fw.resource}:{fw.remotePort}
                    </span>
                  </div>
                  {fw.nonLoopbackWarning && (
                    <div className="banner-danger-inline">{t('k8s.pfNonLoopbackWarn')}</div>
                  )}
                  {fw.error && <div className="muted-text text-danger">{fw.error}</div>}
                </div>

                <div className="entity-card-actions">
                  <IconButton
                    className="btn-ghost btn-xs"
                    label={t('k8s.pfCopyAddr')}
                    title={t('k8s.pfCopyAddr')}
                    onClick={() => {
                      void clipboardWriteText(localDisplay);
                      setCopiedId(fw.id);
                      onNotify?.(t('k8s.pfCopiedToast'), 'ok');
                      window.setTimeout(() => setCopiedId(null), 1400);
                    }}
                  >
                    {copiedId === fw.id ? <Check size={11} /> : <Copy size={11} />}
                  </IconButton>
                  {running && fw.localPort > 0 && (
                    <IconButton
                      className="btn-secondary btn-xs"
                      label={t('k8s.pfOpenBrowser')}
                      title={t('k8s.pfOpenBrowser')}
                      onClick={() =>
                        void openExternalUrl(
                          `http://${fw.bindAddress === '0.0.0.0' ? '127.0.0.1' : fw.bindAddress}:${fw.localPort}`,
                        )
                      }
                    >
                      <ExternalLink size={11} />
                    </IconButton>
                  )}
                  <button
                    type="button"
                    className="btn-danger btn-xs"
                    disabled={busyStopId === fw.id}
                    onClick={() => void handleStop(fw.id)}
                  >
                    <Square size={10} style={{ marginRight: 3 }} aria-hidden="true" />
                    {t('k8s.pfStop')}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
