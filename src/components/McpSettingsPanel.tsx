import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, RefreshCw, ShieldCheck, Wrench, X, XCircle } from 'lucide-react';
import {
  ALL_MCP_SCOPES,
  type AppSettings,
  type FlipErrorPayload,
  type GroupRecord,
  type HostRecord,
  type McpAuditLogRecord,
  type McpClientConfigPreview,
  type McpClientConfigSnippet,
  type McpClientInstallState,
  type McpClientInstallStatus,
  type McpClientPolicyPatch,
  type McpClientRecord,
  type McpHandshakeReport,
  type McpServerHealthReport,
  type McpServerRecord,
  type McpServerRuntimeStatus,
  type McpSettings,
  type ProdAccessPolicy,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  MCP_POLICY_PRESETS,
  buildPolicyPatchFromPreset,
  detectMatchingMcpPreset,
  type McpPolicyPreset,
} from '../lib/mcpPresets';
import { FormField, InlineBanner, SettingRow, Switch } from './ui/Controls';
import {
  clipboardWriteText,
  deleteNamedSecret,
  listGroups,
  listHosts,
  listSecretNames,
  mcpApplyClientConfig,
  mcpClearAuditLogs,
  mcpDeleteServer,
  mcpExportServersJson,
  mcpGenerateClientConfig,
  mcpGetStatus,
  mcpHealthCheckServer,
  mcpImportServersJson,
  mcpInspectClientConfigs,
  mcpListAuditLogs,
  mcpListClients,
  mcpListServers,
  mcpPreviewClientConfigApply,
  mcpRevokeClient,
  mcpSaveServer,
  mcpTestHandshake,
  mcpUpdateClientPolicy,
  mcpUpdateClientScopes,
  setNamedSecret,
} from '../lib/ipc';

export const DEFAULT_MCP_SETTINGS: McpSettings = {
  serverEnabled: false,
  autoLaunch: false,
  approvalTimeoutSecs: 60,
  maxOutputLines: 2000,
  maxOutputBytes: 262144,
  maxSftpReadBytes: 1048576,
  commandTimeoutSecs: 30,
  exposeConfigTools: false,
  approvalPolicy: 'smart',
  autoSplitSameGroup: true,
};

interface McpSettingsPanelProps {
  draft: AppSettings;
  t: (key: I18nKey) => string;
  onCommitSettings: (next: AppSettings) => Promise<void>;
}

export const McpSettingsPanel: React.FC<McpSettingsPanelProps> = ({
  draft,
  t,
  onCommitSettings,
}) => {
  const mcp = { ...DEFAULT_MCP_SETTINGS, ...(draft.mcp ?? {}) };

  const [status, setStatus] = useState<McpServerRuntimeStatus | null>(null);
  const [showToken, setShowToken] = useState(false);
  const [snippetClient, setSnippetClient] = useState<
    'claude' | 'cursor' | 'codex' | 'vscode' | 'antigravity'
  >('claude');
  const [snippet, setSnippet] = useState<McpClientConfigSnippet | null>(null);
  const [clients, setClients] = useState<McpClientRecord[]>([]);
  const [servers, setServers] = useState<McpServerRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<McpAuditLogRecord[]>([]);
  const [secretNames, setSecretNames] = useState<string[]>([]);
  const [healthReports, setHealthReports] = useState<Record<string, McpServerHealthReport>>({});
  const [checkingId, setCheckingId] = useState<string | null>(null);

  // Add external MCP server form
  const [srvName, setSrvName] = useState('');
  const [srvTransport, setSrvTransport] = useState<'stdio' | 'streamable_http'>('stdio');
  const [srvCommand, setSrvCommand] = useState('');
  const [srvArgs, setSrvArgs] = useState('');
  const [srvEnvJson, setSrvEnvJson] = useState('{}');
  const [srvUrl, setSrvUrl] = useState('');
  const [srvAuthRef, setSrvAuthRef] = useState('');
  const [srvEnabled, setSrvEnabled] = useState(true);

  // Import/export JSON
  const [jsonPanelOpen, setJsonPanelOpen] = useState(false);
  const [serversJsonText, setServersJsonText] = useState('');

  // Vault write-only named secret form
  const [newSecretName, setNewSecretName] = useState('');
  const [newSecretValue, setNewSecretValue] = useState('');

  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [hosts, setHosts] = useState<HostRecord[]>([]);
  const [groups, setGroups] = useState<GroupRecord[]>([]);
  const [expandedPolicyClientId, setExpandedPolicyClientId] = useState<string | null>(null);
  const [clientConfigs, setClientConfigs] = useState<McpClientInstallStatus[]>([]);
  const [inspectingConfigs, setInspectingConfigs] = useState(false);
  const [configPreview, setConfigPreview] = useState<{
    preview: McpClientConfigPreview;
    remove: boolean;
  } | null>(null);
  const [applyingConfigClient, setApplyingConfigClient] = useState<string | null>(null);
  const [showManualSnippet, setShowManualSnippet] = useState(false);
  const [handshakeReport, setHandshakeReport] = useState<McpHandshakeReport | null>(null);
  const [testingHandshake, setTestingHandshake] = useState(false);
  const [applyingPresetClientId, setApplyingPresetClientId] = useState<string | null>(null);

  const refreshClientConfigs = useCallback(async () => {
    setInspectingConfigs(true);
    try {
      const cfgs = await mcpInspectClientConfigs();
      setClientConfigs(cfgs);
    } catch {
      // Ignore inspection errors in mock/unit environments without fs access
    } finally {
      setInspectingConfigs(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [st, cl, sv, au, sec, hs, gs] = await Promise.all([
        mcpGetStatus(),
        mcpListClients(),
        mcpListServers(),
        mcpListAuditLogs(100),
        listSecretNames(),
        listHosts(),
        listGroups(),
      ]);
      setStatus(st);
      setClients(cl);
      setServers(sv);
      setAuditLogs(au);
      setSecretNames(sec);
      setHosts(hs);
      setGroups(gs);
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
    void refreshClientConfigs();
  }, [refreshClientConfigs]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    void mcpGenerateClientConfig(snippetClient)
      .then(setSnippet)
      .catch((e) => setErr((e as FlipErrorPayload)?.detail || String(e)));
  }, [snippetClient]);

  const updateMcp = async (patch: Partial<McpSettings>) => {
    setErr(null);
    await onCommitSettings({
      ...draft,
      mcp: { ...mcp, ...patch },
    });
    void mcpGetStatus().then(setStatus);
  };

  const handleRunHandshakeTest = async () => {
    setErr(null);
    setTestingHandshake(true);
    try {
      const rep = await mcpTestHandshake();
      setHandshakeReport(rep);
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setTestingHandshake(false);
    }
  };

  const handlePreviewClientConfig = async (client: string, remove: boolean) => {
    setErr(null);
    setMsg(null);
    setApplyingConfigClient(client);
    try {
      const preview = await mcpPreviewClientConfigApply(client, remove);
      setConfigPreview({ preview, remove });
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setApplyingConfigClient(null);
    }
  };

  const handleConfirmApplyClientConfig = async () => {
    if (!configPreview) return;
    const { preview, remove } = configPreview;
    setErr(null);
    setMsg(null);
    setApplyingConfigClient(preview.client);
    try {
      const res = await mcpApplyClientConfig(preview.client, remove);
      setConfigPreview(null);
      if (res.backupPath) {
        setMsg(`${preview.displayName}: ${t('mcp.clientBackupCreated')} ${res.backupPath}`);
      } else if (res.applied) {
        setMsg(`${preview.displayName}: ${res.action} (${res.configPath})`);
      } else {
        setMsg(`${preview.displayName}: ${t('mcp.clientDiffNoChange')}`);
      }
      await refreshClientConfigs();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setApplyingConfigClient(null);
    }
  };

  const handleApplyClientPreset = async (client: McpClientRecord, preset: McpPolicyPreset) => {
    setErr(null);
    setMsg(null);
    setApplyingPresetClientId(client.id);
    let scopesUpdated = false;
    try {
      await mcpUpdateClientScopes(client.id, [...preset.scopes]);
      scopesUpdated = true;
      await mcpUpdateClientPolicy(
        client.id,
        buildPolicyPatchFromPreset(preset, Boolean(client.policyCorrupted)),
      );
      setMsg(`${client.clientName}: ${t('mcp.presetAppliedMsg')} (${t(preset.nameKey)})`);
      await refreshAll();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
      if (scopesUpdated) {
        await refreshAll();
      }
    } finally {
      setApplyingPresetClientId(null);
    }
  };

  const handleToggleClientScope = async (client: McpClientRecord, scope: string) => {
    setErr(null);
    const nextScopes = client.scopes.includes(scope)
      ? client.scopes.filter((s) => s !== scope)
      : [...client.scopes, scope];
    try {
      await mcpUpdateClientScopes(client.id, nextScopes);
      await refreshAll();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
  };

  const handlePatchClientPolicy = async (
    client: McpClientRecord,
    patch: McpClientPolicyPatch,
  ) => {
    setErr(null);
    try {
      await mcpUpdateClientPolicy(client.id, patch);
      await refreshAll();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
  };

  const handleUpdateClientProdPolicy = async (
    client: McpClientRecord,
    prodAccess: ProdAccessPolicy,
  ) => handlePatchClientPolicy(client, { prodAccess });

  const handleRevokeClient = async (clientId: string) => {
    setErr(null);
    try {
      await mcpRevokeClient(clientId);
      setMsg('Client authorization revoked.');
      await refreshAll();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
  };

  const handleSaveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      let envRefs: Record<string, string> = {};
      if (srvEnvJson.trim()) {
        const parsed = JSON.parse(srvEnvJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Env Refs must be a JSON object, e.g. {"API_KEY":"${secret:MY_KEY}"}');
        }
        envRefs = parsed as Record<string, string>;
      }
      const args = srvArgs
        .trim()
        .split(/\s+/)
        .filter((x) => x.length > 0);
      await mcpSaveServer({
        name: srvName.trim(),
        transport: srvTransport,
        command: srvTransport === 'stdio' ? srvCommand.trim() : null,
        args: srvTransport === 'stdio' ? args : [],
        envRefs: srvTransport === 'stdio' ? envRefs : {},
        url: srvTransport === 'streamable_http' ? srvUrl.trim() : null,
        authRef: srvTransport === 'streamable_http' ? srvAuthRef.trim() || null : null,
        enabled: srvEnabled,
      });
      setSrvName('');
      setSrvCommand('');
      setSrvArgs('');
      setSrvEnvJson('{}');
      setSrvUrl('');
      setSrvAuthRef('');
      setMsg('External MCP server saved.');
      await refreshAll();
    } catch (ex) {
      setErr((ex as FlipErrorPayload)?.detail || String(ex));
    }
  };

  const handleHealthCheck = async (serverId: string) => {
    setErr(null);
    setCheckingId(serverId);
    try {
      const rep = await mcpHealthCheckServer(serverId);
      setHealthReports((prev) => ({ ...prev, [serverId]: rep }));
    } catch (ex) {
      setErr((ex as FlipErrorPayload)?.detail || String(ex));
    } finally {
      setCheckingId(null);
    }
  };

  const handleSaveSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    try {
      await setNamedSecret(newSecretName.trim(), newSecretValue);
      setMsg(`Secret '${newSecretName.trim()}' encrypted in vault (use \${secret:${newSecretName.trim()}}).`);
      setNewSecretName('');
      setNewSecretValue('');
      await refreshAll();
    } catch (ex) {
      setErr((ex as FlipErrorPayload)?.detail || String(ex));
    }
  };

  return (
    <div className="form-grid">
      {msg && <div className="ok-box">{msg}</div>}
      {err && <div className="err-box">{err}</div>}

      {/* Section A: MCP Server */}
      <div className="info-card form-grid">
        <strong>{t('mcp.serverTitle')}</strong>
        <p className="muted-text" style={{ margin: 0 }}>
          {t('mcp.serverDesc')}
        </p>

        <SettingRow label={t('mcp.enableServer')}>
          {(labelId) => (
            <Switch
              checked={mcp.serverEnabled}
              ariaLabelledBy={labelId}
              onChange={(serverEnabled) => void updateMcp({ serverEnabled })}
            />
          )}
        </SettingRow>

        <SettingRow label={t('mcp.autoLaunch')}>
          {(labelId) => (
            <Switch
              checked={mcp.autoLaunch}
              ariaLabelledBy={labelId}
              onChange={(autoLaunch) => void updateMcp({ autoLaunch })}
            />
          )}
        </SettingRow>

        <SettingRow label={t('mcp.exposeConfig')}>
          {(labelId) => (
            <Switch
              checked={mcp.exposeConfigTools}
              ariaLabelledBy={labelId}
              onChange={(exposeConfigTools) => void updateMcp({ exposeConfigTools })}
            />
          )}
        </SettingRow>

        <SettingRow label={t('mcp.autoSplitSameGroup')}>
          {(labelId) => (
            <Switch
              checked={mcp.autoSplitSameGroup !== false}
              ariaLabelledBy={labelId}
              onChange={(autoSplitSameGroup) => void updateMcp({ autoSplitSameGroup })}
            />
          )}
        </SettingRow>

        <FormField label={t('mcp.presentationLabel')}>
          {(fieldId) => (
            <select
              id={fieldId}
              className="input"
              style={{ marginTop: 4 }}
              value={mcp.approvalPresentation ?? 'hybrid'}
              onChange={(e) =>
                void updateMcp({
                  approvalPresentation: e.target.value as 'hybrid' | 'non_invasive' | 'modal',
                })
              }
            >
              <option value="hybrid">{t('mcp.presentationHybrid')}</option>
              <option value="non_invasive">{t('mcp.presentationNonInvasive')}</option>
              <option value="modal">{t('mcp.presentationModal')}</option>
            </select>
          )}
        </FormField>

        <div className="form-row">
          <span>{t('mcp.approvalPolicy')}</span>
          <div className="page-header-actions" style={{ flexWrap: 'wrap', marginTop: 4 }}>
            {(
              [
                ['strict', t('mcp.policyStrict')],
                ['smart', t('mcp.policySmart')],
                ['auto', t('mcp.policyAuto')],
              ] as const
            ).map(([pol, label]) => (
              <button
                key={pol}
                type="button"
                className={`btn-xs ${(mcp.approvalPolicy ?? 'smart') === pol ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => void updateMcp({ approvalPolicy: pol })}
              >
                {label}
              </button>
            ))}
          </div>
          <p className="muted-text" style={{ margin: '4px 0 0', fontSize: 11.5 }}>
            {t('mcp.policyDesc')}
          </p>
        </div>

        <div className="mcp-num-grid">
          <label className="form-row">
            <span>{t('mcp.approvalTimeout')}</span>
            <input
              type="number"
              min={5}
              max={600}
              value={mcp.approvalTimeoutSecs}
              onChange={(e) =>
                void updateMcp({ approvalTimeoutSecs: Math.max(5, Number(e.target.value) || 60) })
              }
            />
          </label>
          <label className="form-row">
            <span>{t('mcp.commandTimeout')}</span>
            <input
              type="number"
              min={1}
              max={600}
              value={mcp.commandTimeoutSecs}
              onChange={(e) =>
                void updateMcp({ commandTimeoutSecs: Math.max(1, Number(e.target.value) || 30) })
              }
            />
          </label>
          <label className="form-row">
            <span>{t('mcp.maxLines')}</span>
            <input
              type="number"
              min={50}
              max={10000}
              value={mcp.maxOutputLines}
              onChange={(e) =>
                void updateMcp({ maxOutputLines: Math.max(50, Number(e.target.value) || 2000) })
              }
            />
          </label>
          <label className="form-row">
            <span>{t('mcp.maxBytes')}</span>
            <input
              type="number"
              min={1024}
              max={1048576}
              step={4096}
              value={mcp.maxOutputBytes}
              onChange={(e) =>
                void updateMcp({
                  maxOutputBytes: Math.max(1024, Number(e.target.value) || 262144),
                })
              }
            />
          </label>
          <label className="form-row">
            <span>{t('mcp.maxSftpBytes')}</span>
            <input
              type="number"
              min={1024}
              max={4194304}
              step={65536}
              value={mcp.maxSftpReadBytes}
              onChange={(e) =>
                void updateMcp({
                  maxSftpReadBytes: Math.max(1024, Number(e.target.value) || 1048576),
                })
              }
            />
          </label>
        </div>

        {status && (
          <div className="mcp-status-box">
            <div className="info-kv">
              <span>{t('mcp.runtimeStatus')}</span>
              <strong className={status.running ? 'text-ok' : 'text-danger'}>
                {status.running
                  ? `${t('mcp.running')} (127.0.0.1:${status.port})`
                  : t('mcp.stopped')}
              </strong>
            </div>
            <div className="info-kv">
              <span>control.json (0600)</span>
              <code className="mono-xs">{status.controlPath}</code>
            </div>
            <div className="info-kv">
              <span>{t('mcp.activeClients')}</span>
              <strong>{status.activeClients}</strong>
            </div>
            {status.token && (
              <div className="info-kv">
                <span>{t('mcp.bearerToken')}</span>
                <div className="page-header-actions">
                  <code className="mono-xs">
                    {showToken ? status.token : `${status.token.slice(0, 8)}••••••••••••`}
                  </code>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() => setShowToken((v) => !v)}
                  >
                    {showToken ? t('mcp.hideToken') : t('mcp.showToken')}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => {
                      if (status.token) {
                        void clipboardWriteText(status.token);
                        setMsg('Bearer token copied.');
                      }
                    }}
                  >
                    {t('mcp.copyToken')}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* One-Click Client Auto-Config & Live Handshake Self-Test */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Wrench size={14} aria-hidden="true" />
            <strong>{t('mcp.autoConfigTitle')}</strong>
          </div>
          <div className="page-header-actions" style={{ gap: 6 }}>
            <button
              type="button"
              className="btn-ghost btn-xs"
              disabled={inspectingConfigs}
              onClick={() => void refreshClientConfigs()}
            >
              <RefreshCw size={11} aria-hidden="true" /> {t('mcp.refresh')}
            </button>
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={testingHandshake}
              onClick={() => void handleRunHandshakeTest()}
            >
              <ShieldCheck size={12} aria-hidden="true" />{' '}
              {testingHandshake ? t('mcp.handshakeTesting') : t('mcp.handshakeTestBtn')}
            </button>
          </div>
        </div>
        <p className="muted-text" style={{ margin: 0, fontSize: 11.5 }}>
          {t('mcp.autoConfigDesc')}
        </p>

        {handshakeReport && (
          <div
            className="mcp-status-box"
            role="status"
            aria-live="polite"
            style={{
              borderColor: handshakeReport.ok
                ? 'color-mix(in srgb, var(--ui-ok, #22c55e) 45%, var(--ui-border))'
                : 'color-mix(in srgb, var(--ui-danger) 45%, var(--ui-border))',
            }}
          >
            <div className="info-kv">
              <strong className={handshakeReport.ok ? 'text-ok' : 'text-danger'}>
                {handshakeReport.ok ? t('mcp.handshakePass') : t('mcp.handshakeFail')}
              </strong>
              <span className="muted-text mono-xs">{handshakeReport.latencyMs}ms</span>
            </div>
            <div className="muted-text" style={{ fontSize: 11.5 }}>
              {handshakeReport.summary}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 4 }}>
              {handshakeReport.checks.map((chk) => (
                <div
                  key={chk.id}
                  style={{ display: 'flex', alignItems: 'flex-start', gap: 6, fontSize: 11.5 }}
                >
                  {chk.ok ? (
                    <CheckCircle2
                      size={13}
                      className="text-ok"
                      style={{ flexShrink: 0, marginTop: 2 }}
                      aria-hidden="true"
                    />
                  ) : (
                    <XCircle
                      size={13}
                      className="text-danger"
                      style={{ flexShrink: 0, marginTop: 2 }}
                      aria-hidden="true"
                    />
                  )}
                  <div>
                    <strong>{chk.label}:</strong>{' '}
                    <span className="muted-text">{chk.detail}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {clientConfigs.length > 0 && (
          <div className="form-grid" style={{ gap: 6 }}>
            {clientConfigs.map((item) => {
              const statusMeta = (st: McpClientInstallState): { label: string; cls: string } => {
                switch (st) {
                  case 'configured':
                    return { label: t('mcp.clientStatusConfigured'), cls: 'text-ok' };
                  case 'outdated':
                    return { label: t('mcp.clientStatusOutdated'), cls: 'text-warn' };
                  case 'not_configured':
                    return { label: t('mcp.clientStatusNotConfigured'), cls: '' };
                  case 'parse_error':
                    return { label: t('mcp.clientStatusParseError'), cls: 'text-danger' };
                  default:
                    return { label: t('mcp.clientStatusNotInstalled'), cls: 'muted-text' };
                }
              };
              const meta = statusMeta(item.status);
              const busyRow = applyingConfigClient === item.client;
              return (
                <div key={item.client} className="mcp-client-card" style={{ gap: 4 }}>
                  <div className="info-kv">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <strong>{item.displayName}</strong>
                      <span className={`mini-tag ${meta.cls}`}>{meta.label}</span>
                    </div>
                    <div className="page-header-actions" style={{ gap: 4 }}>
                      {item.status !== 'configured' && (
                        <button
                          type="button"
                          className="btn-primary btn-xs"
                          disabled={!item.canAutoApply || busyRow}
                          onClick={() => void handlePreviewClientConfig(item.client, false)}
                        >
                          {item.status === 'outdated'
                            ? t('mcp.clientPreviewUpdate')
                            : t('mcp.clientPreviewInstall')}
                        </button>
                      )}
                      {(item.status === 'configured' || item.status === 'outdated') && (
                        <button
                          type="button"
                          className="btn-ghost btn-xs text-danger"
                          disabled={!item.canAutoApply || busyRow}
                          onClick={() => void handlePreviewClientConfig(item.client, true)}
                        >
                          {t('mcp.clientPreviewRemove')}
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="muted-text mono-xs" style={{ wordBreak: 'break-all' }}>
                    {item.configPath}
                  </div>
                  {item.warning && (
                    <div
                      className={item.status === 'parse_error' ? 'text-danger' : 'text-warn'}
                      style={{ fontSize: 11 }}
                    >
                      {item.warning}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {configPreview && (
          <div
            className="mcp-status-box"
            style={{
              borderColor: 'color-mix(in srgb, var(--ui-accent) 45%, var(--ui-border))',
              gap: 6,
            }}
          >
            <div className="info-kv">
              <strong>
                {t('mcp.clientDiffTitle')} · {configPreview.preview.displayName}
              </strong>
              <span className="mini-tag">{configPreview.preview.action}</span>
            </div>
            <div className="muted-text mono-xs" style={{ wordBreak: 'break-all' }}>
              {configPreview.preview.configPath}
            </div>
            {configPreview.preview.changed ? (
              <pre
                className="snippet-preview-lg mono-xs"
                style={{ maxHeight: 220, overflow: 'auto', margin: 0 }}
              >
                {configPreview.preview.unifiedDiff || configPreview.preview.afterContent}
              </pre>
            ) : (
              <div className="muted-text" style={{ fontSize: 11.5 }}>
                {t('mcp.clientDiffNoChange')}
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6 }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setConfigPreview(null)}
              >
                {t('auth.cancel')}
              </button>
              {configPreview.preview.changed && (
                <button
                  type="button"
                  className={configPreview.remove ? 'btn-danger btn-xs' : 'btn-primary btn-xs'}
                  disabled={Boolean(applyingConfigClient)}
                  onClick={() => void handleConfirmApplyClientConfig()}
                >
                  {configPreview.remove
                    ? t('mcp.clientRemoveConfirm')
                    : t('mcp.clientApplyConfirm')}
                </button>
              )}
            </div>
          </div>
        )}

        <div>
          <button
            type="button"
            className="btn-ghost btn-xs"
            aria-expanded={showManualSnippet}
            onClick={() => setShowManualSnippet((v) => !v)}
          >
            {showManualSnippet ? '▾ ' : '▸ '}
            {t('mcp.clientManualSnippetToggle')}
          </button>
        </div>

        {showManualSnippet && (
          <div className="form-grid" style={{ gap: 6 }}>
            <div className="info-kv">
              <strong style={{ fontSize: 12 }}>{t('mcp.configSnippetTitle')}</strong>
              <div className="page-header-actions">
                {(['claude', 'cursor', 'codex', 'vscode', 'antigravity'] as const).map((c) => (
                  <button
                    key={c}
                    type="button"
                    className={`btn-xs ${snippetClient === c ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setSnippetClient(c)}
                  >
                    {c}
                  </button>
                ))}
              </div>
            </div>
            {snippet && (
              <>
                <div className="muted-text mono-xs">Target: {snippet.targetFileHint}</div>
                <pre className="snippet-preview-lg mono-xs">{snippet.snippet}</pre>
                <div>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => {
                      void clipboardWriteText(snippet.snippet);
                      setMsg(`Copied ${snippet.client} MCP config snippet.`);
                    }}
                  >
                    {t('mcp.copySnippet')}
                  </button>
                </div>
              </>
            )}
          </div>
        )}
      </div>

      {/* Section B: Authorized Clients */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <strong>{t('mcp.clientsTitle')}</strong>
          <button
            type="button"
            className="btn-ghost btn-xs"
            onClick={() => void refreshAll()}
          >
            {t('mcp.refresh')}
          </button>
        </div>

        {clients.length === 0 ? (
          <div className="muted-text">{t('mcp.clientsEmpty')}</div>
        ) : (
          <div className="form-grid">
            {clients.map((cl) => {
              const revoked = Boolean(cl.revokedAt);
              const matchedPresetId = !revoked
                ? detectMatchingMcpPreset({
                    scopes: cl.scopes,
                    prodAccess: cl.policy?.prodAccess,
                    targetScopeMode: cl.policy?.targetScopeMode,
                    allowLocalSessions: cl.policy?.allowLocalSessions,
                    hasAutoApprove:
                      (cl.policy?.autoApproveGroupIds?.length ?? 0) +
                        (cl.policy?.autoApproveHostIds?.length ?? 0) >
                      0,
                    hasOverridesOrDenies:
                      (cl.policy?.deniedGroupIds?.length ?? 0) +
                        (cl.policy?.deniedHostIds?.length ?? 0) +
                        Object.keys(cl.policy?.groupOverrides ?? {}).length +
                        Object.keys(cl.policy?.hostOverrides ?? {}).length >
                      0,
                  })
                : null;
              return (
                <div key={cl.id} className="mcp-client-card">
                  <div className="info-kv">
                    <div>
                      <strong>{cl.clientName}</strong>{' '}
                      <code className="mono-xs">{cl.clientFingerprint.slice(0, 16)}…</code>
                      {revoked && (
                        <span className="mini-tag text-danger" style={{ marginLeft: 6 }}>
                          {t('mcp.revoked')}
                        </span>
                      )}
                    </div>
                    {!revoked && (
                      <button
                        type="button"
                        className="btn-ghost btn-xs text-danger"
                        onClick={() => void handleRevokeClient(cl.id)}
                      >
                        {t('mcp.revoke')}
                      </button>
                    )}
                  </div>
                  {!revoked && (
                    <>
                      {cl.policyCorrupted && (
                        <InlineBanner
                          tone="warn"
                          className="warn-box"
                          style={{
                            marginTop: 6,
                            marginBottom: 6,
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 8,
                          }}
                        >
                          <span>{t('mcp.policyCorruptedBanner')}</span>
                          <button
                            type="button"
                            className="btn-danger btn-xs"
                            onClick={() =>
                              void handlePatchClientPolicy(cl, {
                                prodAccess: 'approve',
                                targetScopeMode: 'all',
                                allowedGroupIds: [],
                                allowedHostIds: [],
                                deniedGroupIds: [],
                                deniedHostIds: [],
                                groupOverrides: {},
                                hostOverrides: {},
                                autoApproveGroupIds: [],
                                autoApproveHostIds: [],
                                allowLocalSessions: true,
                                resetCorrupted: true,
                              })
                            }
                          >
                            {t('mcp.policyCorruptedRepair')}
                          </button>
                        </InlineBanner>
                      )}
                      <div className="info-kv" style={{ marginTop: 6, marginBottom: 4 }}>
                        <span className="muted-text" style={{ fontSize: 11.5 }}>
                          {t('mcp.presetsLabel')}
                        </span>
                        <div className="page-header-actions" style={{ gap: 4, flexWrap: 'wrap' }}>
                          {MCP_POLICY_PRESETS.map((preset) => {
                            const active = matchedPresetId === preset.id;
                            return (
                              <button
                                key={preset.id}
                                type="button"
                                className={`btn-xs ${active ? 'btn-primary' : 'btn-secondary'}`}
                                aria-pressed={active}
                                disabled={applyingPresetClientId === cl.id}
                                title={t(preset.descKey)}
                                onClick={() => void handleApplyClientPreset(cl, preset)}
                              >
                                {t(preset.nameKey)}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                      <div className="info-kv" style={{ marginTop: 6, marginBottom: 6 }}>
                        <span className="muted-text" style={{ fontSize: 11.5 }}>
                          {t('mcp.prodPolicyLabel')}
                        </span>
                        <div className="page-header-actions" style={{ gap: 4 }}>
                          {(
                            [
                              ['approve', t('mcp.prodPolicyApprove')],
                              ['readonly', t('mcp.prodPolicyReadonly')],
                              ['deny', t('mcp.prodPolicyDeny')],
                            ] as const
                          ).map(([pol, label]) => {
                            const cur = cl.policy?.prodAccess ?? 'approve';
                            const active = cur === pol;
                            return (
                              <button
                                key={pol}
                                type="button"
                                className={`btn-xs ${
                                  active
                                    ? pol === 'deny'
                                      ? 'btn-danger'
                                      : 'btn-primary'
                                    : 'btn-secondary'
                                }`}
                                onClick={() => void handleUpdateClientProdPolicy(cl, pol)}
                              >
                                {label}
                              </button>
                            );
                          })}
                          <button
                            type="button"
                            className={`btn-xs ${expandedPolicyClientId === cl.id ? 'btn-primary' : 'btn-ghost'}`}
                            onClick={() =>
                              setExpandedPolicyClientId((cur) => (cur === cl.id ? null : cl.id))
                            }
                          >
                            {t('mcp.targetScopeBtn')}
                            {((cl.policy?.autoApproveGroupIds?.length ?? 0) +
                              (cl.policy?.autoApproveHostIds?.length ?? 0) >
                              0) && (
                              <span
                                className="mini-tag text-warn"
                                style={{ marginLeft: 4 }}
                              >
                                {t('mcp.autoApproveBadge')}:{' '}
                                {(cl.policy?.autoApproveGroupIds?.length ?? 0) +
                                  (cl.policy?.autoApproveHostIds?.length ?? 0)}
                              </span>
                            )}
                          </button>
                        </div>
                      </div>
                      {expandedPolicyClientId === cl.id && (() => {
                        const pol = cl.policy ?? { prodAccess: 'approve' as ProdAccessPolicy };
                        const mode = pol.targetScopeMode ?? 'all';
                        const allowedG = pol.allowedGroupIds ?? [];
                        const allowedH = pol.allowedHostIds ?? [];
                        const deniedG = pol.deniedGroupIds ?? [];
                        const deniedH = pol.deniedHostIds ?? [];
                        const autoApproveG = pol.autoApproveGroupIds ?? [];
                        const autoApproveH = pol.autoApproveHostIds ?? [];
                        const allowLocal = pol.allowLocalSessions !== false;
                        const hostOverrides = pol.hostOverrides ?? {};
                        const toggleId = (arr: string[], id: string) =>
                          arr.includes(id) ? arr.filter((x) => x !== id) : [...arr, id];
                        return (
                          <div
                            className="info-card"
                            style={{
                              marginBottom: 8,
                              display: 'flex',
                              flexDirection: 'column',
                              gap: 8,
                              background: 'var(--ui-bg)',
                            }}
                          >
                            <div className="info-kv">
                              <span className="muted-text" style={{ fontSize: 11.5 }}>
                                {t('mcp.targetScopeModeLabel')}
                              </span>
                              <div className="page-header-actions" style={{ gap: 4 }}>
                                <button
                                  type="button"
                                  className={`btn-xs ${mode === 'all' ? 'btn-primary' : 'btn-secondary'}`}
                                  onClick={() =>
                                    void handlePatchClientPolicy(cl, { targetScopeMode: 'all' })
                                  }
                                >
                                  {t('mcp.targetScopeAll')}
                                </button>
                                <button
                                  type="button"
                                  className={`btn-xs ${mode === 'allowlist' ? 'btn-primary' : 'btn-secondary'}`}
                                  onClick={() =>
                                    void handlePatchClientPolicy(cl, { targetScopeMode: 'allowlist' })
                                  }
                                >
                                  {t('mcp.targetScopeAllowlist')}
                                </button>
                              </div>
                            </div>
                            <label
                              style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}
                            >
                              <input
                                type="checkbox"
                                checked={allowLocal}
                                onChange={(e) =>
                                  void handlePatchClientPolicy(cl, {
                                    allowLocalSessions: e.target.checked,
                                  })
                                }
                              />
                              <span>{t('mcp.allowLocalSessions')}</span>
                            </label>
                            {mode === 'allowlist' && (
                              <>
                                {groups.length > 0 && (
                                  <div>
                                    <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                      {t('mcp.allowedGroups')}
                                    </div>
                                    <div className="mcp-scope-grid">
                                      {groups.map((g) => {
                                        const on = allowedG.includes(g.id);
                                        return (
                                          <button
                                            key={g.id}
                                            type="button"
                                            className={`tag-chip ${on ? 'active' : ''}`}
                                            onClick={() =>
                                              void handlePatchClientPolicy(cl, {
                                                allowedGroupIds: toggleId(allowedG, g.id),
                                              })
                                            }
                                          >
                                            {on ? '✓ ' : ''}
                                            {g.label}
                                          </button>
                                        );
                                      })}
                                    </div>
                                  </div>
                                )}
                                {hosts.length > 0 && (
                                  <div>
                                    <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                      {t('mcp.allowedHosts')}
                                    </div>
                                    <div className="mcp-scope-grid" style={{ maxHeight: 96, overflowY: 'auto' }}>
                                      {hosts.map((h) => {
                                        const on = allowedH.includes(h.id);
                                        return (
                                          <button
                                            key={h.id}
                                            type="button"
                                            className={`tag-chip ${on ? 'active' : ''}`}
                                            onClick={() =>
                                              void handlePatchClientPolicy(cl, {
                                                allowedHostIds: toggleId(allowedH, h.id),
                                              })
                                            }
                                          >
                                            {on ? '✓ ' : ''}
                                            {h.label}
                                          </button>
                                        );
                                      })}
                                    </div>
                                  </div>
                                )}
                              </>
                            )}
                            {groups.length > 0 && (
                              <div>
                                <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                  {t('mcp.deniedGroups')}
                                </div>
                                <div className="mcp-scope-grid">
                                  {groups.map((g) => {
                                    const on = deniedG.includes(g.id);
                                    return (
                                      <button
                                        key={g.id}
                                        type="button"
                                        className={`tag-chip ${on ? 'active' : ''}`}
                                        style={on ? { borderColor: 'var(--ui-danger)', color: 'var(--ui-danger)' } : undefined}
                                        onClick={() =>
                                          void handlePatchClientPolicy(cl, {
                                            deniedGroupIds: toggleId(deniedG, g.id),
                                          })
                                        }
                                      >
                                        {on ? '✕ ' : ''}
                                        {g.label}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>
                            )}
                            {hosts.length > 0 && (
                              <div>
                                <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                  {t('mcp.deniedHosts')}
                                </div>
                                <div className="mcp-scope-grid" style={{ maxHeight: 96, overflowY: 'auto' }}>
                                  {hosts.map((h) => {
                                    const on = deniedH.includes(h.id);
                                    return (
                                      <button
                                        key={h.id}
                                        type="button"
                                        className={`tag-chip ${on ? 'active' : ''}`}
                                        style={on ? { borderColor: 'var(--ui-danger)', color: 'var(--ui-danger)' } : undefined}
                                        onClick={() =>
                                          void handlePatchClientPolicy(cl, {
                                            deniedHostIds: toggleId(deniedH, h.id),
                                          })
                                        }
                                      >
                                        {on ? '✕ ' : ''}
                                        {h.label}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>
                            )}
                            {hosts.length > 0 && (
                              <div>
                                <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                  {t('mcp.targetOverrides')}
                                </div>
                                <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxHeight: 110, overflowY: 'auto' }}>
                                  {hosts.map((h) => {
                                    const ov = hostOverrides[h.id] ?? '';
                                    return (
                                      <div key={h.id} className="info-kv" style={{ fontSize: 11.5 }}>
                                        <span>{h.label}</span>
                                        <select
                                          value={ov}
                                          style={{ height: 22, fontSize: 11, padding: '0 6px' }}
                                          onChange={(e) => {
                                            const next = { ...hostOverrides };
                                            const val = e.target.value as ProdAccessPolicy | '';
                                            if (!val) delete next[h.id];
                                            else next[h.id] = val;
                                            void handlePatchClientPolicy(cl, { hostOverrides: next });
                                          }}
                                        >
                                          <option value="">{t('mcp.targetOverrideNone')}</option>
                                          <option value="approve">{t('mcp.prodPolicyApprove')}</option>
                                          <option value="readonly">{t('mcp.prodPolicyReadonly')}</option>
                                          <option value="deny">{t('mcp.prodPolicyDeny')}</option>
                                        </select>
                                      </div>
                                    );
                                  })}
                                </div>
                              </div>
                            )}
                            {(groups.length > 0 || hosts.length > 0) && (
                              <div
                                style={{
                                  display: 'flex',
                                  flexDirection: 'column',
                                  gap: 6,
                                  paddingTop: 6,
                                  borderTop: '1px solid var(--ui-border)',
                                }}
                              >
                                <div style={{ fontSize: 11.5, fontWeight: 600 }}>
                                  {t('mcp.autoApproveTitle')}
                                </div>
                                <InlineBanner tone="warn" className="warn-box" style={{ fontSize: 11, padding: '6px 8px' }}>
                                  {t('mcp.autoApproveWarn')}
                                </InlineBanner>
                                {groups.length > 0 && (
                                  <div>
                                    <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                      {t('mcp.autoApproveGroups')}
                                    </div>
                                    <div className="mcp-scope-grid">
                                      {groups.map((g) => {
                                        const on = autoApproveG.includes(g.id);
                                        return (
                                          <button
                                            key={g.id}
                                            type="button"
                                            className={`tag-chip ${on ? 'active' : ''}`}
                                            style={
                                              on
                                                ? {
                                                    borderColor: 'var(--ui-warn)',
                                                    color: 'var(--ui-warn)',
                                                  }
                                                : undefined
                                            }
                                            onClick={() =>
                                              void handlePatchClientPolicy(cl, {
                                                autoApproveGroupIds: toggleId(autoApproveG, g.id),
                                              })
                                            }
                                          >
                                            {on ? '⚡ ' : ''}
                                            {g.label}
                                          </button>
                                        );
                                      })}
                                    </div>
                                  </div>
                                )}
                                {hosts.length > 0 && (
                                  <div>
                                    <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                                      {t('mcp.autoApproveHosts')}
                                    </div>
                                    <div className="mcp-scope-grid" style={{ maxHeight: 110, overflowY: 'auto' }}>
                                      {hosts.map((h) => {
                                        const on = autoApproveH.includes(h.id);
                                        return (
                                          <button
                                            key={h.id}
                                            type="button"
                                            className={`tag-chip ${on ? 'active' : ''}`}
                                            style={
                                              on
                                                ? {
                                                    borderColor: 'var(--ui-warn)',
                                                    color: 'var(--ui-warn)',
                                                  }
                                                : undefined
                                            }
                                            onClick={() =>
                                              void handlePatchClientPolicy(cl, {
                                                autoApproveHostIds: toggleId(autoApproveH, h.id),
                                              })
                                            }
                                          >
                                            {on ? '⚡ ' : ''}
                                            {h.label}
                                            {h.effectiveEnvironment
                                              ? ` [${h.effectiveEnvironment.toUpperCase()}]`
                                              : ''}
                                          </button>
                                        );
                                      })}
                                    </div>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })()}
                      <div className="mcp-scope-grid">
                        {ALL_MCP_SCOPES.map((sc) => {
                          const active = cl.scopes.includes(sc);
                          return (
                            <button
                              key={sc}
                              type="button"
                              className={`tag-chip ${active ? 'active' : ''}`}
                              onClick={() => void handleToggleClientScope(cl, sc)}
                            >
                              {active ? '✓ ' : ''}
                              {sc}
                            </button>
                          );
                        })}
                      </div>
                    </>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Section C: External MCP Servers (flip as MCP Client) */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <strong>{t('mcp.serversTitle')}</strong>
          <button
            type="button"
            className="btn-secondary btn-xs"
            onClick={() => {
              setJsonPanelOpen((v) => !v);
              if (!jsonPanelOpen) {
                void mcpExportServersJson()
                  .then(setServersJsonText)
                  .catch((e) => setErr((e as FlipErrorPayload)?.detail || String(e)));
              }
            }}
          >
            {t('mcp.importExportServers')}
          </button>
        </div>

        {jsonPanelOpen && (
          <div className="form-grid">
            <textarea
              rows={6}
              value={serversJsonText}
              onChange={(e) => setServersJsonText(e.target.value)}
              placeholder='{"mcpServers": { "my-server": { "command": "npx", "args": [...], "env": { "TOKEN": "${secret:MY_TOKEN}" } } }}'
            />
            <div className="page-header-actions">
              <button
                type="button"
                className="btn-primary btn-xs"
                onClick={() => {
                  setErr(null);
                  void mcpImportServersJson(serversJsonText)
                    .then(async (res) => {
                      const warnText =
                        res.warnings.length > 0 ? ` Warnings: ${res.warnings.join(' | ')}` : '';
                      setMsg(`Imported ${res.imported} MCP server(s).${warnText}`);
                      setJsonPanelOpen(false);
                      await refreshAll();
                    })
                    .catch((e) => setErr((e as FlipErrorPayload)?.detail || String(e)));
                }}
              >
                Import JSON
              </button>
              <button
                type="button"
                className="btn-secondary btn-xs"
                onClick={() => {
                  void clipboardWriteText(serversJsonText);
                  setMsg('Exported mcpServers JSON copied.');
                }}
              >
                Copy JSON
              </button>
            </div>
          </div>
        )}

        <form className="form-grid" onSubmit={(e) => void handleSaveServer(e)}>
          <div className="mcp-num-grid">
            <label className="form-row">
              <span>Name</span>
              <input
                value={srvName}
                onChange={(e) => setSrvName(e.target.value)}
                placeholder="e.g. filesystem"
                required
              />
            </label>
            <label className="form-row">
              <span>Transport</span>
              <select
                value={srvTransport}
                onChange={(e) => setSrvTransport(e.target.value as 'stdio' | 'streamable_http')}
              >
                <option value="stdio">stdio (Subprocess)</option>
                <option value="streamable_http">streamable_http (HTTPS / Loopback)</option>
              </select>
            </label>
          </div>

          {srvTransport === 'stdio' ? (
            <>
              <div className="mcp-num-grid">
                <label className="form-row">
                  <span>Command</span>
                  <input
                    value={srvCommand}
                    onChange={(e) => setSrvCommand(e.target.value)}
                    placeholder="npx / flip / /usr/local/bin/..."
                    required
                  />
                </label>
                <label className="form-row">
                  <span>Args (space separated)</span>
                  <input
                    value={srvArgs}
                    onChange={(e) => setSrvArgs(e.target.value)}
                    placeholder="mcp serve --stdio"
                  />
                </label>
              </div>
              <label className="form-row">
                <span>Env Refs JSON (use {'${secret:NAME}'})</span>
                <input
                  value={srvEnvJson}
                  onChange={(e) => setSrvEnvJson(e.target.value)}
                  placeholder='{"API_TOKEN": "${secret:MY_API_TOKEN}"}'
                />
              </label>
            </>
          ) : (
            <div className="mcp-num-grid">
              <label className="form-row">
                <span>URL (https:// or http://127.0.0.1)</span>
                <input
                  value={srvUrl}
                  onChange={(e) => setSrvUrl(e.target.value)}
                  placeholder="http://127.0.0.1:48321/mcp"
                  required
                />
              </label>
              <label className="form-row">
                <span>Auth Ref (optional)</span>
                <input
                  value={srvAuthRef}
                  onChange={(e) => setSrvAuthRef(e.target.value)}
                  placeholder="${secret:MCP_BEARER}"
                />
              </label>
            </div>
          )}

          <div className="page-header-actions">
            <label className="form-check">
              <input
                type="checkbox"
                checked={srvEnabled}
                onChange={(e) => setSrvEnabled(e.target.checked)}
              />
              <span>Enabled</span>
            </label>
            <button type="submit" className="btn-primary btn-xs">
              {t('mcp.addServer')}
            </button>
          </div>
        </form>

        {servers.length === 0 ? (
          <div className="muted-text">{t('mcp.serversEmpty')}</div>
        ) : (
          <div className="form-grid">
            {servers.map((srv) => {
              const rep = healthReports[srv.id];
              return (
                <div key={srv.id} className="mcp-client-card">
                  <div className="info-kv">
                    <div>
                      <strong>{srv.name}</strong>{' '}
                      <span className="mini-tag">{srv.transport}</span>{' '}
                      <code className="mono-xs">
                        {srv.transport === 'stdio' ? srv.command : srv.url}
                      </code>
                    </div>
                    <div className="page-header-actions">
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={checkingId === srv.id}
                        onClick={() => void handleHealthCheck(srv.id)}
                      >
                        {checkingId === srv.id ? 'Checking…' : t('mcp.healthCheck')}
                      </button>
                      <button
                        type="button"
                        className="btn-ghost btn-xs text-danger"
                        onClick={() => {
                          void mcpDeleteServer(srv.id)
                            .then(refreshAll)
                            .catch((e) => setErr((e as FlipErrorPayload)?.detail || String(e)));
                        }}
                      >
                        {t('hosts.delete')}
                      </button>
                    </div>
                  </div>
                  {rep && (
                    <div className={rep.ok ? 'ok-box' : 'err-box'} style={{ marginTop: 6 }}>
                      {rep.ok ? (
                        <div>
                          OK ({rep.latencyMs}ms) — {rep.remoteServerName ?? 'server'}{' '}
                          {rep.remoteServerVersion ?? ''} — {rep.tools.length} tool(s):{' '}
                          <code>{rep.tools.map((x) => x.name).join(', ') || '(none)'}</code>
                        </div>
                      ) : (
                        <div>
                          FAIL ({rep.latencyMs}ms): {rep.error}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Vault Named Secrets (Write-only) */}
      <div className="info-card form-grid">
        <strong>{t('mcp.vaultSecretsTitle')}</strong>
        <form className="mcp-num-grid" onSubmit={(e) => void handleSaveSecret(e)}>
          <input
            value={newSecretName}
            onChange={(e) => setNewSecretName(e.target.value)}
            placeholder="SECRET_NAME"
            required
          />
          <div className="page-header-actions">
            <input
              type="password"
              value={newSecretValue}
              onChange={(e) => setNewSecretValue(e.target.value)}
              placeholder="Secret value (write-only)"
              style={{ flex: 1 }}
              required
            />
            <button type="submit" className="btn-secondary btn-xs">
              {t('mcp.saveSecret')}
            </button>
          </div>
        </form>
        {secretNames.length === 0 ? (
          <div className="muted-text">{t('mcp.vaultSecretsEmpty')}</div>
        ) : (
          <div className="entity-tags">
            {secretNames.map((name) => (
              <span key={name} className="tag-chip">
                <code>{`\${secret:${name}}`}</code>{' '}
                <button
                  type="button"
                  className="tab-close-btn"
                  title="Delete secret"
                  onClick={() => {
                    void deleteNamedSecret(name)
                      .then(refreshAll)
                      .catch((e) => setErr((e as FlipErrorPayload)?.detail || String(e)));
                  }}
                >
                  <X size={12} />
                </button>
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Section D: Audit Log */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <strong>{t('mcp.auditTitle')}</strong>
          <div className="page-header-actions">
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => void refreshAll()}
            >
              {t('mcp.refresh')}
            </button>
            <button
              type="button"
              className="btn-ghost btn-xs text-danger"
              onClick={() => {
                void mcpClearAuditLogs()
                  .then(refreshAll)
                  .catch((e) => setErr((e as FlipErrorPayload)?.detail || String(e)));
              }}
            >
              {t('mcp.clearAudit')}
            </button>
          </div>
        </div>
        {auditLogs.length === 0 ? (
          <div className="muted-text">{t('mcp.auditEmpty')}</div>
        ) : (
          <div className="diff-list">
            {auditLogs.map((row) => (
              <div key={row.id} className="diff-row">
                <span className="mini-tag">{row.resultStatus}</span>
                <code>{row.tool}</code>
                <span className="muted-text mono-xs">{row.clientId.slice(0, 12)}</span>
                <span className="mono-xs" style={{ wordBreak: 'break-all' }}>
                  {row.paramsSummary}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
