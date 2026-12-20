import React, { useCallback, useEffect, useState } from 'react';
import { X } from 'lucide-react';
import {
  ALL_MCP_SCOPES,
  type AppSettings,
  type FlipErrorPayload,
  type McpAuditLogRecord,
  type McpClientConfigSnippet,
  type McpClientRecord,
  type McpServerHealthReport,
  type McpServerRecord,
  type McpServerRuntimeStatus,
  type McpSettings,
  type ProdAccessPolicy,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Switch } from './ui/Controls';
import {
  clipboardWriteText,
  deleteNamedSecret,
  listSecretNames,
  mcpClearAuditLogs,
  mcpDeleteServer,
  mcpExportServersJson,
  mcpGenerateClientConfig,
  mcpGetStatus,
  mcpHealthCheckServer,
  mcpImportServersJson,
  mcpListAuditLogs,
  mcpListClients,
  mcpListServers,
  mcpRevokeClient,
  mcpSaveServer,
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

  const refreshAll = useCallback(async () => {
    try {
      const [st, cl, sv, au, sec] = await Promise.all([
        mcpGetStatus(),
        mcpListClients(),
        mcpListServers(),
        mcpListAuditLogs(100),
        listSecretNames(),
      ]);
      setStatus(st);
      setClients(cl);
      setServers(sv);
      setAuditLogs(au);
      setSecretNames(sec);
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
  }, []);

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

  const handleUpdateClientProdPolicy = async (
    client: McpClientRecord,
    prodAccess: ProdAccessPolicy,
  ) => {
    setErr(null);
    try {
      await mcpUpdateClientPolicy(client.id, { prodAccess });
      await refreshAll();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
  };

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

        <div className="info-kv">
          <span>{t('mcp.enableServer')}</span>
          <Switch
            checked={mcp.serverEnabled}
            onChange={(serverEnabled) => void updateMcp({ serverEnabled })}
          />
        </div>

        <div className="info-kv">
          <span>{t('mcp.autoLaunch')}</span>
          <Switch
            checked={mcp.autoLaunch}
            onChange={(autoLaunch) => void updateMcp({ autoLaunch })}
          />
        </div>

        <div className="info-kv">
          <span>{t('mcp.exposeConfig')}</span>
          <Switch
            checked={mcp.exposeConfigTools}
            onChange={(exposeConfigTools) => void updateMcp({ exposeConfigTools })}
          />
        </div>

        <div className="info-kv">
          <span>{t('mcp.autoSplitSameGroup')}</span>
          <Switch
            checked={mcp.autoSplitSameGroup !== false}
            onChange={(autoSplitSameGroup) => void updateMcp({ autoSplitSameGroup })}
          />
        </div>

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

      {/* Client Config Generator */}
      <div className="info-card form-grid">
        <div className="info-kv">
          <strong>{t('mcp.configSnippetTitle')}</strong>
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
                        </div>
                      </div>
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
