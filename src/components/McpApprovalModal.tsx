import React, { useEffect, useState } from 'react';
import {
  ALL_MCP_SCOPES,
  type GroupRecord,
  type HostRecord,
  type McpApprovalDecision,
  type McpApprovalRequest,
  type McpTargetScopeMode,
  type ProdAccessPolicy,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  DEFAULT_APPROVAL_EXPIRE_FALLBACK_GRACE_MS,
  computeApprovalRemainingMs,
  computeApprovalRemainingSecs,
} from '../lib/mcpApproval';
import {
  MCP_POLICY_PRESETS,
  detectMatchingMcpPreset,
  type McpPolicyPreset,
} from '../lib/mcpPresets';
import { useAnimatedPresence, useRetainedValue } from '../lib/useAnimatedPresence';
import { Dialog } from './ui/Dialog';
import { InlineBanner } from './ui/Controls';

interface McpApprovalModalProps {
  request: McpApprovalRequest | null;
  queueLength: number;
  hosts?: HostRecord[];
  groups?: GroupRecord[];
  t: (key: I18nKey) => string;
  onRespond: (requestId: string, decision: McpApprovalDecision) => Promise<void>;
  onDismissExpired: (requestId: string) => void;
  onMinimizeToQueue?: (requestId: string) => void;
}

export const McpApprovalModal: React.FC<McpApprovalModalProps> = ({
  request,
  queueLength,
  hosts = [],
  groups = [],
  t,
  onRespond,
  onDismissExpired,
  onMinimizeToQueue,
}) => {
  const [selectedScopes, setSelectedScopes] = useState<string[]>([]);
  const [initialProdPolicy, setInitialProdPolicy] = useState<ProdAccessPolicy>('approve');
  const [initialScopeMode, setInitialScopeMode] = useState<McpTargetScopeMode>('all');
  const [initialAllowedGroupIds, setInitialAllowedGroupIds] = useState<string[]>([]);
  const [initialAllowedHostIds, setInitialAllowedHostIds] = useState<string[]>([]);
  const [initialAllowLocal, setInitialAllowLocal] = useState(true);
  const [rememberPrefix, setRememberPrefix] = useState(false);
  const [grantInteractiveLease, setGrantInteractiveLease] = useState(false);
  const [interactiveLeaseSecs, setInteractiveLeaseSecs] = useState<number>(600);
  const [remainingSecs, setRemainingSecs] = useState<number>(60);
  const [submitting, setSubmitting] = useState(false);

  const presence = useAnimatedPresence(Boolean(request), { exitMs: 140 });
  const activeReq = useRetainedValue(request, presence.mounted);
  const isExiting = !request || presence.phase === 'exiting';

  useEffect(() => {
    if (!request) return;
    setSubmitting(false);
    setRememberPrefix(false);
    setGrantInteractiveLease(false);
    setInteractiveLeaseSecs(600);
    setRemainingSecs(computeApprovalRemainingSecs(request));
    if (request.detail.kind === 'clientAuthorize') {
      // Minimal default scopes from backend (`hosts:read`, `sessions:read`)
      setSelectedScopes([...(request.detail.suggestedScopes ?? [])]);
      setInitialProdPolicy('approve');
      setInitialScopeMode('all');
      setInitialAllowedGroupIds([]);
      setInitialAllowedHostIds([]);
      setInitialAllowLocal(true);
    } else {
      setSelectedScopes([]);
    }
  }, [request]);

  useEffect(() => {
    if (!request) return;
    const syncRemaining = () => {
      setRemainingSecs(computeApprovalRemainingSecs(request));
    };
    syncRemaining();
    const timer = window.setInterval(syncRemaining, 250);
    // Defensive local fallback only: backend emits `mcp_approval_resolved` on timeout/stop/cancel.
    // Never fabricate a deny RPC here to avoid racing with a late user click or backend resolution.
    const fallbackDelayMs =
      computeApprovalRemainingMs(request) + DEFAULT_APPROVAL_EXPIRE_FALLBACK_GRACE_MS;
    const fallbackDismiss = window.setTimeout(() => {
      onDismissExpired(request.requestId);
    }, fallbackDelayMs);
    return () => {
      window.clearInterval(timer);
      window.clearTimeout(fallbackDismiss);
    };
  }, [request, onDismissExpired]);

  if (!presence.mounted || !activeReq) return null;

  const isExpired = remainingSecs <= 0;
  const actionsDisabled = submitting || isExiting;

  const handleDismiss = () => {
    if (actionsDisabled || !request) return;
    if (computeApprovalRemainingSecs(request) <= 0) {
      onDismissExpired(request.requestId);
    } else {
      onMinimizeToQueue?.(request.requestId);
    }
  };

  const handleDeny = () => {
    if (actionsDisabled || !request) return;
    if (isExpired) {
      onDismissExpired(request.requestId);
      return;
    }
    setSubmitting(true);
    void onRespond(request.requestId, {
      approved: false,
      grantedScopes: [],
      allowSessionPrefix: null,
    });
  };

  if (activeReq.detail.kind === 'clientAuthorize') {
    const d = activeReq.detail;
    const toggleScope = (sc: string) => {
      if (isExiting) return;
      setSelectedScopes((prev) =>
        prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc],
      );
    };

    const handleApprove = () => {
      if (actionsDisabled || isExpired || !request) return;
      setSubmitting(true);
      void onRespond(request.requestId, {
        approved: true,
        grantedScopes: selectedScopes,
        grantedPolicy: {
          prodAccess: initialProdPolicy,
          targetScopeMode: initialScopeMode,
          allowedGroupIds: initialScopeMode === 'allowlist' ? initialAllowedGroupIds : [],
          allowedHostIds: initialScopeMode === 'allowlist' ? initialAllowedHostIds : [],
          deniedGroupIds: [],
          deniedHostIds: [],
          groupOverrides: {},
          hostOverrides: {},
          allowLocalSessions: initialAllowLocal,
        },
        allowSessionPrefix: null,
      });
    };

    return (
      <Dialog
        open={Boolean(request)}
        externalPhase={presence.phase}
        role="alertdialog"
        onClose={handleDismiss}
        closeOnBackdrop={false}
        ariaLabelledBy="mcp-approve-client-title"
        cardClassName="modal-card"
      >
          <div key={activeReq.requestId} className="anim-content-swap">
          <div className="modal-header">
            <h3 id="mcp-approve-client-title">
              {t('mcp.approveClientTitle')}{' '}
              {queueLength > 1 && <span className="mini-tag">+{queueLength - 1}</span>}
            </h3>
            <span className={`mini-tag ${isExpired ? 'text-danger' : ''}`}>
              {isExpired ? t('mcp.approvalExpiredBadge') : `${t('mcp.timeoutIn')}: ${remainingSecs}s`}
            </span>
          </div>

          <div className="modal-body form-grid">
            <div className="info-card">
              <div className="info-kv">
                <span>{t('mcp.clientInfo')}</span>
                <strong>
                  {d.caller.clientName}
                  {d.caller.clientVersion ? ` v${d.caller.clientVersion}` : ''} ({d.caller.transport})
                </strong>
              </div>
              {d.caller.executablePath && (
                <div className="info-kv">
                  <span>{t('mcp.execPath')}</span>
                  <code className="mono-xs">{d.caller.executablePath}</code>
                </div>
              )}
              {(d.caller.ancestorChain?.length ?? 0) > 0 && (
                <div className="info-kv">
                  <span>{t('mcp.ancestors')}</span>
                  <code className="mono-xs">{d.caller.ancestorChain.join(' -> ')}</code>
                </div>
              )}
              {d.caller.origin && (
                <div className="info-kv">
                  <span>Origin</span>
                  <code className="mono-xs">{d.caller.origin}</code>
                </div>
              )}
              <div className="info-kv">
                <span>{t('mcp.fingerprint')}</span>
                <code className="mono-xs">{d.caller.fingerprint}</code>
              </div>
              <div className="info-kv">
                <span>{t('mcp.requestedTool')}</span>
                <code>
                  {d.requestedTool} (scope: {d.requiredScope})
                </code>
              </div>
            </div>

            <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <span className="muted-text" style={{ fontSize: 11.5 }}>
                {t('mcp.presetsLabel')}
              </span>
              <div className="page-header-actions" style={{ flexWrap: 'wrap', gap: 6 }}>
                {MCP_POLICY_PRESETS.map((preset: McpPolicyPreset) => {
                  const matchedId = detectMatchingMcpPreset({
                    scopes: selectedScopes,
                    prodAccess: initialProdPolicy,
                    targetScopeMode: initialScopeMode,
                    allowLocalSessions: initialAllowLocal,
                  });
                  const active = matchedId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      className={`btn-xs ${active ? 'btn-primary' : 'btn-secondary'}`}
                      aria-pressed={active}
                      title={t(preset.descKey)}
                      disabled={isExiting}
                      onClick={() => {
                        if (isExiting) return;
                        setSelectedScopes([...preset.scopes]);
                        setInitialProdPolicy(preset.prodAccess);
                        setInitialScopeMode(preset.targetScopeMode);
                        setInitialAllowedGroupIds([]);
                        setInitialAllowedHostIds([]);
                        setInitialAllowLocal(preset.allowLocalSessions);
                      }}
                    >
                      {t(preset.nameKey)}
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <div className="muted-text" style={{ marginBottom: 6 }}>
                {t('mcp.grantScopes')}
              </div>
              <div className="mcp-scope-grid">
                {ALL_MCP_SCOPES.map((sc) => {
                  const checked = selectedScopes.includes(sc);
                  const isRequired = sc === d.requiredScope;
                  const isWrite = sc.endsWith(':write') || sc.endsWith(':exec');
                  return (
                    <label
                      key={sc}
                      className={`mcp-scope-pill ${checked ? 'active' : ''} ${isWrite ? 'write' : ''}`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleScope(sc)}
                      />
                      <span>{sc}</span>
                      {isRequired && <span className="mini-tag">req</span>}
                    </label>
                  );
                })}
              </div>
              {!selectedScopes.includes(d.requiredScope) && (
                <InlineBanner tone="warn" className="warn-box" style={{ marginTop: 8 }}>
                  Requested tool <code>{d.requestedTool}</code> requires{' '}
                  <code>{d.requiredScope}</code>. Leaving it unchecked authorizes only the selected
                  minimal scopes and denies this call.
                </InlineBanner>
              )}
            </div>

            <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <strong style={{ fontSize: 12 }}>{t('mcp.initialPolicyTitle')}</strong>
              <div className="info-kv">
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
                  ).map(([pol, lbl]) => (
                    <button
                      key={pol}
                      type="button"
                      className={`btn-xs ${
                        initialProdPolicy === pol
                          ? pol === 'deny'
                            ? 'btn-danger'
                            : 'btn-primary'
                          : 'btn-secondary'
                      }`}
                      onClick={() => setInitialProdPolicy(pol)}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>
              <div className="info-kv">
                <span className="muted-text" style={{ fontSize: 11.5 }}>
                  {t('mcp.targetScopeModeLabel')}
                </span>
                <div className="page-header-actions" style={{ gap: 4 }}>
                  <button
                    type="button"
                    className={`btn-xs ${initialScopeMode === 'all' ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setInitialScopeMode('all')}
                  >
                    {t('mcp.targetScopeAll')}
                  </button>
                  <button
                    type="button"
                    className={`btn-xs ${initialScopeMode === 'allowlist' ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setInitialScopeMode('allowlist')}
                  >
                    {t('mcp.targetScopeAllowlist')}
                  </button>
                </div>
              </div>
              {initialScopeMode === 'allowlist' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {groups.length > 0 && (
                    <div>
                      <div className="muted-text" style={{ fontSize: 11, marginBottom: 4 }}>
                        {t('mcp.allowedGroups')}
                      </div>
                      <div className="mcp-scope-grid">
                        {groups.map((g) => {
                          const on = initialAllowedGroupIds.includes(g.id);
                          return (
                            <button
                              key={g.id}
                              type="button"
                              className={`tag-chip ${on ? 'active' : ''}`}
                              onClick={() =>
                                setInitialAllowedGroupIds((prev) =>
                                  prev.includes(g.id)
                                    ? prev.filter((x) => x !== g.id)
                                    : [...prev, g.id],
                                )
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
                          const on = initialAllowedHostIds.includes(h.id);
                          return (
                            <button
                              key={h.id}
                              type="button"
                              className={`tag-chip ${on ? 'active' : ''}`}
                              onClick={() =>
                                setInitialAllowedHostIds((prev) =>
                                  prev.includes(h.id)
                                    ? prev.filter((x) => x !== h.id)
                                    : [...prev, h.id],
                                )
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
                </div>
              )}
              <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
                <input
                  type="checkbox"
                  checked={initialAllowLocal}
                  onChange={(e) => setInitialAllowLocal(e.target.checked)}
                />
                <span>{t('mcp.allowLocalSessions')}</span>
              </label>
            </div>
          </div>

          <div className="modal-footer">
            {onMinimizeToQueue && (
              <button
                type="button"
                className="btn-secondary"
                disabled={actionsDisabled}
                onClick={() => {
                  if (!actionsDisabled && request) onMinimizeToQueue(request.requestId);
                }}
                style={{ marginRight: 'auto' }}
              >
                {t('mcp.minimizeToQueue')}
              </button>
            )}
            <button
              type="button"
              className="btn-secondary"
              disabled={actionsDisabled}
              onClick={handleDeny}
            >
              {t('mcp.deny')}
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={actionsDisabled || isExpired || selectedScopes.length === 0}
              onClick={handleApprove}
            >
              {t('mcp.approveClientBtn')}
            </button>
          </div>
          </div>
      </Dialog>
    );
  }

  // ToolConfirm card
  const d = activeReq.detail;
  const isProdTarget = Boolean(d.isProdTarget);
  const canTrustClient = !d.dangerous && !isProdTarget && d.allowTrustClient !== false;
  const canRememberPrefix =
    !isProdTarget && d.canAllowSessionPrefix && Boolean(d.suggestedPrefix);
  const allowPrefixChecked = canRememberPrefix && rememberPrefix;
  const canGrantLease = Boolean(d.canGrantInteractiveLease && d.sessionId);

  const handleConfirmTool = (trustClientForRun = false) => {
    if (actionsDisabled || isExpired || !request) return;
    setSubmitting(true);
    void onRespond(request.requestId, {
      approved: true,
      grantedScopes: [],
      allowSessionPrefix: allowPrefixChecked ? d.suggestedPrefix : null,
      trustClientForRun: canTrustClient ? trustClientForRun : false,
      grantInteractiveLeaseSecs:
        canGrantLease && grantInteractiveLease ? interactiveLeaseSecs : null,
    });
  };

  return (
    <Dialog
      open={Boolean(request)}
      externalPhase={presence.phase}
      role="alertdialog"
      onClose={handleDismiss}
      closeOnBackdrop={false}
      ariaLabelledBy="mcp-approve-tool-title"
      cardClassName="modal-card"
    >
        <div key={activeReq.requestId} className="anim-content-swap">
        <div className="modal-header">
          <h3 id="mcp-approve-tool-title">
            {t('mcp.approveToolTitle')}{' '}
            {queueLength > 1 && <span className="mini-tag">+{queueLength - 1}</span>}
          </h3>
          <span className={`mini-tag ${isExpired ? 'text-danger' : ''}`}>
            {isExpired ? t('mcp.approvalExpiredBadge') : `${t('mcp.timeoutIn')}: ${remainingSecs}s`}
          </span>
        </div>

        <div className="modal-body form-grid">
          {isProdTarget && (
            <div className="err-box" style={{ fontWeight: 600 }}>
              🔴 {t('mcp.prodApprovalBanner')}
            </div>
          )}
          {(d.dangerous || d.hasMetacharacters) && (
            <div className="err-box">{t('mcp.dangerBanner')}</div>
          )}

          <div className="info-card">
            <div className="info-kv">
              <span>{t('mcp.clientInfo')}</span>
              <strong>{d.clientName}</strong>
            </div>
            <div className="info-kv">
              <span>{t('mcp.requestedTool')}</span>
              <code>{d.tool}</code>
            </div>
            <div className="info-kv">
              <span>Target</span>
              <strong>
                {d.targetLabel}
                {d.targetEnvironment && (
                  <span
                    className={`mini-tag ${d.targetEnvironment === 'prod' ? 'text-danger' : ''}`}
                    style={{ marginLeft: 6 }}
                  >
                    {d.targetEnvironment.toUpperCase()}
                  </span>
                )}
              </strong>
            </div>
            {d.affectedHosts && d.affectedHosts.length > 0 && (
              <div className="info-kv">
                <span>{t('mcp.affectedHosts')}</span>
                <code className="mono-xs">{d.affectedHosts.join(', ')}</code>
              </div>
            )}
            {d.sessionId && (
              <div className="info-kv">
                <span>Session ID</span>
                <code className="mono-xs">{d.sessionId}</code>
              </div>
            )}
          </div>

          {(d.tool === 'sftp_write_file' ||
            d.tool === 'sftp_patch_file' ||
            d.tool === 'broadcast_sftp_patch') &&
          d.summary.includes('\n') ? (
            <div className="mcp-diff-preview mono-sm" role="region" aria-label="Diff preview">
              {d.summary.split('\n').map((line, idx) => {
                const cls = line.startsWith('+ ')
                  ? 'is-add'
                  : line.startsWith('- ')
                    ? 'is-del'
                    : line.startsWith('@@ ') || line.startsWith('=== Diff Group ')
                      ? 'is-hunk'
                      : line.startsWith('File: ') ||
                          line.startsWith('Backup: ') ||
                          line.startsWith('Verify: ') ||
                          line.startsWith('Targets:') ||
                          line.startsWith('Mode: ') ||
                          line.startsWith('Resolved symlink: ') ||
                          line.startsWith('Pre-check ')
                        ? 'is-meta'
                        : '';
                return (
                  <div key={idx} className={`mcp-diff-line ${cls}`}>
                    {line || ' '}
                  </div>
                );
              })}
            </div>
          ) : (
            <pre className="snippet-preview-lg mono-sm">{d.summary}</pre>
          )}

          {canRememberPrefix && d.suggestedPrefix && (
            <label className="form-check">
              <input
                type="checkbox"
                checked={rememberPrefix}
                disabled={actionsDisabled}
                onChange={(e) => setRememberPrefix(e.target.checked)}
              />
              <span>
                {t('mcp.allowPrefixLabel')} <code>{d.suggestedPrefix}</code>
              </span>
            </label>
          )}
          {canGrantLease && (
            <div
              className="info-card"
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
                padding: '8px 10px',
                borderColor: isProdTarget
                  ? 'color-mix(in srgb, var(--ui-danger) 55%, var(--ui-border))'
                  : undefined,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <label className="form-check" style={{ margin: 0, flex: 1, minWidth: 220 }}>
                  <input
                    type="checkbox"
                    checked={grantInteractiveLease}
                    disabled={actionsDisabled}
                    onChange={(e) => setGrantInteractiveLease(e.target.checked)}
                  />
                  <span>{t('mcp.interactiveLeaseLabel')}</span>
                </label>
                {grantInteractiveLease && (
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11.5 }}>
                    <span className="muted-text">{t('mcp.interactiveLeaseDuration')}</span>
                    <select
                      className="ui-select"
                      style={{ width: 'auto', padding: '2px 6px', fontSize: 11.5 }}
                      disabled={actionsDisabled}
                      value={interactiveLeaseSecs}
                      onChange={(e) => setInteractiveLeaseSecs(Number(e.target.value) || 600)}
                    >
                      <option value={600}>10m</option>
                      <option value={1800}>30m</option>
                      <option value={3600}>60m</option>
                    </select>
                  </label>
                )}
              </div>
              {isProdTarget && (
                <div className="muted-text" style={{ fontSize: 11, color: 'var(--ui-danger)' }}>
                  {t('mcp.interactiveLeaseProdWarn')}
                </div>
              )}
            </div>
          )}
          {!isProdTarget && !d.dangerous && d.allowTrustClient === false && !canGrantLease && (
            <div className="muted-text" style={{ fontSize: 11.5 }}>
              {t('mcp.noTrustUnknownHint')}
            </div>
          )}
        </div>

        <div className="modal-footer">
          {onMinimizeToQueue && (
            <button
              type="button"
              className="btn-secondary"
              disabled={actionsDisabled}
              onClick={() => {
                if (!actionsDisabled && request) onMinimizeToQueue(request.requestId);
              }}
              style={{ marginRight: 'auto' }}
            >
              {t('mcp.minimizeToQueue')}
            </button>
          )}
          <button
            type="button"
            className="btn-secondary"
            disabled={actionsDisabled}
            onClick={handleDeny}
          >
            {t('mcp.deny')}
          </button>
          {canTrustClient && (
            <button
              type="button"
              className="btn-secondary"
              disabled={actionsDisabled || isExpired}
              onClick={() => handleConfirmTool(true)}
            >
              {t('mcp.trustClientForRun')}
            </button>
          )}
          <button
            type="button"
            className={
              isProdTarget || d.dangerous || d.hasMetacharacters ? 'btn-danger' : 'btn-primary'
            }
            disabled={actionsDisabled || isExpired}
            onClick={() => handleConfirmTool(false)}
          >
            {allowPrefixChecked ? t('mcp.allowWithPrefix') : t('mcp.allowOnce')}
          </button>
        </div>
        </div>
    </Dialog>
  );
};
