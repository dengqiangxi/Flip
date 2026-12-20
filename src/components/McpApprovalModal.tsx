import React, { useEffect, useState } from 'react';
import {
  ALL_MCP_SCOPES,
  type McpApprovalDecision,
  type McpApprovalRequest,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  DEFAULT_APPROVAL_EXPIRE_FALLBACK_GRACE_MS,
  computeApprovalRemainingMs,
  computeApprovalRemainingSecs,
} from '../lib/mcpApproval';

interface McpApprovalModalProps {
  request: McpApprovalRequest | null;
  queueLength: number;
  t: (key: I18nKey) => string;
  onRespond: (requestId: string, decision: McpApprovalDecision) => Promise<void>;
  onDismissExpired: (requestId: string) => void;
}

export const McpApprovalModal: React.FC<McpApprovalModalProps> = ({
  request,
  queueLength,
  t,
  onRespond,
  onDismissExpired,
}) => {
  const [selectedScopes, setSelectedScopes] = useState<string[]>([]);
  const [rememberPrefix, setRememberPrefix] = useState(false);
  const [remainingSecs, setRemainingSecs] = useState<number>(60);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!request) return;
    setSubmitting(false);
    setRememberPrefix(false);
    setRemainingSecs(computeApprovalRemainingSecs(request));
    if (request.detail.kind === 'clientAuthorize') {
      // Minimal default scopes from backend (`hosts:read`, `sessions:read`)
      setSelectedScopes([...(request.detail.suggestedScopes ?? [])]);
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

  useEffect(() => {
    if (!request) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        if (!submitting) {
          if (computeApprovalRemainingSecs(request) <= 0) {
            onDismissExpired(request.requestId);
            return;
          }
          setSubmitting(true);
          void onRespond(request.requestId, {
            approved: false,
            grantedScopes: [],
            allowSessionPrefix: null,
          });
        }
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [request, submitting, onRespond, onDismissExpired]);

  if (!request) return null;

  const isExpired = remainingSecs <= 0;

  const handleDeny = () => {
    if (submitting) return;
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

  if (request.detail.kind === 'clientAuthorize') {
    const d = request.detail;
    const toggleScope = (sc: string) => {
      setSelectedScopes((prev) =>
        prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc],
      );
    };

    const handleApprove = () => {
      if (submitting || isExpired) return;
      setSubmitting(true);
      void onRespond(request.requestId, {
        approved: true,
        grantedScopes: selectedScopes,
        allowSessionPrefix: null,
      });
    };

    return (
      <div className="modal-backdrop">
        <div className="modal-card" onMouseDown={(e) => e.stopPropagation()}>
          <div className="modal-header">
            <h3>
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
                <div className="warn-box" style={{ marginTop: 8 }}>
                  Requested tool <code>{d.requestedTool}</code> requires{' '}
                  <code>{d.requiredScope}</code>. Leaving it unchecked authorizes only the selected
                  minimal scopes and denies this call.
                </div>
              )}
            </div>
          </div>

          <div className="modal-footer">
            <button
              type="button"
              className="btn-secondary"
              disabled={submitting}
              onClick={handleDeny}
            >
              {t('mcp.deny')}
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={submitting || isExpired || selectedScopes.length === 0}
              onClick={handleApprove}
            >
              {t('mcp.approveClientBtn')}
            </button>
          </div>
        </div>
      </div>
    );
  }

  // ToolConfirm card
  const d = request.detail;
  const isProdTarget = Boolean(d.isProdTarget);
  const canTrustClient = !d.dangerous && !isProdTarget && d.allowTrustClient !== false;
  const canRememberPrefix =
    !isProdTarget && d.canAllowSessionPrefix && Boolean(d.suggestedPrefix);
  const allowPrefixChecked = canRememberPrefix && rememberPrefix;

  const handleConfirmTool = (trustClientForRun = false) => {
    if (submitting || isExpired) return;
    setSubmitting(true);
    void onRespond(request.requestId, {
      approved: true,
      grantedScopes: [],
      allowSessionPrefix: allowPrefixChecked ? d.suggestedPrefix : null,
      trustClientForRun: canTrustClient ? trustClientForRun : false,
    });
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>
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
                onChange={(e) => setRememberPrefix(e.target.checked)}
              />
              <span>
                {t('mcp.allowPrefixLabel')} <code>{d.suggestedPrefix}</code>
              </span>
            </label>
          )}
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn-secondary"
            disabled={submitting}
            onClick={handleDeny}
          >
            {t('mcp.deny')}
          </button>
          {canTrustClient && (
            <button
              type="button"
              className="btn-secondary"
              disabled={submitting || isExpired}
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
            disabled={submitting || isExpired}
            onClick={() => handleConfirmTool(false)}
          >
            {allowPrefixChecked ? t('mcp.allowWithPrefix') : t('mcp.allowOnce')}
          </button>
        </div>
      </div>
    </div>
  );
};
