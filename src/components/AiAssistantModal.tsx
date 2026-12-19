import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  CornerDownLeft,
  Eye,
  Play,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import type {
  AiContextInput,
  AiExplainSelectionResponse,
  AiGenerateCommandResponse,
  AiOutboundPreviewResponse,
  AiSuggestedToolCall,
  AiToolResultInput,
  AppSettings,
  ExternalMcpToolCallResult,
  ExternalMcpToolFull,
  FlipErrorPayload,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  aiExplainSelection,
  aiGenerateCommand,
  aiPreviewOutbound,
  clipboardWriteText,
  mcpCallExternalTool,
  mcpListExternalTools,
} from '../lib/ipc';

interface AiAssistantModalProps {
  open: boolean;
  settings: AppSettings;
  activeSession: SessionInfo | null;
  activeHostLabel?: string | null;
  initialSelection?: string;
  t: (key: I18nKey) => string;
  onClose: () => void;
  onOpenAiSettings: () => void;
  onInsertCommand: (command: string) => void;
  onGrabSelection: () => string;
  onGrabLastOutput: () => string;
}

export const AiAssistantModal: React.FC<AiAssistantModalProps> = ({
  open,
  settings,
  activeSession,
  activeHostLabel,
  initialSelection = '',
  t,
  onClose,
  onOpenAiSettings,
  onInsertCommand,
  onGrabSelection,
  onGrabLastOutput,
}) => {
  const aiEnabled = Boolean(settings.ai?.enabled);
  const mcpBridgeEnabled = Boolean(settings.ai?.enableExternalMcpTools);

  const [mode, setMode] = useState<'generate' | 'explain'>('generate');
  const [includeCwd, setIncludeCwd] = useState(true);
  const [includeHost, setIncludeHost] = useState(true);

  const [prompt, setPrompt] = useState('');
  const [selection, setSelection] = useState('');
  const [question, setQuestion] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [genResp, setGenResp] = useState<AiGenerateCommandResponse | null>(null);
  const [editableCmd, setEditableCmd] = useState('');
  const [explainResp, setExplainResp] = useState<AiExplainSelectionResponse | null>(null);
  const [copiedFlag, setCopiedFlag] = useState(false);

  // Stateful outbound preview & single-use confirmation token state (v0.2 M3)
  const [previewData, setPreviewData] = useState<AiOutboundPreviewResponse | null>(null);
  const [previewDraft, setPreviewDraft] = useState('');
  const [previewKeepManual, setPreviewKeepManual] = useState(false);
  const [previewBusy, setPreviewBusy] = useState(false);

  // External MCP tool discovery & human-approved execution state
  const [availableTools, setAvailableTools] = useState<ExternalMcpToolFull[]>([]);
  const [loadingTools, setLoadingTools] = useState(false);
  const [runningToolKey, setRunningToolKey] = useState<string | null>(null);
  const [toolOutputs, setToolOutputs] = useState<ExternalMcpToolCallResult[]>([]);

  const promptRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setCopiedFlag(false);
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
    if (initialSelection.trim()) {
      setSelection(initialSelection.trim());
      setMode('explain');
    } else {
      setMode('generate');
    }
    requestAnimationFrame(() => {
      promptRef.current?.focus();
    });
  }, [open, initialSelection]);

  const refreshMcpTools = useCallback(async () => {
    if (!aiEnabled || !mcpBridgeEnabled) {
      setAvailableTools([]);
      return;
    }
    setLoadingTools(true);
    try {
      const res = await mcpListExternalTools();
      setAvailableTools(res.tools);
    } catch {
      setAvailableTools([]);
    } finally {
      setLoadingTools(false);
    }
  }, [aiEnabled, mcpBridgeEnabled]);

  useEffect(() => {
    if (open && aiEnabled && mcpBridgeEnabled) {
      void refreshMcpTools();
    }
  }, [open, aiEnabled, mcpBridgeEnabled, refreshMcpTools]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open, onClose]);

  const contextPayload = useMemo<AiContextInput>(() => {
    return {
      os: activeSession?.kind === 'local' ? 'macOS' : 'Linux/POSIX (remote)',
      shell: activeSession?.shell || 'zsh',
      sessionKind: activeSession?.kind || 'local',
      cwd: includeCwd ? (activeSession?.cwd ?? null) : null,
      hostLabel: includeHost ? (activeHostLabel || activeSession?.title || null) : null,
      language: settings.appearance.language || 'zh-CN',
    };
  }, [activeSession, activeHostLabel, includeCwd, includeHost, settings.appearance.language]);

  const contextPreviewChips = useMemo(() => {
    const chips: string[] = [];
    if (contextPayload.os) chips.push(`OS=${contextPayload.os}`);
    if (contextPayload.shell) chips.push(`shell=${contextPayload.shell}`);
    if (contextPayload.sessionKind) chips.push(`session=${contextPayload.sessionKind}`);
    if (contextPayload.hostLabel) chips.push(`host=${contextPayload.hostLabel}`);
    if (contextPayload.cwd) chips.push(`cwd=${contextPayload.cwd}`);
    return chips;
  }, [contextPayload]);

  useEffect(() => {
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
  }, [prompt, selection, question, toolOutputs, includeCwd, includeHost]);

  if (!open) return null;

  const buildAttachedToolResults = (
    outputs?: ExternalMcpToolCallResult[],
  ): AiToolResultInput[] =>
    (outputs ?? []).map((r) => ({
      serverId: r.serverId,
      serverName: r.serverName,
      toolName: r.toolName,
      isError: r.isError,
      outputText: r.outputText,
      truncated: r.truncated,
    }));

  const handleRequestPreview = async (
    targetMode: 'generate' | 'explain',
    opts?: {
      withToolOutputs?: ExternalMcpToolCallResult[];
      editedUserMessage?: string | null;
      keepManualEdit?: boolean;
    },
  ) => {
    if (previewBusy || busy) return;
    if (targetMode === 'generate' && !prompt.trim()) return;
    if (targetMode === 'explain' && !selection.trim()) return;
    setPreviewBusy(true);
    setError(null);
    try {
      const resp =
        targetMode === 'generate'
          ? await aiPreviewOutbound({
              mode: 'generate',
              request: {
                prompt: prompt.trim(),
                context: contextPayload,
                availableMcpTools: mcpBridgeEnabled ? availableTools : [],
                toolResults: buildAttachedToolResults(opts?.withToolOutputs ?? toolOutputs),
              },
              editedUserMessage: opts?.editedUserMessage ?? null,
              keepManualEdit: Boolean(opts?.keepManualEdit),
            })
          : await aiPreviewOutbound({
              mode: 'explain',
              request: {
                selection: selection.trim(),
                question: question.trim() || null,
                context: contextPayload,
              },
              editedUserMessage: opts?.editedUserMessage ?? null,
              keepManualEdit: Boolean(opts?.keepManualEdit),
            });
      setPreviewData(resp);
      setPreviewDraft(resp.userMessage);
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setPreviewBusy(false);
    }
  };

  const handleGenerate = async (
    withToolOutputs?: ExternalMcpToolCallResult[],
    confirmationToken?: string | null,
  ) => {
    const p = prompt.trim();
    if ((!p && !confirmationToken) || busy) return;
    setBusy(true);
    setError(null);
    setCopiedFlag(false);
    try {
      const attachedResults = buildAttachedToolResults(withToolOutputs);
      const res = await aiGenerateCommand({
        prompt: p,
        context: contextPayload,
        availableMcpTools: mcpBridgeEnabled ? availableTools : [],
        toolResults: attachedResults,
        confirmationToken: confirmationToken ?? null,
      });
      setGenResp(res);
      setEditableCmd(res.command);
      setPreviewData(null);
      setPreviewDraft('');
      setPreviewKeepManual(false);
      if (!withToolOutputs) {
        setToolOutputs([]);
      }
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExplain = async (confirmationToken?: string | null) => {
    const sel = selection.trim();
    if ((!sel && !confirmationToken) || busy) return;
    setBusy(true);
    setError(null);
    setCopiedFlag(false);
    try {
      const res = await aiExplainSelection({
        selection: sel,
        question: question.trim() || null,
        context: contextPayload,
        confirmationToken: confirmationToken ?? null,
      });
      setExplainResp(res);
      setPreviewData(null);
      setPreviewDraft('');
      setPreviewKeepManual(false);
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setBusy(false);
    }
  };

  const previewDirty = Boolean(previewData && previewDraft !== previewData.userMessage);
  const previewRedactedCount = previewData
    ? previewData.redactionHits.reduce((acc, h) => acc + h.count, 0)
    : 0;

  const handleApproveAndRunTool = async (call: AiSuggestedToolCall, idx: number) => {
    const key = `${call.serverId}:${call.toolName}:${idx}`;
    setRunningToolKey(key);
    setError(null);
    try {
      const result = await mcpCallExternalTool(
        call.serverId,
        call.toolName,
        call.arguments ?? {},
      );
      setToolOutputs((prev) => [...prev, result]);
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setRunningToolKey(null);
    }
  };

  const handleCopy = async (text: string) => {
    if (!text.trim()) return;
    await clipboardWriteText(text).catch(() => {});
    setCopiedFlag(true);
    window.setTimeout(() => setCopiedFlag(false), 1600);
  };

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal-card"
        style={{ width: 'min(680px, 92vw)', maxHeight: '86vh', display: 'flex', flexDirection: 'column' }}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Sparkles size={15} style={{ color: 'var(--ui-accent)' }} />
            <h3 style={{ margin: 0 }}>{t('ai.title')}</h3>
            {aiEnabled && settings.ai?.model && (
              <span className="mini-tag">
                {settings.ai.provider} · {settings.ai.model}
              </span>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <button
              type="button"
              className="icon-btn"
              title={t('ai.openSettings')}
              onClick={() => {
                onClose();
                onOpenAiSettings();
              }}
            >
              <Settings size={14} />
            </button>
            <button type="button" className="icon-btn" onClick={onClose}>
              <X size={15} />
            </button>
          </div>
        </div>

        <div style={{ overflowY: 'auto', padding: '12px 16px 16px', display: 'flex', flexDirection: 'column', gap: 12 }}>
          {!aiEnabled ? (
            <div className="settings-subcard" style={{ textAlign: 'center', padding: '24px 16px' }}>
              <Sparkles size={24} style={{ color: 'var(--ui-accent)', marginBottom: 8 }} />
              <p className="hint-text" style={{ maxWidth: 460, margin: '0 auto 14px' }}>
                {t('ai.disabledHint')}
              </p>
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  onClose();
                  onOpenAiSettings();
                }}
              >
                <Settings size={13} /> {t('ai.openSettings')}
              </button>
            </div>
          ) : (
            <>
              {/* Mode tabs */}
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className={mode === 'generate' ? 'btn-primary btn-xs' : 'btn-secondary btn-xs'}
                  onClick={() => {
                    setMode('generate');
                    setPreviewData(null);
                  }}
                >
                  {t('ai.tabGenerate')}
                </button>
                <button
                  type="button"
                  className={mode === 'explain' ? 'btn-primary btn-xs' : 'btn-secondary btn-xs'}
                  onClick={() => {
                    setMode('explain');
                    setPreviewData(null);
                  }}
                >
                  {t('ai.tabExplain')}
                </button>
                {mcpBridgeEnabled && mode === 'generate' && (
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    style={{ marginLeft: 'auto' }}
                    disabled={loadingTools}
                    onClick={() => void refreshMcpTools()}
                    title={t('ai.mcpToolsHint')}
                  >
                    <Wrench size={11} /> MCP Tools ({availableTools.length})
                    <RefreshCw size={10} style={{ marginLeft: 3 }} />
                  </button>
                )}
              </div>

              {/* Minimal context transparency bar */}
              <div
                className="info-card"
                style={{ padding: '8px 10px', fontSize: 11.5, display: 'flex', flexDirection: 'column', gap: 6 }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                  <span className="muted-text">{t('ai.contextLabel')}</span>
                  <div style={{ display: 'flex', gap: 10 }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 4, cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={includeCwd}
                        onChange={(e) => setIncludeCwd(e.target.checked)}
                      />
                      cwd
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 4, cursor: 'pointer' }}>
                      <input
                        type="checkbox"
                        checked={includeHost}
                        onChange={(e) => setIncludeHost(e.target.checked)}
                      />
                      host
                    </label>
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {contextPreviewChips.map((chip) => (
                    <span key={chip} className="mini-tag">
                      {chip}
                    </span>
                  ))}
                </div>
              </div>

              {mode === 'generate' ? (
                <>
                  <div className="form-field">
                    <textarea
                      ref={promptRef}
                      rows={3}
                      value={prompt}
                      placeholder={t('ai.promptPlaceholder')}
                      onChange={(e) => setPrompt(e.target.value)}
                      onKeyDown={(e) => {
                        if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                          e.preventDefault();
                          void handleGenerate();
                        }
                      }}
                    />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                    <button
                      type="button"
                      className="btn-secondary"
                      disabled={busy || previewBusy || !prompt.trim()}
                      onClick={() => void handleRequestPreview('generate')}
                    >
                      <Eye size={13} /> {previewBusy ? '...' : t('ai.previewBtn')}
                    </button>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={busy || previewBusy || !prompt.trim()}
                      onClick={() => void handleGenerate()}
                    >
                      <Sparkles size={13} /> {busy ? '...' : t('ai.generateBtn')}
                    </button>
                  </div>

                  {previewData && previewData.mode === 'generate' && (
                    <div className="info-card form-grid" style={{ padding: '10px 12px', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                        <strong style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                          <ShieldCheck size={13} /> {t('ai.previewTitle')}
                        </strong>
                        <span
                          className={`mini-tag ${previewData.manualUnredacted ? 'text-danger' : ''}`}
                        >
                          {previewData.manualUnredacted
                            ? `${t('ai.previewUnredactedWarn')} (${previewRedactedCount})`
                            : previewData.hadSecrets
                              ? `${t('ai.previewRedactedBadge')} (${previewRedactedCount})`
                              : t('ai.previewNoSecrets')}
                        </span>
                      </div>
                      <div className="muted-text mono-xs" style={{ wordBreak: 'break-all' }}>
                        {t('ai.previewTarget')}: {previewData.provider} · {previewData.model} · {previewData.endpointUrl}
                      </div>
                      <div className="muted-text" style={{ fontSize: 11 }}>
                        {t('ai.previewEditHint')}
                      </div>
                      <textarea
                        rows={6}
                        value={previewDraft}
                        onChange={(e) => setPreviewDraft(e.target.value)}
                        style={{ fontFamily: 'var(--term-font-family, monospace)', fontSize: 11.5 }}
                      />
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={previewKeepManual}
                          onChange={(e) => setPreviewKeepManual(e.target.checked)}
                        />
                        <span>{t('ai.previewKeepManual')}</span>
                      </label>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn-ghost btn-xs"
                          onClick={() => {
                            setPreviewData(null);
                            setPreviewKeepManual(false);
                          }}
                        >
                          {t('auth.cancel')}
                        </button>
                        {previewDirty && (
                          <button
                            type="button"
                            className="btn-secondary btn-xs"
                            disabled={previewBusy}
                            onClick={() =>
                              void handleRequestPreview('generate', {
                                editedUserMessage: previewDraft,
                                keepManualEdit: previewKeepManual,
                              })
                            }
                          >
                            <RefreshCw size={11} /> {t('ai.previewRefresh')}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-primary btn-xs"
                          disabled={busy || previewBusy || previewDirty}
                          onClick={() => void handleGenerate(toolOutputs, previewData.confirmationToken)}
                        >
                          <Sparkles size={11} /> {t('ai.previewConfirmSend')}
                        </button>
                      </div>
                    </div>
                  )}

                  {genResp && (
                    <div className="settings-subcard" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      {genResp.isDangerous && (
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 8,
                            padding: '8px 10px',
                            borderRadius: 6,
                            border: '1px solid var(--ui-danger)',
                            background: 'color-mix(in srgb, var(--ui-danger) 12%, transparent)',
                            color: 'var(--ui-danger)',
                            fontSize: 12,
                          }}
                        >
                          <AlertTriangle size={15} />
                          <div>
                            <strong>{t('ai.dangerBanner')}</strong>
                            {genResp.dangerReason && (
                              <div style={{ opacity: 0.9, marginTop: 2 }}>{genResp.dangerReason}</div>
                            )}
                          </div>
                        </div>
                      )}

                      {editableCmd !== '' && (
                        <>
                          <textarea
                            rows={2}
                            value={editableCmd}
                            onChange={(e) => setEditableCmd(e.target.value)}
                            style={{
                              fontFamily: 'var(--term-font-family, monospace)',
                              fontSize: 12.5,
                            }}
                          />
                          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                            <button
                              type="button"
                              className="btn-primary btn-xs"
                              disabled={!activeSession || !editableCmd.trim()}
                              onClick={() => onInsertCommand(editableCmd)}
                            >
                              <CornerDownLeft size={12} /> {t('ai.insertTerminal')}
                            </button>
                            <button
                              type="button"
                              className="btn-secondary btn-xs"
                              disabled={!editableCmd.trim()}
                              onClick={() => void handleCopy(editableCmd)}
                            >
                              {copiedFlag ? <Check size={12} /> : <Copy size={12} />}{' '}
                              {t('ai.copyCommand')}
                            </button>
                          </div>
                        </>
                      )}

                      {genResp.explanation && (
                        <div style={{ fontSize: 12.5, lineHeight: 1.55, whiteSpace: 'pre-wrap' }}>
                          {genResp.explanation}
                        </div>
                      )}

                      {/* Human-confirmed External MCP Tool Calls */}
                      {genResp.suggestedToolCalls.length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 4 }}>
                          <div className="muted-text" style={{ fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 5 }}>
                            <ShieldAlert size={13} /> {t('ai.mcpToolsHint')}
                          </div>
                          {genResp.suggestedToolCalls.map((call, idx) => {
                            const k = `${call.serverId}:${call.toolName}:${idx}`;
                            const isRunning = runningToolKey === k;
                            return (
                              <div key={k} className="info-card" style={{ padding: '8px 10px' }}>
                                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                                  <div>
                                    <strong style={{ fontSize: 12 }}>
                                      {call.serverName} / {call.toolName}
                                    </strong>
                                    {call.reason && (
                                      <div className="muted-text" style={{ fontSize: 11.5 }}>
                                        {call.reason}
                                      </div>
                                    )}
                                  </div>
                                  <button
                                    type="button"
                                    className="btn-primary btn-xs"
                                    disabled={Boolean(runningToolKey)}
                                    onClick={() => void handleApproveAndRunTool(call, idx)}
                                  >
                                    <Play size={11} /> {isRunning ? '...' : t('ai.mcpApproveRun')}
                                  </button>
                                </div>
                                <pre
                                  style={{
                                    margin: '6px 0 0',
                                    padding: '6px 8px',
                                    borderRadius: 4,
                                    background: 'var(--ui-bg)',
                                    fontSize: 11,
                                    overflowX: 'auto',
                                  }}
                                >
                                  {JSON.stringify(call.arguments ?? {}, null, 2)}
                                </pre>
                              </div>
                            );
                          })}
                        </div>
                      )}

                      {toolOutputs.length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                          {toolOutputs.map((out, i) => (
                            <div
                              key={`${out.serverId}:${out.toolName}:${i}`}
                              className="info-card"
                              style={{ padding: '8px 10px', borderColor: 'var(--ui-border)' }}
                            >
                              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
                                <span className="mini-tag">
                                  {t('ai.mcpUntrustedBadge')} · {out.serverName}/{out.toolName}
                                </span>
                                <span className="muted-text" style={{ fontSize: 11 }}>
                                  {out.latencyMs}ms{out.truncated ? ' · truncated' : ''}
                                </span>
                              </div>
                              <pre
                                style={{
                                  margin: 0,
                                  maxHeight: 160,
                                  overflow: 'auto',
                                  fontSize: 11,
                                  whiteSpace: 'pre-wrap',
                                  wordBreak: 'break-word',
                                }}
                              >
                                {out.outputText}
                              </pre>
                            </div>
                          ))}
                          <div>
                            <button
                              type="button"
                              className="btn-secondary btn-xs"
                              disabled={busy}
                              onClick={() => void handleGenerate(toolOutputs)}
                            >
                              <RefreshCw size={11} /> {t('ai.mcpRegenerateWithTools')}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={!activeSession}
                      onClick={() => {
                        const sel = onGrabSelection();
                        if (sel.trim()) setSelection(sel.trim());
                      }}
                    >
                      {t('ai.grabSelection')}
                    </button>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={!activeSession}
                      onClick={() => {
                        const out = onGrabLastOutput();
                        if (out.trim()) setSelection(out.trim());
                      }}
                    >
                      {t('ai.grabLastOutput')}
                    </button>
                  </div>

                  <div className="form-field">
                    <textarea
                      rows={5}
                      value={selection}
                      placeholder={t('ai.selectionPlaceholder')}
                      style={{ fontFamily: 'var(--term-font-family, monospace)', fontSize: 11.5 }}
                      onChange={(e) => setSelection(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <input
                      value={question}
                      placeholder={t('ai.questionPlaceholder')}
                      onChange={(e) => setQuestion(e.target.value)}
                      onKeyDown={(e) => {
                        if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                          e.preventDefault();
                          void handleExplain();
                        }
                      }}
                    />
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                    <button
                      type="button"
                      className="btn-secondary"
                      disabled={busy || previewBusy || !selection.trim()}
                      onClick={() => void handleRequestPreview('explain')}
                    >
                      <Eye size={13} /> {previewBusy ? '...' : t('ai.previewBtn')}
                    </button>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={busy || previewBusy || !selection.trim()}
                      onClick={() => void handleExplain()}
                    >
                      <Sparkles size={13} /> {busy ? '...' : t('ai.explainBtn')}
                    </button>
                  </div>

                  {previewData && previewData.mode === 'explain' && (
                    <div className="info-card form-grid" style={{ padding: '10px 12px', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                        <strong style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                          <ShieldCheck size={13} /> {t('ai.previewTitle')}
                        </strong>
                        <span
                          className={`mini-tag ${previewData.manualUnredacted ? 'text-danger' : ''}`}
                        >
                          {previewData.manualUnredacted
                            ? `${t('ai.previewUnredactedWarn')} (${previewRedactedCount})`
                            : previewData.hadSecrets
                              ? `${t('ai.previewRedactedBadge')} (${previewRedactedCount})`
                              : t('ai.previewNoSecrets')}
                        </span>
                      </div>
                      <div className="muted-text mono-xs" style={{ wordBreak: 'break-all' }}>
                        {t('ai.previewTarget')}: {previewData.provider} · {previewData.model} · {previewData.endpointUrl}
                      </div>
                      <div className="muted-text" style={{ fontSize: 11 }}>
                        {t('ai.previewEditHint')}
                      </div>
                      <textarea
                        rows={6}
                        value={previewDraft}
                        onChange={(e) => setPreviewDraft(e.target.value)}
                        style={{ fontFamily: 'var(--term-font-family, monospace)', fontSize: 11.5 }}
                      />
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={previewKeepManual}
                          onChange={(e) => setPreviewKeepManual(e.target.checked)}
                        />
                        <span>{t('ai.previewKeepManual')}</span>
                      </label>
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="btn-ghost btn-xs"
                          onClick={() => {
                            setPreviewData(null);
                            setPreviewKeepManual(false);
                          }}
                        >
                          {t('auth.cancel')}
                        </button>
                        {previewDirty && (
                          <button
                            type="button"
                            className="btn-secondary btn-xs"
                            disabled={previewBusy}
                            onClick={() =>
                              void handleRequestPreview('explain', {
                                editedUserMessage: previewDraft,
                                keepManualEdit: previewKeepManual,
                              })
                            }
                          >
                            <RefreshCw size={11} /> {t('ai.previewRefresh')}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-primary btn-xs"
                          disabled={busy || previewBusy || previewDirty}
                          onClick={() => void handleExplain(previewData.confirmationToken)}
                        >
                          <Sparkles size={11} /> {t('ai.previewConfirmSend')}
                        </button>
                      </div>
                    </div>
                  )}

                  {explainResp && (
                    <div className="settings-subcard" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <div style={{ fontSize: 12.5, lineHeight: 1.6, whiteSpace: 'pre-wrap' }}>
                        {explainResp.explanation}
                      </div>

                      {explainResp.suggestedCommand && (
                        <>
                          {explainResp.isDangerous && (
                            <div
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: 8,
                                padding: '8px 10px',
                                borderRadius: 6,
                                border: '1px solid var(--ui-danger)',
                                background: 'color-mix(in srgb, var(--ui-danger) 12%, transparent)',
                                color: 'var(--ui-danger)',
                                fontSize: 12,
                              }}
                            >
                              <AlertTriangle size={15} />
                              <span>
                                <strong>{t('ai.dangerBanner')}</strong>
                                {explainResp.dangerReason ? ` — ${explainResp.dangerReason}` : ''}
                              </span>
                            </div>
                          )}
                          <pre
                            style={{
                              margin: 0,
                              padding: '8px 10px',
                              borderRadius: 6,
                              background: 'var(--ui-bg)',
                              fontFamily: 'var(--term-font-family, monospace)',
                              fontSize: 12,
                              overflowX: 'auto',
                            }}
                          >
                            {explainResp.suggestedCommand}
                          </pre>
                          <div style={{ display: 'flex', gap: 8 }}>
                            <button
                              type="button"
                              className="btn-primary btn-xs"
                              disabled={!activeSession}
                              onClick={() => onInsertCommand(explainResp.suggestedCommand!)}
                            >
                              <CornerDownLeft size={12} /> {t('ai.insertTerminal')}
                            </button>
                            <button
                              type="button"
                              className="btn-secondary btn-xs"
                              onClick={() => void handleCopy(explainResp.suggestedCommand!)}
                            >
                              {copiedFlag ? <Check size={12} /> : <Copy size={12} />}{' '}
                              {t('ai.copyCommand')}
                            </button>
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </>
              )}

              {error && <div className="hint-text text-danger">{error}</div>}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
