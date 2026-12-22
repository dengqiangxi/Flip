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
  FaultHandoffBundle,
  FlipErrorPayload,
  SessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { IconButton } from './ui/Controls';
import {
  aiExplainSelection,
  aiGenerateCommand,
  aiPreviewOutbound,
  clipboardWriteText,
  mcpCallExternalTool,
  mcpListExternalTools,
} from '../lib/ipc';
import { SafeMarkdownView } from './SafeMarkdownView';

interface AiAssistantModalProps {
  open: boolean;
  settings: AppSettings;
  activeSession: SessionInfo | null;
  activeHostLabel?: string | null;
  initialSelection?: string;
  initialHandoff?: FaultHandoffBundle | null;
  t: (key: I18nKey) => string;
  onClose: () => void;
  onOpenAiSettings: () => void;
  onInsertCommand: (command: string) => void;
  onGrabSelection: () => string;
  onGrabLastOutput: () => string;
  onConsumeInitialHandoff?: () => void;
}

export const AiAssistantModal: React.FC<AiAssistantModalProps> = ({
  open,
  settings,
  activeSession,
  activeHostLabel,
  initialSelection = '',
  initialHandoff = null,
  t,
  onClose,
  onOpenAiSettings,
  onInsertCommand,
  onGrabSelection,
  onGrabLastOutput,
  onConsumeInitialHandoff,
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
  const [handoffCopiedFlag, setHandoffCopiedFlag] = useState(false);
  const [activeHandoff, setActiveHandoff] = useState<FaultHandoffBundle | null>(null);

  // Stateful outbound preview & single-use confirmation token state (v0.2 M3 / v0.5 M4 mandatory gate)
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
  const wasOpenRef = useRef(false);
  const autoPreviewedHandoffRef = useRef<FaultHandoffBundle | null>(null);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      autoPreviewedHandoffRef.current = null;
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setError(null);
    setCopiedFlag(false);
    setHandoffCopiedFlag(false);
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
    if (initialHandoff) {
      setActiveHandoff(initialHandoff);
      setSelection(initialHandoff.contextText);
      setQuestion(initialHandoff.suggestedQuestion);
      setExplainResp(null);
      setMode('explain');
      onConsumeInitialHandoff?.();
    } else if (initialSelection.trim()) {
      setActiveHandoff(null);
      setSelection(initialSelection.trim());
      setMode('explain');
    } else {
      setActiveHandoff(null);
      setMode('generate');
    }
    requestAnimationFrame(() => {
      promptRef.current?.focus();
    });
  }, [open, initialSelection, initialHandoff, onConsumeInitialHandoff]);

  useEffect(() => {
    if (!open || !initialHandoff || !wasOpenRef.current) return;
    if (activeHandoff === initialHandoff) return;
    setError(null);
    setCopiedFlag(false);
    setHandoffCopiedFlag(false);
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
    setActiveHandoff(initialHandoff);
    setSelection(initialHandoff.contextText);
    setQuestion(initialHandoff.suggestedQuestion);
    setExplainResp(null);
    setMode('explain');
    onConsumeInitialHandoff?.();
  }, [open, initialHandoff, activeHandoff, onConsumeInitialHandoff]);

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

  const contextPayload = useMemo<AiContextInput>(() => {
    const resolvedHostLabel =
      activeHandoff?.hostLabel || activeHostLabel || activeSession?.title || null;
    return {
      os: activeSession?.kind === 'local' ? 'macOS' : 'Linux/POSIX (remote)',
      shell: activeSession?.shell || 'zsh',
      sessionKind: activeSession?.kind || 'local',
      cwd: includeCwd ? (activeSession?.cwd ?? null) : null,
      hostLabel: includeHost ? resolvedHostLabel : null,
      language: settings.appearance.language || 'zh-CN',
      privateSession: Boolean(activeHandoff?.privateSession || activeSession?.privateMode),
    };
  }, [activeSession, activeHostLabel, activeHandoff, includeCwd, includeHost, settings.appearance.language]);

  const contextPreviewChips = useMemo(() => {
    const chips: string[] = [];
    if (contextPayload.os) chips.push(`OS=${contextPayload.os}`);
    if (contextPayload.shell) chips.push(`shell=${contextPayload.shell}`);
    if (contextPayload.sessionKind) chips.push(`session=${contextPayload.sessionKind}`);
    if (contextPayload.hostLabel) chips.push(`host=${contextPayload.hostLabel}`);
    if (contextPayload.cwd) chips.push(`cwd=${contextPayload.cwd}`);
    if (contextPayload.privateSession) chips.push(t('ai.privateSessionBadge'));
    return chips;
  }, [contextPayload, t]);

  useEffect(() => {
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
  }, [prompt, selection, question, toolOutputs, includeCwd, includeHost]);

  // Auto-generate mandatory outbound preview when opened from a Fault Context Handoff
  useEffect(() => {
    if (!open || !aiEnabled || !activeHandoff) return;
    if (autoPreviewedHandoffRef.current === activeHandoff) return;
    if (selection !== activeHandoff.contextText || question !== activeHandoff.suggestedQuestion) {
      return;
    }
    autoPreviewedHandoffRef.current = activeHandoff;
    let cancelled = false;
    setPreviewBusy(true);
    setError(null);
    void aiPreviewOutbound({
      mode: 'explain',
      request: {
        selection: activeHandoff.contextText.trim(),
        question: activeHandoff.suggestedQuestion.trim() || null,
        context: contextPayload,
      },
      editedUserMessage: null,
      keepManualEdit: false,
    })
      .then((resp) => {
        if (cancelled) return;
        setPreviewData(resp);
        setPreviewDraft(resp.userMessage);
      })
      .catch((e) => {
        if (cancelled) return;
        setError((e as FlipErrorPayload)?.detail || String(e));
      })
      .finally(() => {
        if (!cancelled) setPreviewBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, aiEnabled, activeHandoff, selection, question, contextPayload]);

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

  const handleConfirmedGenerate = async (
    withToolOutputs: ExternalMcpToolCallResult[] | undefined,
    confirmationToken: string,
    expectedPayloadSha256: string,
  ) => {
    const p = prompt.trim();
    if (!confirmationToken || !expectedPayloadSha256 || busy) return;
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
        confirmationToken,
        expectedPayloadSha256,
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

  const handleConfirmedExplain = async (
    confirmationToken: string,
    expectedPayloadSha256: string,
  ) => {
    const sel = selection.trim();
    if (!confirmationToken || !expectedPayloadSha256 || busy) return;
    setBusy(true);
    setError(null);
    setCopiedFlag(false);
    try {
      const res = await aiExplainSelection({
        selection: sel,
        question: question.trim() || null,
        context: contextPayload,
        confirmationToken,
        expectedPayloadSha256,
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

  const handleCopyHandoffMarkdown = async () => {
    if (!activeHandoff?.markdown) return;
    try {
      await clipboardWriteText(activeHandoff.markdown);
      setError(null);
      setHandoffCopiedFlag(true);
      window.setTimeout(() => setHandoffCopiedFlag(false), 1600);
    } catch (e) {
      setHandoffCopiedFlag(false);
      setError(
        (e as FlipErrorPayload)?.detail || (e instanceof Error ? e.message : String(e)),
      );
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
    try {
      await clipboardWriteText(text);
      setError(null);
      setCopiedFlag(true);
      window.setTimeout(() => setCopiedFlag(false), 1600);
    } catch (e) {
      setCopiedFlag(false);
      setError(
        (e as FlipErrorPayload)?.detail || (e instanceof Error ? e.message : String(e)),
      );
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      ariaLabelledBy="ai-assistant-modal-title"
      cardClassName="modal-card"
      cardStyle={{ width: 'min(680px, 92vw)', maxHeight: '86vh', display: 'flex', flexDirection: 'column' }}
    >
        <div className="modal-header">
          <div className="u-row u-gap-8">
            <Sparkles size={15} className="u-text-accent" />
            <h3 id="ai-assistant-modal-title" className="u-m-0">{t('ai.title')}</h3>
            {aiEnabled && settings.ai?.model && (
              <span className="mini-tag">
                {settings.ai.provider} · {settings.ai.model}
              </span>
            )}
          </div>
          <div className="u-row u-gap-6">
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
            <IconButton label={t('pane.close')} title={t('pane.close')} onClick={onClose}>
              <X size={15} />
            </IconButton>
          </div>
        </div>

        <div style={{ overflowY: 'auto', padding: '12px 16px 16px', display: 'flex', flexDirection: 'column', gap: 12 }}>
          {!aiEnabled ? (
            <div className="settings-subcard" style={{ textAlign: 'center', padding: '24px 16px' }}>
              <Sparkles size={24} className="u-text-accent u-mb-8" />
              <p className="hint-text" style={{ maxWidth: 460, margin: '0 auto 14px' }}>
                {t('ai.disabledHint')}
              </p>
              <div className="u-row-center u-gap-8 u-wrap">
                {activeHandoff && (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => void handleCopyHandoffMarkdown()}
                  >
                    {handoffCopiedFlag ? <Check size={13} /> : <Copy size={13} />}{' '}
                    {t('ai.copyFaultContext')}
                  </button>
                )}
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
            </div>
          ) : (
            <>
              {/* Mode tabs */}
              <div className="u-flex u-gap-6">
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
                    className="btn-ghost btn-xs u-ml-auto"
                    disabled={loadingTools}
                    onClick={() => void refreshMcpTools()}
                    title={t('ai.mcpToolsHint')}
                  >
                    <Wrench size={11} /> MCP Tools ({availableTools.length})
                    <RefreshCw size={10} className="u-ml-3" />
                  </button>
                )}
              </div>

              {/* Minimal context transparency bar */}
              <div
                className="info-card u-col u-gap-6 u-p-8-10 u-text-115"
              >
                <div className="u-row-between u-gap-8">
                  <span className="muted-text">{t('ai.contextLabel')}</span>
                  <div className="u-flex u-gap-10">
                    <label className="u-row u-gap-4 u-pointer">
                      <input
                        type="checkbox"
                        checked={includeCwd}
                        onChange={(e) => setIncludeCwd(e.target.checked)}
                      />
                      cwd
                    </label>
                    <label className="u-row u-gap-4 u-pointer">
                      <input
                        type="checkbox"
                        checked={includeHost}
                        onChange={(e) => setIncludeHost(e.target.checked)}
                      />
                      host
                    </label>
                  </div>
                </div>
                <div className="u-flex u-wrap u-gap-4">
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
                          void handleRequestPreview('generate');
                        }
                      }}
                    />
                  </div>
                  <div className="u-row-between u-gap-8 u-wrap">
                    <span className="muted-text u-text-11">
                      <ShieldCheck size={11} className="u-icon-inline-sm" />
                      {t('ai.previewRequiredHint')}
                    </span>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={busy || previewBusy || !prompt.trim()}
                      onClick={() => void handleRequestPreview('generate')}
                    >
                      <Eye size={13} /> {previewBusy ? '...' : t('ai.previewAndGenerateBtn')}
                    </button>
                  </div>

                  {previewData && previewData.mode === 'generate' && (
                    <div className="info-card form-grid u-p-10-12 u-gap-8">
                      <div className="u-row-between u-gap-8 u-wrap">
                        <strong className="u-inline-row u-gap-5 u-text-12">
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
                      <div className="muted-text mono-xs u-break-all">
                        {t('ai.previewTarget')}: {previewData.provider} · {previewData.model} · {previewData.endpointUrl}
                      </div>
                      <div className="muted-text u-text-11">
                        {t('ai.previewEditHint')}
                      </div>
                      <textarea
                        rows={6}
                        value={previewDraft}
                        onChange={(e) => setPreviewDraft(e.target.value)} className="u-mono-115"
                      />
                      <label className="u-row u-gap-6 u-text-115 u-pointer">
                        <input
                          type="checkbox"
                          checked={previewKeepManual}
                          onChange={(e) => setPreviewKeepManual(e.target.checked)}
                        />
                        <span>{t('ai.previewKeepManual')}</span>
                      </label>
                      <div className="u-row-end u-gap-8 u-wrap">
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
                          onClick={() =>
                            void handleConfirmedGenerate(
                              toolOutputs,
                              previewData.confirmationToken,
                              previewData.payloadSha256,
                            )
                          }
                        >
                          <Sparkles size={11} /> {t('ai.previewConfirmSend')}
                        </button>
                      </div>
                    </div>
                  )}

                  {genResp && (
                    <div className="settings-subcard u-col u-gap-10">
                      {genResp.isDangerous && (
                        <div className="u-alert-danger"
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
                            onChange={(e) => setEditableCmd(e.target.value)} className="u-mono-125"
                          />
                          <div className="u-flex u-gap-8 u-wrap">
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
                        <SafeMarkdownView markdown={genResp.explanation} t={t} />
                      )}

                      {/* Human-confirmed External MCP Tool Calls */}
                      {genResp.suggestedToolCalls.length > 0 && (
                        <div className="u-col u-gap-8 u-mt-4">
                          <div className="muted-text u-row u-gap-5 u-text-115">
                            <ShieldAlert size={13} /> {t('ai.mcpToolsHint')}
                          </div>
                          {genResp.suggestedToolCalls.map((call, idx) => {
                            const k = `${call.serverId}:${call.toolName}:${idx}`;
                            const isRunning = runningToolKey === k;
                            return (
                              <div key={k} className="info-card u-p-8-10">
                                <div className="u-row-between u-gap-8">
                                  <div>
                                    <strong className="u-text-12">
                                      {call.serverName} / {call.toolName}
                                    </strong>
                                    {call.reason && (
                                      <div className="muted-text u-text-115">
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
                                <span className="muted-text u-text-11">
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
                              disabled={busy || previewBusy}
                              onClick={() =>
                                void handleRequestPreview('generate', {
                                  withToolOutputs: toolOutputs,
                                })
                              }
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
                  {activeHandoff && (
                    <div
                      className="info-card"
                      style={{
                        padding: '8px 10px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 6,
                        borderColor: 'color-mix(in srgb, var(--ui-accent) 45%, var(--ui-border))',
                      }}
                    >
                      <div className="u-row-between u-gap-8 u-wrap">
                        <strong className="u-inline-row u-gap-5 u-text-12">
                          <ShieldCheck size={13} className="u-text-accent" />
                          {activeHandoff.title}
                        </strong>
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          onClick={() => void handleCopyHandoffMarkdown()}
                        >
                          {handoffCopiedFlag ? <Check size={11} /> : <Copy size={11} />}{' '}
                          {t('ai.copyFaultContext')}
                        </button>
                      </div>
                      <div className="muted-text u-text-11">
                        {t('ai.handoffBanner')}
                      </div>
                      <div className="u-flex u-wrap u-gap-4">
                        {activeHandoff.environment && (
                          <span className="mini-tag">{activeHandoff.environment.toUpperCase()}</span>
                        )}
                        {activeHandoff.exactOsc && (
                          <span className="mini-tag">{t('block.lensExactCapture')}</span>
                        )}
                        {activeHandoff.includedOpsKnowledge && (
                          <span className="mini-tag">{t('ai.opsKnowledgeAttached')}</span>
                        )}
                        {activeHandoff.privateSession && (
                          <span className="mini-tag text-danger">{t('ai.privateSessionBadge')}</span>
                        )}
                        {activeHandoff.outputTruncated && (
                          <span className="mini-tag">TRUNCATED</span>
                        )}
                        {activeHandoff.outputEvicted && (
                          <span className="mini-tag">EVICTED</span>
                        )}
                        {activeHandoff.redactionHits.length > 0 && (
                          <span className="mini-tag">
                            {t('ai.previewRedactedBadge')} (
                            {activeHandoff.redactionHits.reduce((acc, h) => acc + h.count, 0)})
                          </span>
                        )}
                        <span className="mini-tag">{(activeHandoff.byteLen / 1024).toFixed(1)} KiB</span>
                      </div>
                    </div>
                  )}
                  <div className="u-flex u-gap-6">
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
                      placeholder={t('ai.selectionPlaceholder')} className="u-mono-115"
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
                          void handleRequestPreview('explain');
                        }
                      }}
                    />
                  </div>
                  <div className="u-row-between u-gap-8 u-wrap">
                    <span className="muted-text u-text-11">
                      <ShieldCheck size={11} className="u-icon-inline-sm" />
                      {t('ai.previewRequiredHint')}
                    </span>
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={busy || previewBusy || !selection.trim()}
                      onClick={() => void handleRequestPreview('explain')}
                    >
                      <Eye size={13} /> {previewBusy ? '...' : t('ai.previewAndExplainBtn')}
                    </button>
                  </div>

                  {previewData && previewData.mode === 'explain' && (
                    <div className="info-card form-grid u-p-10-12 u-gap-8">
                      <div className="u-row-between u-gap-8 u-wrap">
                        <strong className="u-inline-row u-gap-5 u-text-12">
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
                      <div className="muted-text mono-xs u-break-all">
                        {t('ai.previewTarget')}: {previewData.provider} · {previewData.model} · {previewData.endpointUrl}
                      </div>
                      <div className="muted-text u-text-11">
                        {t('ai.previewEditHint')}
                      </div>
                      <textarea
                        rows={6}
                        value={previewDraft}
                        onChange={(e) => setPreviewDraft(e.target.value)} className="u-mono-115"
                      />
                      <label className="u-row u-gap-6 u-text-115 u-pointer">
                        <input
                          type="checkbox"
                          checked={previewKeepManual}
                          onChange={(e) => setPreviewKeepManual(e.target.checked)}
                        />
                        <span>{t('ai.previewKeepManual')}</span>
                      </label>
                      <div className="u-row-end u-gap-8 u-wrap">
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
                          onClick={() =>
                            void handleConfirmedExplain(
                              previewData.confirmationToken,
                              previewData.payloadSha256,
                            )
                          }
                        >
                          <Sparkles size={11} /> {t('ai.previewConfirmSend')}
                        </button>
                      </div>
                    </div>
                  )}

                  {explainResp && (
                    <div className="settings-subcard u-col u-gap-10">
                      <SafeMarkdownView markdown={explainResp.explanation} t={t} />

                      {explainResp.suggestedCommand && (
                        <>
                          {explainResp.isDangerous && (
                            <div className="u-alert-danger"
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

            </>
          )}
          {error && (
            <div className="hint-text text-danger" role="alert">
              {error}
            </div>
          )}
        </div>
    </Dialog>
  );
};
