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
  AiChatMessage,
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
  aiListBuiltinTools,
  aiPreviewOutbound,
  aiRunBuiltinTool,
  clipboardWriteText,
  mcpCallExternalTool,
  mcpListExternalTools,
  onAiStreamDelta,
} from '../lib/ipc';
import { SafeMarkdownView } from './SafeMarkdownView';

const FLIP_BUILTIN_AI_TOOL_SERVER_ID = '__flip_local__';

function detectLocalOsName(): string {
  if (typeof navigator === 'undefined') return 'POSIX';
  const plat = `${navigator.platform || ''} ${navigator.userAgent || ''}`.toLowerCase();
  if (plat.includes('mac')) return 'macOS';
  if (plat.includes('win')) return 'Windows';
  if (plat.includes('linux')) return 'Linux';
  return 'POSIX';
}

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
  const aiProfiles = useMemo(() => settings.ai?.profiles ?? [], [settings.ai?.profiles]);

  const [selectedProfileId, setSelectedProfileId] = useState<string | null>(
    settings.ai?.activeProfileId ?? null,
  );
  const [mode, setMode] = useState<'generate' | 'explain'>('generate');
  const [includeCwd, setIncludeCwd] = useState(true);
  const [includeHost, setIncludeHost] = useState(true);

  const [prompt, setPrompt] = useState('');
  const [selection, setSelection] = useState('');
  const [question, setQuestion] = useState('');

  const [busy, setBusy] = useState(false);
  const [streamPreview, setStreamPreview] = useState('');
  const [conversationHistory, setConversationHistory] = useState<AiChatMessage[]>([]);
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

  // External MCP & Flip built-in read-only tool discovery & human-approved execution state
  const [builtinTools, setBuiltinTools] = useState<ExternalMcpToolFull[]>([]);
  const [builtinToolsLoaded, setBuiltinToolsLoaded] = useState(false);
  const [enableBuiltinTools, setEnableBuiltinTools] = useState(true);
  const [availableTools, setAvailableTools] = useState<ExternalMcpToolFull[]>([]);
  const [loadingTools, setLoadingTools] = useState(false);
  const [runningToolKey, setRunningToolKey] = useState<string | null>(null);
  const [toolOutputs, setToolOutputs] = useState<ExternalMcpToolCallResult[]>([]);

  const promptRef = useRef<HTMLTextAreaElement | null>(null);
  const wasOpenRef = useRef(false);
  const autoPreviewedHandoffRef = useRef<FaultHandoffBundle | null>(null);
  const prevSessionIdRef = useRef<string | null>(activeSession?.sessionId ?? null);
  const previewBoundRequestRef = useRef<{
    tools: ExternalMcpToolFull[];
    toolOutputs: ExternalMcpToolCallResult[];
    conversationHistory: AiChatMessage[];
  } | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const handoffCopyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (handoffCopyTimerRef.current !== null) window.clearTimeout(handoffCopyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      autoPreviewedHandoffRef.current = null;
      previewBoundRequestRef.current = null;
      setToolOutputs([]);
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setSelectedProfileId(settings.ai?.activeProfileId ?? null);
    setError(null);
    setCopiedFlag(false);
    setHandoffCopiedFlag(false);
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
    previewBoundRequestRef.current = null;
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
  }, [open, initialSelection, initialHandoff, onConsumeInitialHandoff, settings.ai?.activeProfileId]);

  useEffect(() => {
    if (!open || !initialHandoff || !wasOpenRef.current) return;
    if (activeHandoff === initialHandoff) return;
    setError(null);
    setCopiedFlag(false);
    setHandoffCopiedFlag(false);
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
    previewBoundRequestRef.current = null;
    setActiveHandoff(initialHandoff);
    setSelection(initialHandoff.contextText);
    setQuestion(initialHandoff.suggestedQuestion);
    setExplainResp(null);
    setMode('explain');
    onConsumeInitialHandoff?.();
  }, [open, initialHandoff, activeHandoff, onConsumeInitialHandoff]);

  // Clear collected local/MCP evidence & session-scoped responses whenever the active session switches
  const activeSessionId = activeSession?.sessionId ?? null;
  useEffect(() => {
    if (prevSessionIdRef.current !== activeSessionId) {
      prevSessionIdRef.current = activeSessionId;
      setToolOutputs([]);
      setPreviewData(null);
      setPreviewDraft('');
      setPreviewKeepManual(false);
      previewBoundRequestRef.current = null;
      setGenResp(null);
      setExplainResp(null);
    }
  }, [activeSessionId]);

  useEffect(() => {
    if (!open || !aiEnabled) {
      setBuiltinToolsLoaded(false);
      return;
    }
    let cancelled = false;
    setBuiltinToolsLoaded(false);
    void aiListBuiltinTools()
      .then((list) => {
        if (!cancelled) {
          setBuiltinTools(list);
          setBuiltinToolsLoaded(true);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setBuiltinTools([]);
          setBuiltinToolsLoaded(true);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, aiEnabled]);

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
    if (!open) {
      setStreamPreview('');
      setConversationHistory([]);
      return;
    }
    if (typeof onAiStreamDelta !== 'function') return;
    let active = true;
    let unlisten: (() => void) | undefined;
    void onAiStreamDelta((ev) => {
      if (!active || !ev?.delta) return;
      setStreamPreview((prev) => prev + ev.delta);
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
  }, [open]);

  const contextPayload = useMemo<AiContextInput>(() => {
    const resolvedHostLabel =
      activeHandoff?.hostLabel || activeHostLabel || activeSession?.title || null;
    const resolvedOs =
      activeSession?.kind === 'ssh' || activeSession?.kind === 'mosh'
        ? 'Linux/POSIX (remote)'
        : detectLocalOsName();
    return {
      os: resolvedOs,
      shell: activeSession?.shell || 'zsh',
      sessionKind: activeSession?.kind || 'local',
      cwd: includeCwd ? (activeSession?.cwd ?? null) : null,
      hostLabel: includeHost ? resolvedHostLabel : null,
      hostId: includeHost ? (activeSession?.hostId ?? null) : null,
      language: settings.appearance.language || 'zh-CN',
      privateSession: Boolean(activeHandoff?.privateSession || activeSession?.privateMode),
    };
  }, [activeSession, activeHostLabel, activeHandoff, includeCwd, includeHost, settings.appearance.language]);

  const applicableBuiltinTools = useMemo(() => {
    if (!enableBuiltinTools || contextPayload.privateSession) return [];
    return builtinTools.filter((tool) => {
      if (tool.toolName === 'get_host_stats') {
        return activeSession?.kind === 'ssh' && activeSession.state === 'running';
      }
      if (tool.toolName === 'get_host_knowledge') {
        return Boolean(activeSession?.hostId);
      }
      if (tool.toolName === 'sftp_read_file') {
        return Boolean(
          activeSession && (activeSession.kind !== 'ssh' || activeSession.state === 'running'),
        );
      }
      if (tool.toolName === 'read_recent_command_blocks') {
        return Boolean(activeSession);
      }
      return true;
    });
  }, [enableBuiltinTools, contextPayload.privateSession, builtinTools, activeSession]);

  const effectiveTools = useMemo<ExternalMcpToolFull[]>(() => {
    const ext = mcpBridgeEnabled ? availableTools : [];
    return [...applicableBuiltinTools, ...ext];
  }, [applicableBuiltinTools, mcpBridgeEnabled, availableTools]);

  const contextPreviewChips = useMemo(() => {
    const chips: string[] = [];
    if (contextPayload.os) chips.push(`OS=${contextPayload.os}`);
    if (contextPayload.shell) chips.push(`shell=${contextPayload.shell}`);
    if (contextPayload.sessionKind) chips.push(`session=${contextPayload.sessionKind}`);
    if (contextPayload.hostLabel) chips.push(`host=${contextPayload.hostLabel}`);
    if (contextPayload.cwd) chips.push(`cwd=${contextPayload.cwd}`);
    if (applicableBuiltinTools.length > 0) {
      chips.push(`localTools=${applicableBuiltinTools.length}`);
    }
    if (contextPayload.privateSession) chips.push(t('ai.privateSessionBadge'));
    return chips;
  }, [contextPayload, applicableBuiltinTools.length, t]);

  useEffect(() => {
    setPreviewData(null);
    setPreviewDraft('');
    setPreviewKeepManual(false);
    previewBoundRequestRef.current = null;
  }, [
    prompt,
    selection,
    question,
    toolOutputs,
    includeCwd,
    includeHost,
    enableBuiltinTools,
    selectedProfileId,
  ]);

  const activeProfileObj = useMemo(
    () => (selectedProfileId ? aiProfiles.find((p) => p.id === selectedProfileId) ?? null : null),
    [aiProfiles, selectedProfileId],
  );
  const effectiveProviderLabel = activeProfileObj?.provider ?? settings.ai?.provider ?? '';
  const effectiveModelLabel = activeProfileObj?.model ?? settings.ai?.model ?? '';

  // Auto-generate mandatory outbound preview when opened from a Fault Context Handoff
  useEffect(() => {
    if (!open || !aiEnabled || !activeHandoff) return;
    if (autoPreviewedHandoffRef.current === activeHandoff) return;
    if (enableBuiltinTools && !contextPayload.privateSession && !builtinToolsLoaded) {
      return;
    }
    if (selection !== activeHandoff.contextText || question !== activeHandoff.suggestedQuestion) {
      return;
    }
    autoPreviewedHandoffRef.current = activeHandoff;
    let cancelled = false;
    const snapTools = effectiveTools;
    setPreviewBusy(true);
    setError(null);
    void aiPreviewOutbound({
      mode: 'explain',
      request: {
        selection: activeHandoff.contextText.trim(),
        question: activeHandoff.suggestedQuestion.trim() || null,
        context: contextPayload,
        availableMcpTools: snapTools,
        toolResults: [],
        profileId: selectedProfileId,
      },
      editedUserMessage: null,
      keepManualEdit: false,
    })
      .then((resp) => {
        if (cancelled) return;
        previewBoundRequestRef.current = {
          tools: snapTools,
          toolOutputs: [],
          conversationHistory: [],
        };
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
  }, [
    open,
    aiEnabled,
    activeHandoff,
    selection,
    question,
    contextPayload,
    effectiveTools,
    enableBuiltinTools,
    builtinToolsLoaded,
    selectedProfileId,
  ]);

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
    const snapTools = effectiveTools;
    const snapOutputs = opts?.withToolOutputs ?? toolOutputs;
    const snapHistory = conversationHistory;
    try {
      const attached = buildAttachedToolResults(snapOutputs);
      const resp =
        targetMode === 'generate'
          ? await aiPreviewOutbound({
              mode: 'generate',
              request: {
                prompt: prompt.trim(),
                context: contextPayload,
                availableMcpTools: snapTools,
                toolResults: attached,
                conversationHistory: snapHistory,
                profileId: selectedProfileId,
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
                availableMcpTools: snapTools,
                toolResults: attached,
                conversationHistory: snapHistory,
                profileId: selectedProfileId,
              },
              editedUserMessage: opts?.editedUserMessage ?? null,
              keepManualEdit: Boolean(opts?.keepManualEdit),
            });
      previewBoundRequestRef.current = {
        tools: snapTools,
        toolOutputs: snapOutputs,
        conversationHistory: snapHistory,
      };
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
    setStreamPreview('');
    setError(null);
    setCopiedFlag(false);
    const bound = previewBoundRequestRef.current;
    const boundOutputs = bound?.toolOutputs ?? withToolOutputs;
    try {
      const attachedResults = buildAttachedToolResults(boundOutputs);
      const res = await aiGenerateCommand({
        prompt: p,
        context: contextPayload,
        availableMcpTools: bound?.tools ?? effectiveTools,
        toolResults: attachedResults,
        conversationHistory: bound?.conversationHistory ?? conversationHistory,
        profileId: selectedProfileId,
        confirmationToken,
        expectedPayloadSha256,
      });
      setGenResp(res);
      setEditableCmd(res.command);
      setConversationHistory((prev) => [
        ...prev.slice(-6),
        { role: 'user', content: p },
        {
          role: 'assistant',
          content: res.command ? `${res.command}\n${res.explanation}` : res.explanation,
        },
      ]);
      setPreviewData(null);
      setPreviewDraft('');
      setPreviewKeepManual(false);
      previewBoundRequestRef.current = null;
      if (!boundOutputs || boundOutputs.length === 0) {
        setToolOutputs([]);
      }
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setBusy(false);
      setStreamPreview('');
    }
  };

  const handleConfirmedExplain = async (
    withToolOutputs: ExternalMcpToolCallResult[] | undefined,
    confirmationToken: string,
    expectedPayloadSha256: string,
  ) => {
    const sel = selection.trim();
    if (!confirmationToken || !expectedPayloadSha256 || busy) return;
    setBusy(true);
    setStreamPreview('');
    setError(null);
    setCopiedFlag(false);
    const bound = previewBoundRequestRef.current;
    try {
      const q = question.trim() || null;
      const attachedResults = buildAttachedToolResults(bound?.toolOutputs ?? withToolOutputs);
      const res = await aiExplainSelection({
        selection: sel,
        question: q,
        context: contextPayload,
        availableMcpTools: bound?.tools ?? effectiveTools,
        toolResults: attachedResults,
        conversationHistory: bound?.conversationHistory ?? conversationHistory,
        profileId: selectedProfileId,
        confirmationToken,
        expectedPayloadSha256,
      });
      setExplainResp(res);
      setConversationHistory((prev) => [
        ...prev.slice(-6),
        { role: 'user', content: q || sel.slice(0, 240) },
        { role: 'assistant', content: res.explanation },
      ]);
      setPreviewData(null);
      setPreviewDraft('');
      setPreviewKeepManual(false);
      previewBoundRequestRef.current = null;
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setBusy(false);
      setStreamPreview('');
    }
  };

  const handleCopyHandoffMarkdown = async () => {
    if (!activeHandoff?.markdown) return;
    try {
      await clipboardWriteText(activeHandoff.markdown);
      setError(null);
      setHandoffCopiedFlag(true);
      if (handoffCopyTimerRef.current !== null) {
        window.clearTimeout(handoffCopyTimerRef.current);
      }
      handoffCopyTimerRef.current = window.setTimeout(() => {
        handoffCopyTimerRef.current = null;
        setHandoffCopiedFlag(false);
      }, 1600);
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
      const result =
        call.serverId === FLIP_BUILTIN_AI_TOOL_SERVER_ID
          ? await aiRunBuiltinTool({
              sessionId: activeSession?.sessionId ?? null,
              hostId: activeSession?.hostId ?? null,
              toolName: call.toolName,
              args: call.arguments ?? {},
            })
          : await mcpCallExternalTool(call.serverId, call.toolName, call.arguments ?? {});
      setToolOutputs((prev) => [...prev.slice(-5), result]);
    } catch (e) {
      setError((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setRunningToolKey(null);
    }
  };

  const handleQuickGatherBuiltinTool = async (
    toolName: 'get_host_stats' | 'get_host_knowledge' | 'read_recent_command_blocks',
  ) => {
    if (contextPayload.privateSession || runningToolKey) return;
    await handleApproveAndRunTool(
      {
        serverId: FLIP_BUILTIN_AI_TOOL_SERVER_ID,
        serverName: 'Flip Local (Read-Only)',
        toolName,
        arguments: {},
        reason: null,
      },
      -1,
    );
  };

  const handleCopy = async (text: string) => {
    if (!text.trim()) return;
    try {
      await clipboardWriteText(text);
      setError(null);
      setCopiedFlag(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopiedFlag(false);
      }, 1600);
    } catch (e) {
      setCopiedFlag(false);
      setError(
        (e as FlipErrorPayload)?.detail || (e instanceof Error ? e.message : String(e)),
      );
    }
  };

  const renderSuggestedToolCalls = (calls: AiSuggestedToolCall[]) => {
    if (!calls.length) return null;
    const hasLocal = calls.some((c) => c.serverId === FLIP_BUILTIN_AI_TOOL_SERVER_ID);
    const hasExt = calls.some((c) => c.serverId !== FLIP_BUILTIN_AI_TOOL_SERVER_ID);
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 4 }}>
        <div
          className="muted-text"
          style={{ fontSize: 11.5, display: 'flex', alignItems: 'center', gap: 5 }}
        >
          <ShieldAlert size={13} aria-hidden="true" />{' '}
          {hasLocal && !hasExt ? t('ai.builtinToolsHint') : t('ai.mcpToolsHint')}
        </div>
        {calls.map((call, idx) => {
          const k = `${call.serverId}:${call.toolName}:${idx}`;
          const isRunning = runningToolKey === k;
          const isLocal = call.serverId === FLIP_BUILTIN_AI_TOOL_SERVER_ID;
          return (
            <div key={k} className="info-card" style={{ padding: '8px 10px' }}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <strong style={{ fontSize: 12 }}>
                      {call.serverName} / {call.toolName}
                    </strong>
                    {isLocal && (
                      <span className="mini-tag text-ok">{t('ai.builtinLocalBadge')}</span>
                    )}
                  </div>
                  {call.reason && (
                    <div className="muted-text" style={{ fontSize: 11.5 }}>
                      {call.reason}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  disabled={Boolean(runningToolKey) || (isLocal && contextPayload.privateSession)}
                  onClick={() => void handleApproveAndRunTool(call, idx)}
                >
                  <Play size={11} aria-hidden="true" />{' '}
                  {isRunning
                    ? '...'
                    : isLocal
                      ? t('ai.builtinApproveRun')
                      : t('ai.mcpApproveRun')}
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
    );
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
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Sparkles size={15} style={{ color: 'var(--ui-accent)' }} />
            <h3 id="ai-assistant-modal-title" style={{ margin: 0 }}>{t('ai.title')}</h3>
            {aiEnabled && effectiveModelLabel && (
              <span className="mini-tag">
                {effectiveProviderLabel} · {effectiveModelLabel}
              </span>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            {aiEnabled && aiProfiles.length > 0 && (
              <select
                aria-label={t('ai.profileSwitch')}
                title={t('ai.profileSwitch')}
                value={selectedProfileId ?? ''}
                disabled={busy || previewBusy}
                onChange={(e) => setSelectedProfileId(e.target.value || null)}
                style={{
                  height: 26,
                  maxWidth: 200,
                  fontSize: 11.5,
                  padding: '0 6px',
                  borderRadius: 6,
                }}
              >
                <option value="">
                  {t('ai.profileDefault')} ({settings.ai?.model})
                </option>
                {aiProfiles.map((prof) => (
                  <option key={prof.id} value={prof.id}>
                    {prof.name} ({prof.model})
                  </option>
                ))}
              </select>
            )}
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
              <Sparkles size={24} style={{ color: 'var(--ui-accent)', marginBottom: 8 }} />
              <p className="hint-text" style={{ maxWidth: 460, margin: '0 auto 14px' }}>
                {t('ai.disabledHint')}
              </p>
              <div style={{ display: 'flex', justifyContent: 'center', gap: 8, flexWrap: 'wrap' }}>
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
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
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
                {mcpBridgeEnabled && (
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
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <span className="muted-text">{t('ai.contextLabel')}</span>
                  <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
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
                    <label
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 4,
                        cursor: contextPayload.privateSession ? 'not-allowed' : 'pointer',
                        opacity: contextPayload.privateSession ? 0.6 : 1,
                      }}
                      title={
                        contextPayload.privateSession
                          ? t('ai.builtinToolsPrivateBlocked')
                          : t('ai.builtinToolsHint')
                      }
                    >
                      <input
                        type="checkbox"
                        checked={enableBuiltinTools && !contextPayload.privateSession}
                        disabled={contextPayload.privateSession}
                        onChange={(e) => setEnableBuiltinTools(e.target.checked)}
                      />
                      {t('ai.builtinToolsToggle')}
                    </label>
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {contextPreviewChips.map((chip) => (
                    <span key={chip} className="mini-tag">
                      {chip}
                    </span>
                  ))}
                  {conversationHistory.length > 0 && (
                    <button
                      type="button"
                      className="mini-tag"
                      style={{ cursor: 'pointer', border: 'none' }}
                      onClick={() => setConversationHistory([])}
                      title="Clear conversation context"
                    >
                      turns={Math.floor(conversationHistory.length / 2)} ×
                    </button>
                  )}
                </div>
                {!contextPayload.privateSession && activeSession && enableBuiltinTools && (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 6,
                      flexWrap: 'wrap',
                      paddingTop: 4,
                      borderTop: '1px solid var(--ui-border)',
                    }}
                  >
                    <span className="muted-text" style={{ fontSize: 11 }}>
                      <Wrench size={11} style={{ verticalAlign: -1, marginRight: 3 }} aria-hidden="true" />
                      {t('ai.builtinQuickGather')}:
                    </span>
                    {activeSession.kind === 'ssh' && activeSession.state === 'running' && (
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={Boolean(runningToolKey)}
                        onClick={() => void handleQuickGatherBuiltinTool('get_host_stats')}
                      >
                        {runningToolKey === `${FLIP_BUILTIN_AI_TOOL_SERVER_ID}:get_host_stats:-1`
                          ? '...'
                          : t('ai.builtinQuickStats')}
                      </button>
                    )}
                    {activeSession.hostId && (
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={Boolean(runningToolKey)}
                        onClick={() => void handleQuickGatherBuiltinTool('get_host_knowledge')}
                      >
                        {runningToolKey === `${FLIP_BUILTIN_AI_TOOL_SERVER_ID}:get_host_knowledge:-1`
                          ? '...'
                          : t('ai.builtinQuickKnowledge')}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={Boolean(runningToolKey)}
                      onClick={() => void handleQuickGatherBuiltinTool('read_recent_command_blocks')}
                    >
                      {runningToolKey ===
                      `${FLIP_BUILTIN_AI_TOOL_SERVER_ID}:read_recent_command_blocks:-1`
                        ? '...'
                        : t('ai.builtinQuickBlocks')}
                    </button>
                  </div>
                )}
              </div>

              {busy && streamPreview && (
                <div
                  className="info-card"
                  style={{
                    padding: '8px 10px',
                    fontSize: 11.5,
                    maxHeight: 160,
                    overflow: 'auto',
                  }}
                >
                  <pre
                    style={{
                      margin: 0,
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                      fontSize: 11.5,
                    }}
                  >
                    {streamPreview}
                  </pre>
                </div>
              )}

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
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                    <span className="muted-text" style={{ fontSize: 11 }}>
                      <ShieldCheck size={11} style={{ verticalAlign: -1, marginRight: 4 }} />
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
                        <SafeMarkdownView markdown={genResp.explanation} t={t} />
                      )}

                      {renderSuggestedToolCalls(genResp.suggestedToolCalls)}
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
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                        <strong style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                          <ShieldCheck size={13} style={{ color: 'var(--ui-accent)' }} />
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
                      <div className="muted-text" style={{ fontSize: 11 }}>
                        {t('ai.handoffBanner')}
                      </div>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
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
                          void handleRequestPreview('explain');
                        }
                      }}
                    />
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                    <span className="muted-text" style={{ fontSize: 11 }}>
                      <ShieldCheck size={11} style={{ verticalAlign: -1, marginRight: 4 }} />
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
                          onClick={() =>
                            void handleConfirmedExplain(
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

                  {explainResp && (
                    <div className="settings-subcard" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <SafeMarkdownView markdown={explainResp.explanation} t={t} />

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

                      {renderSuggestedToolCalls(explainResp.suggestedToolCalls ?? [])}
                    </div>
                  )}
                </>
              )}

              {toolOutputs.length > 0 && (
                <div className="settings-subcard" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {toolOutputs.map((out, i) => {
                    const isLocal = out.serverId === FLIP_BUILTIN_AI_TOOL_SERVER_ID;
                    return (
                      <div
                        key={`${out.serverId}:${out.toolName}:${i}`}
                        className="info-card"
                        style={{ padding: '8px 10px', borderColor: 'var(--ui-border)' }}
                      >
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 8,
                            marginBottom: 4,
                            flexWrap: 'wrap',
                          }}
                        >
                          <span className={`mini-tag ${isLocal ? 'text-ok' : ''}`}>
                            {isLocal ? t('ai.builtinLocalBadge') : t('ai.mcpUntrustedBadge')} ·{' '}
                            {out.toolName}
                          </span>
                          <span className="muted-text" style={{ fontSize: 11 }}>
                            {out.latencyMs}ms
                            {out.redacted ? ' · redacted' : ''}
                            {out.truncated ? ' · truncated' : ''}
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
                    );
                  })}
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={
                        busy ||
                        previewBusy ||
                        (mode === 'generate' ? !prompt.trim() : !selection.trim())
                      }
                      onClick={() =>
                        void handleRequestPreview(mode, {
                          withToolOutputs: toolOutputs,
                        })
                      }
                    >
                      <RefreshCw size={11} />{' '}
                      {mode === 'generate'
                        ? t('ai.mcpRegenerateWithTools')
                        : t('ai.builtinReanalyzeWithTools')}
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      disabled={busy || previewBusy}
                      onClick={() => setToolOutputs([])}
                    >
                      {t('ai.builtinClearEvidence')}
                    </button>
                  </div>
                </div>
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
