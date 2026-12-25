import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Code2,
  CornerDownLeft,
  EyeOff,
  Layers,
  Radio,
  Send,
  Trash2,
  X,
} from 'lucide-react';
import type {
  BroadcastTabState,
  EnvTag,
  GroupRecord,
  HostProtectionMode,
  HostRecord,
  SessionInfo,
  SnippetRecord,
  TabState,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { clearCommandHistory, listBatchCommandHistory } from '../lib/ipc';
import { useArmedAction } from '../lib/actionGuard';
import { IconButton, InlineBanner } from './ui/Controls';
import { collectPanes } from '../state/workspace';
import { isDangerousSnippet } from '../lib/highlighter';
import { inferEnvFromText, inferHostEnv } from './Sidebar';

export type BatchTargetScope = 'currentSplit' | 'allSsh' | 'allTabs' | 'custom';

interface TargetSessionEntry {
  sessionId: string;
  paneId: string;
  tabId: string;
  tabTitle: string;
  label: string;
  kind: SessionInfo['kind'];
  isSsh: boolean;
  env: EnvTag;
  isProd: boolean;
  isUnknown: boolean;
  protectionMode: HostProtectionMode;
  isPrivate: boolean;
  hostId: string | null;
  groupPath: string | null;
}

interface BatchCommandBarProps {
  open: boolean;
  tabs: TabState[];
  activeTabId: string;
  sessions: Record<string, SessionInfo>;
  broadcastByTab: Record<string, BroadcastTabState>;
  hosts: HostRecord[];
  groups: GroupRecord[];
  snippets: SnippetRecord[];
  t: (key: I18nKey) => string;
  onSendBatch: (
    sessionIds: string[],
    payload: string,
    summaryLabel: string,
    rawCommand?: string | null,
  ) => Promise<{ ok: number; failed: number }>;
  onOpenClusterWorkbench?: (draft: { command: string; sessionIds: string[] }) => void;
  onNotify?: (message: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
  onClose: () => void;
}

function extractErrorMessage(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err && typeof err === 'object') {
    const e = err as { code?: string; detail?: string; message?: string; title?: string };
    const msg = e.detail || e.message || e.title;
    if (e.code && msg) return `[${e.code}] ${msg}`;
    if (msg) return msg;
  }
  return String(err);
}

function buildGroupPathMap(groups: GroupRecord[]): Map<string, string> {
  const byId = new Map(groups.map((g) => [g.id, g]));
  const out = new Map<string, string>();
  for (const g of groups) {
    const parts: string[] = [g.label];
    let cur = g.parentGroupId;
    let depth = 0;
    while (cur && depth < 10) {
      const parent = byId.get(cur);
      if (!parent) break;
      parts.push(parent.label);
      cur = parent.parentGroupId;
      depth += 1;
    }
    parts.reverse();
    out.set(g.id, parts.join('/'));
  }
  return out;
}

export const BatchCommandBar: React.FC<BatchCommandBarProps> = ({
  open,
  tabs,
  activeTabId,
  sessions,
  broadcastByTab,
  hosts,
  groups,
  snippets,
  t,
  onSendBatch,
  onOpenClusterWorkbench,
  onNotify,
  onClose,
}) => {
  const [scope, setScope] = useState<BatchTargetScope>('currentSplit');
  const [customIds, setCustomIds] = useState<string[]>([]);
  const [command, setCommand] = useState('');
  const [sendEnter, setSendEnter] = useState(true);
  const [snippetMenuOpen, setSnippetMenuOpen] = useState(false);
  const [confirmPendingKey, setConfirmPendingKey] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);

  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const wasOpenRef = useRef(false);
  const draftBeforeHistoryRef = useRef('');

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);
  const groupPathMap = useMemo(() => buildGroupPathMap(groups), [groups]);

  // Enumerate all running sessions across all open tabs
  const allTargets = useMemo<TargetSessionEntry[]>(() => {
    const seen = new Set<string>();
    const list: TargetSessionEntry[] = [];
    for (const tb of tabs) {
      const tabTitle = tb.customTitle || tb.title;
      const panes = collectPanes(tb.root);
      for (const pane of panes) {
        const sess = sessions[pane.sessionId];
        if (!sess || sess.state !== 'running' || seen.has(sess.sessionId)) continue;
        seen.add(sess.sessionId);
        const host = sess.hostId ? hostMap.get(sess.hostId) : undefined;
        const isSsh = sess.kind === 'ssh' || sess.kind === 'mosh';
        const env: EnvTag = host
          ? inferHostEnv(host)
          : sess.kind === 'local'
            ? 'local'
            : panes.length === 1 && tb.envTag
              ? tb.envTag
              : inferEnvFromText(sess.title);
        const isProd = env === 'prod';
        const isUnknown = env === 'unknown';
        const protectionMode: HostProtectionMode = host?.effectiveProtectionMode ?? 'standard';
        const groupPath = host?.groupId
          ? (groupPathMap.get(host.groupId) ?? null)
          : (tb.mcpGroupPath ?? null);
        list.push({
          sessionId: sess.sessionId,
          paneId: pane.id,
          tabId: tb.id,
          tabTitle,
          label: sess.title || pane.title,
          kind: sess.kind,
          isSsh,
          env,
          isProd,
          isUnknown,
          protectionMode,
          isPrivate: Boolean(sess.privateMode),
          hostId: sess.hostId,
          groupPath,
        });
      }
    }
    return list;
  }, [tabs, sessions, hostMap, groupPathMap]);

  const activeTabTargets = useMemo(() => {
    const activeTab = tabs.find((tb) => tb.id === activeTabId);
    if (!activeTab) return [];
    const bc = broadcastByTab[activeTab.id];
    const inTab = allTargets.filter((x) => x.tabId === activeTab.id);
    if (bc?.mode === 'selected') {
      const sel = new Set(bc.selectedPaneIds);
      return inTab.filter((x) => sel.has(x.paneId));
    }
    return inTab;
  }, [tabs, activeTabId, allTargets, broadcastByTab]);

  const allSshTargets = useMemo(() => allTargets.filter((x) => x.isSsh), [allTargets]);

  // Distinct active host groups for one-click group selection in custom mode
  const activeHostGroups = useMemo(() => {
    const byGroup = new Map<string, string[]>();
    for (const item of allTargets) {
      if (!item.groupPath) continue;
      const arr = byGroup.get(item.groupPath) ?? [];
      arr.push(item.sessionId);
      byGroup.set(item.groupPath, arr);
    }
    return Array.from(byGroup.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [allTargets]);

  // Choose the smartest default scope when opening the bar & focus editor
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      if (activeTabTargets.length >= 2) {
        setScope('currentSplit');
      } else if (allSshTargets.length >= 2) {
        setScope('allSsh');
      } else if (allTargets.length >= 2) {
        setScope('allTabs');
      } else {
        setScope('currentSplit');
      }
      setCustomIds((prev) => {
        const live = new Set(allTargets.map((x) => x.sessionId));
        const kept = prev.filter((id) => live.has(id));
        return kept.length > 0 ? kept : allTargets.map((x) => x.sessionId);
      });
      setConfirmPendingKey(null);
      setSnippetMenuOpen(false);
      setHistoryIdx(-1);
      void listBatchCommandHistory(30)
        .then(setHistory)
        .catch(() => setHistory([]));
      requestAnimationFrame(() => textareaRef.current?.focus());
    }
    wasOpenRef.current = open;
  }, [open, activeTabTargets.length, allSshTargets.length, allTargets]);

  // Prune customIds whenever sessions close
  useEffect(() => {
    const live = new Set(allTargets.map((x) => x.sessionId));
    setCustomIds((prev) => {
      const next = prev.filter((id) => live.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [allTargets]);

  const resolvedTargets = useMemo<TargetSessionEntry[]>(() => {
    if (scope === 'currentSplit') return activeTabTargets;
    if (scope === 'allSsh') return allSshTargets;
    if (scope === 'allTabs') return allTargets;
    const picked = new Set(customIds);
    return allTargets.filter((x) => picked.has(x.sessionId));
  }, [scope, activeTabTargets, allSshTargets, allTargets, customIds]);

  const trimmedCmd = command.trim();
  const dangerousCmd = trimmedCmd.length > 0 && isDangerousSnippet(trimmedCmd);
  const prodTargets = useMemo(
    () => resolvedTargets.filter((x) => x.isProd),
    [resolvedTargets],
  );
  const unknownTargets = useMemo(
    () => resolvedTargets.filter((x) => x.isUnknown),
    [resolvedTargets],
  );
  const privateTargets = useMemo(
    () => resolvedTargets.filter((x) => x.isPrivate),
    [resolvedTargets],
  );
  const hasMixedPrivacy =
    privateTargets.length > 0 && privateTargets.length < resolvedTargets.length;
  const willExecuteLine = sendEnter || command.includes('\n') || command.includes('\r');
  const needsSafetyConfirm =
    resolvedTargets.length > 0 &&
    willExecuteLine &&
    (dangerousCmd ||
      prodTargets.length >= 1 ||
      (unknownTargets.length >= 1 && resolvedTargets.length >= 2));

  const confirmKey = `${command}|${resolvedTargets.map((x) => x.sessionId).join(',')}|${sendEnter}`;
  const awaitingConfirm = needsSafetyConfirm && confirmPendingKey === confirmKey;

  useEffect(() => {
    setConfirmPendingKey(null);
  }, [confirmKey]);

  useEffect(() => {
    if (!snippetMenuOpen) return;
    const onDocDown = () => setSnippetMenuOpen(false);
    document.addEventListener('mousedown', onDocDown);
    return () => document.removeEventListener('mousedown', onDocDown);
  }, [snippetMenuOpen]);

  const handleClearBatchHistory = async () => {
    try {
      await clearCommandHistory('batch');
      setHistory([]);
      setHistoryIdx(-1);
    } catch (err) {
      onNotify?.(extractErrorMessage(err), 'danger');
    }
  };

  const clearHistoryGuard = useArmedAction({
    timeoutMs: 4000,
    onConfirm: handleClearBatchHistory,
  });
  const { disarm: disarmClearHistory } = clearHistoryGuard;

  useEffect(() => {
    if (history.length === 0) {
      disarmClearHistory();
    }
  }, [history.length, disarmClearHistory]);

  if (!open) return null;

  const toggleCustomId = (sid: string) => {
    setCustomIds((prev) =>
      prev.includes(sid) ? prev.filter((id) => id !== sid) : [...prev, sid],
    );
  };

  const handleDispatch = async () => {
    if (!trimmedCmd || resolvedTargets.length === 0 || sending || hasMixedPrivacy) return;
    if (needsSafetyConfirm && confirmPendingKey !== confirmKey) {
      setConfirmPendingKey(confirmKey);
      return;
    }
    setSending(true);
    setConfirmPendingKey(null);
    const normalized = command.replace(/\r\n/g, '\n').replace(/\n/g, '\r');
    const payload = sendEnter
      ? normalized.endsWith('\r')
        ? normalized
        : `${normalized}\r`
      : normalized;
    const targetIds = resolvedTargets.map((x) => x.sessionId);
    const labelPreview =
      resolvedTargets.length <= 3
        ? resolvedTargets.map((x) => x.label).join(', ')
        : `${resolvedTargets
            .slice(0, 2)
            .map((x) => x.label)
            .join(', ')} +${resolvedTargets.length - 2}`;
    try {
      const res = await onSendBatch(targetIds, payload, labelPreview, command);
      if (res.ok > 0) {
        void listBatchCommandHistory(30)
          .then(setHistory)
          .catch(() => {});
        setHistoryIdx(-1);
        draftBeforeHistoryRef.current = '';
        setCommand('');
      }
      requestAnimationFrame(() => textareaRef.current?.focus());
    } finally {
      setSending(false);
    }
  };

  const handleBroadcastCtrlC = async () => {
    if (resolvedTargets.length === 0 || sending || hasMixedPrivacy) return;
    setSending(true);
    try {
      await onSendBatch(
        resolvedTargets.map((x) => x.sessionId),
        '\x03',
        `Ctrl+C → ${resolvedTargets.length}`,
        null,
      );
    } finally {
      setSending(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 'e') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      if (snippetMenuOpen) {
        setSnippetMenuOpen(false);
      } else if (awaitingConfirm) {
        setConfirmPendingKey(null);
      } else {
        onClose();
      }
      return;
    }
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      void handleDispatch();
      return;
    }
    // Up/Down history recall when cursor is on the first/last line
    if (e.key === 'ArrowUp' && history.length > 0) {
      const ta = e.currentTarget;
      const beforeCursor = ta.value.slice(0, ta.selectionStart);
      if (!beforeCursor.includes('\n')) {
        e.preventDefault();
        if (historyIdx === -1) {
          draftBeforeHistoryRef.current = command;
        }
        const nextIdx = Math.min(history.length - 1, historyIdx + 1);
        setHistoryIdx(nextIdx);
        setCommand(history[nextIdx]);
      }
    } else if (e.key === 'ArrowDown' && historyIdx >= 0) {
      const ta = e.currentTarget;
      const afterCursor = ta.value.slice(ta.selectionEnd);
      if (!afterCursor.includes('\n')) {
        e.preventDefault();
        const nextIdx = historyIdx - 1;
        setHistoryIdx(nextIdx);
        setCommand(nextIdx >= 0 ? history[nextIdx] : draftBeforeHistoryRef.current);
      }
    }
  };

  return (
    <div className="batch-compose-bar" role="region" aria-label={t('batch.title')}>
      <div className="batch-compose-header">
        <div className="batch-compose-title-row">
          <span className="batch-compose-badge">
            <Radio size={11} strokeWidth={2} />
            <span>{t('batch.title')}</span>
          </span>

          <div className="batch-scope-seg" role="group" aria-label={t('batch.scopeLabel')}>
            <button
              type="button"
              aria-pressed={scope === 'currentSplit'}
              className={`batch-scope-btn ${scope === 'currentSplit' ? 'active' : ''}`}
              onClick={() => setScope('currentSplit')}
            >
              {t('batch.scopeCurrentSplit')} ({activeTabTargets.length})
            </button>
            <button
              type="button"
              aria-pressed={scope === 'allSsh'}
              className={`batch-scope-btn ${scope === 'allSsh' ? 'active' : ''}`}
              onClick={() => setScope('allSsh')}
            >
              {t('batch.scopeAllSsh')} ({allSshTargets.length})
            </button>
            <button
              type="button"
              aria-pressed={scope === 'allTabs'}
              className={`batch-scope-btn ${scope === 'allTabs' ? 'active' : ''}`}
              onClick={() => setScope('allTabs')}
            >
              {t('batch.scopeAllTabs')} ({allTargets.length})
            </button>
            <button
              type="button"
              aria-pressed={scope === 'custom'}
              className={`batch-scope-btn ${scope === 'custom' ? 'active' : ''}`}
              onClick={() => setScope('custom')}
            >
              {t('batch.scopeCustom')} ({scope === 'custom' ? resolvedTargets.length : customIds.length})
            </button>
          </div>
        </div>

        <div className="batch-compose-tools">
          <label className="batch-check-opt" title={t('batch.sendEnterHint')}>
            <input
              type="checkbox"
              checked={sendEnter}
              onChange={(e) => setSendEnter(e.target.checked)}
            />
            <span>{t('batch.sendEnter')}</span>
          </label>

          {snippets.length > 0 && (
            <div className="batch-snippet-wrap" onMouseDown={(e) => e.stopPropagation()}>
              <button
                type="button"
                className={`btn-ghost btn-xs ${snippetMenuOpen ? 'is-active' : ''}`}
                onClick={() => setSnippetMenuOpen((v) => !v)}
              >
                <Code2 size={12} />
                <span>{t('batch.insertSnippet')}</span>
              </button>
              {snippetMenuOpen && (
                <div className="batch-snippet-popover">
                  {snippets.map((sn) => (
                    <button
                      key={sn.id}
                      type="button"
                      className="batch-snippet-item"
                      onClick={() => {
                        setCommand((prev) =>
                          prev.trim() ? `${prev.trimEnd()}\n${sn.script}` : sn.script,
                        );
                        setSnippetMenuOpen(false);
                        requestAnimationFrame(() => textareaRef.current?.focus());
                      }}
                    >
                      <strong>{sn.label}</strong>
                      <span className="mono-xs truncate">{sn.script}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {history.length > 0 && (
            <button
              type="button"
              className={clearHistoryGuard.armed ? 'btn-danger btn-xs' : 'btn-ghost btn-xs'}
              disabled={clearHistoryGuard.busy}
              aria-label={
                clearHistoryGuard.armed ? t('confirm.clearAction') : t('batch.clearHistory')
              }
              title={clearHistoryGuard.armed ? t('confirm.clearAction') : t('batch.clearHistory')}
              onClick={() => void clearHistoryGuard.trigger()}
              onBlur={() => clearHistoryGuard.disarm()}
            >
              <Trash2 size={11} />
              {clearHistoryGuard.busy ? (
                <span>{t('confirm.clearing')}</span>
              ) : clearHistoryGuard.armed ? (
                <span>{t('confirm.clearAction')}</span>
              ) : null}
            </button>
          )}

          <button
            type="button"
            className="btn-ghost btn-xs"
            disabled={resolvedTargets.length === 0 || sending || hasMixedPrivacy}
            title={t('batch.ctrlCHint')}
            onClick={() => void handleBroadcastCtrlC()}
          >
            ^C
          </button>

          {onOpenClusterWorkbench && (
            <button
              type="button"
              className="btn-ghost btn-xs"
              title={t('cluster.openWorkbench')}
              onClick={() => {
                onOpenClusterWorkbench({
                  command: command.trim(),
                  sessionIds: resolvedTargets.map((x) => x.sessionId),
                });
              }}
            >
              <Layers size={12} />
              <span>{t('nav.cluster')}</span>
            </button>
          )}

          <IconButton
            label={t('pane.close')}
            style={{ width: 24, height: 24 }}
            title={`${t('auth.cancel')} (Esc)`}
            onClick={onClose}
          >
            <X size={13} />
          </IconButton>
        </div>
      </div>

      {scope === 'custom' && (
        <div className="batch-custom-picker">
          <div className="batch-custom-quick">
            <button
              type="button"
              className="tag-chip"
              onClick={() => setCustomIds(allTargets.map((x) => x.sessionId))}
            >
              {t('batch.selectAll')}
            </button>
            <button
              type="button"
              className="tag-chip"
              onClick={() => setCustomIds(allSshTargets.map((x) => x.sessionId))}
            >
              {t('batch.onlySsh')}
            </button>
            <button
              type="button"
              className="tag-chip"
              onClick={() => setCustomIds(activeTabTargets.map((x) => x.sessionId))}
            >
              {t('batch.scopeCurrentSplit')}
            </button>
            {activeHostGroups.map(([gp, sids]) => (
              <button
                key={gp}
                type="button"
                className="tag-chip"
                onClick={() => setCustomIds(sids)}
              >
                {gp} ({sids.length})
              </button>
            ))}
            <button type="button" className="tag-chip" onClick={() => setCustomIds([])}>
              {t('batch.clearSelection')}
            </button>
          </div>
          <div className="batch-target-chips">
            {allTargets.map((item) => {
              const checked = customIds.includes(item.sessionId);
              return (
                <button
                  key={item.sessionId}
                  type="button"
                  className={`batch-target-chip ${checked ? 'active' : ''} ${item.isProd ? 'is-prod' : ''}`}
                  onClick={() => toggleCustomId(item.sessionId)}
                  title={`${item.tabTitle} · ${item.label}`}
                >
                  {checked && <Check size={10} strokeWidth={2.5} />}
                  <span className={`batch-dot ${item.isSsh ? 'is-ssh' : 'is-local'}`} />
                  <span className="truncate">{item.label}</span>
                  {item.isPrivate && (
                    <span className="mini-tag" style={{ display: 'inline-flex', alignItems: 'center', gap: 2 }}>
                      <EyeOff size={9} /> {t('batch.privateBadge')}
                    </span>
                  )}
                  {item.isProd && <span className="batch-prod-tag">PROD</span>}
                  {item.isUnknown && <span className="mini-tag">UNKNOWN</span>}
                  {item.protectionMode === 'strict_readonly' && (
                    <span className="mini-tag text-danger">RO</span>
                  )}
                  {item.protectionMode === 'guarded' && <span className="mini-tag">GD</span>}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {hasMixedPrivacy && (
        <InlineBanner tone="warn" className="batch-warn-bar" icon={<EyeOff size={13} />}>
          <span>{t('batch.mixedPrivateWarn')}</span>
        </InlineBanner>
      )}

      {!hasMixedPrivacy && awaitingConfirm && (
        <InlineBanner tone="warn" className="batch-warn-bar" icon={<AlertTriangle size={13} />}>
          <span>
            {dangerousCmd
              ? t('batch.dangerConfirmMsg')
              : prodTargets.length > 0
                ? `${t('batch.prodConfirmMsg')} (${prodTargets.length} PROD / ${resolvedTargets.length})`
                : `${t('batch.unknownConfirmMsg')} (${unknownTargets.length} UNKNOWN / ${resolvedTargets.length})`}
          </span>
        </InlineBanner>
      )}

      <div className="batch-compose-input-row">
        <textarea
          ref={textareaRef}
          className="batch-compose-textarea mono-sm"
          rows={2}
          value={command}
          placeholder={t('batch.placeholder')}
          onChange={(e) => {
            setCommand(e.target.value);
            if (historyIdx !== -1) setHistoryIdx(-1);
          }}
          onKeyDown={handleKeyDown}
        />
        <div className="batch-compose-send-col">
          <button
            type="button"
            className={`${awaitingConfirm ? 'btn-danger' : 'btn-primary'} batch-send-btn`}
            disabled={!trimmedCmd || resolvedTargets.length === 0 || sending || hasMixedPrivacy}
            onClick={() => void handleDispatch()}
          >
            <Send size={12} />
            <span>
              {awaitingConfirm
                ? t('batch.confirmSend')
                : `${t('batch.send')} (${resolvedTargets.length})`}
            </span>
          </button>
          <span className="batch-kbd-hint muted-text">
            <CornerDownLeft size={10} /> {t('batch.enterHint')}
          </span>
        </div>
      </div>
    </div>
  );
};
