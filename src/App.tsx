import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AppSettings,
  AuthPromptRequest,
  AuthPromptResponse,
  BootstrapState,
  CommandBlock,
  ConnectionLogEntry,
  GroupRecord,
  HostChainRecord,
  HostRecord,
  IdentityRecord,
  KnownHostRecord,
  McpApprovalDecision,
  McpApprovalRequest,
  NavSection,
  PaneNode,
  PasteConfirmation,
  PortForwardState,
  SessionInfo,
  SftpTransferProgress,
  SnippetRecord,
  SplitDirection,
  SplitNode,
  SshConnectRequest,
  SshKeyRecord,
  TabState,
  ThemeDefinition,
  VaultStatus,
} from './types';
import { createTranslator } from './lib/i18n';
import {
  closeSession,
  connectSshSession,
  createLocalSession,
  expandSnippetPreview,
  finishSmokeTest,
  getBootstrapState,
  getRuntimeMetrics,
  getUptimeMs,
  listGroups,
  listHostChains,
  listHosts,
  listIdentities,
  listKnownHosts,
  listSessions,
  listSnippets,
  listSshKeys,
  listThemes,
  mcpRespondApproval,
  onAuthPromptRequested,
  onConnectionLog,
  onMcpApprovalRequested,
  onMcpSessionOpened,
  onPfState,
  onSessionStateChanged,
  onSftpProgress,
  onShellEvent,
  reconnectSshSession,
  respondAuthPrompt,
  saveSettings,
  saveWorkspace,
  sendTerminalInput,
  startSessionRecording,
  stopSessionRecording,
} from './lib/ipc';
import { applyThemeCssVars, isLightTheme, UI_STYLE_PRESETS } from './lib/theme';
import { ToastStack, type ToastMessage } from './components/ui/Controls';
import {
  DEFAULT_SHORTCUTS,
  formatShortcutDisplay,
  matchesShortcut,
} from './lib/shortcuts';
import {
  collectPanes,
  findPane,
  findSiblingPaneId,
  nextUiId,
  parseWorkspaceLayout,
  removePane,
  replacePaneSession,
  serializeWorkspaceLayout,
  splitPane,
  updateSplitRatio,
  type PersistedLayoutNode,
} from './state/workspace';
import { Sidebar, inferEnvFromText, inferHostEnv } from './components/Sidebar';
import { TabBar } from './components/TabBar';
import { SplitView } from './components/SplitView';
import { CommandPalette, type PaletteCommand } from './components/CommandPalette';
import { SettingsModal, type SettingsTab } from './components/SettingsModal';
import { PasteConfirmModal } from './components/PasteConfirmModal';
import { AuthPromptModal } from './components/AuthPromptModal';
import { McpApprovalModal } from './components/McpApprovalModal';
import { HostsView } from './components/HostsView';
import { KeychainView } from './components/KeychainView';
import { KnownHostsView } from './components/KnownHostsView';
import { SnippetsView } from './components/SnippetsView';
import { SftpView } from './components/SftpView';
import { PortForwardView } from './components/PortForwardView';
import { SessionLogsView } from './components/SessionLogsView';
import { HistoryModal } from './components/HistoryModal';
import type { TerminalPaneHandle } from './components/TerminalPane';

// Prefetch bootstrap state in parallel with React initial tree creation
const initialBootstrapPromise = getBootstrapState();

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Number(sorted[idx].toFixed(2));
}

export const App: React.FC = () => {
  const [bootstrap, setBootstrap] = useState<BootstrapState | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [themes, setThemes] = useState<ThemeDefinition[]>([]);
  const [vault, setVault] = useState<VaultStatus | null>(null);

  const [tabs, setTabs] = useState<TabState[]>([]);
  const [activeTabId, setActiveTabId] = useState<string>('');
  const [sessions, setSessions] = useState<Record<string, SessionInfo>>({});
  const [connectionLogs, setConnectionLogs] = useState<Record<string, ConnectionLogEntry[]>>({});
  const [activeSection, setActiveSection] = useState<NavSection>('terminals');

  // M2 entities
  const [hosts, setHosts] = useState<HostRecord[]>([]);
  const [groups, setGroups] = useState<GroupRecord[]>([]);
  const [identities, setIdentities] = useState<IdentityRecord[]>([]);
  const [sshKeys, setSshKeys] = useState<SshKeyRecord[]>([]);
  const [knownHosts, setKnownHosts] = useState<KnownHostRecord[]>([]);
  const [snippets, setSnippets] = useState<SnippetRecord[]>([]);
  const [hostChains, setHostChains] = useState<HostChainRecord[]>([]);
  const [lastQuickConnect, setLastQuickConnect] = useState<string | null>(null);

  // Interactive prompt queue (HostKey / Passphrase / Password / KbdInt / AuthMethod)
  const [promptQueue, setPromptQueue] = useState<AuthPromptRequest[]>([]);
  // M6 interactive MCP authorization & write-operation confirmation queue
  const [mcpApprovalQueue, setMcpApprovalQueue] = useState<McpApprovalRequest[]>([]);

  // M3 state: Shell Integration blocks, SFTP transfers, PF runtime states, History modal
  const [commandBlocks, setCommandBlocks] = useState<Record<string, CommandBlock[]>>({});
  const [sftpTransfers, setSftpTransfers] = useState<Record<string, SftpTransferProgress>>({});
  const [pfStates, setPfStates] = useState<Record<string, PortForwardState>>({});
  const [pendingSftpOpen, setPendingSftpOpen] = useState<{
    hostId?: string;
    reuseSessionId?: string;
    remotePath?: string;
  } | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);

  const [searchOpen, setSearchOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('appearance');
  const [pasteRequest, setPasteRequest] = useState<PasteConfirmation | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [zoomedPaneByTab, setZoomedPaneByTab] = useState<Record<string, string | null>>({});
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const paneHandlesRef = useRef<Map<string, TerminalPaneHandle>>(new Map());
  const sessionEventSeqRef = useRef<Map<string, number>>(new Map());
  const firstOutputPromiseRef = useRef<{ resolve?: (sid: string) => void }>({});
  const visibleMsRef = useRef<number>(0);
  const smokeStartedRef = useRef(false);

  const activeTheme = useMemo<ThemeDefinition | null>(() => {
    if (!themes.length) return null;
    const id = settings?.appearance.themeId;
    return themes.find((th) => th.id === id) ?? themes[0];
  }, [themes, settings?.appearance.themeId]);

  const t = useMemo(
    () => createTranslator(settings?.appearance.language ?? 'zh-CN'),
    [settings?.appearance.language],
  );

  const pushToast = useCallback(
    (text: string, tone: ToastMessage['tone'] = 'info') => {
      const id = nextUiId('toast');
      setToasts((prev) => [...prev.slice(-3), { id, text, tone }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((item) => item.id !== id));
      }, 2400);
    },
    [],
  );

  useEffect(() => {
    if (activeTheme) {
      applyThemeCssVars(activeTheme, settings?.appearance, settings?.terminal);
    }
  }, [activeTheme, settings?.appearance, settings?.terminal]);

  const refreshEntities = useCallback(async () => {
    try {
      const [h, g, id, k, kh, sn, ch] = await Promise.all([
        listHosts(),
        listGroups(),
        listIdentities(),
        listSshKeys(),
        listKnownHosts(),
        listSnippets(),
        listHostChains(),
      ]);
      setHosts(h);
      setGroups(g);
      setIdentities(id);
      setSshKeys(k);
      setKnownHosts(kh);
      setSnippets(sn);
      setHostChains(ch);
    } catch {
      // ignore transient errors during boot
    }
  }, []);

  const spawnLocalPane = useCallback(async (): Promise<{
    pane: PaneNode;
    info: SessionInfo;
  }> => {
    const info = await createLocalSession();
    setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
    const pane: PaneNode = {
      kind: 'pane',
      id: nextUiId('pane'),
      sessionId: info.sessionId,
      title: info.title,
    };
    return { pane, info };
  }, []);

  const openSshTab = useCallback(
    async (request: SshConnectRequest) => {
      const info = await connectSshSession(request);
      setSessions((prev) => ({ ...prev, [info.sessionId]: info }));
      setConnectionLogs((prev) => ({ ...prev, [info.sessionId]: [] }));
      const matchedHost = request.hostId ? hosts.find((h) => h.id === request.hostId) : undefined;
      const pane: PaneNode = {
        kind: 'pane',
        id: nextUiId('pane'),
        sessionId: info.sessionId,
        title: info.title,
      };
      const tab: TabState = {
        id: nextUiId('tab'),
        title: info.title,
        root: pane,
        activePaneId: pane.id,
        envTag: matchedHost
          ? inferHostEnv(matchedHost)
          : inferEnvFromText(`${request.quickConnect ?? ''} ${info.title}`),
      };
      setTabs((prev) => [...prev, tab]);
      setActiveTabId(tab.id);
      setActiveSection('terminals');
    },
    [hosts],
  );

  const hydratePersistedNode = useCallback(
    async (node: PersistedLayoutNode): Promise<SplitNode> => {
      if (node.kind === 'split' && node.first && node.second && node.direction) {
        const [first, second] = await Promise.all([
          hydratePersistedNode(node.first),
          hydratePersistedNode(node.second),
        ]);
        return {
          kind: 'split',
          id: nextUiId('split'),
          direction: node.direction,
          ratio: node.ratio ?? 0.5,
          first,
          second,
        };
      }
      const { pane } = await spawnLocalPane();
      return pane;
    },
    [spawnLocalPane],
  );

  // Initial bootstrap + event listeners
  useEffect(() => {
    let cancelled = false;
    let unlistenState: (() => void) | null = null;
    let unlistenLog: (() => void) | null = null;
    let unlistenPrompt: (() => void) | null = null;
    let unlistenShell: (() => void) | null = null;
    let unlistenSftp: (() => void) | null = null;
    let unlistenPf: (() => void) | null = null;
    let unlistenMcpApproval: (() => void) | null = null;
    let unlistenMcpSession: (() => void) | null = null;

    const init = async () => {
      try {
        const boot = await initialBootstrapPromise;
        if (cancelled) return;

        setBootstrap(boot);
        setSettings(boot.settings);
        setThemes(boot.themes);
        setVault(boot.vault);

        const initialTheme =
          boot.themes.find((th) => th.id === boot.settings.appearance.themeId) ??
          boot.themes[0];
        if (initialTheme) {
          applyThemeCssVars(initialTheme, boot.settings.appearance, boot.settings.terminal);
        }

        requestAnimationFrame(() => {
          void getUptimeMs().then((ms) => {
            visibleMsRef.current = ms;
          });
        });

        unlistenState = await onSessionStateChanged((ev) => {
          const prevSeq = sessionEventSeqRef.current.get(ev.sessionId) ?? 0;
          if (ev.eventSeq <= prevSeq) return;
          sessionEventSeqRef.current.set(ev.sessionId, ev.eventSeq);
          setSessions((prev) => {
            const cur = prev[ev.sessionId];
            if (!cur) return prev;
            return {
              ...prev,
              [ev.sessionId]: {
                ...cur,
                state: ev.state,
                connectionStage: ev.connectionStage ?? cur.connectionStage,
                exitCode: ev.exitCode ?? cur.exitCode,
                error: ev.error ?? cur.error,
                errorPayload: ev.errorPayload ?? cur.errorPayload,
                negotiatedKex: ev.negotiatedKex ?? cur.negotiatedKex,
                reconnectAttempt: ev.reconnectAttempt,
                recordingLogId:
                  ev.state === 'exited' || ev.state === 'failed' || ev.state === 'closed'
                    ? null
                    : cur.recordingLogId,
              },
            };
          });
          if (ev.connectionStage === 'connected') {
            void refreshEntities();
          }
        });

        unlistenLog = await onConnectionLog((ev) => {
          setConnectionLogs((prev) => {
            const list = prev[ev.sessionId] ?? [];
            const next = list.length >= 400 ? [...list.slice(-399), ev.entry] : [...list, ev.entry];
            return { ...prev, [ev.sessionId]: next };
          });
        });

        unlistenPrompt = await onAuthPromptRequested((req) => {
          setPromptQueue((prev) => [...prev, req]);
        });

        unlistenShell = await onShellEvent((ev) => {
          const { sessionId, event } = ev;
          if (event.kind === 'cwdChanged') {
            setSessions((prev) => {
              const cur = prev[sessionId];
              if (!cur) return prev;
              return { ...prev, [sessionId]: { ...cur, cwd: event.cwd } };
            });
          } else if (event.kind === 'integrationStatus') {
            setSessions((prev) => {
              const cur = prev[sessionId];
              if (!cur) return prev;
              return {
                ...prev,
                [sessionId]: { ...cur, shellIntegrationStatus: event.status },
              };
            });
          } else if (event.kind === 'commandStarted' || event.kind === 'commandFinished') {
            const blk = event.block;
            setCommandBlocks((prev) => {
              const cur = prev[sessionId] ?? [];
              const idx = cur.findIndex((b) => b.id === blk.id);
              const next =
                idx >= 0
                  ? [...cur.slice(0, idx), blk, ...cur.slice(idx + 1)]
                  : [...cur.slice(-199), blk];
              return { ...prev, [sessionId]: next };
            });
          }
        });

        unlistenSftp = await onSftpProgress((progress) => {
          setSftpTransfers((prev) => ({ ...prev, [progress.transferId]: progress }));
        });

        unlistenPf = await onPfState((st) => {
          setPfStates((prev) => ({ ...prev, [st.ruleId]: st }));
        });

        unlistenMcpApproval = await onMcpApprovalRequested((req) => {
          setMcpApprovalQueue((prev) => [...prev, req]);
        });

        unlistenMcpSession = await onMcpSessionOpened((ev) => {
          setSessions((prev) => ({ ...prev, [ev.info.sessionId]: ev.info }));
          setTabs((prev) => {
            const exists = prev.some((tb) =>
              collectPanes(tb.root).some((p) => p.sessionId === ev.info.sessionId),
            );
            if (exists) return prev;
            const pane: PaneNode = {
              kind: 'pane',
              id: nextUiId('pane'),
              sessionId: ev.info.sessionId,
              title: ev.info.title,
            };
            const tab: TabState = {
              id: nextUiId('tab'),
              title: ev.info.title,
              root: pane,
              activePaneId: pane.id,
              mcpClientName: ev.clientName,
            };
            setActiveTabId(tab.id);
            setActiveSection('terminals');
            return [...prev, tab];
          });
        });

        // M4 UI reload attach recovery (§7.7 / §10): if Rust core already has active sessions
        // (e.g. after WebView reload), re-attach to them via SessionBuffer instead of spawning duplicates!
        const existingCoreSessions = boot.smokeMode
          ? []
          : (await listSessions()).filter((s) => s.state === 'running' || s.state === 'starting');

        const persisted = boot.smokeMode
          ? null
          : parseWorkspaceLayout(boot.workspaceLayout);

        if (existingCoreSessions.length > 0 && !cancelled) {
          const map: Record<string, SessionInfo> = {};
          const recoveredTabs: TabState[] = existingCoreSessions.map((info) => {
            map[info.sessionId] = info;
            const pane: PaneNode = {
              kind: 'pane',
              id: nextUiId('pane'),
              sessionId: info.sessionId,
              title: info.title,
            };
            return {
              id: nextUiId('tab'),
              title: info.title,
              root: pane,
              activePaneId: pane.id,
            };
          });
          setSessions(map);
          setTabs(recoveredTabs);
          setActiveTabId(recoveredTabs[0].id);
        } else if (persisted && persisted.tabs.length > 0 && persisted.tabs.length <= 8) {
          const restoredTabs: TabState[] = [];
          for (const tSpec of persisted.tabs) {
            const root = await hydratePersistedNode(tSpec.root);
            const firstPane = collectPanes(root)[0];
            restoredTabs.push({
              id: nextUiId('tab'),
              title: tSpec.title || firstPane.title,
              root,
              activePaneId: firstPane.id,
            });
          }
          if (!cancelled && restoredTabs.length > 0) {
            setTabs(restoredTabs);
            const idx = Math.min(persisted.activeTabIndex, restoredTabs.length - 1);
            setActiveTabId(restoredTabs[idx].id);
          }
        } else {
          const { pane, info } = await spawnLocalPane();
          if (!cancelled) {
            const firstTab: TabState = {
              id: nextUiId('tab'),
              title: info.title,
              root: pane,
              activePaneId: pane.id,
            };
            setTabs([firstTab]);
            setActiveTabId(firstTab.id);
          }
        }

        // Load M2 entities lazily AFTER first terminal is mounted so cold start stays <400ms
        if (!boot.smokeMode) {
          void refreshEntities();
        }
      } catch (err) {
        if (!cancelled) {
          setBootError(String(err));
        }
      }
    };

    void init();
    return () => {
      cancelled = true;
      unlistenState?.();
      unlistenLog?.();
      unlistenPrompt?.();
      unlistenShell?.();
      unlistenSftp?.();
      unlistenPf?.();
      unlistenMcpApproval?.();
      unlistenMcpSession?.();
    };
  }, [hydratePersistedNode, spawnLocalPane, refreshEntities]);

  // Persist workspace layout (debounced 400ms; skipped in smoke mode)
  useEffect(() => {
    if (!bootstrap || bootstrap.smokeMode || tabs.length === 0) return;
    const timer = window.setTimeout(() => {
      const json = serializeWorkspaceLayout(tabs, activeTabId);
      void saveWorkspace(json);
    }, 400);
    return () => window.clearTimeout(timer);
  }, [tabs, activeTabId, bootstrap]);

  // Automated M1/M2 release GUI smoke benchmark when FLIP_M1_SMOKE=1
  useEffect(() => {
    if (!bootstrap?.smokeMode || smokeStartedRef.current || tabs.length === 0) return;
    const firstPane = collectPanes(tabs[0].root)[0];
    if (!firstPane) return;
    smokeStartedRef.current = true;

    const runSmoke = async () => {
      try {
        const sid = firstPane.sessionId;
        const terminalReadyMs = await getUptimeMs();
        const handle = paneHandlesRef.current.get(sid);

        await new Promise<void>((resolve) => {
          const check = () => {
            const h = paneHandlesRef.current.get(sid);
            if (h && h.getTotalReceivedBytes() > 0) {
              resolve();
              return;
            }
            window.setTimeout(check, 15);
          };
          firstOutputPromiseRef.current.resolve = () => resolve();
          check();
          window.setTimeout(resolve, 3500);
        });
        const shellFirstPromptMs = await getUptimeMs();

        await new Promise((r) => window.setTimeout(r, 400));
        const idleMetrics = await getRuntimeMetrics();

        const echoLatencies: number[] = [];
        if (handle) {
          const chars = 'abcdefghijklmnopqrst';
          for (let i = 0; i < chars.length; i += 1) {
            const ch = chars[i];
            const latency = await new Promise<number | null>((resolve) => {
              const t0 = performance.now();
              let done = false;
              const unsub = handle.subscribeRawChunk((chunk) => {
                if (!done && chunk.includes(ch)) {
                  done = true;
                  unsub();
                  resolve(performance.now() - t0);
                }
              });
              const timer = window.setTimeout(() => {
                if (!done) {
                  done = true;
                  unsub();
                  resolve(null);
                }
              }, 1000);
              void sendTerminalInput(sid, ch).catch(() => {
                window.clearTimeout(timer);
                if (!done) {
                  done = true;
                  unsub();
                  resolve(null);
                }
              });
            });
            if (latency !== null) echoLatencies.push(latency);
            await new Promise((r) => window.setTimeout(r, 20));
          }
          await sendTerminalInput(sid, '\x15');
          await new Promise((r) => window.setTimeout(r, 80));
        }

        const waitForText = async (needle: string, timeoutMs: number): Promise<boolean> => {
          if (handle?.getRecentText().includes(needle)) return true;
          return new Promise<boolean>((resolve) => {
            if (!handle) {
              resolve(false);
              return;
            }
            let done = false;
            const unsub = handle.subscribeRawChunk(() => {
              if (!done && handle.getRecentText().includes(needle)) {
                done = true;
                window.clearTimeout(timer);
                unsub();
                resolve(true);
              }
            });
            const timer = window.setTimeout(() => {
              if (!done) {
                done = true;
                unsub();
                resolve(false);
              }
            }, timeoutMs);
          });
        };

        let longTasksOver100ms = 0;
        let maxRafGapMs = 0;
        let trackingRaf = true;
        let prevTs = performance.now();
        const rafTick = (ts: number) => {
          const gap = ts - prevTs;
          prevTs = ts;
          if (gap > maxRafGapMs) maxRafGapMs = gap;
          if (gap > 100) longTasksOver100ms += 1;
          if (trackingRaf) requestAnimationFrame(rafTick);
        };
        requestAnimationFrame(rafTick);

        const bytesBefore10M = handle?.getTotalReceivedBytes() ?? 0;
        const t10mStart = performance.now();
        await sendTerminalInput(
          sid,
          "dd if=/dev/zero bs=65536 count=160 2>/dev/null | tr '\\0' 'Q'; printf '\\n__FLIP_M1_10M_%s__\\n' DONE\n",
        );
        const tenMibOk = await waitForText('__FLIP_M1_10M_DONE__', 15000);
        const tenMibMs = performance.now() - t10mStart;
        trackingRaf = false;
        const bytesReceived10M = (handle?.getTotalReceivedBytes() ?? 0) - bytesBefore10M;
        const post10mMetrics = await getRuntimeMetrics();

        await finishSmokeTest({
          version: bootstrap.version,
          renderer: handle?.getRendererMode() ?? 'unknown',
          coldStartVisibleMs: visibleMsRef.current || terminalReadyMs,
          coldStartReadyMs: terminalReadyMs,
          shellFirstPromptMs,
          idleRss: idleMetrics,
          post10MibRss: post10mMetrics,
          echoSamples: echoLatencies.length,
          echoP50Ms: percentile(echoLatencies, 50),
          echoP95Ms: percentile(echoLatencies, 95),
          echoMaxMs: Number(Math.max(0, ...echoLatencies).toFixed(2)),
          tenMibOk,
          tenMibElapsedMs: Number(tenMibMs.toFixed(1)),
          tenMibReceivedBytes: bytesReceived10M,
          tenMibThroughputMibPerSec:
            tenMibMs > 0 ? Number((10.0 / (tenMibMs / 1000)).toFixed(1)) : 0,
          maxRafGapMs: Number(maxRafGapMs.toFixed(1)),
          longTasksOver100ms,
          themesCount: bootstrap.themes.length,
          vault: bootstrap.vault,
        });
      } catch (err) {
        await finishSmokeTest({ error: String(err) });
      }
    };

    void runSmoke();
  }, [bootstrap, tabs]);

  const handleNewTab = useCallback(async () => {
    const { pane, info } = await spawnLocalPane();
    const tab: TabState = {
      id: nextUiId('tab'),
      title: info.title,
      root: pane,
      activePaneId: pane.id,
    };
    setTabs((prev) => [...prev, tab]);
    setActiveTabId(tab.id);
    setActiveSection('terminals');
  }, [spawnLocalPane]);

  const handleCloseTab = useCallback(
    (tabId: string) => {
      const target = tabs.find((tb) => tb.id === tabId);
      if (target) {
        for (const p of collectPanes(target.root)) {
          void closeSession(p.sessionId);
        }
      }
      setZoomedPaneByTab((prev) => {
        if (!(tabId in prev)) return prev;
        const copy = { ...prev };
        delete copy[tabId];
        return copy;
      });
      setTabs((prev) => {
        const next = prev.filter((tb) => tb.id !== tabId);
        if (activeTabId === tabId) {
          const idx = prev.findIndex((tb) => tb.id === tabId);
          const fallback = next[Math.max(0, idx - 1)] ?? next[0];
          setActiveTabId(fallback?.id ?? '');
        }
        return next;
      });
    },
    [tabs, activeTabId],
  );

  const handleSplitActivePane = useCallback(
    async (direction: SplitDirection, targetTabId?: string) => {
      const tid = targetTabId ?? activeTabId;
      const targetTab = tabs.find((tb) => tb.id === tid);
      if (!targetTab) {
        await handleNewTab();
        return;
      }
      const { pane } = await spawnLocalPane();
      setZoomedPaneByTab((prev) => (prev[tid] ? { ...prev, [tid]: null } : prev));
      setTabs((prev) =>
        prev.map((tb) => {
          if (tb.id !== tid) return tb;
          return {
            ...tb,
            root: splitPane(tb.root, tb.activePaneId, direction, pane),
            activePaneId: pane.id,
          };
        }),
      );
      setActiveTabId(tid);
      setActiveSection('terminals');
    },
    [tabs, activeTabId, handleNewTab, spawnLocalPane],
  );

  const handleClosePane = useCallback(
    (paneId: string) => {
      const ownerTab = tabs.find((tb) => findPane(tb.root, paneId));
      if (ownerTab) {
        const remaining = collectPanes(ownerTab.root).filter((p) => p.id !== paneId);
        setZoomedPaneByTab((prev) => {
          if (remaining.length <= 1 || prev[ownerTab.id] === paneId) {
            if (!(ownerTab.id in prev)) return prev;
            const copy = { ...prev };
            delete copy[ownerTab.id];
            return copy;
          }
          return prev;
        });
      }
      setTabs((prev) => {
        const out: TabState[] = [];
        let nextActive = activeTabId;

        for (const tb of prev) {
          const found = findPane(tb.root, paneId);
          if (!found) {
            out.push(tb);
            continue;
          }
          void closeSession(found.sessionId);
          const nextRoot = removePane(tb.root, paneId);
          if (!nextRoot) {
            if (activeTabId === tb.id) nextActive = '';
            continue;
          }
          const sibling =
            tb.activePaneId === paneId
              ? findSiblingPaneId(tb.root, paneId) ?? collectPanes(nextRoot)[0].id
              : tb.activePaneId;
          out.push({
            ...tb,
            root: nextRoot,
            activePaneId: sibling,
          });
        }

        if (!nextActive && out.length > 0) {
          setActiveTabId(out[out.length - 1].id);
        } else if (out.length === 0) {
          setActiveTabId('');
        }
        return out;
      });
    },
    [tabs, activeTabId],
  );

  const handleReopenPane = useCallback(
    async (paneId: string) => {
      const { info } = await spawnLocalPane();
      setTabs((prev) =>
        prev.map((tb) => {
          const oldPane = findPane(tb.root, paneId);
          if (!oldPane) return tb;
          void closeSession(oldPane.sessionId);
          return {
            ...tb,
            root: replacePaneSession(tb.root, paneId, info.sessionId, info.title),
          };
        }),
      );
    },
    [spawnLocalPane],
  );

  const handleReconnectSsh = useCallback(async (sessionId: string) => {
    try {
      const info = await reconnectSshSession(sessionId);
      setSessions((prev) => ({ ...prev, [sessionId]: info }));
    } catch {
      // handled by session events
    }
  }, []);

  const handleRespondPrompt = useCallback(
    (requestId: string, response: AuthPromptResponse) => {
      setPromptQueue((prev) => prev.filter((p) => p.requestId !== requestId));
      void respondAuthPrompt(requestId, response);
    },
    [],
  );

  const handleToggleRecording = useCallback(
    async (sessionId: string) => {
      const cur = sessions[sessionId];
      if (!cur) return;
      try {
        if (cur.recordingLogId) {
          await stopSessionRecording(sessionId);
          setSessions((prev) => {
            const s = prev[sessionId];
            if (!s) return prev;
            return { ...prev, [sessionId]: { ...s, recordingLogId: null } };
          });
        } else {
          const logId = await startSessionRecording(sessionId);
          setSessions((prev) => {
            const s = prev[sessionId];
            if (!s) return prev;
            return { ...prev, [sessionId]: { ...s, recordingLogId: logId } };
          });
        }
      } catch (err) {
        const code = (err as { code?: string })?.code;
        if (code === 'VAULT_LOCKED') {
          setSettingsTab('security');
          setSettingsOpen(true);
        }
      }
    },
    [sessions],
  );

  const handleSaveSettings = useCallback(async (next: AppSettings) => {
    const saved = await saveSettings(next);
    setSettings(saved);
  }, []);

  const handleToggleSidebar = useCallback(() => {
    if (!settings) return;
    const nextCollapsed = !settings.appearance.sidebarCollapsed;
    void handleSaveSettings({
      ...settings,
      appearance: {
        ...settings.appearance,
        sidebarCollapsed: nextCollapsed,
      },
    });
  }, [settings, handleSaveSettings]);

  const handleReorderTabs = useCallback((fromId: string, toId: string) => {
    setTabs((prev) => {
      const fromIdx = prev.findIndex((tb) => tb.id === fromId);
      const toIdx = prev.findIndex((tb) => tb.id === toId);
      if (fromIdx < 0 || toIdx < 0 || fromIdx === toIdx) return prev;
      const next = [...prev];
      const [moved] = next.splice(fromIdx, 1);
      next.splice(toIdx, 0, moved);
      return next;
    });
  }, []);

  const handleRenameTab = useCallback((tabId: string, nextTitle: string) => {
    setTabs((prev) =>
      prev.map((tb) => (tb.id === tabId ? { ...tb, customTitle: nextTitle || null } : tb)),
    );
  }, []);

  const handleCloseOtherTabs = useCallback(
    (keepTabId: string) => {
      const toClose = tabs.filter((tb) => tb.id !== keepTabId);
      for (const tb of toClose) {
        for (const pane of collectPanes(tb.root)) {
          void closeSession(pane.sessionId);
        }
      }
      setZoomedPaneByTab((prev) => (prev[keepTabId] ? { [keepTabId]: prev[keepTabId] } : {}));
      setTabs((prev) => prev.filter((tb) => tb.id === keepTabId));
      setActiveTabId(keepTabId);
    },
    [tabs],
  );

  const handleToggleZoomPane = useCallback(
    (tabId?: string, paneId?: string) => {
      const tid = tabId ?? activeTabId;
      const curTab = tabs.find((tb) => tb.id === tid);
      if (!curTab) return;
      const panes = collectPanes(curTab.root);
      if (panes.length <= 1) {
        setZoomedPaneByTab((prev) => (prev[tid] ? { ...prev, [tid]: null } : prev));
        return;
      }
      const targetPane = paneId ?? curTab.activePaneId;
      setZoomedPaneByTab((prev) => ({
        ...prev,
        [tid]: prev[tid] === targetPane ? null : targetPane,
      }));
    },
    [tabs, activeTabId],
  );

  const handleOpenSftpForTab = useCallback(
    (tabId: string) => {
      const tb = tabs.find((x) => x.id === tabId);
      if (!tb) return;
      const pane = findPane(tb.root, tb.activePaneId) ?? collectPanes(tb.root)[0];
      const sess = pane ? sessions[pane.sessionId] : undefined;
      if (sess?.kind === 'ssh' && sess.hostId) {
        setPendingSftpOpen({
          hostId: sess.hostId,
          reuseSessionId: sess.sessionId,
          remotePath: sess.cwd ?? undefined,
        });
        setActiveSection('sftp');
      }
    },
    [tabs, sessions],
  );

  const handleSwitchTabDelta = useCallback(
    (delta: number) => {
      if (tabs.length <= 1) return;
      const idx = tabs.findIndex((tb) => tb.id === activeTabId);
      const nextIdx = (idx + delta + tabs.length) % tabs.length;
      setActiveTabId(tabs[nextIdx].id);
      setActiveSection('terminals');
    },
    [tabs, activeTabId],
  );

  const activeSessionId = useMemo(() => {
    const curTab = tabs.find((tb) => tb.id === activeTabId);
    if (!curTab) return null;
    const p = findPane(curTab.root, curTab.activePaneId) ?? collectPanes(curTab.root)[0];
    return p?.sessionId ?? null;
  }, [tabs, activeTabId]);

  const activeSnippetContext = useMemo(() => {
    const sess = activeSessionId ? sessions[activeSessionId] : null;
    const host = sess?.hostId ? hosts.find((h) => h.id === sess.hostId) : null;
    const ident = host?.sshConfig.identityId
      ? identities.find((i) => i.id === host.sshConfig.identityId)
      : null;
    return {
      hostLabel: host?.label ?? sess?.title ?? null,
      hostAddress: host?.address ?? null,
      hostUsername: host?.sshConfig.username ?? ident?.username ?? null,
      sessionCwd: sess?.cwd ?? null,
    };
  }, [activeSessionId, sessions, hosts, identities]);

  const handleSendSnippet = useCallback(
    (script: string, executeEnter: boolean) => {
      if (!activeSessionId) return;
      const payload = executeEnter
        ? script.endsWith('\n')
          ? script
          : `${script}\n`
        : script;
      void sendTerminalInput(activeSessionId, payload);
      setActiveSection('terminals');
      paneHandlesRef.current.get(activeSessionId)?.focus();
    },
    [activeSessionId],
  );

  const handleRunSnippet = useCallback(
    (script: string) => {
      handleSendSnippet(script, true);
    },
    [handleSendSnippet],
  );

  const handleRespondMcpApproval = useCallback(
    async (requestId: string, decision: McpApprovalDecision) => {
      setMcpApprovalQueue((prev) => prev.filter((item) => item.requestId !== requestId));
      try {
        await mcpRespondApproval(requestId, decision);
      } catch {
        // timeout or request already resolved
      }
    },
    [],
  );

  // Global keyboard shortcuts (driven dynamically by settings.shortcuts, §6.12)
  useEffect(() => {
    const sc = { ...DEFAULT_SHORTCUTS, ...(settings?.shortcuts ?? {}) };
    const onKeyDown = (e: KeyboardEvent) => {
      if (settingsOpen || pasteRequest || promptQueue.length > 0 || mcpApprovalQueue.length > 0) {
        return;
      }
      const target = e.target as HTMLElement | null;
      const isTextInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);
      // Non-Cmd shortcuts (e.g. Ctrl+R / Alt+B) must not hijack text input fields
      if (isTextInput && !e.metaKey) return;

      if (matchesShortcut(e, sc.commandPalette)) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (matchesShortcut(e, sc.settings)) {
        e.preventDefault();
        setSettingsTab('appearance');
        setSettingsOpen(true);
      } else if (matchesShortcut(e, sc.newTab)) {
        e.preventDefault();
        void handleNewTab();
      } else if (matchesShortcut(e, sc.closeTab)) {
        e.preventDefault();
        const cur = tabs.find((tb) => tb.id === activeTabId);
        if (cur) handleClosePane(cur.activePaneId);
      } else if (matchesShortcut(e, sc.splitHorizontal)) {
        e.preventDefault();
        void handleSplitActivePane('vertical');
      } else if (matchesShortcut(e, sc.splitVertical)) {
        e.preventDefault();
        void handleSplitActivePane('horizontal');
      } else if (matchesShortcut(e, sc.terminalSearch)) {
        e.preventDefault();
        setActiveSection('terminals');
        setSearchOpen((v) => !v);
      } else if (matchesShortcut(e, sc.historySearch)) {
        e.preventDefault();
        setHistoryOpen((v) => !v);
      } else if (matchesShortcut(e, sc.toggleSidebar)) {
        e.preventDefault();
        handleToggleSidebar();
      } else if (matchesShortcut(e, sc.prevTab)) {
        e.preventDefault();
        handleSwitchTabDelta(-1);
      } else if (matchesShortcut(e, sc.nextTab)) {
        e.preventDefault();
        handleSwitchTabDelta(1);
      } else if (
        !paletteOpen &&
        !historyOpen &&
        (e.metaKey || e.ctrlKey) &&
        e.shiftKey &&
        e.key === 'Enter'
      ) {
        e.preventDefault();
        handleToggleZoomPane();
      } else if (e.metaKey && !e.shiftKey && !e.altKey && e.key >= '1' && e.key <= '9') {
        const idx = Number(e.key) - 1;
        if (idx < tabs.length) {
          e.preventDefault();
          setActiveTabId(tabs[idx].id);
          setActiveSection('terminals');
        }
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [
    settings?.shortcuts,
    settingsOpen,
    paletteOpen,
    historyOpen,
    pasteRequest,
    promptQueue.length,
    mcpApprovalQueue.length,
    tabs,
    activeTabId,
    handleNewTab,
    handleClosePane,
    handleSplitActivePane,
    handleSwitchTabDelta,
    handleToggleSidebar,
    handleToggleZoomPane,
  ]);

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    const sc = { ...DEFAULT_SHORTCUTS, ...(settings?.shortcuts ?? {}) };
    const cmds: PaletteCommand[] = [
      {
        id: 'new-terminal',
        label: t('palette.newTerminal'),
        shortcut: formatShortcutDisplay(sc.newTab),
        keywords: 'new tab local shell terminal',
        run: () => void handleNewTab(),
      },
      {
        id: 'open-hosts',
        label: t('palette.openHosts'),
        keywords: 'hosts ssh connect quick',
        run: () => setActiveSection('hosts'),
      },
      {
        id: 'open-sftp',
        label: t('palette.openSftp'),
        keywords: 'sftp files upload download dual pane',
        run: () => setActiveSection('sftp'),
      },
      {
        id: 'open-pf',
        label: t('palette.openPf'),
        keywords: 'port forward tunnel socks5 local remote dynamic',
        run: () => setActiveSection('portForwarding'),
      },
      {
        id: 'open-history',
        label: t('palette.openHistory'),
        shortcut: formatShortcutDisplay(sc.historySearch),
        keywords: 'history fts5 search command',
        run: () => setHistoryOpen(true),
      },
      {
        id: 'split-right',
        label: t('palette.splitRight'),
        shortcut: formatShortcutDisplay(sc.splitVertical),
        keywords: 'split horizontal right pane',
        run: () => void handleSplitActivePane('horizontal'),
      },
      {
        id: 'split-down',
        label: t('palette.splitDown'),
        shortcut: formatShortcutDisplay(sc.splitHorizontal),
        keywords: 'split vertical down pane',
        run: () => void handleSplitActivePane('vertical'),
      },
      {
        id: 'close-pane',
        label: t('palette.closePane'),
        shortcut: formatShortcutDisplay(sc.closeTab),
        keywords: 'close pane tab exit',
        run: () => {
          const cur = tabs.find((tb) => tb.id === activeTabId);
          if (cur) handleClosePane(cur.activePaneId);
        },
      },
      {
        id: 'find',
        label: t('palette.find'),
        shortcut: formatShortcutDisplay(sc.terminalSearch),
        keywords: 'search find regex terminal',
        run: () => {
          setActiveSection('terminals');
          setSearchOpen(true);
        },
      },
      {
        id: 'prev-tab',
        label: t('palette.prevTab'),
        shortcut: formatShortcutDisplay(sc.prevTab),
        keywords: 'tab previous left',
        run: () => handleSwitchTabDelta(-1),
      },
      {
        id: 'next-tab',
        label: t('palette.nextTab'),
        shortcut: formatShortcutDisplay(sc.nextTab),
        keywords: 'tab next right',
        run: () => handleSwitchTabDelta(1),
      },
      {
        id: 'toggle-sidebar',
        label: t('palette.toggleSidebar'),
        shortcut: formatShortcutDisplay(sc.toggleSidebar),
        keywords: 'sidebar collapse expand',
        run: handleToggleSidebar,
      },
      {
        id: 'settings',
        label: t('palette.openSettings'),
        shortcut: formatShortcutDisplay(sc.settings),
        keywords: 'settings preferences font shell vault ssh',
        run: () => {
          setSettingsTab('terminal');
          setSettingsOpen(true);
        },
      },
      {
        id: 'open-data-backup',
        label: t('settings.tab.data'),
        keywords: 'export import backup flip bundle putty',
        run: () => {
          setSettingsTab('data');
          setSettingsOpen(true);
        },
      },
      {
        id: 'open-mcp-settings',
        label: t('palette.openMcp'),
        keywords: 'mcp ai claude cursor codex vscode server client audit scope',
        run: () => {
          setSettingsTab('mcp');
          setSettingsOpen(true);
        },
      },
      {
        id: 'zoom-pane',
        label: t('tab.zoomPane'),
        shortcut: '⌘⇧↵',
        keywords: 'zoom maximize restore split pane focus',
        run: () => handleToggleZoomPane(),
      },
      {
        id: 'toggle-language',
        label: t('palette.toggleLang'),
        keywords: 'language chinese english i18n zh en',
        run: () => {
          if (!settings) return;
          void handleSaveSettings({
            ...settings,
            appearance: {
              ...settings.appearance,
              language: settings.appearance.language === 'zh-CN' ? 'en' : 'zh-CN',
            },
          });
        },
      },
    ];

    for (const h of hosts) {
      cmds.push({
        id: `host-${h.id}`,
        label: h.label,
        subtitle: `${h.sshConfig.username ? `${h.sshConfig.username}@` : ''}${h.address}:${h.port}`,
        category: 'host',
        envTag: inferHostEnv(h),
        keywords: `ssh host ${h.label} ${h.address} ${h.tags.join(' ')}`,
        run: () => void openSshTab({ hostId: h.id }),
      });
    }

    for (const sn of snippets) {
      cmds.push({
        id: `snippet-${sn.id}`,
        label: sn.label,
        subtitle: sn.script.split('\n')[0].slice(0, 48),
        category: 'snippet',
        keywords: `snippet command ${sn.label} ${sn.tags.join(' ')} ${sn.script}`,
        run: () => {
          if (!activeSessionId) {
            setActiveSection('snippets');
            return;
          }
          // Safe default (§6.18): expand variables and paste without automatic Enter
          void expandSnippetPreview(sn.script, activeSnippetContext).then((res) => {
            handleSendSnippet(res.resolved, false);
          });
        },
      });
    }

    for (const preset of UI_STYLE_PRESETS) {
      const isZh = (settings?.appearance.language ?? 'zh-CN') === 'zh-CN';
      cmds.push({
        id: `uistyle-${preset.id}`,
        label: `UI Style: ${isZh ? preset.nameZh : preset.nameEn}`,
        keywords: `style ui obsidian quartz braun zen ${preset.id}`,
        run: () => {
          if (!settings) return;
          const lightNow = activeTheme ? isLightTheme(activeTheme) : false;
          const recTheme = lightNow ? preset.recommendedLightTheme : preset.recommendedDarkTheme;
          void handleSaveSettings({
            ...settings,
            appearance: {
              ...settings.appearance,
              uiStyle: preset.id,
              themeId: themes.some((x) => x.id === recTheme)
                ? recTheme
                : settings.appearance.themeId,
            },
          });
          pushToast(`${isZh ? preset.nameZh : preset.nameEn}`, 'ok');
        },
      });
    }

    for (const th of themes) {
      cmds.push({
        id: `theme-${th.id}`,
        label: `${t('palette.switchTheme')}: ${th.name}`,
        keywords: `theme color ${th.name} ${th.id}`,
        run: () => {
          if (!settings) return;
          void handleSaveSettings({
            ...settings,
            appearance: { ...settings.appearance, themeId: th.id },
          });
        },
      });
    }
    return cmds;
  }, [
    t,
    hosts,
    snippets,
    themes,
    settings,
    tabs,
    activeTabId,
    activeSessionId,
    activeSnippetContext,
    handleNewTab,
    openSshTab,
    handleSendSnippet,
    handleSplitActivePane,
    handleClosePane,
    handleSwitchTabDelta,
    activeTheme,
    pushToast,
    handleToggleSidebar,
    handleToggleZoomPane,
    handleSaveSettings,
  ]);

  const registerHandle = useCallback(
    (sessionId: string, handle: TerminalPaneHandle | null) => {
      if (handle) {
        paneHandlesRef.current.set(sessionId, handle);
      } else {
        paneHandlesRef.current.delete(sessionId);
      }
    },
    [],
  );

  const handleFirstOutput = useCallback((sessionId: string) => {
    if (firstOutputPromiseRef.current.resolve) {
      firstOutputPromiseRef.current.resolve(sessionId);
      firstOutputPromiseRef.current.resolve = undefined;
    }
  }, []);

  if (bootError) {
    return (
      <div className="boot-error">
        <h2>flip failed to initialize</h2>
        <pre>{bootError}</pre>
      </div>
    );
  }

  if (!bootstrap || !settings || !activeTheme || !vault) {
    return <div className="app-loading" />;
  }

  const activeTabObj = tabs.find((tb) => tb.id === activeTabId) ?? null;
  const isActiveTabSplit = activeTabObj ? collectPanes(activeTabObj.root).length > 1 : false;
  const isActivePaneZoomed = Boolean(activeTabObj && zoomedPaneByTab[activeTabObj.id]);
  const activeTunnelsCount = Object.values(pfStates).filter((s) => s.status === 'running').length;

  return (
    <div className="app-shell">
      <Sidebar
        collapsed={settings.appearance.sidebarCollapsed}
        activeSection={activeSection}
        vault={vault}
        mcpEnabled={Boolean(settings.mcp?.serverEnabled)}
        tabsCount={tabs.length}
        hosts={hosts}
        activeTunnelsCount={activeTunnelsCount}
        t={t}
        onSelectSection={(sec) => {
          setActiveSection(sec);
          if (
            sec === 'hosts' ||
            sec === 'keychain' ||
            sec === 'knownHosts' ||
            sec === 'snippets' ||
            sec === 'sftp' ||
            sec === 'portForwarding'
          ) {
            void refreshEntities();
          }
        }}
        onToggleCollapsed={handleToggleSidebar}
        onNewLocalTerminal={() => void handleNewTab()}
        onOpenPalette={() => setPaletteOpen(true)}
        onQuickConnectHost={(h) => void openSshTab({ hostId: h.id })}
        onOpenSettings={(tab = 'appearance') => {
          setSettingsTab(tab);
          setSettingsOpen(true);
        }}
      />

      <main className="main-workspace">
        <TabBar
          tabs={tabs}
          activeTabId={activeTabId}
          sessions={sessions}
          sidebarCollapsed={settings.appearance.sidebarCollapsed}
          isActiveTabSplit={isActiveTabSplit}
          isActivePaneZoomed={isActivePaneZoomed}
          t={t}
          onSelectTab={(id) => {
            setActiveTabId(id);
            setActiveSection('terminals');
          }}
          onCloseTab={handleCloseTab}
          onCloseOtherTabs={handleCloseOtherTabs}
          onReorderTabs={handleReorderTabs}
          onRenameTab={handleRenameTab}
          onNewTab={() => void handleNewTab()}
          onSplitRight={(tid) => void handleSplitActivePane('horizontal', tid)}
          onSplitDown={(tid) => void handleSplitActivePane('vertical', tid)}
          onToggleSidebar={handleToggleSidebar}
          onToggleZoom={() => handleToggleZoomPane()}
          onOpenSftpForTab={handleOpenSftpForTab}
          onOpenPalette={() => setPaletteOpen(true)}
        />

        <div className="workspace-stage">
          <div className="viewport-frame">
          {activeSection === 'hosts' && (
            <HostsView
              hosts={hosts}
              groups={groups}
              identities={identities}
              sshKeys={sshKeys}
              snippets={snippets}
              hostChains={hostChains}
              lastQuickConnect={lastQuickConnect}
              t={t}
              onRefresh={refreshEntities}
              onConnectHost={(h) => void openSshTab({ hostId: h.id })}
              onOpenSftpHost={(h) => {
                setPendingSftpOpen({ hostId: h.id });
                setActiveSection('sftp');
              }}
              onQuickConnect={(raw) => {
                setLastQuickConnect(raw);
                void openSshTab({ quickConnect: raw });
              }}
              onDismissQuickBanner={() => setLastQuickConnect(null)}
            />
          )}

          {activeSection === 'sftp' && (
            <SftpView
              hosts={hosts}
              sessions={sessions}
              activeSessionId={activeSessionId}
              transfers={sftpTransfers}
              settings={settings}
              pendingOpenRequest={pendingSftpOpen}
              t={t}
              onConsumePendingOpen={() => setPendingSftpOpen(null)}
            />
          )}

          {activeSection === 'portForwarding' && (
            <PortForwardView
              hosts={hosts}
              pfStates={pfStates}
              t={t}
              onStatesLoaded={(list) =>
                setPfStates((prev) => {
                  const next = { ...prev };
                  for (const item of list) next[item.ruleId] = item;
                  return next;
                })
              }
            />
          )}

          {activeSection === 'keychain' && (
            <KeychainView
              sshKeys={sshKeys}
              identities={identities}
              t={t}
              onRefresh={refreshEntities}
            />
          )}

          {activeSection === 'knownHosts' && (
            <KnownHostsView
              records={knownHosts}
              t={t}
              onRefresh={refreshEntities}
            />
          )}

          {activeSection === 'snippets' && (
            <SnippetsView
              snippets={snippets}
              hasActiveTerminal={Boolean(activeSessionId)}
              activeContext={activeSnippetContext}
              t={t}
              onRefresh={refreshEntities}
              onSendSnippet={handleSendSnippet}
            />
          )}

          {activeSection === 'logs' && (
            <SessionLogsView
              dataDir={bootstrap.dataDir}
              theme={activeTheme}
              t={t}
            />
          )}

          {tabs.length === 0 && activeSection === 'terminals' && (
            <div className="placeholder-view">
              <div className="placeholder-card">
                <h2>flip</h2>
                <div className="pane-ended-actions">
                  <button className="btn-primary" onClick={() => void handleNewTab()}>
                    + {t('nav.newLocal')} (⌘T)
                  </button>
                  <button
                    className="btn-secondary"
                    onClick={() => setActiveSection('hosts')}
                  >
                    {t('nav.hosts')}
                  </button>
                </div>
              </div>
            </div>
          )}

          {tabs.map((tab) => {
            const visible = activeSection === 'terminals' && tab.id === activeTabId;
            return (
              <div
                key={tab.id}
                className="tab-viewport"
                style={{ display: visible ? 'flex' : 'none' }}
              >
                <SplitView
                  node={tab.root}
                  activePaneId={tab.activePaneId}
                  zoomedPaneId={zoomedPaneByTab[tab.id] ?? null}
                  isTabActive={visible}
                  searchOpen={searchOpen}
                  envTag={tab.envTag ?? null}
                  mcpClientName={tab.mcpClientName ?? null}
                  sessions={sessions}
                  connectionLogs={connectionLogs}
                  commandBlocks={commandBlocks}
                  settings={settings}
                  theme={activeTheme}
                  t={t}
                  onFocusPane={(paneId) =>
                    setTabs((prev) =>
                      prev.map((tb) =>
                        tb.id === tab.id ? { ...tb, activePaneId: paneId } : tb,
                      ),
                    )
                  }
                  onToggleZoomPane={(paneId) => handleToggleZoomPane(tab.id, paneId)}
                  onResizeSplit={(splitId, ratio) =>
                    setTabs((prev) =>
                      prev.map((tb) =>
                        tb.id === tab.id
                          ? { ...tb, root: updateSplitRatio(tb.root, splitId, ratio) }
                          : tb,
                      ),
                    )
                  }
                  onCloseSearch={() => setSearchOpen(false)}
                  onRequestPasteConfirm={setPasteRequest}
                  onReopenPane={(paneId) => void handleReopenPane(paneId)}
                  onReconnectSsh={(sid) => void handleReconnectSsh(sid)}
                  onClosePane={handleClosePane}
                  onOpenSftp={(hostId, sessionId, cwd) => {
                    setPendingSftpOpen({
                      hostId,
                      reuseSessionId: sessionId,
                      remotePath: cwd ?? undefined,
                    });
                    setActiveSection('sftp');
                  }}
                  onToggleRecording={(sid) => void handleToggleRecording(sid)}
                  onNotify={pushToast}
                  onRegisterHandle={registerHandle}
                  onFirstOutput={handleFirstOutput}
                />
              </div>
            );
          })}
          </div>
        </div>
      </main>

      <CommandPalette
        open={paletteOpen}
        commands={paletteCommands}
        t={t}
        onQuickConnect={(raw) => {
          setLastQuickConnect(raw);
          void openSshTab({ quickConnect: raw });
        }}
        onClose={() => setPaletteOpen(false)}
      />

      <SettingsModal
        open={settingsOpen}
        initialTab={settingsTab}
        settings={settings}
        themes={themes}
        vault={vault}
        dataDir={bootstrap.dataDir}
        defaultShell={bootstrap.defaultShell}
        availableShells={bootstrap.availableShells}
        t={t}
        onClose={() => setSettingsOpen(false)}
        onSaveSettings={handleSaveSettings}
        onVaultUpdated={setVault}
        onThemesReloaded={async () => {
          const nextThemes = await listThemes();
          setThemes(nextThemes);
        }}
        onDataImported={async () => {
          const [boot] = await Promise.all([getBootstrapState(), refreshEntities()]);
          setSettings(boot.settings);
          setThemes(boot.themes);
          setVault(boot.vault);
        }}
      />

      <PasteConfirmModal
        request={pasteRequest}
        t={t}
        onCancel={() => {
          const sid = pasteRequest?.sessionId;
          setPasteRequest(null);
          if (sid) paneHandlesRef.current.get(sid)?.focus();
        }}
        onConfirm={() => {
          if (pasteRequest) {
            const handle = paneHandlesRef.current.get(pasteRequest.sessionId);
            handle?.pasteText(pasteRequest.text);
            handle?.focus();
          }
          setPasteRequest(null);
        }}
      />

      <AuthPromptModal
        prompt={promptQueue[0] ?? null}
        t={t}
        onRespond={handleRespondPrompt}
      />

      <McpApprovalModal
        request={mcpApprovalQueue[0] ?? null}
        queueLength={mcpApprovalQueue.length}
        t={t}
        onRespond={handleRespondMcpApproval}
      />

      <HistoryModal
        open={historyOpen}
        hasActiveTerminal={Boolean(activeSessionId)}
        t={t}
        onClose={() => setHistoryOpen(false)}
        onRunCommand={handleRunSnippet}
      />

      <ToastStack toasts={toasts} />
    </div>
  );
};
