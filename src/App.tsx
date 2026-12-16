import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AppSettings,
  BootstrapState,
  NavSection,
  PaneNode,
  PasteConfirmation,
  SessionInfo,
  SplitDirection,
  SplitNode,
  TabState,
  ThemeDefinition,
  VaultStatus,
} from './types';
import { createTranslator } from './lib/i18n';
import {
  closeSession,
  createLocalSession,
  finishSmokeTest,
  getBootstrapState,
  getRuntimeMetrics,
  getUptimeMs,
  onSessionStateChanged,
  saveSettings,
  saveWorkspace,
  sendTerminalInput,
} from './lib/ipc';
import { applyThemeCssVars } from './lib/theme';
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
import { Sidebar } from './components/Sidebar';
import { TabBar } from './components/TabBar';
import { SplitView } from './components/SplitView';
import { CommandPalette, type PaletteCommand } from './components/CommandPalette';
import { SettingsModal } from './components/SettingsModal';
import { PasteConfirmModal } from './components/PasteConfirmModal';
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
  const [activeSection, setActiveSection] = useState<NavSection>('terminals');

  const [searchOpen, setSearchOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<'terminal' | 'appearance' | 'security'>(
    'terminal',
  );
  const [pasteRequest, setPasteRequest] = useState<PasteConfirmation | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);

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

  // Apply theme CSS variables whenever theme changes
  useEffect(() => {
    if (activeTheme) {
      applyThemeCssVars(activeTheme);
    }
  }, [activeTheme]);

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

  // Initial bootstrap: load settings/themes/vault/layout and open initial local terminal(s)
  useEffect(() => {
    let cancelled = false;
    let unlisten: (() => void) | null = null;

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
          applyThemeCssVars(initialTheme);
        }

        requestAnimationFrame(() => {
          void getUptimeMs().then((ms) => {
            visibleMsRef.current = ms;
          });
        });

        unlisten = await onSessionStateChanged((ev) => {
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
                exitCode: ev.exitCode ?? cur.exitCode,
                error: ev.error ?? cur.error,
              },
            };
          });
        });

        // In smoke mode, always open a single clean local terminal for calibrated benchmarks
        const persisted = boot.smokeMode
          ? null
          : parseWorkspaceLayout(boot.workspaceLayout);

        if (persisted && persisted.tabs.length > 0 && persisted.tabs.length <= 8) {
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
      } catch (err) {
        if (!cancelled) {
          setBootError(String(err));
        }
      }
    };

    void init();
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [hydratePersistedNode, spawnLocalPane]);

  // Persist workspace topology to SQLite on change (debounced 400ms; skipped in smoke mode)
  useEffect(() => {
    if (!bootstrap || bootstrap.smokeMode || tabs.length === 0) return;
    const timer = window.setTimeout(() => {
      const json = serializeWorkspaceLayout(tabs, activeTabId);
      void saveWorkspace(json);
    }, 400);
    return () => window.clearTimeout(timer);
  }, [tabs, activeTabId, bootstrap]);

  // Automated end-to-end M1 smoke & performance verification when FLIP_M1_SMOKE=1
  useEffect(() => {
    if (!bootstrap?.smokeMode || smokeStartedRef.current || tabs.length === 0) return;
    const firstPane = collectPanes(tabs[0].root)[0];
    if (!firstPane) return;
    smokeStartedRef.current = true;

    const runSmoke = async () => {
      try {
        const sid = firstPane.sessionId;
        // 1) Measure terminal ready-to-input (xterm + WebGL mounted & PTY attached)
        const terminalReadyMs = await getUptimeMs();
        const handle = paneHandlesRef.current.get(sid);

        // 2) Wait for login shell first prompt byte (depends on user ~/.zshrc)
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

        // Measure 1-terminal idle RSS after brief settle
        await new Promise((r) => window.setTimeout(r, 400));
        const idleMetrics = await getRuntimeMetrics();

        // Event-driven single-keystroke echo latency (20 chars, 25ms apart, zero polling jitter)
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
            if (latency !== null) {
              echoLatencies.push(latency);
            }
            await new Promise((r) => window.setTimeout(r, 20));
          }
          // Clear typed characters with Ctrl+U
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

        // Track rAF long frames (>100ms) during 10 MiB real PTY throughput test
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

        const report = {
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
        };

        await finishSmokeTest(report);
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
      setTabs((prev) => {
        const target = prev.find((tb) => tb.id === tabId);
        if (target) {
          for (const p of collectPanes(target.root)) {
            void closeSession(p.sessionId);
          }
        }
        const next = prev.filter((tb) => tb.id !== tabId);
        if (activeTabId === tabId) {
          const idx = prev.findIndex((tb) => tb.id === tabId);
          const fallback = next[Math.max(0, idx - 1)] ?? next[0];
          setActiveTabId(fallback?.id ?? '');
        }
        return next;
      });
    },
    [activeTabId],
  );

  const handleSplitActivePane = useCallback(
    async (direction: SplitDirection) => {
      const activeTab = tabs.find((tb) => tb.id === activeTabId);
      if (!activeTab) {
        await handleNewTab();
        return;
      }
      const { pane } = await spawnLocalPane();
      setTabs((prev) =>
        prev.map((tb) => {
          if (tb.id !== activeTabId) return tb;
          return {
            ...tb,
            root: splitPane(tb.root, tb.activePaneId, direction, pane),
            activePaneId: pane.id,
          };
        }),
      );
      setActiveSection('terminals');
    },
    [tabs, activeTabId, handleNewTab, spawnLocalPane],
  );

  const handleClosePane = useCallback(
    (paneId: string) => {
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
            if (activeTabId === tb.id) {
              nextActive = '';
            }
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
    [activeTabId],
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

  const handleSaveSettings = useCallback(async (next: AppSettings) => {
    const saved = await saveSettings(next);
    setSettings(saved);
  }, []);

  const handleToggleSidebar = useCallback(() => {
    if (!settings) return;
    void handleSaveSettings({
      ...settings,
      appearance: {
        ...settings.appearance,
        sidebarCollapsed: !settings.appearance.sidebarCollapsed,
      },
    });
  }, [settings, handleSaveSettings]);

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

  // Global keyboard shortcuts (§5.1)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.metaKey) return;
      const lower = e.key.toLowerCase();

      if (lower === 'k' && !e.shiftKey && !e.altKey) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === ',' && !e.shiftKey && !e.altKey) {
        e.preventDefault();
        setSettingsTab('terminal');
        setSettingsOpen(true);
      } else if (lower === 't' && !e.shiftKey && !e.altKey) {
        e.preventDefault();
        void handleNewTab();
      } else if (lower === 'w' && !e.shiftKey && !e.altKey) {
        e.preventDefault();
        const cur = tabs.find((tb) => tb.id === activeTabId);
        if (cur) {
          handleClosePane(cur.activePaneId);
        }
      } else if (lower === 'd' && !e.altKey) {
        e.preventDefault();
        void handleSplitActivePane(e.shiftKey ? 'vertical' : 'horizontal');
      } else if (lower === 'f' && !e.shiftKey && !e.altKey) {
        e.preventDefault();
        setActiveSection('terminals');
        setSearchOpen((v) => !v);
      } else if (e.shiftKey && (e.key === '[' || e.key === '{')) {
        e.preventDefault();
        handleSwitchTabDelta(-1);
      } else if (e.shiftKey && (e.key === ']' || e.key === '}')) {
        e.preventDefault();
        handleSwitchTabDelta(1);
      } else if (!e.shiftKey && !e.altKey && e.key >= '1' && e.key <= '9') {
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
    tabs,
    activeTabId,
    handleNewTab,
    handleClosePane,
    handleSplitActivePane,
    handleSwitchTabDelta,
  ]);

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    const cmds: PaletteCommand[] = [
      {
        id: 'new-terminal',
        label: t('palette.newTerminal'),
        shortcut: '⌘T',
        keywords: 'new tab local shell terminal',
        run: () => void handleNewTab(),
      },
      {
        id: 'split-right',
        label: t('palette.splitRight'),
        shortcut: '⌘D',
        keywords: 'split horizontal right pane',
        run: () => void handleSplitActivePane('horizontal'),
      },
      {
        id: 'split-down',
        label: t('palette.splitDown'),
        shortcut: '⌘⇧D',
        keywords: 'split vertical down pane',
        run: () => void handleSplitActivePane('vertical'),
      },
      {
        id: 'close-pane',
        label: t('palette.closePane'),
        shortcut: '⌘W',
        keywords: 'close pane tab exit',
        run: () => {
          const cur = tabs.find((tb) => tb.id === activeTabId);
          if (cur) handleClosePane(cur.activePaneId);
        },
      },
      {
        id: 'find',
        label: t('palette.find'),
        shortcut: '⌘F',
        keywords: 'search find regex terminal',
        run: () => {
          setActiveSection('terminals');
          setSearchOpen(true);
        },
      },
      {
        id: 'prev-tab',
        label: t('palette.prevTab'),
        shortcut: '⌘⇧[',
        keywords: 'tab previous left',
        run: () => handleSwitchTabDelta(-1),
      },
      {
        id: 'next-tab',
        label: t('palette.nextTab'),
        shortcut: '⌘⇧]',
        keywords: 'tab next right',
        run: () => handleSwitchTabDelta(1),
      },
      {
        id: 'toggle-sidebar',
        label: t('palette.toggleSidebar'),
        keywords: 'sidebar collapse expand',
        run: handleToggleSidebar,
      },
      {
        id: 'settings',
        label: t('palette.openSettings'),
        shortcut: '⌘,',
        keywords: 'settings preferences font shell vault',
        run: () => {
          setSettingsTab('terminal');
          setSettingsOpen(true);
        },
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
    themes,
    settings,
    tabs,
    activeTabId,
    handleNewTab,
    handleSplitActivePane,
    handleClosePane,
    handleSwitchTabDelta,
    handleToggleSidebar,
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

  return (
    <div className="app-shell">
      <Sidebar
        collapsed={settings.appearance.sidebarCollapsed}
        activeSection={activeSection}
        vault={vault}
        version={bootstrap.version}
        t={t}
        onSelectSection={setActiveSection}
        onNewLocalTerminal={() => void handleNewTab()}
        onOpenSettings={(tab = 'terminal') => {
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
          t={t}
          onSelectTab={(id) => {
            setActiveTabId(id);
            setActiveSection('terminals');
          }}
          onCloseTab={handleCloseTab}
          onNewTab={() => void handleNewTab()}
          onSplitRight={() => void handleSplitActivePane('horizontal')}
          onSplitDown={() => void handleSplitActivePane('vertical')}
          onToggleSidebar={handleToggleSidebar}
          onOpenPalette={() => setPaletteOpen(true)}
        />

        <div className="workspace-stage">
          {activeSection !== 'terminals' && (
            <div className="placeholder-view">
              <div className="placeholder-card">
                <h2>{t(`nav.${activeSection}` as const)}</h2>
                <p className="muted-text">
                  {activeSection === 'hosts' ||
                  activeSection === 'knownHosts' ||
                  activeSection === 'keychain'
                    ? t('nav.plannedM2')
                    : t('nav.plannedM3')}
                </p>
                <button
                  className="btn-primary"
                  onClick={() => setActiveSection('terminals')}
                >
                  {t('nav.backToTerminals')}
                </button>
              </div>
            </div>
          )}

          {tabs.length === 0 && activeSection === 'terminals' && (
            <div className="placeholder-view">
              <div className="placeholder-card">
                <h2>flip</h2>
                <button className="btn-primary" onClick={() => void handleNewTab()}>
                  + {t('nav.newLocal')} (⌘T)
                </button>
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
                  isTabActive={visible}
                  searchOpen={searchOpen}
                  sessions={sessions}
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
                  onClosePane={handleClosePane}
                  onRegisterHandle={registerHandle}
                  onFirstOutput={handleFirstOutput}
                />
              </div>
            );
          })}
        </div>
      </main>

      <CommandPalette
        open={paletteOpen}
        commands={paletteCommands}
        t={t}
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
    </div>
  );
};
