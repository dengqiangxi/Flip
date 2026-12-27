import { vi } from 'vitest';
import type { AppSettings, ThemeDefinition } from '../types';

vi.mock('@tauri-apps/api/core', () => ({
  Channel: class MockChannel {
    onmessage: unknown = null;
  },
  invoke: vi.fn(async (cmd: string) => {
    if (cmd === 'sftp_list_local' || cmd === 'sftp_list_remote') {
      return { path: '/tmp', entries: [] };
    }
    if (cmd === 'session_attach') {
      return { sessionId: 's1', bufferedBytes: [] };
    }
    if (cmd.includes('home') || cmd.includes('Home')) return '/tmp';
    return [];
  }),
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));

vi.mock('@tauri-apps/api/webview', () => ({
  getCurrentWebview: vi.fn(() => ({
    onDragDropEvent: vi.fn().mockResolvedValue(() => {}),
  })),
}));

vi.mock('@xterm/xterm', () => ({
  Terminal: class MockTerminal {
    options: Record<string, unknown> = { theme: {} };
    element = document.createElement('div');
    open = vi.fn();
    write = vi.fn();
    writeln = vi.fn();
    reset = vi.fn();
    clear = vi.fn();
    resize = vi.fn();
    focus = vi.fn();
    dispose = vi.fn();
    loadAddon = vi.fn();
    attachCustomKeyEventHandler = vi.fn();
    onData = vi.fn(() => ({ dispose: vi.fn() }));
    onBinary = vi.fn(() => ({ dispose: vi.fn() }));
    onResize = vi.fn(() => ({ dispose: vi.fn() }));
    onBell = vi.fn(() => ({ dispose: vi.fn() }));
    onTitleChange = vi.fn(() => ({ dispose: vi.fn() }));
    onScroll = vi.fn(() => ({ dispose: vi.fn() }));
    onSelectionChange = vi.fn(() => ({ dispose: vi.fn() }));
    getSelection = vi.fn(() => '');
    hasSelection = vi.fn(() => false);
    scrollToBottom = vi.fn();
    registerLinkProvider = vi.fn(() => ({ dispose: vi.fn() }));
    parser = {
      registerOscHandler: vi.fn(() => ({ dispose: vi.fn() })),
      registerCsiHandler: vi.fn(() => ({ dispose: vi.fn() })),
    };
    buffer = {
      active: {
        baseY: 0,
        viewportY: 0,
        length: 0,
        cursorY: 0,
        getLine: vi.fn(() => null),
      },
    };
  },
}));

vi.mock('@xterm/addon-fit', () => ({
  FitAddon: class MockFitAddon {
    fit = vi.fn();
    proposeDimensions = vi.fn(() => ({ cols: 80, rows: 24 }));
  },
}));

vi.mock('@xterm/addon-search', () => ({
  SearchAddon: class MockSearchAddon {
    findNext = vi.fn(() => false);
    findPrevious = vi.fn(() => false);
    clearDecorations = vi.fn();
    onDidChangeResults = vi.fn(() => ({ dispose: vi.fn() }));
  },
}));

vi.mock('@xterm/addon-webgl', () => ({
  WebglAddon: class MockWebglAddon {
    onContextLoss = vi.fn();
    dispose = vi.fn();
  },
}));

export const TEST_THEME: ThemeDefinition = {
  id: 'obsidian',
  name: 'Obsidian',
  isBuiltin: true,
  colors: {
    uiBg: '#0b0d12',
    uiSurface: '#13161f',
    uiSurfaceAlt: '#1a1e2a',
    uiBorder: '#2a3040',
    uiText: '#e6eaf2',
    uiTextMuted: '#8d96a8',
    uiAccent: '#3b82f6',
    uiDanger: '#ef4444',
    termBackground: '#0b0d12',
    termForeground: '#e6eaf2',
    termCursor: '#3b82f6',
    termSelection: '#264f78',
    ansi: [
      '#000000', '#cd3131', '#0dbc79', '#e5e510',
      '#2472c8', '#bc3fbc', '#11a8cd', '#e5e5e5',
      '#666666', '#f14c4c', '#23d18b', '#f5f543',
      '#3b8eea', '#d670d6', '#29b8db', '#ffffff',
    ],
  },
};

export const TEST_SETTINGS: AppSettings = {
  terminal: {
    fontFamily: 'JetBrains Mono',
    fontSize: 13,
    lineHeight: 1.4,
    scrollback: 10000,
    cursorStyle: 'bar',
    cursorBlink: true,
    bell: false,
    renderer: 'webgl',
    customShell: null,
    rightClickPaste: true,
    macOptionIsMeta: false,
    osc52Clipboard: true,
    pasteConfirmBytes: 4096,
    shellIntegrationEnabled: true,
    skipRuntimeShells: true,
    paddingPx: 10,
    autocompleteEnabled: true,
    autocompleteMode: 'ghost',
    copyOnSelect: false,
    confirmOnClose: true,
    notifyBackgroundCommand: true,
    oscNotificationsEnabled: true,
    keepAliveInTray: true,
    closePrivateOnHide: false,
  },
  appearance: {
    themeId: 'obsidian',
    language: 'en',
    sidebarCollapsed: false,
    uiStyle: 'obsidian',
    uiDensity: 'comfortable',
    uiFontFamily: 'Inter',
    uiFontSize: 13,
    tabStyle: 'auto',
    showStatusBar: true,
    reduceMotion: false,
  },
  ssh: {
    strictHostKeyChecking: true,
    syncSystemKnownHosts: true,
    keepaliveIntervalSecs: 30,
    keepaliveCountMax: 3,
    autoReconnect: true,
    remoteShellIntegration: true,
  },
  sftp: {
    defaultLocalDir: '/tmp',
    followCwd: true,
    maxConcurrentTransfers: 4,
    editorCommand: 'code',
    autoBackupOnEdit: 'prod_and_unknown',
    maxRemoteBackupsPerFile: 5,
  },
  recording: {
    enabled: false,
    recordInput: false,
    encrypt: false,
    retentionDays: 30,
    maxTotalMib: 512,
    confirmedFirstEnable: false,
  },
  shortcuts: {
    newTab: 'Cmd+T',
    closeTab: 'Cmd+W',
    commandPalette: 'Cmd+K',
    terminalSearch: 'Cmd+F',
    settings: 'Cmd+,',
    toggleSidebar: 'Cmd+B',
    splitVertical: 'Cmd+D',
    splitHorizontal: 'Cmd+Shift+D',
    historySearch: 'Cmd+R',
    nextTab: 'Cmd+Shift+]',
    prevTab: 'Cmd+Shift+[',
  },
  mcp: {
    serverEnabled: true,
    autoLaunch: false,
    approvalTimeoutSecs: 60,
    maxOutputLines: 200,
    maxOutputBytes: 65536,
    maxSftpReadBytes: 65536,
    commandTimeoutSecs: 30,
    exposeConfigTools: false,
    approvalPolicy: 'smart',
    autoSplitSameGroup: true,
    approvalPresentation: 'hybrid',
  },
  highlight: {
    enabled: true,
    rules: [],
  },
  icloudSync: {
    enabled: false,
    folderPath: '',
    autoSync: false,
    includeSecrets: false,
    includeHistory: false,
    lastSyncAt: null,
    lastSyncStatus: null,
    lastBundleSha256: null,
  },
  updates: {
    enabled: true,
    autoCheckOnLaunch: true,
    endpointUrl: 'https://updates.example.com/latest.json',
    publicKey: '',
    skippedVersion: null,
    lastCheckedAt: null,
    lastKnownVersion: null,
  },
  ai: {
    enabled: false,
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o',
    apiKeySecretName: 'ai_api_key',
    enableExternalMcpTools: false,
  },
  customLenses: [],
};
