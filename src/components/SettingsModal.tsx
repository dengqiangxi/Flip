import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Cloud,
  Cpu,
  Download,
  Film,
  FolderOpen,
  HardDrive,
  Highlighter,
  Keyboard,
  PackageCheck,
  Palette,
  RefreshCw,
  Search,
  Server,
  Shield,
  Sparkles,
  Table2,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  AppSettings,
  AutocompleteMode,
  BiometricStatus,
  BundleValidationReport,
  CliInstallScope,
  CliInstallStatus,
  ExportSensitiveSummary,
  FlipErrorPayload,
  HighlightRule,
  HostRecord,
  IcloudSyncReport,
  IcloudSyncStatus,
  ImportPreviewReport,
  ImportStrategy,
  PuttyImportPreview,
  TabChromeStyle,
  TermiusImportPreview,
  ThemeDefinition,
  UiDensity,
  UiStyle,
  UpdateCheckResult,
  UpdateDownloadProgress,
  UpdateDownloadResult,
  UpdateInstallResult,
  UpdateSettings,
  VaultStatus,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { resolveAutocompleteMode } from '../lib/autocomplete';
import { DEFAULT_HIGHLIGHT_SETTINGS } from '../lib/highlighter';
import {
  DEFAULT_APPEARANCE,
  isLightTheme,
  solveThemeTokens,
  UI_STYLE_PRESETS,
} from '../lib/theme';
import { FormField, IconButton, InlineBanner, Segmented, SettingRow, Switch } from './ui/Controls';
import {
  applyPuttyImport,
  applyTermiusCsvImport,
  cancelUpdateDownload,
  checkBiometricStatus,
  checkForUpdates,
  clipboardWriteText,
  deleteCustomTheme,
  downloadVerifiedUpdate,
  exportBundle,
  exportHostsList,
  exportThemeJson,
  getCliInstallStatus,
  icloudSyncClearPassphrase,
  icloudSyncNow,
  icloudSyncPull,
  icloudSyncPush,
  icloudSyncSetPassphrase,
  icloudSyncStatus,
  importBundle,
  importThemeJson,
  installCliEntry,
  installVerifiedUpdate,
  lockVault,
  onUpdateDownloadProgress,
  pickLocalPath,
  previewExportBundle,
  previewImportBundle,
  previewPuttyImport,
  previewTermiusCsvImport,
  revealInFinder,
  rotateVaultKek,
  uninstallCliEntry,
  unlockVaultBiometric,
  unlockVaultPassphrase,
  validateBundle,
} from '../lib/ipc';
import {
  DEFAULT_SHORTCUTS,
  SHORTCUT_ACTIONS,
  captureShortcutFromEvent,
  findShortcutConflicts,
  formatShortcutDisplay,
  type ShortcutAction,
} from '../lib/shortcuts';
import { DEFAULT_MCP_SETTINGS, McpSettingsPanel } from './McpSettingsPanel';
import { AiSettingsPanel } from './AiSettingsPanel';
import { CustomLensesSettingsPanel } from './CustomLensesSettingsPanel';
import { useAnimatedPresence } from '../lib/useAnimatedPresence';
import { Dialog } from './ui/Dialog';

export type SettingsTab =
  | 'terminal'
  | 'highlights'
  | 'lenses'
  | 'ssh'
  | 'sftp'
  | 'logs'
  | 'shortcuts'
  | 'appearance'
  | 'sync'
  | 'data'
  | 'mcp'
  | 'ai'
  | 'security'
  | 'app';

const DEFAULT_UPDATE_SETTINGS: UpdateSettings = {
  enabled: true,
  autoCheckOnLaunch: false,
  endpointUrl: 'https://github.com/dengqiangxi/Flip/releases/latest/download/latest.json',
  publicKey: '',
  skippedVersion: null,
  lastCheckedAt: null,
  lastKnownVersion: null,
};

interface SettingsModalProps {
  open: boolean;
  initialTab: SettingsTab;
  appVersion?: string;
  settings: AppSettings;
  themes: ThemeDefinition[];
  hosts?: HostRecord[];
  vault: VaultStatus;
  dataDir: string;
  defaultShell: string;
  availableShells: string[];
  t: (key: I18nKey) => string;
  onClose: () => void;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onVaultUpdated: (next: VaultStatus) => void;
  onThemesReloaded: () => Promise<void>;
  onDataImported: () => Promise<void>;
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  open,
  initialTab,
  appVersion = '0.4.0',
  settings,
  themes,
  hosts = [],
  vault,
  dataDir,
  defaultShell,
  availableShells,
  t,
  onClose,
  onSaveSettings,
  onVaultUpdated,
  onThemesReloaded,
  onDataImported,
}) => {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [settingsSearch, setSettingsSearch] = useState('');
  const [syncStyleTheme, setSyncStyleTheme] = useState(true);
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [passphrase, setPassphrase] = useState('');
  const [vaultMessage, setVaultMessage] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [biometricStatus, setBiometricStatus] = useState<BiometricStatus | null>(null);
  const [hotkeyError, setHotkeyError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Highlight rule builder state
  const [newHlName, setNewHlName] = useState('');
  const [newHlPattern, setNewHlPattern] = useState('');
  const [newHlColor, setNewHlColor] = useState('#38bdf8');
  const [newHlBold, setNewHlBold] = useState(true);
  const [newHlHostId, setNewHlHostId] = useState('');
  const [hlErr, setHlErr] = useState<string | null>(null);

  // iCloud Drive Sync state
  const [syncInfo, setSyncInfo] = useState<IcloudSyncStatus | null>(null);
  const [syncPassInput, setSyncPassInput] = useState('');
  const [syncMsg, setSyncMsg] = useState<string | null>(null);
  const [syncErr, setSyncErr] = useState<string | null>(null);
  const [syncReport, setSyncReport] = useState<IcloudSyncReport | null>(null);

  // Shortcuts tab state
  const [recordingAction, setRecordingAction] = useState<ShortcutAction | null>(null);
  const [shortcutsImportOpen, setShortcutsImportOpen] = useState(false);
  const [shortcutsJsonText, setShortcutsJsonText] = useState('');
  const [shortcutsMsg, setShortcutsMsg] = useState<string | null>(null);

  // Theme import/export state
  const [themeImportOpen, setThemeImportOpen] = useState(false);
  const [themeJsonText, setThemeJsonText] = useState('');
  const [themeExportPath, setThemeExportPath] = useState('~/flip-theme.json');
  const [themeMsg, setThemeMsg] = useState<string | null>(null);
  const [themeErr, setThemeErr] = useState<string | null>(null);

  // Data tab: Export state
  const [exportPath, setExportPath] = useState('~/flip-backup.flip');
  const [exportWithSecrets, setExportWithSecrets] = useState(false);
  const [exportIncludeHistory, setExportIncludeHistory] = useState(false);
  const [exportIncludeLogs, setExportIncludeLogs] = useState(false);
  const [exportPlaintext, setExportPlaintext] = useState(false);
  const [exportPass, setExportPass] = useState('');
  const [exportPassConfirm, setExportPassConfirm] = useState('');
  const [exportSummary, setExportSummary] = useState<ExportSensitiveSummary | null>(null);
  const [dataMsg, setDataMsg] = useState<string | null>(null);
  const [dataErr, setDataErr] = useState<string | null>(null);

  // Data tab: Import & Validate state
  const [importPath, setImportPath] = useState('~/flip-backup.flip');
  const [importPass, setImportPass] = useState('');
  const [importStrategy, setImportStrategy] = useState<ImportStrategy>('merge');
  const [replaceConfirmed, setReplaceConfirmed] = useState(false);
  const [downgradeConfirmed, setDowngradeConfirmed] = useState(false);
  const [validationReport, setValidationReport] = useState<BundleValidationReport | null>(null);
  const [importPreview, setImportPreview] = useState<ImportPreviewReport | null>(null);

  // Data tab: PuTTY .reg & Termius CSV import state
  const [puttyPath, setPuttyPath] = useState('~/putty-sessions.reg');
  const [puttyPreview, setPuttyPreview] = useState<PuttyImportPreview | null>(null);
  const [termiusPath, setTermiusPath] = useState('');
  const [termiusPreview, setTermiusPreview] = useState<TermiusImportPreview | null>(null);
  const [termiusSkipExisting, setTermiusSkipExisting] = useState(true);
  const [osc52ConfirmOpen, setOsc52ConfirmOpen] = useState(false);

  // App & Updates tab state (Code Signing, CLI install, Signed latest.json updates)
  const [cliStatus, setCliStatus] = useState<CliInstallStatus | null>(null);
  const [cliMsg, setCliMsg] = useState<string | null>(null);
  const [cliErr, setCliErr] = useState<string | null>(null);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateDownloading, setUpdateDownloading] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateDownloadProgress | null>(null);
  const [updateInstalling, setUpdateInstalling] = useState(false);
  const [updateInstallResult, setUpdateInstallResult] = useState<UpdateInstallResult | null>(null);
  const [updateResult, setUpdateResult] = useState<UpdateCheckResult | null>(null);
  const [updateDownload, setUpdateDownload] = useState<UpdateDownloadResult | null>(null);
  const [updateErr, setUpdateErr] = useState<string | null>(null);

  useEffect(() => {
    if (!open || typeof onUpdateDownloadProgress !== 'function') return;
    let active = true;
    let unlisten: (() => void) | null = null;
    void onUpdateDownloadProgress((ev) => {
      if (active) setUpdateProgress(ev);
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
      if (unlisten) unlisten();
    };
  }, [open]);

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setSettingsSearch('');
      setPassphrase('');
      setVaultMessage(null);
      setVaultError(null);
      setRecordingAction(null);
      setShortcutsMsg(null);
      setThemeMsg(null);
      setThemeErr(null);
      setDataMsg(null);
      setDataErr(null);
      setExportSummary(null);
      setReplaceConfirmed(false);
      setValidationReport(null);
      setImportPreview(null);
      setPuttyPreview(null);
      setTermiusPreview(null);
      setOsc52ConfirmOpen(false);
      setHlErr(null);
      setSyncMsg(null);
      setSyncErr(null);
      setSyncReport(null);
      setSyncPassInput('');
      setCliMsg(null);
      setCliErr(null);
      setUpdateErr(null);
      setUpdateDownload(null);
    }
  }, [open, initialTab]);

  useEffect(() => {
    if (open) {
      setDraft({
        ...settings,
        appearance: { ...DEFAULT_APPEARANCE, ...(settings.appearance ?? {}) },
        shortcuts: { ...DEFAULT_SHORTCUTS, ...(settings.shortcuts ?? {}) },
        mcp: { ...DEFAULT_MCP_SETTINGS, ...(settings.mcp ?? {}) },
        highlight: settings.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS,
        icloudSync: settings.icloudSync ?? {
          enabled: false,
          folderPath: '~/Library/Mobile Documents/com~apple~CloudDocs/FlipSync',
          autoSync: false,
          includeSecrets: true,
          includeHistory: false,
          lastSyncAt: null,
          lastSyncStatus: null,
          lastBundleSha256: null,
        },
        updates: { ...DEFAULT_UPDATE_SETTINGS, ...(settings.updates ?? {}) },
      });
    }
  }, [open, settings]);

  const refreshSyncStatus = async () => {
    try {
      setSyncInfo(await icloudSyncStatus());
    } catch (err) {
      setSyncErr((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  const refreshCliStatus = async () => {
    try {
      setCliStatus(await getCliInstallStatus());
    } catch (err) {
      setCliErr((err as FlipErrorPayload)?.detail || String(err));
    }
  };

  useEffect(() => {
    if (open && tab === 'sync') {
      void refreshSyncStatus();
    }
    if (open && tab === 'app') {
      void refreshCliStatus();
    }
    if (open && tab === 'security') {
      let alive = true;
      void checkBiometricStatus()
        .then((st) => {
          if (alive) setBiometricStatus(st);
        })
        .catch(() => {
          if (alive) setBiometricStatus(null);
        });
      return () => {
        alive = false;
      };
    }
  }, [open, tab]);

  const commit = useCallback(
    async (next: AppSettings) => {
      setDraft(next);
      try {
        await onSaveSettings(next);
      } catch (err) {
        setDraft(settings);
        throw err;
      }
    },
    [onSaveSettings, settings],
  );

  useEffect(() => {
    if (!open || !recordingAction) return;
    const onKey = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (e.key === 'Escape') {
        setRecordingAction(null);
        return;
      }
      const captured = captureShortcutFromEvent(e);
      if (captured) {
        const nextShortcuts = {
          ...DEFAULT_SHORTCUTS,
          ...(draft.shortcuts ?? {}),
          [recordingAction]: captured,
        };
        setRecordingAction(null);
        void commit({ ...draft, shortcuts: nextShortcuts });
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open, recordingAction, draft, commit]);

  const shortcutConflicts = useMemo(
    () => findShortcutConflicts({ ...DEFAULT_SHORTCUTS, ...(draft.shortcuts ?? {}) }),
    [draft.shortcuts],
  );

  const presence = useAnimatedPresence(open, { exitMs: 150 });
  const isExiting = !open || presence.phase === 'exiting';

  if (!presence.mounted) return null;

  const ensureSyncSettingsPersisted = async () => {
    if ((draft.icloudSync?.folderPath ?? '') !== (settings.icloudSync?.folderPath ?? '')) {
      await commit(draft);
    }
  };

  const handleUnlockPassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultError(null);
    setVaultMessage(null);
    setBusy(true);
    try {
      const next = await unlockVaultPassphrase(passphrase);
      onVaultUpdated(next);
      setPassphrase('');
      setVaultMessage(`${t('nav.vaultUnlocked')} (v${next.keyVersion})`);
    } catch (err) {
      const payload = err as FlipErrorPayload;
      setVaultError(payload?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRotateKek = async () => {
    setVaultError(null);
    setVaultMessage(null);
    setBusy(true);
    try {
      const next = await rotateVaultKek();
      onVaultUpdated(next);
      setVaultMessage(`${t('settings.rotateDone')} v${next.keyVersion}`);
    } catch (err) {
      const payload = err as FlipErrorPayload;
      setVaultError(payload?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleLockVault = async () => {
    setVaultError(null);
    setVaultMessage(null);
    setBusy(true);
    try {
      const next = await lockVault();
      onVaultUpdated(next);
      setVaultMessage(t('nav.vaultLocked'));
    } catch (err) {
      const payload = err as FlipErrorPayload;
      setVaultError(payload?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockBiometric = async () => {
    setVaultError(null);
    setVaultMessage(null);
    setBusy(true);
    try {
      const next = await unlockVaultBiometric(t('vault.touchIdUnlock'));
      onVaultUpdated(next);
      setVaultMessage(`${t('nav.vaultUnlocked')} (v${next.keyVersion})`);
    } catch (err) {
      const payload = err as FlipErrorPayload;
      setVaultError(payload?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const navTabs: Array<{
    id: SettingsTab;
    labelKey: I18nKey;
    icon: React.ReactNode;
    keywords: string;
  }> = [
    {
      id: 'appearance',
      labelKey: 'settings.tab.appearance',
      icon: <Palette size={14} strokeWidth={1.7} />,
      keywords: 'appearance theme style obsidian quartz braun zen font size density language',
    },
    {
      id: 'terminal',
      labelKey: 'settings.tab.terminal',
      icon: <Terminal size={14} strokeWidth={1.7} />,
      keywords: 'terminal shell font cursor webgl dom padding scrollback osc52',
    },
    {
      id: 'highlights',
      labelKey: 'highlight.tab',
      icon: <Highlighter size={14} strokeWidth={1.7} />,
      keywords: 'highlight keyword regex color error warn log output',
    },
    {
      id: 'lenses',
      labelKey: 'lenses.tab',
      icon: <Table2 size={14} strokeWidth={1.7} />,
      keywords: 'lens lenses command parser regex json delimited table journalctl helm terraform git lsof',
    },
    {
      id: 'ssh',
      labelKey: 'settings.tab.ssh',
      icon: <Server size={14} strokeWidth={1.7} />,
      keywords: 'ssh host key keepalive reconnect known_hosts mosh',
    },
    {
      id: 'sftp',
      labelKey: 'settings.tab.sftp',
      icon: <FolderOpen size={14} strokeWidth={1.7} />,
      keywords: 'sftp transfer cwd editor download upload',
    },
    {
      id: 'logs',
      labelKey: 'settings.tab.logs',
      icon: <Film size={14} strokeWidth={1.7} />,
      keywords: 'recording logs flipcast asciicast retention encrypt',
    },
    {
      id: 'shortcuts',
      labelKey: 'settings.tab.shortcuts',
      icon: <Keyboard size={14} strokeWidth={1.7} />,
      keywords: 'shortcuts keybindings hotkey cmd broadcast',
    },
    {
      id: 'sync',
      labelKey: 'sync.title',
      icon: <Cloud size={14} strokeWidth={1.7} />,
      keywords: 'icloud drive sync e2ee encrypted cloud folder backup',
    },
    {
      id: 'data',
      labelKey: 'settings.tab.data',
      icon: <HardDrive size={14} strokeWidth={1.7} />,
      keywords: 'export import backup flip bundle putty',
    },
    {
      id: 'mcp',
      labelKey: 'settings.tab.mcp',
      icon: <Cpu size={14} strokeWidth={1.7} />,
      keywords: 'mcp ai claude cursor codex vscode server client audit scope token',
    },
    {
      id: 'ai',
      labelKey: 'settings.tab.ai',
      icon: <Sparkles size={14} strokeWidth={1.7} />,
      keywords: 'ai assistant byo-key openai anthropic claude ollama llm command explain mcp tools',
    },
    {
      id: 'security',
      labelKey: 'settings.tab.security',
      icon: <Shield size={14} strokeWidth={1.7} />,
      keywords: 'vault keychain kek passphrase security data dir',
    },
    {
      id: 'app',
      labelKey: 'settings.tab.app',
      icon: <PackageCheck size={14} strokeWidth={1.7} />,
      keywords: 'app version codesign keychain acl cli /usr/local/bin/flip update latest.json ed25519 dmg',
    },
  ];

  const qSettings = settingsSearch.trim().toLowerCase();
  const visibleNavTabs = qSettings
    ? navTabs.filter(
        (n) =>
          t(n.labelKey).toLowerCase().includes(qSettings) ||
          n.keywords.toLowerCase().includes(qSettings),
      )
    : navTabs;

  return (
    <Dialog
      open={open}
      externalPhase={presence.phase}
      onClose={onClose}
      closeOnEscape={!recordingAction}
      ariaLabelledBy="settings-modal-title"
      cardClassName="modal-card modal-settings-2col"
    >
        <div className="modal-header">
          <h3 id="settings-modal-title">{t('settings.title')}</h3>
          <IconButton
            label={t('auth.cancel')}
            disabled={isExiting}
            onClick={() => {
              if (!isExiting) onClose();
            }}
          >
            <X size={15} />
          </IconButton>
        </div>

        <div className="settings-2col-shell">
          <aside className="settings-2col-nav">
            <div className="settings-search-box">
              <Search size={13} strokeWidth={1.7} aria-hidden="true" />
              <input
                aria-label={draft.appearance.language === 'zh-CN' ? '筛选设置项' : 'Filter settings'}
                value={settingsSearch}
                placeholder={draft.appearance.language === 'zh-CN' ? '筛选设置项…' : 'Filter settings…'}
                onChange={(e) => {
                  setSettingsSearch(e.target.value);
                  const sq = e.target.value.trim().toLowerCase();
                  if (sq) {
                    const first = navTabs.find(
                      (n) =>
                        t(n.labelKey).toLowerCase().includes(sq) ||
                        n.keywords.toLowerCase().includes(sq),
                    );
                    if (first) setTab(first.id);
                  }
                }}
              />
            </div>
            <div className="settings-2col-list">
              {visibleNavTabs.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item ${tab === item.id ? 'active' : ''}`}
                  onClick={() => setTab(item.id)}
                >
                  <span className="nav-icon">{item.icon}</span>
                  <span className="nav-label">{t(item.labelKey)}</span>
                </button>
              ))}
            </div>
          </aside>

          <div className="modal-body settings-body settings-2col-content">
          {tab === 'terminal' && (
            <div className="form-grid">
              <label className="form-row">
                <span>{t('settings.shell')}</span>
                <select
                  value={draft.terminal.customShell ?? ''}
                  onChange={(e) =>
                    void commit({
                      ...draft,
                      terminal: {
                        ...draft.terminal,
                        customShell: e.target.value || null,
                      },
                    })
                  }
                >
                  <option value="">
                    {t('settings.shellSystem')} ({defaultShell})
                  </option>
                  {availableShells.map((sh) => (
                    <option key={sh} value={sh}>
                      {sh}
                    </option>
                  ))}
                </select>
              </label>

              <FormField
                label={t('settings.fontFamily')}
                footer={
                  <div className="tag-filter-row">
                    {[
                      { label: 'SF Mono', val: 'SF Mono, Menlo, Monaco, monospace' },
                      { label: 'JetBrains Mono', val: '"JetBrains Mono", SF Mono, monospace' },
                      { label: 'Fira Code', val: '"Fira Code", SF Mono, monospace' },
                      { label: 'Maple Mono', val: '"Maple Mono", SF Mono, monospace' },
                      { label: 'Menlo', val: 'Menlo, Monaco, monospace' },
                    ].map((fp) => (
                      <button
                        key={fp.label}
                        type="button"
                        className={`tag-chip ${draft.terminal.fontFamily.startsWith(fp.val.slice(0, 8)) ? 'active' : ''}`}
                        onClick={() =>
                          void commit({
                            ...draft,
                            terminal: { ...draft.terminal, fontFamily: fp.val },
                          })
                        }
                      >
                        {fp.label}
                      </button>
                    ))}
                  </div>
                }
              >
                {(fieldId) => (
                  <input
                    id={fieldId}
                    type="text"
                    value={draft.terminal.fontFamily}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        terminal: { ...draft.terminal, fontFamily: e.target.value },
                      })
                    }
                    onBlur={() => void commit(draft)}
                  />
                )}
              </FormField>

              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('settings.fontSize')}</span>
                  <input
                    type="number"
                    min={9}
                    max={32}
                    value={draft.terminal.fontSize}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          fontSize: Number(e.target.value) || 13,
                        },
                      })
                    }
                  />
                </label>

                <label className="form-row">
                  <span>{t('settings.lineHeight')}</span>
                  <input
                    type="number"
                    step={0.05}
                    min={1.0}
                    max={2.2}
                    value={draft.terminal.lineHeight}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          lineHeight: Number(e.target.value) || 1.25,
                        },
                      })
                    }
                  />
                </label>
              </div>

              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('settings.scrollback')}</span>
                  <input
                    type="number"
                    step={1000}
                    min={500}
                    max={100000}
                    value={draft.terminal.scrollback}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          scrollback: Number(e.target.value) || 10000,
                        },
                      })
                    }
                  />
                  <small className="muted-text">{t('settings.scrollbackHint')}</small>
                </label>

                <FormField
                  label={t('settings.termPadding')}
                  footer={
                    <div className="tag-filter-row">
                      {[6, 12, 16, 20].map((px) => (
                        <button
                          key={px}
                          type="button"
                          className={`tag-chip ${(draft.terminal.paddingPx ?? 12) === px ? 'active' : ''}`}
                          onClick={() =>
                            void commit({
                              ...draft,
                              terminal: { ...draft.terminal, paddingPx: px },
                            })
                          }
                        >
                          {px}px
                        </button>
                      ))}
                    </div>
                  }
                >
                  {(fieldId) => (
                    <input
                      id={fieldId}
                      type="number"
                      min={4}
                      max={28}
                      value={draft.terminal.paddingPx ?? 12}
                      onChange={(e) => {
                        const raw = Number(e.target.value);
                        if (Number.isNaN(raw)) return;
                        const nextDraft = {
                          ...draft,
                          terminal: { ...draft.terminal, paddingPx: raw },
                        };
                        setDraft(nextDraft);
                        if (raw >= 4 && raw <= 28) {
                          void commit(nextDraft);
                        }
                      }}
                      onBlur={() => {
                        const clamped = Math.min(28, Math.max(4, draft.terminal.paddingPx ?? 12));
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, paddingPx: clamped },
                        });
                      }}
                    />
                  )}
                </FormField>
              </div>

              <div className="info-card form-grid">
                <SettingRow label={t('settings.cursorStyle')}>
                  {(labelId) => (
                    <Segmented<'bar' | 'block' | 'underline'>
                      ariaLabelledBy={labelId}
                      value={draft.terminal.cursorStyle}
                      options={[
                        { value: 'bar', label: 'Bar' },
                        { value: 'block', label: 'Block' },
                        { value: 'underline', label: 'Underline' },
                      ]}
                      onChange={(cursorStyle) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, cursorStyle },
                        })
                      }
                    />
                  )}
                </SettingRow>

                <SettingRow label={t('settings.renderer')}>
                  {(labelId) => (
                    <Segmented<'webgl' | 'dom'>
                      ariaLabelledBy={labelId}
                      value={draft.terminal.renderer}
                      options={[
                        { value: 'webgl', label: t('settings.rendererWebgl') },
                        { value: 'dom', label: t('settings.rendererDom') },
                      ]}
                      onChange={(renderer) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, renderer },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>

              <label className="form-row">
                <span>{t('settings.pasteConfirmBytes')}</span>
                <input
                  type="number"
                  step={512}
                  min={256}
                  max={1048576}
                  value={draft.terminal.pasteConfirmBytes}
                  onChange={(e) =>
                    void commit({
                      ...draft,
                      terminal: {
                        ...draft.terminal,
                        pasteConfirmBytes: Number(e.target.value) || 4096,
                      },
                    })
                  }
                />
              </label>

              <div className="info-card form-grid">
                <SettingRow label={t('settings.cursorBlink')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.cursorBlink}
                      ariaLabelledBy={labelId}
                      onChange={(cursorBlink) =>
                        void commit({ ...draft, terminal: { ...draft.terminal, cursorBlink } })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.macOptionIsMeta')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.macOptionIsMeta}
                      ariaLabelledBy={labelId}
                      onChange={(macOptionIsMeta) =>
                        void commit({ ...draft, terminal: { ...draft.terminal, macOptionIsMeta } })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.rightClickPaste')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.rightClickPaste}
                      ariaLabelledBy={labelId}
                      onChange={(rightClickPaste) =>
                        void commit({ ...draft, terminal: { ...draft.terminal, rightClickPaste } })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.copyOnSelect')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.terminal.copyOnSelect)}
                      ariaLabelledBy={labelId}
                      onChange={(copyOnSelect) =>
                        void commit({ ...draft, terminal: { ...draft.terminal, copyOnSelect } })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.confirmOnClose')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.confirmOnClose !== false}
                      ariaLabelledBy={labelId}
                      onChange={(confirmOnClose) =>
                        void commit({ ...draft, terminal: { ...draft.terminal, confirmOnClose } })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.keepAliveInTray')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.terminal.keepAliveInTray)}
                      ariaLabelledBy={labelId}
                      onChange={(keepAliveInTray) =>
                        void commit({ ...draft, terminal: { ...draft.terminal, keepAliveInTray } })
                      }
                    />
                  )}
                </SettingRow>
                {Boolean(draft.terminal.keepAliveInTray) && (
                  <SettingRow label={t('settings.closePrivateOnHide')} style={{ paddingLeft: 12 }}>
                    {(labelId) => (
                      <Switch
                        checked={draft.terminal.closePrivateOnHide !== false}
                        ariaLabelledBy={labelId}
                        onChange={(closePrivateOnHide) =>
                          void commit({
                            ...draft,
                            terminal: { ...draft.terminal, closePrivateOnHide },
                          })
                        }
                      />
                    )}
                  </SettingRow>
                )}
                <SettingRow label={t('settings.notifyBgCmd')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.notifyBackgroundCommand !== false}
                      ariaLabelledBy={labelId}
                      onChange={(notifyBackgroundCommand) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, notifyBackgroundCommand },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.oscNotifications')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.oscNotificationsEnabled !== false}
                      ariaLabelledBy={labelId}
                      onChange={(oscNotificationsEnabled) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, oscNotificationsEnabled },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.shellIntegration')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.shellIntegrationEnabled}
                      ariaLabelledBy={labelId}
                      onChange={(shellIntegrationEnabled) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, shellIntegrationEnabled },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.skipRuntimeShells')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.skipRuntimeShells}
                      ariaLabelledBy={labelId}
                      onChange={(skipRuntimeShells) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, skipRuntimeShells },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.stickyCommandHeader')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.stickyCommandHeader !== false}
                      ariaLabelledBy={labelId}
                      onChange={(stickyCommandHeader) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, stickyCommandHeader },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.enableLigatures')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.terminal.enableLigatures)}
                      ariaLabelledBy={labelId}
                      onChange={(enableLigatures) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, enableLigatures },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.enableInlineImages')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.terminal.enableInlineImages)}
                      ariaLabelledBy={labelId}
                      onChange={(enableInlineImages) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, enableInlineImages },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.globalHotkey')}>
                  {(labelId) => (
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4 }}>
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                        <input
                          id={labelId}
                          style={{ width: 170 }}
                          value={draft.terminal.globalHotkey ?? ''}
                          placeholder="Option+Space"
                          onChange={(e) => {
                            setHotkeyError(null);
                            setDraft({
                              ...draft,
                              terminal: {
                                ...draft.terminal,
                                globalHotkey: e.target.value || null,
                              },
                            });
                          }}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              (e.currentTarget as HTMLInputElement).blur();
                            }
                          }}
                          onBlur={() => {
                            const normalizedHotkey = draft.terminal.globalHotkey?.trim() || null;
                            if (normalizedHotkey === (settings.terminal.globalHotkey ?? null)) {
                              setHotkeyError(null);
                              return;
                            }
                            setHotkeyError(null);
                            void commit({
                              ...draft,
                              terminal: {
                                ...draft.terminal,
                                globalHotkey: normalizedHotkey,
                              },
                            }).catch((err) => {
                              const payload = err as FlipErrorPayload;
                              setHotkeyError(payload?.detail || String(err));
                            });
                          }}
                        />
                        {draft.terminal.globalHotkey && (
                          <IconButton
                            className="btn-ghost btn-xs"
                            label={t('pane.close')}
                            onClick={() => {
                              setHotkeyError(null);
                              void commit({
                                ...draft,
                                terminal: { ...draft.terminal, globalHotkey: null },
                              }).catch((err) => {
                                const payload = err as FlipErrorPayload;
                                setHotkeyError(payload?.detail || String(err));
                              });
                            }}
                          >
                            <X size={12} />
                          </IconButton>
                        )}
                      </div>
                      {hotkeyError && (
                        <span className="text-danger mono-xs" style={{ maxWidth: 260, textAlign: 'right' }}>
                          {hotkeyError}
                        </span>
                      )}
                    </div>
                  )}
                </SettingRow>
                <SettingRow label={t('settings.quakeMode')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.terminal.quakeMode)}
                      ariaLabelledBy={labelId}
                      onChange={(quakeMode) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, quakeMode },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.autocompleteEnabled')}>
                  {(labelId) => (
                    <Segmented<AutocompleteMode>
                      ariaLabelledBy={labelId}
                      value={resolveAutocompleteMode(draft.terminal)}
                      options={[
                        { value: 'ghost', label: t('settings.autocompleteModeGhost') },
                        { value: 'manual', label: t('settings.autocompleteModeManual') },
                        { value: 'off', label: t('settings.autocompleteModeOff') },
                      ]}
                      onChange={(autocompleteMode) =>
                        void commit({
                          ...draft,
                          terminal: {
                            ...draft.terminal,
                            autocompleteMode,
                            autocompleteEnabled: autocompleteMode !== 'off',
                          },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.tabPathCompletion')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.tabPathCompletion === true}
                      disabled={resolveAutocompleteMode(draft.terminal) === 'off'}
                      ariaLabelledBy={labelId}
                      onChange={(tabPathCompletion) =>
                        void commit({
                          ...draft,
                          terminal: { ...draft.terminal, tabPathCompletion },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.osc52Clipboard')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.terminal.osc52Clipboard}
                      ariaLabelledBy={labelId}
                      onChange={(nextVal) => {
                        if (nextVal && !draft.terminal.osc52Clipboard) {
                          setOsc52ConfirmOpen(true);
                        } else {
                          setOsc52ConfirmOpen(false);
                          void commit({
                            ...draft,
                            terminal: { ...draft.terminal, osc52Clipboard: false },
                          });
                        }
                      }}
                    />
                  )}
                </SettingRow>
                {osc52ConfirmOpen && !draft.terminal.osc52Clipboard && (
                  <InlineBanner tone="warn" className="warn-box form-grid" style={{ fontSize: 12 }}>
                    <div>⚠ {t('settings.osc52ConfirmText')}</div>
                    <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        onClick={() => setOsc52ConfirmOpen(false)}
                      >
                        {t('auth.cancel')}
                      </button>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={() => {
                          setOsc52ConfirmOpen(false);
                          void commit({
                            ...draft,
                            terminal: { ...draft.terminal, osc52Clipboard: true },
                          });
                        }}
                      >
                        {t('settings.save')}
                      </button>
                    </div>
                  </InlineBanner>
                )}
              </div>
            </div>
          )}

          {tab === 'sftp' && (
            <div className="form-grid">
              <label className="form-row">
                <span>{t('settings.sftpDefaultDir')}</span>
                <input
                  value={draft.sftp.defaultLocalDir ?? ''}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      sftp: { ...draft.sftp, defaultLocalDir: e.target.value || null },
                    })
                  }
                  onBlur={() => void commit(draft)}
                />
              </label>

              <label className="form-row">
                <span>{t('settings.sftpEditor')}</span>
                <input
                  value={draft.sftp.editorCommand}
                  placeholder="code -w"
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      sftp: { ...draft.sftp, editorCommand: e.target.value },
                    })
                  }
                  onBlur={() => void commit(draft)}
                />
              </label>

              <label className="form-row">
                <span>{t('settings.sftpMaxConcurrent')}</span>
                <input
                  type="number"
                  min={1}
                  max={8}
                  value={draft.sftp.maxConcurrentTransfers}
                  onChange={(e) =>
                    void commit({
                      ...draft,
                      sftp: {
                        ...draft.sftp,
                        maxConcurrentTransfers: Number(e.target.value) || 3,
                      },
                    })
                  }
                />
              </label>

              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('settings.sftpAutoBackup')}</span>
                  <select
                    value={draft.sftp.autoBackupOnEdit ?? 'prod_and_unknown'}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        sftp: {
                          ...draft.sftp,
                          autoBackupOnEdit: e.target.value as
                            | 'prod_and_unknown'
                            | 'prod_only'
                            | 'always'
                            | 'never',
                        },
                      })
                    }
                  >
                    <option value="prod_and_unknown">
                      {t('settings.sftpAutoBackupProdUnknown')}
                    </option>
                    <option value="prod_only">{t('settings.sftpAutoBackupProdOnly')}</option>
                    <option value="always">{t('settings.sftpAutoBackupAlways')}</option>
                    <option value="never">{t('settings.sftpAutoBackupNever')}</option>
                  </select>
                </label>
                <label className="form-row">
                  <span>{t('settings.sftpMaxBackups')}</span>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={draft.sftp.maxRemoteBackupsPerFile ?? 5}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        sftp: {
                          ...draft.sftp,
                          maxRemoteBackupsPerFile: Math.min(
                            20,
                            Math.max(1, Number(e.target.value) || 5),
                          ),
                        },
                      })
                    }
                  />
                </label>
              </div>

              <div className="info-card">
                <SettingRow label={t('settings.sftpFollowCwd')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.sftp.followCwd}
                      ariaLabelledBy={labelId}
                      onChange={(followCwd) =>
                        void commit({
                          ...draft,
                          sftp: { ...draft.sftp, followCwd },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>
            </div>
          )}

          {tab === 'logs' && (
            <div className="form-grid">
              <div className="info-card">
                <SettingRow label={t('settings.recEnabled')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.recording.enabled}
                      ariaLabelledBy={labelId}
                      onChange={(enabled) =>
                        void commit({
                          ...draft,
                          recording: {
                            ...draft.recording,
                            enabled,
                            confirmedFirstEnable:
                              draft.recording.confirmedFirstEnable || enabled,
                          },
                        })
                      }
                    />
                  )}
                </SettingRow>

                <SettingRow label={t('settings.recEncrypt')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.recording.encrypt}
                      ariaLabelledBy={labelId}
                      onChange={(encrypt) =>
                        void commit({
                          ...draft,
                          recording: { ...draft.recording, encrypt },
                        })
                      }
                    />
                  )}
                </SettingRow>

                <SettingRow
                  label={
                    <span className={draft.recording.recordInput ? 'text-danger' : ''}>
                      {t('settings.recInput')}
                    </span>
                  }
                >
                  {(labelId) => (
                    <Switch
                      checked={draft.recording.recordInput}
                      ariaLabelledBy={labelId}
                      onChange={(recordInput) =>
                        void commit({
                          ...draft,
                          recording: { ...draft.recording, recordInput },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>

              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('settings.recRetentionDays')}</span>
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    value={draft.recording.retentionDays}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        recording: {
                          ...draft.recording,
                          retentionDays: Number(e.target.value) || 30,
                        },
                      })
                    }
                  />
                </label>
                <label className="form-row">
                  <span>{t('settings.recMaxMib')}</span>
                  <input
                    type="number"
                    min={64}
                    max={102400}
                    value={draft.recording.maxTotalMib}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        recording: {
                          ...draft.recording,
                          maxTotalMib: Number(e.target.value) || 2048,
                        },
                      })
                    }
                  />
                </label>
              </div>
            </div>
          )}

          {tab === 'ssh' && (
            <div className="form-grid">
              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('settings.sshKeepalive')}</span>
                  <input
                    type="number"
                    min={0}
                    max={600}
                    value={draft.ssh.keepaliveIntervalSecs}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        ssh: {
                          ...draft.ssh,
                          keepaliveIntervalSecs: Number(e.target.value) || 0,
                        },
                      })
                    }
                  />
                </label>
                <label className="form-row">
                  <span>{t('settings.sshKeepaliveMax')}</span>
                  <input
                    type="number"
                    min={1}
                    max={30}
                    value={draft.ssh.keepaliveCountMax}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        ssh: {
                          ...draft.ssh,
                          keepaliveCountMax: Number(e.target.value) || 3,
                        },
                      })
                    }
                  />
                </label>
              </div>
              <div className="info-card">
                <SettingRow label={t('settings.sshStrictKh')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.ssh.strictHostKeyChecking}
                      ariaLabelledBy={labelId}
                      onChange={(strictHostKeyChecking) =>
                        void commit({
                          ...draft,
                          ssh: { ...draft.ssh, strictHostKeyChecking },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.sshSyncKh')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.ssh.syncSystemKnownHosts}
                      ariaLabelledBy={labelId}
                      onChange={(syncSystemKnownHosts) =>
                        void commit({
                          ...draft,
                          ssh: { ...draft.ssh, syncSystemKnownHosts },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.sshAutoReconnect')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.ssh.autoReconnect}
                      ariaLabelledBy={labelId}
                      onChange={(autoReconnect) =>
                        void commit({
                          ...draft,
                          ssh: { ...draft.ssh, autoReconnect },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('settings.sshRemoteShellIntegration')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.ssh.remoteShellIntegration !== false}
                      ariaLabelledBy={labelId}
                      onChange={(remoteShellIntegration) =>
                        void commit({
                          ...draft,
                          ssh: { ...draft.ssh, remoteShellIntegration },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>
            </div>
          )}

          {tab === 'shortcuts' && (
            <div className="form-grid">
              <div className="info-card">
                <p className="muted-text">{t('shortcuts.cmdKHint')}</p>
              </div>
              <div className="page-header-actions">
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    void clipboardWriteText(JSON.stringify(draft.shortcuts, null, 2));
                    setShortcutsMsg('Shortcuts JSON copied to clipboard.');
                  }}
                >
                  {t('shortcuts.exportJson')}
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    setShortcutsJsonText(JSON.stringify(draft.shortcuts, null, 2));
                    setShortcutsImportOpen((v) => !v);
                  }}
                >
                  {t('shortcuts.importJson')}
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => {
                    void commit({ ...draft, shortcuts: { ...DEFAULT_SHORTCUTS } });
                    setShortcutsMsg('Shortcuts reset to defaults.');
                  }}
                >
                  {t('shortcuts.resetDefaults')}
                </button>
              </div>

              {shortcutsMsg && <div className="ok-box">{shortcutsMsg}</div>}

              {shortcutsImportOpen && (
                <div className="info-card form-grid">
                  <textarea
                    rows={6}
                    value={shortcutsJsonText}
                    onChange={(e) => setShortcutsJsonText(e.target.value)}
                  />
                  <div className="page-header-actions">
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      onClick={() => {
                        try {
                          const raw = JSON.parse(shortcutsJsonText) as Record<string, unknown>;
                          if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
                            throw new Error('Expected a JSON object');
                          }
                          const sanitized = { ...DEFAULT_SHORTCUTS };
                          for (const act of SHORTCUT_ACTIONS) {
                            const v = raw[act];
                            if (typeof v === 'string' && v.trim().length > 0 && v.length <= 40) {
                              sanitized[act] = v.trim();
                            }
                          }
                          void commit({
                            ...draft,
                            shortcuts: sanitized,
                          });
                          setShortcutsImportOpen(false);
                          setShortcutsMsg('Shortcuts imported.');
                        } catch (err) {
                          setShortcutsMsg(`Invalid JSON: ${String(err)}`);
                        }
                      }}
                    >
                      {t('settings.save')}
                    </button>
                  </div>
                </div>
              )}

              <div className="shortcut-list">
                {SHORTCUT_ACTIONS.map((act) => {
                  const binding = draft.shortcuts?.[act] ?? DEFAULT_SHORTCUTS[act];
                  const conflictList = shortcutConflicts[binding.trim().toLowerCase()];
                  const hasConflict = Boolean(conflictList && conflictList.length > 1);
                  const isRec = recordingAction === act;
                  return (
                    <div key={act} className="shortcut-row">
                      <span>{t(`shortcuts.act.${act}` as I18nKey)}</span>
                      <div className="shortcut-row-right">
                        {hasConflict && (
                          <span className="mini-tag text-danger">
                            {t('shortcuts.conflict')}
                          </span>
                        )}
                        <kbd className="shortcut-kbd">{formatShortcutDisplay(binding)}</kbd>
                        <button
                          type="button"
                          className={`btn-xs ${isRec ? 'btn-primary' : 'btn-secondary'}`}
                          onClick={() => setRecordingAction(isRec ? null : act)}
                        >
                          {isRec ? t('shortcuts.recording') : t('shortcuts.record')}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {tab === 'appearance' && (
            <div className="form-grid">
              <div className="form-row">
                <div className="info-kv">
                  <span>{t('appearance.uiStyle')}</span>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 11.5 }}>
                    <span className="muted-text">
                      {draft.appearance.language === 'zh-CN' ? '联动推荐配色' : 'Sync palette'}
                    </span>
                    <Switch
                      checked={syncStyleTheme}
                      ariaLabel={draft.appearance.language === 'zh-CN' ? '联动推荐配色' : 'Sync palette'}
                      onChange={setSyncStyleTheme}
                    />
                  </span>
                </div>
                <div className="style-preset-grid">
                  {UI_STYLE_PRESETS.map((preset) => {
                    const active = (draft.appearance.uiStyle ?? 'obsidian') === preset.id;
                    const isZh = draft.appearance.language === 'zh-CN';
                    const curTheme = themes.find((x) => x.id === draft.appearance.themeId);
                    const lightMode = curTheme ? isLightTheme(curTheme) : false;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        className={`style-preset-card ${active ? 'active' : ''}`}
                        onClick={() => {
                          const recTheme = lightMode
                            ? preset.recommendedLightTheme
                            : preset.recommendedDarkTheme;
                          void commit({
                            ...draft,
                            appearance: {
                              ...draft.appearance,
                              uiStyle: preset.id as UiStyle,
                              themeId:
                                syncStyleTheme && themes.some((x) => x.id === recTheme)
                                  ? recTheme
                                  : draft.appearance.themeId,
                            },
                          });
                        }}
                      >
                        <div className="style-preset-head">
                          <span
                            className="style-swatch-dot"
                            style={{ background: preset.swatch }}
                          />
                          <span>{isZh ? preset.nameZh : preset.nameEn}</span>
                        </div>
                        <div className="style-preset-desc">
                          {isZh ? preset.taglineZh : preset.taglineEn}
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="info-card form-grid">
                <SettingRow
                  label={t('appearance.highContrast')}
                  description={<span className="muted-text">{t('appearance.highContrastDesc')}</span>}
                >
                  {(labelId) => (
                    <Switch
                      ariaLabelledBy={labelId}
                      checked={Boolean(draft.appearance.highContrast)}
                      onChange={(highContrast) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, highContrast },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('appearance.uiDensity')}>
                  {(labelId) => (
                    <Segmented<UiDensity>
                      ariaLabelledBy={labelId}
                      value={(draft.appearance.uiDensity as UiDensity) ?? 'comfortable'}
                      options={[
                        { value: 'compact', label: t('appearance.densityCompact') },
                        { value: 'comfortable', label: t('appearance.densityComfortable') },
                        { value: 'spacious', label: t('appearance.densitySpacious') },
                      ]}
                      onChange={(uiDensity) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, uiDensity },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('appearance.tabStyle')}>
                  {(labelId) => (
                    <Segmented<TabChromeStyle>
                      ariaLabelledBy={labelId}
                      value={(draft.appearance.tabStyle as TabChromeStyle) ?? 'auto'}
                      options={[
                        { value: 'auto', label: t('appearance.tabAuto') },
                        { value: 'pill', label: t('appearance.tabPill') },
                        { value: 'underline', label: t('appearance.tabUnderline') },
                        { value: 'machined', label: t('appearance.tabMachined') },
                      ]}
                      onChange={(tabStyle) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, tabStyle },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <div className="form-split-2">
                  <FormField
                    label={t('appearance.uiFont')}
                    footer={
                      <div className="tag-filter-row">
                        {[
                          { label: t('appearance.uiFontSystem'), val: 'system' },
                          { label: t('appearance.uiFontMono'), val: 'mono' },
                          { label: 'Inter', val: 'Inter' },
                        ].map((uf) => (
                          <button
                            key={uf.val}
                            type="button"
                            className={`tag-chip ${(draft.appearance.uiFontFamily ?? 'system') === uf.val ? 'active' : ''}`}
                            onClick={() =>
                              void commit({
                                ...draft,
                                appearance: { ...draft.appearance, uiFontFamily: uf.val },
                              })
                            }
                          >
                            {uf.label}
                          </button>
                        ))}
                      </div>
                    }
                  >
                    {(fieldId) => (
                      <input
                        id={fieldId}
                        type="text"
                        value={draft.appearance.uiFontFamily ?? 'system'}
                        placeholder="system | mono | Inter"
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            appearance: { ...draft.appearance, uiFontFamily: e.target.value },
                          })
                        }
                        onBlur={() => void commit(draft)}
                      />
                    )}
                  </FormField>
                  <div className="form-row">
                    <span>{t('appearance.uiFontSize')}</span>
                    <Segmented<'12' | '13' | '14' | '15' | '16'>
                      ariaLabel={t('appearance.uiFontSize')}
                      value={
                        String(
                          Math.min(16, Math.max(12, draft.appearance.uiFontSize ?? 13)),
                        ) as '12' | '13' | '14' | '15' | '16'
                      }
                      options={[
                        { value: '12', label: '12px' },
                        { value: '13', label: '13px' },
                        { value: '14', label: '14px' },
                        { value: '15', label: '15px' },
                        { value: '16', label: '16px' },
                      ]}
                      onChange={(sz) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, uiFontSize: Number(sz) },
                        })
                      }
                    />
                  </div>
                </div>
                <SettingRow label={t('appearance.sidebarDefault')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.appearance.sidebarCollapsed}
                      ariaLabelledBy={labelId}
                      onChange={(sidebarCollapsed) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, sidebarCollapsed },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('appearance.showStatusBar')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.appearance.showStatusBar !== false}
                      ariaLabelledBy={labelId}
                      onChange={(showStatusBar) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, showStatusBar },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('appearance.reduceMotion')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.appearance.reduceMotion)}
                      ariaLabelledBy={labelId}
                      onChange={(reduceMotion) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, reduceMotion },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>

              <div className="form-row">
                <span>{t('settings.theme')}</span>
                <div className="theme-grid">
                  {themes.map((th) => (
                    <button
                      key={th.id}
                      className={`theme-card ${
                        draft.appearance.themeId === th.id ? 'active' : ''
                      }`}
                      onClick={() =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, themeId: th.id },
                        })
                      }
                    >
                      <div
                        className="theme-preview"
                        style={{
                          background: th.colors.termBackground,
                          color: th.colors.termForeground,
                          borderColor: th.colors.uiBorder,
                        }}
                      >
                        <span style={{ color: th.colors.ansi[2] }}>user@flip</span>
                        <span style={{ color: th.colors.uiAccent }}> ~ $</span>
                      </div>
                      <div className="theme-card-name">
                        {th.name} {!th.isBuiltin && <span className="mini-tag">custom</span>}
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              <div className="page-header-actions">
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => {
                    setThemeImportOpen((v) => !v);
                    setThemeErr(null);
                    setThemeMsg(null);
                  }}
                >
                  {t('themes.importJson')}
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  disabled={busy}
                  onClick={() => {
                    setThemeErr(null);
                    setThemeMsg(null);
                    void exportThemeJson(draft.appearance.themeId, themeExportPath)
                      .then((n) => setThemeMsg(`Exported theme to ${themeExportPath} (${n} bytes)`))
                      .catch((err) =>
                        setThemeErr((err as FlipErrorPayload)?.detail || String(err)),
                      );
                  }}
                >
                  {t('themes.exportJson')}
                </button>
                {(() => {
                  const sel = themes.find((x) => x.id === draft.appearance.themeId);
                  if (!sel || sel.isBuiltin) return null;
                  const solved = solveThemeTokens(sel, draft.appearance);
                  return (
                    <>
                      {solved.wasAdjusted && (
                        <span className="tag-pill" title={solved.adjustedKeys.join(', ')}>
                          {t('appearance.autoAdjusted')}
                        </span>
                      )}
                      <button
                        type="button"
                        className="btn-ghost btn-xs text-danger"
                        onClick={() => {
                          void deleteCustomTheme(sel.id)
                            .then(async () => {
                              await onThemesReloaded();
                              await commit({
                                ...draft,
                                appearance: { ...draft.appearance, themeId: 'flip-dark' },
                              });
                              setThemeMsg(`Deleted custom theme '${sel.name}'`);
                            })
                            .catch((err) =>
                              setThemeErr((err as FlipErrorPayload)?.detail || String(err)),
                            );
                        }}
                      >
                        {t('themes.deleteCustom')}
                      </button>
                    </>
                  );
                })()}
              </div>

              <label className="form-row">
                <span>Theme Export Path</span>
                <input
                  value={themeExportPath}
                  onChange={(e) => setThemeExportPath(e.target.value)}
                />
              </label>

              {themeImportOpen && (
                <div className="info-card form-grid">
                  <span>{t('themes.pasteHint')}</span>
                  <textarea
                    rows={6}
                    value={themeJsonText}
                    placeholder='{"name":"Dracula","background":"#282a36","foreground":"#f8f8f2","red":"#ff5555","green":"#50fa7b","blue":"#bd93f9"}'
                    onChange={(e) => setThemeJsonText(e.target.value)}
                  />
                  <div className="page-header-actions">
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={!themeJsonText.trim()}
                      onClick={() => {
                        setThemeErr(null);
                        setThemeMsg(null);
                        void importThemeJson(themeJsonText)
                          .then(async (saved) => {
                            await onThemesReloaded();
                            await commit({
                              ...draft,
                              appearance: { ...draft.appearance, themeId: saved.id },
                            });
                            setThemeImportOpen(false);
                            setThemeJsonText('');
                            setThemeMsg(`Imported and applied theme '${saved.name}'`);
                          })
                          .catch((err) =>
                            setThemeErr((err as FlipErrorPayload)?.detail || String(err)),
                          );
                      }}
                    >
                      {t('themes.importBtn')}
                    </button>
                  </div>
                </div>
              )}

              {themeMsg && <div className="ok-box">{themeMsg}</div>}
              {themeErr && <div className="err-box">{themeErr}</div>}

              <div className="info-card">
                <SettingRow label={t('settings.language')}>
                  {(labelId) => (
                    <Segmented<'zh-CN' | 'en'>
                      ariaLabelledBy={labelId}
                      value={draft.appearance.language}
                      options={[
                        { value: 'zh-CN', label: '简体中文' },
                        { value: 'en', label: 'English' },
                      ]}
                      onChange={(language) =>
                        void commit({
                          ...draft,
                          appearance: { ...draft.appearance, language },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>
            </div>
          )}

          {tab === 'data' && (
            <div className="form-grid">
              {dataMsg && <div className="ok-box">{dataMsg}</div>}
              {dataErr && <div className="err-box">{dataErr}</div>}

              {/* 1. Export .flip / Plaintext / Hosts */}
              <div className="info-card form-grid">
                <strong>{t('data.exportTitle')}</strong>
                <label className="form-row">
                  <span>{t('data.exportPath')}</span>
                  <input
                    value={exportPath}
                    onChange={(e) => setExportPath(e.target.value)}
                  />
                </label>
                <SettingRow label={t('data.plaintextJson')}>
                  {(labelId) => (
                    <Switch
                      checked={exportPlaintext}
                      ariaLabelledBy={labelId}
                      onChange={(checked) => {
                        setExportPlaintext(checked);
                        if (checked) {
                          setExportWithSecrets(false);
                          if (/\.flip$/i.test(exportPath)) {
                            setExportPath(exportPath.replace(/\.flip$/i, '.json'));
                          }
                        } else if (/\.json$/i.test(exportPath)) {
                          setExportPath(exportPath.replace(/\.json$/i, '.flip'));
                        }
                        setExportSummary(null);
                      }}
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('data.withSecrets')}>
                  {(labelId) => (
                    <Switch
                      disabled={exportPlaintext}
                      checked={exportWithSecrets}
                      ariaLabelledBy={labelId}
                      onChange={(checked) => {
                        setExportWithSecrets(checked);
                        setExportSummary(null);
                      }}
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('data.includeHistory')}>
                  {(labelId) => (
                    <Switch
                      disabled={exportPlaintext}
                      checked={exportIncludeHistory}
                      ariaLabelledBy={labelId}
                      onChange={(checked) => {
                        setExportIncludeHistory(checked);
                        setExportSummary(null);
                      }}
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('data.includeLogs')}>
                  {(labelId) => (
                    <Switch
                      disabled={exportPlaintext}
                      checked={exportIncludeLogs}
                      ariaLabelledBy={labelId}
                      onChange={(checked) => {
                        setExportIncludeLogs(checked);
                        setExportSummary(null);
                      }}
                    />
                  )}
                </SettingRow>

                {!exportPlaintext && (exportWithSecrets || exportIncludeLogs) && (
                  <div className="form-split-2">
                    <label className="form-row">
                      <span>{t('data.passphrase')}</span>
                      <input
                        type="password"
                        value={exportPass}
                        onChange={(e) => setExportPass(e.target.value)}
                      />
                    </label>
                    <label className="form-row">
                      <span>{t('data.passphraseConfirm')}</span>
                      <input
                        type="password"
                        value={exportPassConfirm}
                        onChange={(e) => setExportPassConfirm(e.target.value)}
                      />
                    </label>
                  </div>
                )}

                <div className="page-header-actions">
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    disabled={busy || !exportPath.trim()}
                    onClick={() => {
                      setDataErr(null);
                      setDataMsg(null);
                      setBusy(true);
                      void previewExportBundle({
                        withSecrets: exportWithSecrets,
                        includeHistory: exportIncludeHistory,
                        includeLogs: exportIncludeLogs,
                        plaintextJson: exportPlaintext,
                      })
                        .then((sum) => setExportSummary(sum))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        )
                        .finally(() => setBusy(false));
                    }}
                  >
                    {t('data.previewExport')}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busy}
                    onClick={() => {
                      const target = exportPath.replace(/\.flip$/i, '') + '-hosts.json';
                      setDataErr(null);
                      void exportHostsList(target, 'json')
                        .then((n) => setDataMsg(`Exported hosts JSON to ${target} (${n} bytes)`))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        );
                    }}
                  >
                    {t('data.exportHostsJson')}
                  </button>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busy}
                    onClick={() => {
                      const target = exportPath.replace(/\.flip$/i, '') + '-hosts.csv';
                      setDataErr(null);
                      void exportHostsList(target, 'csv')
                        .then((n) => setDataMsg(`Exported hosts CSV to ${target} (${n} bytes)`))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        );
                    }}
                  >
                    {t('data.exportHostsCsv')}
                  </button>
                </div>

                {exportSummary && (
                  <InlineBanner tone="warn" className="warn-box form-grid">
                    <div>
                      Entities: {exportSummary.hostsCount} hosts, {exportSummary.groupsCount} groups,{' '}
                      {exportSummary.sshKeysCount} keys, {exportSummary.identitiesCount} identities,{' '}
                      {exportSummary.knownHostsCount} known_hosts,{' '}
                      {exportSummary.portForwardRulesCount} PF rules,{' '}
                      {exportSummary.hostChainsCount} jump chains, {exportSummary.snippetsCount}{' '}
                      snippets.
                    </div>
                    <div>
                      Sensitive items to encrypt: <strong>{exportSummary.totalSensitiveItems}</strong>{' '}
                      ({exportSummary.identityPasswords} passwords, {exportSummary.proxyPasswords}{' '}
                      proxy passwords, {exportSummary.embeddedPrivateKeys} embedded keys,{' '}
                      {exportSummary.keyPassphrases} passphrases, {exportSummary.namedSecrets}{' '}
                      secrets, {exportSummary.encryptedSessionLogs} encrypted log keys).
                    </div>
                    <div>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={busy}
                        onClick={() => {
                          setDataErr(null);
                          setDataMsg(null);
                          if (
                            !exportPlaintext &&
                            (exportWithSecrets ||
                              (exportIncludeLogs && exportSummary.encryptedSessionLogs > 0))
                          ) {
                            if (exportPass.length < 6) {
                              setDataErr('Passphrase must be at least 6 characters.');
                              return;
                            }
                            if (exportPass !== exportPassConfirm) {
                              setDataErr('Passphrase confirmation does not match.');
                              return;
                            }
                          }
                          setBusy(true);
                          void exportBundle(
                            exportPath.trim(),
                            {
                              withSecrets: exportWithSecrets,
                              includeHistory: exportIncludeHistory,
                              includeLogs: exportIncludeLogs,
                              plaintextJson: exportPlaintext,
                            },
                            exportPlaintext ? null : exportPass || null,
                          )
                            .then((res) => {
                              setExportSummary(null);
                              setExportPass('');
                              setExportPassConfirm('');
                              setDataMsg(
                                `Exported ${res.outputPath} (${res.bytesWritten} bytes, encrypted=${res.encrypted}, hmac=${res.authenticated})`,
                              );
                            })
                            .catch((err) =>
                              setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                            )
                            .finally(() => setBusy(false));
                        }}
                      >
                        {t('data.confirmExportBtn')}
                      </button>
                    </div>
                  </InlineBanner>
                )}
              </div>

              {/* 2. Import & Validate .flip Bundle */}
              <div className="info-card form-grid">
                <strong>{t('data.importTitle')}</strong>
                <div className="form-split-2">
                  <label className="form-row">
                    <span>{t('data.importPath')}</span>
                    <input
                      value={importPath}
                      onChange={(e) => {
                        setImportPath(e.target.value);
                        setImportPreview(null);
                        setValidationReport(null);
                        setDowngradeConfirmed(false);
                      }}
                    />
                  </label>
                  <label className="form-row">
                    <span>{t('data.importPassphrase')}</span>
                    <input
                      type="password"
                      value={importPass}
                      onChange={(e) => {
                        setImportPass(e.target.value);
                        setImportPreview(null);
                        setDowngradeConfirmed(false);
                      }}
                    />
                  </label>
                </div>
                <label className="form-row">
                  <span>{t('data.strategy')}</span>
                  <select
                    value={importStrategy}
                    onChange={(e) => {
                      setImportStrategy(e.target.value as ImportStrategy);
                      setImportPreview(null);
                      setReplaceConfirmed(false);
                      setDowngradeConfirmed(false);
                    }}
                  >
                    <option value="merge">{t('data.strategyMerge')}</option>
                    <option value="skip">{t('data.strategySkip')}</option>
                    <option value="replace">{t('data.strategyReplace')}</option>
                  </select>
                </label>

                <div className="page-header-actions">
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busy || !importPath.trim()}
                    onClick={() => {
                      setDataErr(null);
                      setDataMsg(null);
                      setBusy(true);
                      void validateBundle(importPath.trim(), importPass || null)
                        .then((rep) => setValidationReport(rep))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        )
                        .finally(() => setBusy(false));
                    }}
                  >
                    {t('data.validateBtn')}
                  </button>
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    disabled={busy || !importPath.trim()}
                    onClick={() => {
                      setDataErr(null);
                      setDataMsg(null);
                      setBusy(true);
                      void previewImportBundle(
                        importPath.trim(),
                        importStrategy,
                        importPass || null,
                      )
                        .then((rep) => setImportPreview(rep))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        )
                        .finally(() => setBusy(false));
                    }}
                  >
                    {t('data.dryRunBtn')}
                  </button>
                </div>

                {validationReport && (
                  <InlineBanner
                    tone={validationReport.authenticated ? 'info' : 'warn'}
                    className={validationReport.authenticated ? 'ok-box' : 'warn-box'}
                  >
                    <div>
                      <strong>VALID</strong> v{validationReport.formatVersion} (app{' '}
                      {validationReport.appVersion}, {validationReport.fileCount} files) —{' '}
                      {validationReport.authenticated
                        ? t('data.hmacVerified')
                        : t('data.hmacUnverified')}
                    </div>
                  </InlineBanner>
                )}

                {importPreview && (
                  <div className="form-grid">
                    <InlineBanner
                      tone={importPreview.authenticated ? 'info' : 'warn'}
                      className={importPreview.authenticated ? 'ok-box' : 'warn-box'}
                    >
                      {importPreview.authenticated
                        ? t('data.hmacVerified')
                        : t('data.hmacUnverified')}
                    </InlineBanner>
                    <div className="info-kv">
                      <span>Preview Totals ({importPreview.strategy})</span>
                      <strong>
                        +{importPreview.totals.added} add · ~{importPreview.totals.updated} update ·{' '}
                        !{importPreview.totals.conflicts} conflict · ={importPreview.totals.skipped}{' '}
                        skip · -{importPreview.totals.deleted} delete ({importPreview.idMappingsCount}{' '}
                        ID maps)
                      </strong>
                    </div>
                    {importPreview.fileRefMissingWarnings.length > 0 && (
                      <InlineBanner tone="warn" className="warn-box">
                        {importPreview.fileRefMissingWarnings.map((w, i) => (
                          <div key={i}>⚠ {w}</div>
                        ))}
                      </InlineBanner>
                    )}
                    {importPreview.warnings.length > 0 && (
                      <InlineBanner tone="warn" className="warn-box">
                        {importPreview.warnings.map((w, i) => (
                          <div key={i}>{w}</div>
                        ))}
                      </InlineBanner>
                    )}
                    {importPreview.diffs.length > 0 && (
                      <div className="diff-list">
                        {importPreview.diffs.slice(0, 80).map((d, i) => (
                          <div key={i} className="diff-row">
                            <span
                              className={`mini-tag ${
                                d.action === 'delete' || d.action === 'conflict_keep_local'
                                  ? 'text-danger'
                                  : ''
                              }`}
                            >
                              {d.action}
                            </span>
                            <span className="mini-tag">{d.entityType}</span>
                            <span className="mono-xs">{d.label}</span>
                            {d.detail && <span className="muted-text mono-xs">{d.detail}</span>}
                          </div>
                        ))}
                      </div>
                    )}
                    {importPreview.strategy === 'replace' && importPreview.totals.deleted > 0 && (
                      <label className="checkbox-row warn-box">
                        <input
                          type="checkbox"
                          checked={replaceConfirmed}
                          onChange={(e) => setReplaceConfirmed(e.target.checked)}
                        />
                        <span className="text-danger">
                          Confirm Replace: permanently delete{' '}
                          <strong>{importPreview.totals.deleted}</strong> local record(s) not present
                          in this bundle
                        </span>
                      </label>
                    )}
                    {importPreview.requiresGovernanceDowngradeConfirm &&
                      (importPreview.governanceDowngrades?.length ?? 0) > 0 && (
                        <div className="err-box form-grid">
                          <strong>{t('data.govDowngradeTitle')}</strong>
                          <div className="mono-xs">
                            {importPreview.governanceDowngrades!.map((item, idx) => (
                              <div key={idx}>• {item}</div>
                            ))}
                          </div>
                          <label className="checkbox-row">
                            <input
                              type="checkbox"
                              checked={downgradeConfirmed}
                              onChange={(e) => setDowngradeConfirmed(e.target.checked)}
                            />
                            <span>{t('data.govDowngradeConfirm')}</span>
                          </label>
                        </div>
                      )}
                    <div>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={
                          busy ||
                          (importPreview.strategy === 'replace' &&
                            importPreview.totals.deleted > 0 &&
                            !replaceConfirmed) ||
                          (Boolean(importPreview.requiresGovernanceDowngradeConfirm) &&
                            !downgradeConfirmed)
                        }
                        onClick={() => {
                          setDataErr(null);
                          setDataMsg(null);
                          setBusy(true);
                          void importBundle(
                            importPath.trim(),
                            importStrategy,
                            importPass || null,
                            downgradeConfirmed,
                          )
                            .then(async (res) => {
                              setImportPreview(null);
                              setReplaceConfirmed(false);
                              setDowngradeConfirmed(false);
                              setImportPass('');
                              await onThemesReloaded();
                              await onDataImported();
                              setDataMsg(
                                `Import committed: +${res.preview.totals.added} added, ~${res.preview.totals.updated} updated, !${res.preview.totals.conflicts} conflicts kept local, -${res.preview.totals.deleted} deleted.`,
                              );
                            })
                            .catch((err) =>
                              setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                            )
                            .finally(() => setBusy(false));
                        }}
                      >
                        {t('data.applyImportBtn')}
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* 3. PuTTY .reg Session Import */}
              <div className="info-card form-grid">
                <strong>{t('data.puttyTitle')}</strong>
                <div className="vault-form-row">
                  <input
                    value={puttyPath}
                    placeholder="~/putty-sessions.reg"
                    onChange={(e) => {
                      setPuttyPath(e.target.value);
                      setPuttyPreview(null);
                    }}
                  />
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busy || !puttyPath.trim()}
                    onClick={() => {
                      setDataErr(null);
                      setBusy(true);
                      void previewPuttyImport(puttyPath.trim())
                        .then((p) => setPuttyPreview(p))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        )
                        .finally(() => setBusy(false));
                    }}
                  >
                    {t('data.puttyPreview')}
                  </button>
                </div>
                {puttyPreview && (
                  <div className="form-grid">
                    <div className="muted-text">
                      Found {puttyPreview.sessions.length} SSH session(s) in {puttyPreview.sourcePath}
                    </div>
                    <div className="diff-list">
                      {puttyPreview.sessions.map((s, idx) => (
                        <div key={idx} className="diff-row">
                          <span className="mini-tag">{s.alreadyExists ? 'skip' : 'new'}</span>
                          <strong>{s.label}</strong>
                          <span className="mono-xs">
                            {s.username ? `${s.username}@` : ''}
                            {s.address}:{s.port}
                          </span>
                          {s.portForwards.length > 0 && (
                            <span className="mini-tag">{s.portForwards.length} PF</span>
                          )}
                        </div>
                      ))}
                    </div>
                    {puttyPreview.sessions.some((s) => s.warnings.length > 0) && (
                      <InlineBanner tone="warn" className="warn-box">
                        {puttyPreview.sessions.flatMap((s) => s.warnings).map((w, i) => (
                          <div key={i}>⚠ {w}</div>
                        ))}
                      </InlineBanner>
                    )}
                    <div>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={busy || puttyPreview.sessions.length === 0}
                        onClick={() => {
                          setDataErr(null);
                          setBusy(true);
                          void applyPuttyImport(puttyPath.trim())
                            .then(async (res) => {
                              setPuttyPreview(null);
                              await onDataImported();
                              setDataMsg(
                                `PuTTY import complete: ${res.importedHosts} hosts, ${res.importedPortForwards} port forwards (${res.skippedHosts} skipped).`,
                              );
                            })
                            .catch((err) =>
                              setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                            )
                            .finally(() => setBusy(false));
                        }}
                      >
                        {t('data.puttyApply')}
                      </button>
                    </div>
                  </div>
                )}
              </div>
              {/* 4. Termius CSV Import */}
              <div className="info-card form-grid">
                <strong>{t('data.termiusTitle')}</strong>
                <div className="vault-form-row">
                  <input
                    value={termiusPath}
                    placeholder="~/Downloads/termius_export.csv"
                    onChange={(e) => {
                      setTermiusPath(e.target.value);
                      setTermiusPreview(null);
                    }}
                  />
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    onClick={() => {
                      void pickLocalPath({
                        title: t('data.termiusTitle'),
                        defaultDir: '~/Downloads',
                        directoryOnly: false,
                        showHidden: true,
                      })
                        .then((picked) => {
                          if (picked) {
                            setTermiusPath(picked);
                            setTermiusPreview(null);
                          }
                        })
                        .catch(() => {});
                    }}
                  >
                    <FolderOpen size={12} />
                    <span>{t('common.browse')}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busy || !termiusPath.trim()}
                    onClick={() => {
                      setDataErr(null);
                      setBusy(true);
                      void previewTermiusCsvImport(termiusPath.trim())
                        .then((p) => setTermiusPreview(p))
                        .catch((err) =>
                          setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                        )
                        .finally(() => setBusy(false));
                    }}
                  >
                    {t('data.termiusPreview')}
                  </button>
                </div>
                {termiusPreview && (
                  <div className="form-grid">
                    <div className="muted-text">
                      {termiusPreview.totalRows} row(s) · {termiusPreview.newGroups.length} new group(s)
                      {termiusPreview.unsupportedRows > 0
                        ? ` · ${termiusPreview.unsupportedRows} unsupported skipped`
                        : ''}
                    </div>
                    {termiusPreview.newGroups.length > 0 && (
                      <div className="tag-filter-row">
                        {termiusPreview.newGroups.map((g) => (
                          <span key={g} className="mini-tag">
                            + {g}
                          </span>
                        ))}
                      </div>
                    )}
                    <div className="diff-list" style={{ maxHeight: 180 }}>
                      {termiusPreview.hosts.map((h) => (
                        <div key={h.rowIndex} className="diff-row">
                          <span className="mini-tag">
                            {!h.supported ? h.protocol : h.alreadyExists ? 'exists' : 'new'}
                          </span>
                          <strong>{h.label}</strong>
                          {h.groupPath && <span className="mini-tag">{h.groupPath}</span>}
                          <span className="mono-xs">
                            {h.username ? `${h.username}@` : ''}
                            {h.address}:{h.port}
                          </span>
                        </div>
                      ))}
                    </div>
                    <SettingRow label={t('data.termiusSkipExisting')}>
                      {(labelId) => (
                        <Switch
                          checked={termiusSkipExisting}
                          onChange={setTermiusSkipExisting}
                          ariaLabelledBy={labelId}
                        />
                      )}
                    </SettingRow>
                    <div>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={busy || termiusPreview.hosts.length === 0}
                        onClick={() => {
                          setDataErr(null);
                          setBusy(true);
                          void applyTermiusCsvImport({
                            csvPath: termiusPath.trim(),
                            skipExisting: termiusSkipExisting,
                          })
                            .then(async (res) => {
                              setTermiusPreview(null);
                              await onDataImported();
                              setDataMsg(
                                `Termius CSV import complete: +${res.createdGroups} groups, +${res.importedHosts} hosts, ~${res.updatedHosts} updated, ${res.skippedHosts} skipped.`,
                              );
                            })
                            .catch((err) =>
                              setDataErr((err as FlipErrorPayload)?.detail || String(err)),
                            )
                            .finally(() => setBusy(false));
                        }}
                      >
                        {t('data.termiusApply')}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'mcp' && (
            <McpSettingsPanel draft={draft} t={t} onCommitSettings={commit} />
          )}

          {tab === 'ai' && (
            <AiSettingsPanel draft={draft} t={t} onCommitSettings={commit} />
          )}

          {tab === 'security' && (
            <div className="form-grid">
              <div className="info-card">
                <div className="info-kv">
                  <span>{t('settings.vaultStatus')}</span>
                  <strong className={vault.unlocked ? 'text-ok' : 'text-danger'}>
                    {vault.unlocked ? t('nav.vaultUnlocked') : t('nav.vaultLocked')}
                  </strong>
                </div>
                <div className="info-kv">
                  <span>{t('settings.vaultMode')}</span>
                  <strong>{vault.mode}</strong>
                </div>
                <div className="info-kv">
                  <span>{t('settings.vaultVersion')}</span>
                  <strong>v{vault.keyVersion}</strong>
                </div>
                <div className="info-kv">
                  <span>{t('settings.dataDir')}</span>
                  <code>{dataDir}</code>
                </div>
                {vault.warning && <InlineBanner tone="warn" className="warn-box">{vault.warning}</InlineBanner>}
              </div>

              {vault.unlocked && vault.keychainAvailable && (
                <div className="vault-form-row" style={{ gap: 8 }}>
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={busy}
                    onClick={() => void handleRotateKek()}
                  >
                    {t('settings.rotateKek')}
                  </button>
                  {vault.mode === 'keychain' && (
                    <button
                      type="button"
                      className="btn-secondary"
                      disabled={busy}
                      onClick={() => void handleLockVault()}
                    >
                      {t('vault.touchIdLock')}
                    </button>
                  )}
                </div>
              )}

              {vault.mode === 'keychain' && (
                <div className="info-card">
                  <SettingRow label={t('vault.touchIdOnLaunch')}>
                    {(labelId) => (
                      <Switch
                        checked={Boolean(draft.terminal.requireTouchIdOnLaunch)}
                        disabled={!biometricStatus?.available && !draft.terminal.requireTouchIdOnLaunch}
                        ariaLabelledBy={labelId}
                        onChange={(requireTouchIdOnLaunch) =>
                          void commit({
                            ...draft,
                            terminal: { ...draft.terminal, requireTouchIdOnLaunch },
                          })
                        }
                      />
                    )}
                  </SettingRow>
                  {!vault.unlocked && (
                    <div className="vault-form-row" style={{ marginTop: 8 }}>
                      <button
                        type="button"
                        className="btn-primary"
                        disabled={busy || !biometricStatus?.available}
                        onClick={() => void handleUnlockBiometric()}
                      >
                        {t('vault.touchIdUnlock')}
                      </button>
                    </div>
                  )}
                  {biometricStatus && !biometricStatus.available && (
                    <p className="muted-text" style={{ marginTop: 6 }}>
                      {biometricStatus.message || t('vault.touchIdUnavailable')}
                    </p>
                  )}
                </div>
              )}

              {(!vault.unlocked || vault.mode === 'passphrase') && (
                <form className="vault-form" onSubmit={(e) => void handleUnlockPassphrase(e)}>
                  <p className="muted-text">{t('settings.passphrasePrompt')}</p>
                  <div className="vault-form-row">
                    <input
                      type="password"
                      value={passphrase}
                      placeholder={t('settings.passphrasePlaceholder')}
                      onChange={(e) => setPassphrase(e.target.value)}
                    />
                    <button
                      type="submit"
                      className="btn-primary"
                      disabled={busy || passphrase.length < 6}
                    >
                      {t('settings.unlockBtn')}
                    </button>
                  </div>
                </form>
              )}

              {vaultMessage && <div className="ok-box">{vaultMessage}</div>}
              {vaultError && <div className="err-box">{vaultError}</div>}
            </div>
          )}

          {tab === 'highlights' && (
            <div className="form-grid">
              <div className="info-card">
                <SettingRow label={t('highlight.enable')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.highlight?.enabled)}
                      ariaLabelledBy={labelId}
                      onChange={(enabled) => {
                        const cur = draft.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS;
                        void commit({ ...draft, highlight: { ...cur, enabled } });
                      }}
                    />
                  )}
                </SettingRow>
              </div>

              <div className="entity-grid">
                {(draft.highlight?.rules ?? DEFAULT_HIGHLIGHT_SETTINGS.rules).map((rule) => (
                  <div key={rule.id} className="entity-card" style={{ padding: '9px 12px' }}>
                    <div className="entity-card-main">
                      <div className="entity-card-title">
                        <input
                          type="color"
                          aria-label={`${rule.name} color`}
                          value={rule.color}
                          style={{ width: 22, height: 22, padding: 0, border: 'none', background: 'transparent', cursor: 'pointer' }}
                          onChange={(e) => {
                            const cur = draft.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS;
                            const nextRules = cur.rules.map((r) =>
                              r.id === rule.id ? { ...r, color: e.target.value } : r,
                            );
                            void commit({ ...draft, highlight: { ...cur, rules: nextRules } });
                          }}
                        />
                        <strong style={{ color: rule.color, fontWeight: rule.bold ? 700 : 500 }}>
                          {rule.name}
                        </strong>
                        <span className="mini-tag">
                          {rule.hostId
                            ? hosts.find((h) => h.id === rule.hostId)?.label ?? rule.hostId
                            : t('highlight.scopeGlobal')}
                        </span>
                      </div>
                      <code className="mono-xs muted-text">{rule.pattern}</code>
                    </div>
                    <div className="entity-card-actions">
                      <Switch
                        checked={rule.enabled}
                        ariaLabel={rule.name}
                        onChange={(enabled) => {
                          const cur = draft.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS;
                          const nextRules = cur.rules.map((r) =>
                            r.id === rule.id ? { ...r, enabled } : r,
                          );
                          void commit({ ...draft, highlight: { ...cur, rules: nextRules } });
                        }}
                      />
                      <IconButton
                        className="btn-ghost btn-xs text-danger"
                        label={`${t('hosts.delete')}: ${rule.name}`}
                        onClick={() => {
                          const cur = draft.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS;
                          const nextRules = cur.rules.filter((r) => r.id !== rule.id);
                          void commit({ ...draft, highlight: { ...cur, rules: nextRules } });
                        }}
                      >
                        <Trash2 size={12} />
                      </IconButton>
                    </div>
                  </div>
                ))}
              </div>

              <div className="info-card form-grid">
                <strong>{t('highlight.addRule')}</strong>
                <div className="form-split-2">
                  <label className="form-row">
                    <span>Name</span>
                    <input
                      value={newHlName}
                      placeholder="Database Slow Query"
                      onChange={(e) => setNewHlName(e.target.value)}
                    />
                  </label>
                  <label className="form-row">
                    <span>Scope</span>
                    <select value={newHlHostId} onChange={(e) => setNewHlHostId(e.target.value)}>
                      <option value="">{t('highlight.scopeGlobal')}</option>
                      {hosts.map((h) => (
                        <option key={h.id} value={h.id}>
                          {h.label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <div className="form-split-2">
                  <label className="form-row">
                    <span>Regex</span>
                    <input
                      value={newHlPattern}
                      placeholder="\b(SLOW|DEADLOCK)\b"
                      onChange={(e) => setNewHlPattern(e.target.value)}
                    />
                  </label>
                  <div className="form-row">
                    <span>Color & Bold</span>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <input
                        type="color"
                        aria-label="Highlight color"
                        value={newHlColor}
                        style={{ width: 34, height: 30, padding: 2 }}
                        onChange={(e) => setNewHlColor(e.target.value)}
                      />
                      <Switch checked={newHlBold} ariaLabel="Bold" onChange={setNewHlBold} />
                      <span className="muted-text" style={{ fontSize: 11.5 }}>Bold</span>
                    </div>
                  </div>
                </div>
                {hlErr && <div className="err-box">{hlErr}</div>}
                <div className="page-header-actions">
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    disabled={!newHlName.trim() || !newHlPattern.trim()}
                    onClick={() => {
                      setHlErr(null);
                      try {
                        new RegExp(newHlPattern.trim(), 'g');
                      } catch (err) {
                        setHlErr(`Invalid regex: ${String(err)}`);
                        return;
                      }
                      const cur = draft.highlight ?? DEFAULT_HIGHLIGHT_SETTINGS;
                      const rule: HighlightRule = {
                        id: `hl-${Date.now()}`,
                        name: newHlName.trim(),
                        pattern: newHlPattern.trim(),
                        color: newHlColor,
                        bold: newHlBold,
                        enabled: true,
                        hostId: newHlHostId || null,
                      };
                      void commit({
                        ...draft,
                        highlight: { ...cur, enabled: true, rules: [...cur.rules, rule] },
                      });
                      setNewHlName('');
                      setNewHlPattern('');
                    }}
                  >
                    + {t('highlight.addRule')}
                  </button>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    onClick={() =>
                      void commit({
                        ...draft,
                        highlight: {
                          enabled: draft.highlight?.enabled ?? false,
                          rules: DEFAULT_HIGHLIGHT_SETTINGS.rules,
                        },
                      })
                    }
                  >
                    Reset Presets
                  </button>
                </div>
              </div>
            </div>
          )}

          {tab === 'lenses' && (
            <CustomLensesSettingsPanel
              rules={draft.customLenses ?? []}
              t={t}
              onSaveRules={async (customLenses) => {
                await commit({ ...draft, customLenses });
              }}
            />
          )}

          {tab === 'sync' && (
            <div className="form-grid">
              {syncMsg && <div className="ok-box">{syncMsg}</div>}
              {syncErr && <div className="err-box">{syncErr}</div>}

              <div className="info-card form-grid">
                <div className="info-kv">
                  <strong>{t('sync.title')}</strong>
                  <IconButton
                    className="btn-ghost btn-xs"
                    label={t('sftp.refresh')}
                    onClick={() => void refreshSyncStatus()}
                  >
                    <RefreshCw size={12} />
                  </IconButton>
                </div>
                {syncInfo && (
                  <>
                    <div className="info-kv">
                      <span className="muted-text">iCloud Drive</span>
                      <span className={syncInfo.icloudDriveAvailable ? 'text-ok' : 'text-danger'}>
                        {syncInfo.icloudDriveAvailable ? 'Detected' : 'Not Found (Custom folder still supported)'}
                      </span>
                    </div>
                    <div className="info-kv">
                      <span className="muted-text">Remote Bundle</span>
                      <code className="mono-xs">
                        {syncInfo.remoteBundleExists
                          ? `flip-sync.flip (${syncInfo.remoteBundleBytes} B · ${syncInfo.remoteBundleSha256?.slice(0, 10) ?? ''})`
                          : 'Not yet pushed'}
                      </code>
                    </div>
                    <div className="info-kv">
                      <span className="muted-text">Last Sync</span>
                      <code className="mono-xs">
                        {syncInfo.lastSyncStatus ?? 'Never'}
                        {syncInfo.lastSyncAt
                          ? ` · ${new Date(Number(syncInfo.lastSyncAt) * 1000).toLocaleString()}`
                          : ''}
                      </code>
                    </div>
                  </>
                )}
              </div>

              <div className="info-card form-grid">
                <label className="form-row">
                  <span>{t('sync.folder')}</span>
                  <div className="vault-form-row">
                    <input
                      value={draft.icloudSync?.folderPath ?? ''}
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          icloudSync: {
                            ...(draft.icloudSync ?? {
                              enabled: false,
                              folderPath: '',
                              autoSync: false,
                              includeSecrets: true,
                              includeHistory: false,
                              lastSyncAt: null,
                              lastSyncStatus: null,
                              lastBundleSha256: null,
                            }),
                            folderPath: e.target.value,
                          },
                        })
                      }
                      onBlur={() => void commit(draft).then(refreshSyncStatus)}
                    />
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => {
                        void pickLocalPath({
                          title: t('sync.folder'),
                          defaultDir: draft.icloudSync?.folderPath || '~/Library/Mobile Documents/com~apple~CloudDocs',
                          directoryOnly: true,
                          showHidden: true,
                        })
                          .then((picked) => {
                            if (!picked) return;
                            const next: AppSettings = {
                              ...draft,
                              icloudSync: {
                                ...(draft.icloudSync ?? {
                                  enabled: false,
                                  folderPath: picked,
                                  autoSync: false,
                                  includeSecrets: true,
                                  includeHistory: false,
                                  lastSyncAt: null,
                                  lastSyncStatus: null,
                                  lastBundleSha256: null,
                                }),
                                folderPath: picked,
                              },
                            };
                            void commit(next).then(refreshSyncStatus);
                          })
                          .catch((err) =>
                            setSyncErr((err as FlipErrorPayload)?.detail || String(err)),
                          );
                      }}
                    >
                      <FolderOpen size={12} />
                      <span>{t('common.browse')}</span>
                    </button>
                  </div>
                </label>
                <SettingRow label={t('sync.enable')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.icloudSync?.enabled)}
                      ariaLabelledBy={labelId}
                      onChange={(enabled) =>
                        void commit({
                          ...draft,
                          icloudSync: {
                            ...(draft.icloudSync ?? {
                              enabled: false,
                              folderPath: '~/Library/Mobile Documents/com~apple~CloudDocs/FlipSync',
                              autoSync: false,
                              includeSecrets: true,
                              includeHistory: false,
                              lastSyncAt: null,
                              lastSyncStatus: null,
                              lastBundleSha256: null,
                            }),
                            enabled,
                          },
                        }).then(refreshSyncStatus)
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('sync.autoSync')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.icloudSync?.autoSync)}
                      ariaLabelledBy={labelId}
                      onChange={(autoSync) =>
                        void commit({
                          ...draft,
                          icloudSync: {
                            ...(draft.icloudSync ?? {
                              enabled: false,
                              folderPath: '~/Library/Mobile Documents/com~apple~CloudDocs/FlipSync',
                              autoSync: false,
                              includeSecrets: true,
                              includeHistory: false,
                              lastSyncAt: null,
                              lastSyncStatus: null,
                              lastBundleSha256: null,
                            }),
                            autoSync,
                          },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('data.withSecrets')}>
                  {(labelId) => (
                    <Switch
                      checked={draft.icloudSync?.includeSecrets !== false}
                      ariaLabelledBy={labelId}
                      onChange={(includeSecrets) =>
                        void commit({
                          ...draft,
                          icloudSync: {
                            ...(draft.icloudSync ?? {
                              enabled: false,
                              folderPath: '~/Library/Mobile Documents/com~apple~CloudDocs/FlipSync',
                              autoSync: false,
                              includeSecrets: true,
                              includeHistory: false,
                              lastSyncAt: null,
                              lastSyncStatus: null,
                              lastBundleSha256: null,
                            }),
                            includeSecrets,
                          },
                        })
                      }
                    />
                  )}
                </SettingRow>
                <SettingRow label={t('data.includeHistory')}>
                  {(labelId) => (
                    <Switch
                      checked={Boolean(draft.icloudSync?.includeHistory)}
                      ariaLabelledBy={labelId}
                      onChange={(includeHistory) =>
                        void commit({
                          ...draft,
                          icloudSync: {
                            ...(draft.icloudSync ?? {
                              enabled: false,
                              folderPath: '~/Library/Mobile Documents/com~apple~CloudDocs/FlipSync',
                              autoSync: false,
                              includeSecrets: true,
                              includeHistory: false,
                              lastSyncAt: null,
                              lastSyncStatus: null,
                              lastBundleSha256: null,
                            }),
                            includeHistory,
                          },
                        })
                      }
                    />
                  )}
                </SettingRow>
              </div>

              <div className="info-card form-grid">
                <div className="info-kv">
                  <span>{t('sync.passphrase')}</span>
                  <span className={syncInfo?.hasSyncPassphrase ? 'text-ok' : 'muted-text'}>
                    {syncInfo?.hasSyncPassphrase ? 'Configured (Vault E2EE)' : 'Not set'}
                  </span>
                </div>
                <div className="vault-form-row">
                  <input
                    type="password"
                    value={syncPassInput}
                    placeholder="Min 8 characters — same passphrase on all your Macs"
                    onChange={(e) => setSyncPassInput(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn-secondary btn-xs"
                    disabled={busy || syncPassInput.trim().length < 8}
                    onClick={() => {
                      setSyncErr(null);
                      setSyncMsg(null);
                      setBusy(true);
                      void icloudSyncSetPassphrase(syncPassInput.trim())
                        .then(async () => {
                          setSyncPassInput('');
                          setSyncMsg('Sync passphrase stored encrypted in local Vault.');
                          await refreshSyncStatus();
                        })
                        .catch((err) => setSyncErr((err as FlipErrorPayload)?.detail || String(err)))
                        .finally(() => setBusy(false));
                    }}
                  >
                    Save Passphrase
                  </button>
                  {syncInfo?.hasSyncPassphrase && (
                    <button
                      type="button"
                      className="btn-ghost btn-xs text-danger"
                      disabled={busy}
                      onClick={() => {
                        void icloudSyncClearPassphrase()
                          .then(refreshSyncStatus)
                          .catch((err) => setSyncErr((err as FlipErrorPayload)?.detail || String(err)));
                      }}
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>

              <div className="page-header-actions">
                <button
                  type="button"
                  className="btn-primary"
                  disabled={busy || !syncInfo?.hasSyncPassphrase}
                  onClick={() => {
                    setSyncErr(null);
                    setSyncMsg(null);
                    setBusy(true);
                    void ensureSyncSettingsPersisted()
                      .then(() => icloudSyncNow())
                      .then(async (rep) => {
                        setSyncReport(rep);
                        setSyncMsg(`Sync complete (${rep.direction}) — ${rep.bytes} bytes`);
                        await refreshSyncStatus();
                        await onDataImported();
                      })
                      .catch((err) => setSyncErr((err as FlipErrorPayload)?.detail || String(err)))
                      .finally(() => setBusy(false));
                  }}
                >
                  {t('sync.now')}
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={busy || !syncInfo?.hasSyncPassphrase}
                  onClick={() => {
                    setSyncErr(null);
                    setSyncMsg(null);
                    setBusy(true);
                    void ensureSyncSettingsPersisted()
                      .then(() => icloudSyncPush())
                      .then(async (rep) => {
                        setSyncReport(rep);
                        setSyncMsg(`Pushed encrypted bundle (${rep.bytes} bytes)`);
                        await refreshSyncStatus();
                      })
                      .catch((err) => setSyncErr((err as FlipErrorPayload)?.detail || String(err)))
                      .finally(() => setBusy(false));
                  }}
                >
                  {t('sync.push')}
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={busy || !syncInfo?.hasSyncPassphrase || !syncInfo?.remoteBundleExists}
                  onClick={() => {
                    setSyncErr(null);
                    setSyncMsg(null);
                    setBusy(true);
                    void ensureSyncSettingsPersisted()
                      .then(() => icloudSyncPull())
                      .then(async (rep) => {
                        setSyncReport(rep);
                        setSyncMsg(`Pulled & merged encrypted bundle (${rep.bytes} bytes)`);
                        await refreshSyncStatus();
                        await onDataImported();
                      })
                      .catch((err) => setSyncErr((err as FlipErrorPayload)?.detail || String(err)))
                      .finally(() => setBusy(false));
                  }}
                >
                  {t('sync.pull')}
                </button>
              </div>

              {syncReport && (
                <div className="info-card mono-xs muted-text">
                  <div>Path: {syncReport.bundlePath}</div>
                  <div>SHA-256: {syncReport.bundleSha256}</div>
                  {syncReport.conflictBackupPath && (
                    <div className="text-danger">Conflict backup: {syncReport.conflictBackupPath}</div>
                  )}
                </div>
              )}
            </div>
          )}

          {tab === 'app' && (() => {
            const upd: UpdateSettings = { ...DEFAULT_UPDATE_SETTINGS, ...(draft.updates ?? {}) };
            const handleCliAction = async (action: 'install' | 'uninstall', scope: CliInstallScope) => {
              setCliErr(null);
              setCliMsg(null);
              setBusy(true);
              try {
                const next =
                  action === 'install'
                    ? await installCliEntry(scope)
                    : await uninstallCliEntry(scope);
                setCliStatus(next);
                const targetPath = scope === 'system' ? next.systemTarget.path : next.userTarget.path;
                setCliMsg(
                  action === 'install'
                    ? `CLI 已安装：${targetPath} → ${next.recommendedExePath}`
                    : `已移除 CLI 软链接：${targetPath}`,
                );
              } catch (err) {
                setCliErr((err as FlipErrorPayload)?.detail || String(err));
              } finally {
                setBusy(false);
              }
            };

            const handleCheckUpdates = async () => {
              setUpdateErr(null);
              setUpdateDownload(null);
              setUpdateInstallResult(null);
              setUpdateChecking(true);
              try {
                if (JSON.stringify(upd) !== JSON.stringify(settings.updates ?? DEFAULT_UPDATE_SETTINGS)) {
                  await commit({ ...draft, updates: upd });
                }
                const res = await checkForUpdates({
                  endpointOverride: upd.endpointUrl || null,
                  publicKeyOverride: upd.publicKey || null,
                });
                setUpdateResult(res);
              } catch (err) {
                setUpdateErr((err as FlipErrorPayload)?.detail || String(err));
              } finally {
                setUpdateChecking(false);
              }
            };

            const handleDownloadUpdate = async () => {
              setUpdateErr(null);
              setUpdateInstallResult(null);
              setUpdateProgress({ downloadedBytes: 0, totalBytes: updateResult?.asset?.size ?? null, percent: 0, stage: 'connecting' });
              setUpdateDownloading(true);
              try {
                const dl = await downloadVerifiedUpdate({
                  endpointOverride: upd.endpointUrl || null,
                  publicKeyOverride: upd.publicKey || null,
                });
                setUpdateDownload(dl);
              } catch (err) {
                setUpdateErr((err as FlipErrorPayload)?.detail || String(err));
              } finally {
                setUpdateDownloading(false);
                setUpdateProgress(null);
              }
            };

            const handleCancelUpdateDownload = async () => {
              try {
                await cancelUpdateDownload();
              } catch (err) {
                setUpdateErr((err as FlipErrorPayload)?.detail || String(err));
              }
            };

            const handleInstallUpdate = async () => {
              if (!updateDownload) return;
              setUpdateErr(null);
              setUpdateInstalling(true);
              try {
                const res = await installVerifiedUpdate(updateDownload.savedPath);
                setUpdateInstallResult(res);
              } catch (err) {
                setUpdateErr((err as FlipErrorPayload)?.detail || String(err));
              } finally {
                setUpdateInstalling(false);
              }
            };

            return (
              <div className="settings-section">
                <div className="settings-subcard">
                  <div className="settings-subcard-head">
                    <h4>{t('app.signingTitle')}</h4>
                    <div className="row-actions">
                      <span className="pill">v{appVersion}</span>
                      <IconButton
                        className="btn-ghost btn-xs"
                        label={t('sftp.refresh')}
                        onClick={() => void refreshCliStatus()}
                      >
                        <RefreshCw size={12} />
                      </IconButton>
                    </div>
                  </div>
                  {cliStatus && (
                    <div className="info-card mono-xs" style={{ marginTop: 8 }}>
                      <div className="info-row">
                        <span className="muted-text">Binary</span>
                        <span className="truncate-path">{cliStatus.currentExePath}</span>
                      </div>
                      <div className="info-row">
                        <span className="muted-text">Bundle</span>
                        <span>
                          {cliStatus.runningFromAppBundle
                            ? 'Running from .app bundle'
                            : cliStatus.appBundleInstalled
                              ? `Dev binary (/Applications/Flip.app installed)`
                              : 'Standalone dev binary (not packaged in /Applications/Flip.app)'}
                        </span>
                      </div>
                      <div className="info-row">
                        <span className="muted-text">Code Sign</span>
                        <span
                          className={
                            cliStatus.codeSign.keychainAclStable ? 'text-ok' : 'text-warn'
                          }
                        >
                          {cliStatus.codeSign.kind === 'fixed'
                            ? `Fixed Cert: ${cliStatus.codeSign.authority ?? 'Verified'} (${cliStatus.codeSign.identifier ?? 'com.flip.terminal'})`
                            : cliStatus.codeSign.kind === 'ad_hoc'
                              ? 'Ad-hoc (rebuilds change CDHash & may re-prompt macOS Keychain ACL)'
                              : cliStatus.codeSign.kind}
                        </span>
                      </div>
                      {cliStatus.codeSign.designatedRequirement && (
                        <div className="info-row">
                          <span className="muted-text">ACL Anchor</span>
                          <span className="truncate-path">{cliStatus.codeSign.designatedRequirement}</span>
                        </div>
                      )}
                    </div>
                  )}
                  {cliStatus && !cliStatus.codeSign.keychainAclStable && (
                    <div className="hint-text" style={{ marginTop: 6 }}>
                      建议使用固定签名打包脚本：<code>npm run signing:setup &amp;&amp; npm run package:install</code>，此后重编不再反复触发 Keychain 授权弹窗。
                    </div>
                  )}
                </div>

                <div className="settings-subcard">
                  <div className="settings-subcard-head">
                    <h4>{t('app.cliTitle')}</h4>
                    {cliStatus?.resolvedInPath ? (
                      <span className="pill pill-ok">PATH: {cliStatus.resolvedInPath}</span>
                    ) : (
                      <span className="pill">Not in PATH</span>
                    )}
                  </div>
                  <p className="hint-text" style={{ marginTop: 4 }}>{t('app.cliDesc')}</p>
                  {cliErr && <InlineBanner tone="error" className="error-banner">{cliErr}</InlineBanner>}
                  {cliMsg && <InlineBanner tone="info" className="info-banner">{cliMsg}</InlineBanner>}

                  {cliStatus && (
                    <div className="info-card mono-xs" style={{ marginTop: 8 }}>
                      <div className="info-row">
                        <span className="muted-text">/usr/local/bin/flip</span>
                        <span>
                          {cliStatus.systemTarget.exists
                            ? `${cliStatus.systemTarget.targetExists ? 'OK' : 'Broken'} → ${cliStatus.systemTarget.pointsTo ?? 'regular file'}`
                            : 'Not installed'}
                        </span>
                      </div>
                      <div className="info-row">
                        <span className="muted-text">~/.local/bin/flip</span>
                        <span>
                          {cliStatus.userTarget.exists
                            ? `${cliStatus.userTarget.targetExists ? 'OK' : 'Broken'} → ${cliStatus.userTarget.pointsTo ?? 'regular file'}`
                            : 'Not installed'}
                          {cliStatus.userTarget.dirInPath ? ' (in PATH)' : ' (dir not in PATH)'}
                        </span>
                      </div>
                    </div>
                  )}

                  <div className="page-header-actions" style={{ marginTop: 10 }}>
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={busy}
                      onClick={() => void handleCliAction('install', 'system')}
                    >
                      {t('app.cliInstallSystem')}
                    </button>
                    {cliStatus?.systemTarget.exists && cliStatus.systemTarget.isSymlink && (
                      <button
                        type="button"
                        className="btn-ghost btn-xs text-danger"
                        disabled={busy}
                        onClick={() => void handleCliAction('uninstall', 'system')}
                      >
                        {t('app.cliUninstall')} (System)
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={busy}
                      onClick={() => void handleCliAction('install', 'user')}
                    >
                      {t('app.cliInstallUser')}
                    </button>
                    {cliStatus?.userTarget.exists && cliStatus.userTarget.isSymlink && (
                      <button
                        type="button"
                        className="btn-ghost btn-xs text-danger"
                        disabled={busy}
                        onClick={() => void handleCliAction('uninstall', 'user')}
                      >
                        {t('app.cliUninstall')} (User)
                      </button>
                    )}
                  </div>
                </div>

                <div className="settings-subcard">
                  <div className="settings-subcard-head">
                    <h4>{t('app.updateTitle')}</h4>
                    {upd.lastKnownVersion && (
                      <span className="pill">Last: v{upd.lastKnownVersion}</span>
                    )}
                  </div>
                  <p className="hint-text" style={{ marginTop: 4 }}>{t('app.updateDesc')}</p>

                  <label className="check-row" style={{ marginTop: 8 }}>
                    <Switch
                      checked={upd.enabled}
                      ariaLabel={t('app.updateEnabled')}
                      onChange={(checked) =>
                        void commit({
                          ...draft,
                          updates: { ...upd, enabled: checked },
                        })
                      }
                    />
                    <span>{t('app.updateEnabled')}</span>
                  </label>

                  <label className="check-row">
                    <Switch
                      checked={upd.autoCheckOnLaunch}
                      ariaLabel={t('app.updateAutoCheck')}
                      disabled={!upd.enabled}
                      onChange={(checked) =>
                        void commit({
                          ...draft,
                          updates: { ...upd, autoCheckOnLaunch: checked },
                        })
                      }
                    />
                    <span>{t('app.updateAutoCheck')}</span>
                  </label>

                  <FormField label={t('app.updateEndpoint')} className="form-field" style={{ marginTop: 8 }}>
                    {(fieldId) => (
                      <input
                        id={fieldId}
                        value={upd.endpointUrl}
                        placeholder="https://github.com/dengqiangxi/Flip/releases/latest/download/latest.json"
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            updates: { ...upd, endpointUrl: e.target.value },
                          })
                        }
                        onBlur={() => void commit({ ...draft, updates: upd })}
                      />
                    )}
                  </FormField>

                  <div className="form-field">
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                      <label htmlFor="settings-update-pubkey">{t('app.updatePublicKey')}</label>
                      {!upd.publicKey.trim() && (
                        <span className="pill pill-ok" style={{ fontSize: 11 }}>
                          Built-in Ed25519 Key
                        </span>
                      )}
                    </div>
                    <input
                      id="settings-update-pubkey"
                      value={upd.publicKey}
                      placeholder="Leave empty to use built-in official Ed25519 release key"
                      onChange={(e) =>
                        setDraft({
                          ...draft,
                          updates: { ...upd, publicKey: e.target.value },
                        })
                      }
                      onBlur={() => void commit({ ...draft, updates: upd })}
                    />
                  </div>

                  <div className="page-header-actions" style={{ marginTop: 8 }}>
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={!upd.enabled || updateChecking}
                      onClick={() => void handleCheckUpdates()}
                    >
                      <RefreshCw size={12} /> {updateChecking ? 'Checking...' : t('app.updateCheckNow')}
                    </button>
                    {upd.skippedVersion && (
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        onClick={() =>
                          void commit({
                            ...draft,
                            updates: { ...upd, skippedVersion: null },
                          })
                        }
                      >
                        Clear skipped (v{upd.skippedVersion})
                      </button>
                    )}
                  </div>

                  {updateErr && <InlineBanner tone="error" className="error-banner" style={{ marginTop: 8 }}>{updateErr}</InlineBanner>}

                  {updateResult && (
                    <div className="info-card" style={{ marginTop: 8 }}>
                      <div className="info-row">
                        <strong>
                          {updateResult.status === 'update_available'
                            ? `发现新版本 v${updateResult.latestVersion}`
                            : updateResult.status === 'skipped'
                              ? `已跳过版本 v${updateResult.latestVersion}`
                              : updateResult.status === 'dev_ahead'
                                ? `当前开发版 v${updateResult.currentVersion} 领先于发布版 v${updateResult.latestVersion}`
                                : `已是最新版本 v${updateResult.currentVersion}`}
                        </strong>
                        <span className="pill pill-ok">Ed25519 Verified</span>
                      </div>
                      {updateResult.notes && (
                        <pre className="mono-xs muted-text" style={{ whiteSpace: 'pre-wrap', margin: '6px 0' }}>
                          {updateResult.notes}
                        </pre>
                      )}
                      {updateResult.asset && (
                        <div className="mono-xs muted-text">
                          <div>Platform: {updateResult.platform} · {(updateResult.asset.size / (1024 * 1024)).toFixed(2)} MiB</div>
                          <div className="truncate-path">SHA-256: {updateResult.asset.sha256}</div>
                        </div>
                      )}
                      {(updateResult.status === 'update_available' || updateResult.status === 'skipped') &&
                        updateResult.asset && (
                          <div className="page-header-actions" style={{ marginTop: 8 }}>
                            <button
                              type="button"
                              className="btn-primary btn-xs"
                              disabled={updateDownloading}
                              onClick={() => void handleDownloadUpdate()}
                            >
                              <Download size={12} />{' '}
                              {updateDownloading ? 'Downloading & Verifying...' : t('app.updateDownload')}
                            </button>
                            {updateDownloading && (
                              <button
                                type="button"
                                className="btn-ghost btn-xs text-danger"
                                onClick={() => void handleCancelUpdateDownload()}
                              >
                                <X size={12} /> {t('app.updateCancel')}
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn-ghost btn-xs"
                              disabled={updateDownloading}
                              onClick={() => {
                                void commit({
                                  ...draft,
                                  updates: { ...upd, skippedVersion: updateResult.latestVersion },
                                });
                                setUpdateResult({ ...updateResult, status: 'skipped' });
                              }}
                            >
                              {t('app.updateSkip')}
                            </button>
                          </div>
                        )}
                      {updateDownloading && updateProgress && (
                        <div style={{ marginTop: 8 }}>
                          <div className="info-row mono-xs muted-text">
                            <span>Stage: {updateProgress.stage}</span>
                            <span>
                              {(updateProgress.downloadedBytes / (1024 * 1024)).toFixed(2)}
                              {updateProgress.totalBytes
                                ? ` / ${(updateProgress.totalBytes / (1024 * 1024)).toFixed(2)} MiB`
                                : ' MiB'}
                              {updateProgress.percent != null ? ` (${updateProgress.percent.toFixed(0)}%)` : ''}
                            </span>
                          </div>
                          <div
                            role="progressbar"
                            aria-label={t('app.updateDownload')}
                            aria-valuenow={updateProgress.percent != null ? Math.round(updateProgress.percent) : undefined}
                            aria-valuemin={0}
                            aria-valuemax={100}
                            style={{
                              height: 6,
                              borderRadius: 4,
                              marginTop: 4,
                              background: 'var(--ui-border)',
                              overflow: 'hidden',
                            }}
                          >
                            <div
                              style={{
                                height: '100%',
                                width: `${Math.min(100, Math.max(0, updateProgress.percent ?? 15))}%`,
                                background: 'var(--ui-accent)',
                                transition: 'width 120ms linear',
                              }}
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {updateDownload && (
                    <InlineBanner tone="info" className="info-banner" style={{ marginTop: 8 }}>
                      <div>已下载并通过 SHA-256 + Ed25519 校验：{updateDownload.savedPath}</div>
                      <div className="page-header-actions" style={{ marginTop: 6 }}>
                        <button
                          type="button"
                          className="btn-primary btn-xs"
                          disabled={updateInstalling}
                          onClick={() => void handleInstallUpdate()}
                        >
                          <PackageCheck size={12} />{' '}
                          {updateInstalling ? t('app.updateInstalling') : t('app.updateInstall')}
                        </button>
                        <button
                          type="button"
                          className="btn-secondary btn-xs"
                          onClick={() => void revealInFinder(updateDownload.savedPath)}
                        >
                          {t('app.updateReveal')}
                        </button>
                      </div>
                      {updateInstallResult && (
                        <div
                          className={`mono-xs ${updateInstallResult.installed ? 'text-ok' : 'muted-text'}`}
                          style={{ marginTop: 6 }}
                        >
                          {updateInstallResult.message}
                          {updateInstallResult.targetAppPath ? ` (${updateInstallResult.targetAppPath})` : ''}
                        </div>
                      )}
                    </InlineBanner>
                  )}
                </div>
              </div>
            );
          })()}
          </div>
        </div>

        <div className="modal-footer">
          <button className="btn-primary" onClick={onClose}>
            {t('settings.close')}
          </button>
        </div>
    </Dialog>
  );
};
