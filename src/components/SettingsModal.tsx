import React, { useEffect, useMemo, useState } from 'react';
import type {
  AppSettings,
  BundleValidationReport,
  ExportSensitiveSummary,
  FlipErrorPayload,
  ImportPreviewReport,
  ImportStrategy,
  PuttyImportPreview,
  ThemeDefinition,
  VaultStatus,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  applyPuttyImport,
  clipboardWriteText,
  deleteCustomTheme,
  exportBundle,
  exportHostsList,
  exportThemeJson,
  importBundle,
  importThemeJson,
  previewExportBundle,
  previewImportBundle,
  previewPuttyImport,
  rotateVaultKek,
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

export type SettingsTab =
  | 'terminal'
  | 'ssh'
  | 'sftp'
  | 'logs'
  | 'shortcuts'
  | 'appearance'
  | 'data'
  | 'mcp'
  | 'security';

interface SettingsModalProps {
  open: boolean;
  initialTab: SettingsTab;
  settings: AppSettings;
  themes: ThemeDefinition[];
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
  settings,
  themes,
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
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [passphrase, setPassphrase] = useState('');
  const [vaultMessage, setVaultMessage] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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
  const [validationReport, setValidationReport] = useState<BundleValidationReport | null>(null);
  const [importPreview, setImportPreview] = useState<ImportPreviewReport | null>(null);

  // Data tab: PuTTY .reg import state
  const [puttyPath, setPuttyPath] = useState('~/putty-sessions.reg');
  const [puttyPreview, setPuttyPreview] = useState<PuttyImportPreview | null>(null);

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setDraft({
        ...settings,
        shortcuts: { ...DEFAULT_SHORTCUTS, ...(settings.shortcuts ?? {}) },
        mcp: { ...DEFAULT_MCP_SETTINGS, ...(settings.mcp ?? {}) },
      });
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
    }
  }, [open, initialTab, settings]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (recordingAction) {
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
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open, onClose, recordingAction, draft]);

  const shortcutConflicts = useMemo(
    () => findShortcutConflicts({ ...DEFAULT_SHORTCUTS, ...(draft.shortcuts ?? {}) }),
    [draft.shortcuts],
  );

  if (!open) return null;

  const commit = async (next: AppSettings) => {
    setDraft(next);
    await onSaveSettings(next);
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

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal-card modal-lg" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{t('settings.title')}</h3>
          <button className="icon-btn" onClick={onClose}>
            ✕
          </button>
        </div>

        <div className="settings-tabs">
          <button
            className={`settings-tab ${tab === 'terminal' ? 'active' : ''}`}
            onClick={() => setTab('terminal')}
          >
            {t('settings.tab.terminal')}
          </button>
          <button
            className={`settings-tab ${tab === 'ssh' ? 'active' : ''}`}
            onClick={() => setTab('ssh')}
          >
            {t('settings.tab.ssh')}
          </button>
          <button
            className={`settings-tab ${tab === 'sftp' ? 'active' : ''}`}
            onClick={() => setTab('sftp')}
          >
            {t('settings.tab.sftp')}
          </button>
          <button
            className={`settings-tab ${tab === 'logs' ? 'active' : ''}`}
            onClick={() => setTab('logs')}
          >
            {t('settings.tab.logs')}
          </button>
          <button
            className={`settings-tab ${tab === 'shortcuts' ? 'active' : ''}`}
            onClick={() => setTab('shortcuts')}
          >
            {t('settings.tab.shortcuts')}
          </button>
          <button
            className={`settings-tab ${tab === 'appearance' ? 'active' : ''}`}
            onClick={() => setTab('appearance')}
          >
            {t('settings.tab.appearance')}
          </button>
          <button
            className={`settings-tab ${tab === 'data' ? 'active' : ''}`}
            onClick={() => setTab('data')}
          >
            {t('settings.tab.data')}
          </button>
          <button
            className={`settings-tab ${tab === 'mcp' ? 'active' : ''}`}
            onClick={() => setTab('mcp')}
          >
            {t('settings.tab.mcp')}
          </button>
          <button
            className={`settings-tab ${tab === 'security' ? 'active' : ''}`}
            onClick={() => setTab('security')}
          >
            {t('settings.tab.security')}
          </button>
        </div>

        <div className="modal-body settings-body">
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

              <label className="form-row">
                <span>{t('settings.fontFamily')}</span>
                <input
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
              </label>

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

              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('settings.cursorStyle')}</span>
                  <select
                    value={draft.terminal.cursorStyle}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          cursorStyle: e.target.value as 'bar' | 'block' | 'underline',
                        },
                      })
                    }
                  >
                    <option value="bar">Bar</option>
                    <option value="block">Block</option>
                    <option value="underline">Underline</option>
                  </select>
                </label>

                <label className="form-row">
                  <span>{t('settings.renderer')}</span>
                  <select
                    value={draft.terminal.renderer}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          renderer: e.target.value as 'webgl' | 'dom',
                        },
                      })
                    }
                  >
                    <option value="webgl">{t('settings.rendererWebgl')}</option>
                    <option value="dom">{t('settings.rendererDom')}</option>
                  </select>
                </label>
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

              <div className="checkbox-group">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.terminal.cursorBlink}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: { ...draft.terminal, cursorBlink: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.cursorBlink')}</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.terminal.macOptionIsMeta}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: { ...draft.terminal, macOptionIsMeta: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.macOptionIsMeta')}</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.terminal.rightClickPaste}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: { ...draft.terminal, rightClickPaste: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.rightClickPaste')}</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.terminal.shellIntegrationEnabled}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          shellIntegrationEnabled: e.target.checked,
                        },
                      })
                    }
                  />
                  <span>{t('settings.shellIntegration')}</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.terminal.skipRuntimeShells}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        terminal: {
                          ...draft.terminal,
                          skipRuntimeShells: e.target.checked,
                        },
                      })
                    }
                  />
                  <span>{t('settings.skipRuntimeShells')}</span>
                </label>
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

              <div className="checkbox-group">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.sftp.followCwd}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        sftp: { ...draft.sftp, followCwd: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.sftpFollowCwd')}</span>
                </label>
              </div>
            </div>
          )}

          {tab === 'logs' && (
            <div className="form-grid">
              <div className="checkbox-group">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.recording.enabled}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        recording: {
                          ...draft.recording,
                          enabled: e.target.checked,
                          confirmedFirstEnable:
                            draft.recording.confirmedFirstEnable || e.target.checked,
                        },
                      })
                    }
                  />
                  <span>{t('settings.recEnabled')}</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.recording.encrypt}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        recording: { ...draft.recording, encrypt: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.recEncrypt')}</span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.recording.recordInput}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        recording: { ...draft.recording, recordInput: e.target.checked },
                      })
                    }
                  />
                  <span className={draft.recording.recordInput ? 'text-danger' : ''}>
                    {t('settings.recInput')}
                  </span>
                </label>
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
              <div className="checkbox-group">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.ssh.strictHostKeyChecking}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        ssh: { ...draft.ssh, strictHostKeyChecking: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.sshStrictKh')}</span>
                </label>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.ssh.syncSystemKnownHosts}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        ssh: { ...draft.ssh, syncSystemKnownHosts: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.sshSyncKh')}</span>
                </label>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={draft.ssh.autoReconnect}
                    onChange={(e) =>
                      void commit({
                        ...draft,
                        ssh: { ...draft.ssh, autoReconnect: e.target.checked },
                      })
                    }
                  />
                  <span>{t('settings.sshAutoReconnect')}</span>
                </label>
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
                  return (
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

              <label className="form-row">
                <span>{t('settings.language')}</span>
                <select
                  value={draft.appearance.language}
                  onChange={(e) =>
                    void commit({
                      ...draft,
                      appearance: {
                        ...draft.appearance,
                        language: e.target.value as 'zh-CN' | 'en',
                      },
                    })
                  }
                >
                  <option value="zh-CN">简体中文</option>
                  <option value="en">English</option>
                </select>
              </label>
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
                <div className="checkbox-group">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={exportPlaintext}
                      onChange={(e) => {
                        const checked = e.target.checked;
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
                    <span>{t('data.plaintextJson')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      disabled={exportPlaintext}
                      checked={exportWithSecrets}
                      onChange={(e) => {
                        setExportWithSecrets(e.target.checked);
                        setExportSummary(null);
                      }}
                    />
                    <span>{t('data.withSecrets')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      disabled={exportPlaintext}
                      checked={exportIncludeHistory}
                      onChange={(e) => {
                        setExportIncludeHistory(e.target.checked);
                        setExportSummary(null);
                      }}
                    />
                    <span>{t('data.includeHistory')}</span>
                  </label>
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      disabled={exportPlaintext}
                      checked={exportIncludeLogs}
                      onChange={(e) => {
                        setExportIncludeLogs(e.target.checked);
                        setExportSummary(null);
                      }}
                    />
                    <span>{t('data.includeLogs')}</span>
                  </label>
                </div>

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
                  <div className="warn-box form-grid">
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
                  </div>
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
                  <div className={validationReport.authenticated ? 'ok-box' : 'warn-box'}>
                    <div>
                      <strong>VALID</strong> v{validationReport.formatVersion} (app{' '}
                      {validationReport.appVersion}, {validationReport.fileCount} files) —{' '}
                      {validationReport.authenticated
                        ? t('data.hmacVerified')
                        : t('data.hmacUnverified')}
                    </div>
                  </div>
                )}

                {importPreview && (
                  <div className="form-grid">
                    <div className={importPreview.authenticated ? 'ok-box' : 'warn-box'}>
                      {importPreview.authenticated
                        ? t('data.hmacVerified')
                        : t('data.hmacUnverified')}
                    </div>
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
                      <div className="warn-box">
                        {importPreview.fileRefMissingWarnings.map((w, i) => (
                          <div key={i}>⚠ {w}</div>
                        ))}
                      </div>
                    )}
                    {importPreview.warnings.length > 0 && (
                      <div className="warn-box">
                        {importPreview.warnings.map((w, i) => (
                          <div key={i}>{w}</div>
                        ))}
                      </div>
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
                    <div>
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={
                          busy ||
                          (importPreview.strategy === 'replace' &&
                            importPreview.totals.deleted > 0 &&
                            !replaceConfirmed)
                        }
                        onClick={() => {
                          setDataErr(null);
                          setDataMsg(null);
                          setBusy(true);
                          void importBundle(
                            importPath.trim(),
                            importStrategy,
                            importPass || null,
                          )
                            .then(async (res) => {
                              setImportPreview(null);
                              setReplaceConfirmed(false);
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
                      <div className="warn-box">
                        {puttyPreview.sessions.flatMap((s) => s.warnings).map((w, i) => (
                          <div key={i}>⚠ {w}</div>
                        ))}
                      </div>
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
            </div>
          )}

          {tab === 'mcp' && (
            <McpSettingsPanel draft={draft} t={t} onCommitSettings={commit} />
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
                {vault.warning && <div className="warn-box">{vault.warning}</div>}
              </div>

              {vault.unlocked && vault.keychainAvailable && (
                <div>
                  <button
                    className="btn-secondary"
                    disabled={busy}
                    onClick={() => void handleRotateKek()}
                  >
                    {t('settings.rotateKek')}
                  </button>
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
        </div>

        <div className="modal-footer">
          <button className="btn-primary" onClick={onClose}>
            {t('settings.close')}
          </button>
        </div>
      </div>
    </div>
  );
};
