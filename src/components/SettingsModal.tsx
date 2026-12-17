import React, { useEffect, useState } from 'react';
import type {
  AppSettings,
  FlipErrorPayload,
  ThemeDefinition,
  VaultStatus,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { rotateVaultKek, unlockVaultPassphrase } from '../lib/ipc';

interface SettingsModalProps {
  open: boolean;
  initialTab: 'terminal' | 'ssh' | 'sftp' | 'logs' | 'appearance' | 'security';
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
}) => {
  const [tab, setTab] = useState<'terminal' | 'ssh' | 'sftp' | 'logs' | 'appearance' | 'security'>(
    initialTab,
  );
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [passphrase, setPassphrase] = useState('');
  const [vaultMessage, setVaultMessage] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setDraft(settings);
      setPassphrase('');
      setVaultMessage(null);
      setVaultError(null);
    }
  }, [open, initialTab, settings]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open, onClose]);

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
            className={`settings-tab ${tab === 'appearance' ? 'active' : ''}`}
            onClick={() => setTab('appearance')}
          >
            {t('settings.tab.appearance')}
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
                      <div className="theme-card-name">{th.name}</div>
                    </button>
                  ))}
                </div>
              </div>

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
