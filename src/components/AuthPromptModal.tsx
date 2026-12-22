import React, { useEffect, useState } from 'react';
import type { AuthPromptRequest, AuthPromptResponse } from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';
import { InlineBanner } from './ui/Controls';

interface AuthPromptModalProps {
  prompt: AuthPromptRequest | null;
  t: (key: I18nKey) => string;
  onRespond: (requestId: string, response: AuthPromptResponse) => void;
}

export const AuthPromptModal: React.FC<AuthPromptModalProps> = ({
  prompt,
  t,
  onRespond,
}) => {
  const [host, setHost] = useState('');
  const [port, setPort] = useState(22);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [savePassphrase, setSavePassphrase] = useState(false);
  const [kbdResponses, setKbdResponses] = useState<string[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState('');

  useEffect(() => {
    if (!prompt) return;
    setPassword('');
    setPassphrase('');
    setSavePassphrase(false);
    const k = prompt.kind;
    if (k.step === 'identity') {
      setHost(k.currentHost);
      setPort(k.currentPort || 22);
      setUsername(k.currentUser);
    } else if (k.step === 'keyboardInteractive') {
      setKbdResponses(k.prompts.map(() => ''));
    } else if (k.step === 'chooseKey') {
      setSelectedKeyId(k.keys[0]?.id ?? '');
    }
  }, [prompt]);

  if (!prompt) return null;

  const k = prompt.kind;
  const cancel = () => onRespond(prompt.requestId, { action: 'cancel' });

  return (
    <Dialog
      open
      onClose={cancel}
      closeOnBackdrop={false}
      role={k.step === 'fingerprintChanged' ? 'alertdialog' : 'dialog'}
      ariaLabelledBy="auth-prompt-title"
      cardClassName="modal-card modal-sm"
    >
        {k.step === 'fingerprint' && (
          <>
            <div className="modal-header">
              <h3 id="auth-prompt-title">{t('auth.fingerprintTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <p className="muted-text">{t('auth.fingerprintDesc')}</p>
              <div className="info-card">
                <div className="info-kv">
                  <span>Host</span>
                  <strong>
                    {k.host}:{k.port}
                  </strong>
                </div>
                <div className="info-kv">
                  <span>Key Type</span>
                  <code>{k.keyType}</code>
                </div>
                <div className="info-kv">
                  <span>SHA256</span>
                  <code>{k.fingerprint}</code>
                </div>
              </div>
              {k.importedCandidateMatch && (
                <InlineBanner tone="warn" className="warn-box">{t('auth.fingerprintImportHint')}</InlineBanner>
              )}
            </div>
            <div className="modal-footer">
              <button
                className="btn-ghost"
                onClick={() =>
                  onRespond(prompt.requestId, { action: 'hostKeyDecision', accept: false })
                }
              >
                {t('auth.reject')}
              </button>
              <button
                className="btn-primary"
                autoFocus
                onClick={() =>
                  onRespond(prompt.requestId, { action: 'hostKeyDecision', accept: true })
                }
              >
                {t('auth.trustAndConnect')}
              </button>
            </div>
          </>
        )}

        {k.step === 'fingerprintChanged' && (
          <>
            <div className="modal-header">
              <h3 id="auth-prompt-title" className="text-danger">{t('auth.changedTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <div className="err-box">{t('auth.changedDesc')}</div>
              <div className="info-card">
                <div className="info-kv">
                  <span>Host</span>
                  <strong>
                    {k.host}:{k.port} ({k.keyType})
                  </strong>
                </div>
                <div className="info-kv">
                  <span>
                    {t('auth.oldFp')} ({k.source})
                  </span>
                  <code>{k.oldFingerprint}</code>
                </div>
                <div className="info-kv">
                  <span>{t('auth.newFp')}</span>
                  <code className="text-danger">{k.newFingerprint}</code>
                </div>
              </div>
            </div>
            <div className="modal-footer">
              <button
                className="btn-danger-outline"
                onClick={() =>
                  onRespond(prompt.requestId, {
                    action: 'hostKeyDecision',
                    accept: true,
                    replaceExisting: true,
                  })
                }
              >
                {t('auth.replaceAndConnect')}
              </button>
              <button
                className="btn-primary"
                autoFocus
                onClick={() =>
                  onRespond(prompt.requestId, { action: 'hostKeyDecision', accept: false })
                }
              >
                {t('auth.reject')}
              </button>
            </div>
          </>
        )}

        {k.step === 'identity' && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onRespond(prompt.requestId, {
                action: 'identity',
                host: host.trim(),
                port: Number(port) || 22,
                username: username.trim(),
              });
            }}
          >
            <div className="modal-header">
              <h3 id="auth-prompt-title">{t('auth.identityTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <label className="form-row">
                <span>{t('hosts.address')}</span>
                <input
                  value={host}
                  required
                  autoFocus={!host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </label>
              <div className="form-split-2">
                <label className="form-row">
                  <span>{t('hosts.port')}</span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(Number(e.target.value) || 22)}
                  />
                </label>
                <label className="form-row">
                  <span>{t('hosts.username')}</span>
                  <input
                    value={username}
                    required
                    autoFocus={Boolean(host)}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </label>
              </div>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={cancel}>
                {t('auth.cancel')}
              </button>
              <button type="submit" className="btn-primary">
                {t('auth.submit')}
              </button>
            </div>
          </form>
        )}

        {k.step === 'chooseKey' && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (selectedKeyId) {
                onRespond(prompt.requestId, { action: 'keySelected', keyId: selectedKeyId });
              }
            }}
          >
            <div className="modal-header">
              <h3 id="auth-prompt-title">{t('auth.chooseKeyTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              {k.lastError && <InlineBanner tone="error" className="warn-box">{k.lastError}</InlineBanner>}
              <div className="key-radio-list">
                {k.keys.map((item) => (
                  <label key={item.id} className="key-radio-item">
                    <input
                      type="radio"
                      name="choose-ssh-key"
                      checked={selectedKeyId === item.id}
                      onChange={() => setSelectedKeyId(item.id)}
                    />
                    <div>
                      <strong>{item.label}</strong>
                      <div className="muted-text mono-xs">
                        {item.keyType} · {item.fingerprint}
                      </div>
                    </div>
                  </label>
                ))}
              </div>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={cancel}>
                {t('auth.cancel')}
              </button>
              <button type="submit" className="btn-primary" disabled={!selectedKeyId}>
                {t('auth.submit')}
              </button>
            </div>
          </form>
        )}

        {k.step === 'requestPassphrase' && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onRespond(prompt.requestId, {
                action: 'passphrase',
                passphrase,
                save: savePassphrase,
              });
            }}
          >
            <div className="modal-header">
              <h3 id="auth-prompt-title">{t('auth.passphraseTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <div className="info-card">
                <div className="info-kv">
                  <span>Key</span>
                  <strong>{k.keyLabel}</strong>
                </div>
                {k.keyPath && (
                  <div className="info-kv">
                    <span>Path</span>
                    <code>{k.keyPath}</code>
                  </div>
                )}
              </div>
              {k.retryReason && <div className="err-box">{k.retryReason}</div>}
              <label className="form-row">
                <span>Passphrase</span>
                <input
                  type="password"
                  autoFocus
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
              </label>
              {k.keyId && (
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={savePassphrase}
                    onChange={(e) => setSavePassphrase(e.target.checked)}
                  />
                  <span>{t('auth.savePassphrase')}</span>
                </label>
              )}
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={cancel}>
                {t('auth.cancel')}
              </button>
              <button type="submit" className="btn-primary">
                {t('auth.submit')}
              </button>
            </div>
          </form>
        )}

        {k.step === 'keyboardInteractive' && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onRespond(prompt.requestId, {
                action: 'keyboardInteractive',
                responses: kbdResponses,
              });
            }}
          >
            <div className="modal-header">
              <h3 id="auth-prompt-title">{k.name || t('auth.kbdIntTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              {k.instructions && <p className="muted-text">{k.instructions}</p>}
              {k.prompts.map((item, idx) => (
                <label key={idx} className="form-row">
                  <span>{item.prompt || `Prompt ${idx + 1}`}</span>
                  <input
                    type={item.echo ? 'text' : 'password'}
                    autoFocus={idx === 0}
                    value={kbdResponses[idx] ?? ''}
                    onChange={(e) => {
                      const next = [...kbdResponses];
                      next[idx] = e.target.value;
                      setKbdResponses(next);
                    }}
                  />
                </label>
              ))}
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={cancel}>
                {t('auth.cancel')}
              </button>
              <button type="submit" className="btn-primary">
                {t('auth.submit')}
              </button>
            </div>
          </form>
        )}

        {k.step === 'password' && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onRespond(prompt.requestId, { action: 'password', password });
            }}
          >
            <div className="modal-header">
              <h3 id="auth-prompt-title">{t('auth.passwordTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <div className="muted-text">
                {k.username}@{k.host}
              </div>
              {k.retryReason && <div className="err-box">{k.retryReason}</div>}
              <label className="form-row">
                <span>Password</span>
                <input
                  type="password"
                  autoFocus
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </label>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn-ghost" onClick={cancel}>
                {t('auth.cancel')}
              </button>
              <button type="submit" className="btn-primary">
                {t('auth.submit')}
              </button>
            </div>
          </form>
        )}

        {k.step === 'authInteractive' && (
          <>
            <div className="modal-header">
              <h3 id="auth-prompt-title">{t('auth.methodTitle')}</h3>
            </div>
            <div className="modal-body form-grid">
              <div className="muted-text">
                {k.username}@{k.host}
              </div>
              {k.lastError && <InlineBanner tone="error" className="warn-box">{k.lastError}</InlineBanner>}
              <div className="method-btn-list">
                {k.methods.map((method) => (
                  <button
                    key={method}
                    className="btn-secondary method-choice-btn"
                    onClick={() =>
                      onRespond(prompt.requestId, {
                        action: 'authMethodSelected',
                        method,
                      })
                    }
                  >
                    {method}
                  </button>
                ))}
              </div>
            </div>
            <div className="modal-footer">
              <button className="btn-ghost" onClick={cancel}>
                {t('auth.cancel')}
              </button>
            </div>
          </>
        )}
    </Dialog>
  );
};
