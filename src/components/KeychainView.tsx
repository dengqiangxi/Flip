import React, { useEffect, useState } from 'react';
import { Copy, Download, FolderOpen, Import, Plus, Search, ShieldCheck, X } from 'lucide-react';
import type {
  FlipErrorPayload,
  IdentityInput,
  IdentityRecord,
  KeyStorageMode,
  SshAgentOption,
  SshCertificateSummary,
  SshKeyRecord,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { useDirtyFields } from '../lib/actionGuard';
import { Dialog } from './ui/Dialog';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { InlineBanner, Segmented } from './ui/Controls';
import {
  clipboardWriteText,
  deleteIdentity,
  deleteSshCertificate,
  deleteSshKey,
  exportSshPrivateKey,
  generateSshKey,
  importSshKey,
  listSshAgents,
  listSshCertificateSummaries,
  pickLocalPath,
  saveIdentity,
  saveSshCertificate,
} from '../lib/ipc';

interface KeychainViewProps {
  sshKeys: SshKeyRecord[];
  identities: IdentityRecord[];
  t: (key: I18nKey) => string;
  onRefresh: () => Promise<void>;
}

export const KeychainView: React.FC<KeychainViewProps> = ({
  sshKeys,
  identities,
  t,
  onRefresh,
}) => {
  const [subTab, setSubTab] = useState<'keys' | 'certs' | 'identities'>('keys');
  const [query, setQuery] = useState('');
  const [certs, setCerts] = useState<SshCertificateSummary[]>([]);
  const [agents, setAgents] = useState<SshAgentOption[]>([]);
  const [certOpen, setCertOpen] = useState(false);
  const [certKeyId, setCertKeyId] = useState('');
  const [certLabel, setCertLabel] = useState('');
  const [certBody, setCertBody] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exportModal, setExportModal] = useState<{ key: SshKeyRecord; destPath: string } | null>(
    null,
  );

  const reloadCerts = async () => {
    try {
      const [list, agentList] = await Promise.all([
        listSshCertificateSummaries(),
        listSshAgents(),
      ]);
      setCerts(list);
      setAgents(agentList);
    } catch {
      // ignore initial load errors
    }
  };

  useEffect(() => {
    void reloadCerts();
  }, [sshKeys]);

  // Generate Key Modal
  const [genOpen, setGenOpen] = useState(false);
  const [genLabel, setGenLabel] = useState('');
  const [genType, setGenType] = useState<'ed25519' | 'ecdsa256' | 'rsa4096'>('ed25519');
  const [genPassphrase, setGenPassphrase] = useState('');

  // Import Key Modal
  const [impOpen, setImpOpen] = useState(false);
  const [impLabel, setImpLabel] = useState('');
  const [impMode, setImpMode] = useState<KeyStorageMode>('file_ref');
  const [impPath, setImpPath] = useState('~/.ssh/id_ed25519');
  const [impPem, setImpPem] = useState('');
  const [impPassphrase, setImpPassphrase] = useState('');

  // Identity Modal
  const [idOpen, setIdOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [idLabel, setIdLabel] = useState('');
  const [idUsername, setIdUsername] = useState('');
  const [idPassword, setIdPassword] = useState('');
  const [idKeyId, setIdKeyId] = useState('');

  const [busy, setBusy] = useState(false);

  // Pending delete confirmation target
  const [deleteTarget, setDeleteTarget] = useState<
    | { kind: 'key'; item: SshKeyRecord }
    | { kind: 'cert'; item: SshCertificateSummary }
    | { kind: 'identity'; item: IdentityRecord }
    | null
  >(null);

  const isGenDirty = useDirtyFields(genOpen, [genLabel, genType, !!genPassphrase]);
  const isImpDirty = useDirtyFields(impOpen, [impLabel, impMode, impPath, !!impPem, !!impPassphrase]);
  const isIdDirty = useDirtyFields(idOpen, [idLabel, idUsername, !!idPassword, idKeyId]);
  const isCertDirty = useDirtyFields(certOpen, [certKeyId, certLabel, !!certBody]);

  const handleGenerateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await generateSshKey({
        label: genLabel.trim(),
        keyType: genType,
        passphrase: genPassphrase || null,
      });
      setGenOpen(false);
      setGenLabel('');
      setGenPassphrase('');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleImportKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await importSshKey({
        label: impLabel.trim(),
        storageMode: impMode,
        privateKeyPath: impMode === 'file_ref' || !impPem.trim() ? impPath.trim() : null,
        privateKeyPem: impMode === 'embedded' && impPem.trim() ? impPem.trim() : null,
        passphrase: impPassphrase || null,
      });
      setImpOpen(false);
      setImpLabel('');
      setImpPem('');
      setImpPassphrase('');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveIdentity = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErrorMsg(null);
    const input: IdentityInput = {
      id: editingId,
      label: idLabel.trim(),
      username: idUsername.trim(),
      password: idPassword || null,
      sshKeyId: idKeyId || null,
    };
    try {
      await saveIdentity(input);
      setIdOpen(false);
      setEditingId(null);
      setIdLabel('');
      setIdUsername('');
      setIdPassword('');
      setIdKeyId('');
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveCert = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await saveSshCertificate(certKeyId, certLabel.trim(), certBody.trim());
      setCertOpen(false);
      setCertLabel('');
      setCertBody('');
      await reloadCerts();
    } catch (err) {
      setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const q = query.trim().toLowerCase();
  const matches = (...fields: (string | null)[]) => fields.some((s) => s?.toLowerCase().includes(q));
  const keyNames = new Map(sshKeys.map((k) => [k.id, k.label]));
  const visibleKeys = q ? sshKeys.filter((k) => matches(k.label, k.fingerprint, k.keyType, k.privateKeyPath)) : sshKeys;
  const visibleCerts = q ? certs.filter((c) =>
    matches(c.label, c.keyId, c.caFingerprint, keyNames.get(c.sshKeyId) ?? c.sshKeyId, ...c.principals)
  ) : certs;
  const visibleIdentities = q ? identities.filter((i) => matches(i.label, i.username)) : identities;
  const searchLabel = t(subTab === 'keys' ? 'resources.keySearch'
    : subTab === 'certs' ? 'resources.certSearch' : 'resources.identitySearch');

  return (
    <div className="page-shell workbench-page resources-page">
      <div className="page-header">
        <h2>{t('nav.keychain')}</h2>
        <Segmented<typeof subTab>
          ariaLabel={t('keychain.title')}
          value={subTab}
          options={[
            { value: 'keys', label: `${t('keychain.keysTab')} (${sshKeys.length})` },
            { value: 'certs', label: `${t('keychain.certsTab')} (${certs.length})` },
            { value: 'identities', label: `${t('resources.identityTab')} (${identities.length})` },
          ]}
          onChange={(tab) => {
            setQuery('');
            setSubTab(tab);
          }}
        />
        <div className="page-header-actions">
          {subTab === 'keys' ? (
            <>
              <button
                className="btn-ghost"
                onClick={() => {
                  setErrorMsg(null);
                  setImpLabel('');
                  setImpMode('file_ref');
                  setImpPath('~/.ssh/id_ed25519');
                  setImpPem('');
                  setImpPassphrase('');
                  setImpOpen(true);
                }}
              >
                <Import size={14} /> {t('keychain.importKey')}
              </button>
              <button
                className="btn-secondary"
                onClick={() => {
                  setErrorMsg(null);
                  setGenLabel('');
                  setGenType('ed25519');
                  setGenPassphrase('');
                  setGenOpen(true);
                }}
              >
                <Plus size={14} /> {t('keychain.generateKey')}
              </button>
            </>
          ) : subTab === 'certs' ? (
            <button
              className="btn-secondary"
              disabled={sshKeys.length === 0}
              onClick={() => {
                const nextKeyId = sshKeys[0]?.id ?? '';
                setErrorMsg(null);
                setCertKeyId(nextKeyId);
                setCertLabel('');
                setCertBody('');
                setCertOpen(true);
              }}
            >
              <Plus size={14} /> {t('keychain.addCert')}
            </button>
          ) : (
            <button
              className="btn-secondary"
              onClick={() => {
                setErrorMsg(null);
                setEditingId(null);
                setIdLabel('');
                setIdUsername('');
                setIdPassword('');
                setIdKeyId('');
                setIdOpen(true);
              }}
            >
              <Plus size={14} /> {t('keychain.newIdentity')}
            </button>
          )}
        </div>
      </div>

      <div className="workbench-body">
        <div className="workbench-tools">
          <label className="workbench-search">
            <Search size={14} />
            <input
              type="search"
              value={query}
              placeholder={searchLabel}
              aria-label={searchLabel}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
        </div>

        {errorMsg && <div className="err-box" role="alert">{errorMsg}</div>}
        {infoMsg && <div className="ok-box" role="status">{infoMsg}</div>}

        {agents.some((a) => a.id !== 'none') && (
          <div className="resource-agents">
            <strong title="FIDO2 / Touch ID / 1Password">
              <ShieldCheck size={14} />{t('auth.identityAgent')}
            </strong>
            {agents.filter((a) => a.id !== 'none').map((a) => (
              <span key={a.id} title={a.path ?? ''}>
                <span
                  role="img"
                  aria-label={t(a.available ? 'resources.available' : 'resources.unavailable')}
                  className={`status-dot ${a.available ? 'status-running' : 'dot-stopped'}`}
                />
                {a.label}
              </span>
            ))}
          </div>
        )}
      {subTab === 'keys' ? (
        visibleKeys.length === 0 ? (
          <div className="empty-state muted-text">{t(q ? 'resources.noMatches' : 'keychain.emptyKeys')}</div>
        ) : (
          <div className="entity-grid" role="list">
            {visibleKeys.map((k) => (
              <div key={k.id} className="entity-card" role="listitem">
                <div className="entity-card-main">
                  <div className="entity-card-title">
                    <strong>{k.label}</strong>
                    <span className="mini-tag">{k.keyType}</span>
                    <span className="mini-tag">{t(k.storageMode === 'embedded' ? 'resources.embedded' : 'resources.fileRef')}</span>
                    {k.isEncrypted && <span className="mini-tag">{t('logs.encrypted')}</span>}
                  </div>
                  <div className="mono-xs muted-text">{k.fingerprint}</div>
                  {k.privateKeyPath && (
                    <div className="mono-xs muted-text">{k.privateKeyPath}</div>
                  )}
                </div>
                <div className="entity-card-actions">
                  <button
                    className="btn-ghost btn-xs resource-action"
                    onClick={async () => {
                      try {
                        await clipboardWriteText(k.publicKey);
                        setCopiedId(k.id);
                        window.setTimeout(() => setCopiedId((id) => id === k.id ? null : id), 1500);
                      } catch (err) {
                        setErrorMsg((err as FlipErrorPayload)?.detail || String(err));
                      }
                    }}
                  >
                    <Copy size={13} /> {copiedId === k.id ? t('keychain.copied') : t('keychain.copyPub')}
                  </button>
                  {k.storageMode === 'embedded' && k.hasPrivateKey && (
                    <button
                      className="btn-ghost btn-xs"
                      title={t('keychain.exportPrivateKey')}
                      onClick={() => {
                        setErrorMsg(null);
                        setInfoMsg(null);
                        const safe = k.label.replace(/[^a-zA-Z0-9._-]/g, '_') || 'flip_key';
                        setExportModal({ key: k, destPath: `~/.ssh/${safe}` });
                      }}
                    >
                      <Download size={11} style={{ verticalAlign: -2, marginRight: 3 }} />
                      {t('keychain.exportPrivateKey')}
                    </button>
                  )}
                  <button
                    className="btn-ghost btn-xs text-danger"
                    onClick={() => setDeleteTarget({ kind: 'key', item: k })}
                  >
                    {t('hosts.delete')}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )
      ) : subTab === 'certs' ? (
        visibleCerts.length === 0 ? (
          <div className="empty-state muted-text">{t(q ? 'resources.noMatches' : 'keychain.emptyCerts')}</div>
        ) : (
          <div className="entity-grid" role="list">
            {visibleCerts.map((c) => {
              const keyName = keyNames.get(c.sshKeyId) ?? c.sshKeyId;
              const validUntil =
                c.validBefore > 0 && c.validBefore < 4_102_444_800
                  ? new Date(c.validBefore * 1000).toLocaleString()
                  : t('resources.forever');
              return (
                <div key={c.id} className="entity-card" role="listitem">
                  <div className="entity-card-main">
                    <div className="entity-card-title">
                      <strong>{c.label}</strong>
                      <span className={`pill-badge ${c.isExpired ? 'text-danger' : ''}`}>
                        {c.isExpired ? t('resources.expired') : c.certType}
                      </span>
                      <span className="mini-tag">{t('keychain.certKey')} · {keyName}</span>
                      {c.principals.map((pr) => (
                        <span key={pr} className="mini-tag">
                          @{pr}
                        </span>
                      ))}
                    </div>
                    <div className="mono-xs muted-text">
                      ID {c.keyId} · CA {c.caFingerprint} · {t('resources.validUntil')} {validUntil}
                    </div>
                  </div>
                  <div className="entity-card-actions">
                    <button
                      className="btn-ghost btn-xs text-danger"
                      onClick={() => setDeleteTarget({ kind: 'cert', item: c })}
                    >
                      {t('hosts.delete')}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )
      ) : visibleIdentities.length === 0 ? (
        <div className="empty-state muted-text">{t(q ? 'resources.noMatches' : 'keychain.emptyIdentities')}</div>
      ) : (
        <div className="entity-grid" role="list">
          {visibleIdentities.map((id) => (
            <div key={id.id} className="entity-card" role="listitem">
              <div className="entity-card-main">
                <div className="entity-card-title">
                  <strong>{id.label}</strong>
                  {id.hasPassword && <span className="mini-tag">{t('hosts.detailPassword')}</span>}
                  {id.sshKeyId && <span className="mini-tag">{keyNames.get(id.sshKeyId) ?? t('keychain.keysTab')}</span>}
                </div>
                <div className="mono-xs muted-text">{id.username}</div>
              </div>
              <div className="entity-card-actions">
                <button
                  className="btn-ghost btn-xs"
                  onClick={() => {
                    const nextKeyId = id.sshKeyId ?? '';
                    setEditingId(id.id);
                    setIdLabel(id.label);
                    setIdUsername(id.username);
                    setIdPassword('');
                    setIdKeyId(nextKeyId);
                    setIdOpen(true);
                  }}
                >
                  {t('hosts.edit')}
                </button>
                <button
                  className="btn-ghost btn-xs text-danger"
                  onClick={() => setDeleteTarget({ kind: 'identity', item: id })}
                >
                  {t('hosts.delete')}
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      </div>

      {/* Generate Key Modal */}
      {genOpen && (
        <Dialog
          open
          dirty={isGenDirty}
          closeOnBackdrop={!busy}
          closeOnEscape={!busy}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setGenOpen(false)}
          ariaLabelledBy="keychain-gen-modal-title"
          cardClassName="modal-card modal-sm"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleGenerateKey(e)}>
              <div className="modal-header">
                <h3 id="keychain-gen-modal-title">{t('keychain.generateKey')}</h3>
              </div>
              <div className="modal-body form-grid">
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <label className="form-row">
                  <span>{t('hosts.label')}</span>
                  <input
                    required
                    autoFocus
                    value={genLabel}
                    onChange={(e) => setGenLabel(e.target.value)}
                  />
                </label>
                <label className="form-row">
                  <span>{t('keychain.keyType')}</span>
                  <select
                    value={genType}
                    onChange={(e) =>
                      setGenType(e.target.value as 'ed25519' | 'ecdsa256' | 'rsa4096')
                    }
                  >
                    <option value="ed25519">Ed25519 (Recommended)</option>
                    <option value="ecdsa256">ECDSA P-256</option>
                    <option value="rsa4096">RSA 4096</option>
                  </select>
                </label>
                <label className="form-row">
                  <span>{t('keychain.passphrase')}</span>
                  <input
                    type="password"
                    value={genPassphrase}
                    onChange={(e) => setGenPassphrase(e.target.value)}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={busy}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={busy}>
                  {t('keychain.generateKey')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}

      {/* Import Key Modal */}
      {impOpen && (
        <Dialog
          open
          dirty={isImpDirty}
          closeOnBackdrop={!busy}
          closeOnEscape={!busy}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setImpOpen(false)}
          ariaLabelledBy="keychain-imp-modal-title"
          cardClassName="modal-card modal-sm"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleImportKey(e)}>
              <div className="modal-header">
                <h3 id="keychain-imp-modal-title">{t('keychain.importKey')}</h3>
              </div>
              <div className="modal-body form-grid">
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <label className="form-row">
                  <span>{t('hosts.label')}</span>
                  <input
                    required
                    autoFocus
                    value={impLabel}
                    onChange={(e) => setImpLabel(e.target.value)}
                  />
                </label>
                <label className="checkbox-row">
                  <input
                    type="radio"
                    name="imp-mode"
                    checked={impMode === 'file_ref'}
                    onChange={() => setImpMode('file_ref')}
                  />
                  <span>{t('import.keyFileRef')}</span>
                </label>
                <label className="checkbox-row">
                  <input
                    type="radio"
                    name="imp-mode"
                    checked={impMode === 'embedded'}
                    onChange={() => setImpMode('embedded')}
                  />
                  <span>{t('import.keyEmbedded')}</span>
                </label>
                <label className="form-row">
                  <span>{t('resources.path')}</span>
                  <div className="vault-form-row">
                    <input value={impPath} onChange={(e) => setImpPath(e.target.value)} />
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => {
                        void pickLocalPath({
                          title: t('keychain.importKey'),
                          defaultDir: impPath.trim() || '~/.ssh',
                          directoryOnly: false,
                          showHidden: true,
                        })
                          .then((picked) => {
                            if (!picked) return;
                            setImpPath(picked);
                            if (!impLabel.trim()) {
                              const fname = picked.split('/').filter(Boolean).pop() ?? '';
                              if (fname) setImpLabel(fname.replace(/\.(pem|key)$/i, ''));
                            }
                          })
                          .catch((err) =>
                            setErrorMsg((err as FlipErrorPayload)?.detail || String(err)),
                          );
                      }}
                    >
                      <FolderOpen size={12} />
                      <span>{t('common.browse')}</span>
                    </button>
                  </div>
                </label>
                {impMode === 'embedded' && (
                  <label className="form-row">
                    <span>{t('keychain.pemOrPath')}</span>
                    <textarea
                      rows={4}
                      value={impPem}
                      placeholder="-----BEGIN OPENSSH PRIVATE KEY----- (optional if path set)"
                      onChange={(e) => setImpPem(e.target.value)}
                    />
                  </label>
                )}
                <label className="form-row">
                  <span>{t('keychain.passphrase')}</span>
                  <input
                    type="password"
                    value={impPassphrase}
                    onChange={(e) => setImpPassphrase(e.target.value)}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={busy}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={busy}>
                  {t('keychain.importKey')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}

      {/* Identity Modal */}
      {idOpen && (
        <Dialog
          open
          dirty={isIdDirty}
          closeOnBackdrop={!busy}
          closeOnEscape={!busy}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setIdOpen(false)}
          ariaLabelledBy="keychain-id-modal-title"
          cardClassName="modal-card modal-sm"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleSaveIdentity(e)}>
              <div className="modal-header">
                <h3 id="keychain-id-modal-title">{editingId ? t('hosts.edit') : t('keychain.newIdentity')}</h3>
              </div>
              <div className="modal-body form-grid">
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <label className="form-row">
                  <span>{t('hosts.label')}</span>
                  <input
                    required
                    autoFocus
                    value={idLabel}
                    onChange={(e) => setIdLabel(e.target.value)}
                  />
                </label>
                <label className="form-row">
                  <span>{t('hosts.username')}</span>
                  <input
                    required
                    value={idUsername}
                    onChange={(e) => setIdUsername(e.target.value)}
                  />
                </label>
                <label className="form-row">
                  <span>{t('keychain.password')}</span>
                  <input
                    type="password"
                    value={idPassword}
                    onChange={(e) => setIdPassword(e.target.value)}
                  />
                </label>
                <label className="form-row">
                  <span>{t('hosts.sshKey')}</span>
                  <select value={idKeyId} onChange={(e) => setIdKeyId(e.target.value)}>
                    <option value="">{t('hosts.noneOption')}</option>
                    {sshKeys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.label} ({k.keyType})
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={busy}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={busy}>
                  {t('settings.save')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}
      {/* Bind OpenSSH Certificate Modal */}
      {certOpen && (
        <Dialog
          open
          dirty={isCertDirty}
          closeOnBackdrop={!busy}
          closeOnEscape={!busy}
          confirmDiscardMessage={t('sftp.confirmClose')}
          confirmDiscardLabel={t('sftp.discard')}
          keepEditingLabel={t('dialog.keepEditing')}
          onClose={() => setCertOpen(false)}
          ariaLabelledBy="keychain-cert-modal-title"
          cardClassName="modal-card modal-sm"
        >
          {(_phase, requestClose) => (
            <form onSubmit={(e) => void handleSaveCert(e)}>
              <div className="modal-header">
                <h3 id="keychain-cert-modal-title">{t('keychain.addCert')}</h3>
              </div>
              <div className="modal-body form-grid">
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <label className="form-row">
                  <span>{t('hosts.label')}</span>
                  <input
                    required
                    autoFocus
                    value={certLabel}
                    placeholder="prod-ca-cert"
                    onChange={(e) => setCertLabel(e.target.value)}
                  />
                </label>
                <label className="form-row">
                  <span>{t('keychain.certKey')}</span>
                  <select
                    required
                    value={certKeyId}
                    onChange={(e) => setCertKeyId(e.target.value)}
                  >
                    {sshKeys.map((k) => (
                      <option key={k.id} value={k.id}>
                        {k.label} ({k.keyType})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="form-row">
                  <span>{t('keychain.certText')}</span>
                  <textarea
                    required
                    rows={4}
                    value={certBody}
                    placeholder="ssh-ed25519-cert-v01@openssh.com AAAA..."
                    onChange={(e) => setCertBody(e.target.value)}
                  />
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  disabled={busy}
                  onClick={requestClose}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={busy}>
                  {t('settings.save')}
                </button>
              </div>
            </form>
          )}
        </Dialog>
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('confirm.deleteTitle')}
        message={t('confirm.deleteIrreversible')}
        targetSummary={
          deleteTarget ? (
            <div className="diff-row mono-xs">
              <strong>{deleteTarget.item.label}</strong>
              <span className="muted-text">
                {deleteTarget.kind === 'key'
                  ? deleteTarget.item.fingerprint
                  : deleteTarget.kind === 'cert'
                    ? deleteTarget.item.keyId
                    : deleteTarget.item.username}
              </span>
            </div>
          ) : null
        }
        confirmLabel={t('hosts.delete')}
        pendingLabel={t('confirm.deleting')}
        cancelLabel={t('auth.cancel')}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return;
          setErrorMsg(null);
          if (deleteTarget.kind === 'key') {
            await deleteSshKey(deleteTarget.item.id);
            setDeleteTarget(null);
            await onRefresh();
          } else if (deleteTarget.kind === 'cert') {
            await deleteSshCertificate(deleteTarget.item.id);
            setDeleteTarget(null);
            await reloadCerts();
          } else {
            await deleteIdentity(deleteTarget.item.id);
            setDeleteTarget(null);
            await onRefresh();
          }
        }}
      />

      {/* Export Vault Embedded Private Key (0600 direct from Rust core, §7.6) */}
      {exportModal && (
        <Dialog
          open
          onClose={() => setExportModal(null)}
          ariaLabelledBy="keychain-export-modal-title"
          cardClassName="modal-card modal-sm"
        >
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!exportModal.destPath.trim()) return;
                setBusy(true);
                setErrorMsg(null);
                setInfoMsg(null);
                void exportSshPrivateKey(exportModal.key.id, exportModal.destPath.trim())
                  .then((written) => {
                    setInfoMsg(`Exported private key (0600) → ${written}`);
                    setExportModal(null);
                  })
                  .catch((err) =>
                    setErrorMsg((err as FlipErrorPayload)?.detail || String(err)),
                  )
                  .finally(() => setBusy(false));
              }}
            >
              <div className="modal-header">
                <h3 id="keychain-export-modal-title">
                  {t('keychain.exportTitle')} — {exportModal.key.label}
                </h3>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={t('settings.close')}
                  onClick={() => setExportModal(null)}
                >
                  <X size={14} />
                </button>
              </div>
              <div className="modal-body form-grid">
                <InlineBanner tone="warn" className="warn-box" style={{ fontSize: 12 }}>
                  ⚠ {t('keychain.exportWarn')}
                </InlineBanner>
                {errorMsg && <div className="err-box">{errorMsg}</div>}
                <label className="form-row">
                  <span>{t('keychain.exportDest')}</span>
                  <div className="vault-form-row">
                    <input
                      required
                      autoFocus
                      value={exportModal.destPath}
                      onChange={(e) =>
                        setExportModal({ ...exportModal, destPath: e.target.value })
                      }
                    />
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      onClick={() => {
                        const safe =
                          exportModal.key.label.replace(/[^a-zA-Z0-9._-]/g, '_') || 'flip_key';
                        void pickLocalPath({
                          title: t('keychain.exportDest'),
                          defaultDir: '~/.ssh',
                          directoryOnly: true,
                          showHidden: true,
                        })
                          .then((dir) => {
                            if (dir) {
                              setExportModal({
                                ...exportModal,
                                destPath: `${dir.replace(/\/+$/, '')}/${safe}`,
                              });
                            }
                          })
                          .catch(() => {});
                      }}
                    >
                      <FolderOpen size={12} />
                      <span>{t('common.browse')}</span>
                    </button>
                  </div>
                </label>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => setExportModal(null)}
                >
                  {t('auth.cancel')}
                </button>
                <button type="submit" className="btn-primary" disabled={busy}>
                  {t('keychain.exportConfirm')}
                </button>
              </div>
            </form>
        </Dialog>
      )}
    </div>
  );
};
