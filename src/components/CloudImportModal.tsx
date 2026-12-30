import React, { useEffect, useId, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cloud,
  Download,
  ExternalLink,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  CloudCliStatus,
  CloudDiscoveryResult,
  CloudImportResult,
  CloudInstanceItem,
  CloudProviderKind,
  HostRecord,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { extractIpcErrorMessage, useAsyncAction } from '../lib/actionGuard';
import {
  clipboardWriteText,
  cloudCliStatus,
  cloudDiscoverInstances,
  cloudImportInstances,
  installCloudCli,
  openExternalUrl,
} from '../lib/ipc';
import { Dialog } from './ui/Dialog';
import { EnvironmentBadge, IconButton, InlineBanner, Switch } from './ui/Controls';

interface CloudImportModalProps {
  open: boolean;
  hosts?: Pick<HostRecord, 'tags' | 'address'>[];
  onClose: () => void;
  onImported: (result: CloudImportResult) => void;
  t: (key: I18nKey) => string;
}

const PROVIDERS = {
  aliyun_ecs: {
    group: 'Alibaba Cloud ECS',
    tool: 'Alibaba Cloud CLI',
    install: 'https://help.aliyun.com/zh/cli/install-update-alibaba-cloud-cli',
    login: 'https://help.aliyun.com/zh/cli/oauth-credentials',
  },
  tencent_cvm: {
    group: 'Tencent Cloud CVM',
    tool: 'TCCLI',
    install: 'https://cloud.tencent.com/document/product/440/34011',
    login: 'https://cloud.tencent.com/document/product/440/34012',
  },
  aws_ssm: {
    group: 'AWS EC2',
    tool: 'AWS CLI',
    install: 'https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html',
    login: 'https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html',
  },
  gcp_iap: {
    group: 'GCP Compute',
    tool: 'Google Cloud CLI',
    install: 'https://cloud.google.com/sdk/docs/install',
    login: 'https://cloud.google.com/sdk/docs/initializing',
  },
  hetzner: {
    group: 'Hetzner Cloud',
    tool: 'hcloud',
    install: 'https://github.com/hetznercloud/cli#installation',
    login: 'https://github.com/hetznercloud/cli#getting-started',
  },
} satisfies Record<
  CloudProviderKind,
  { group: string; tool: string; install: string; login: string }
>;

const ALIYUN_LOGIN = 'aliyun configure --mode OAuth --profile flip';

export const CloudImportModal: React.FC<CloudImportModalProps> = ({
  open,
  hosts = [],
  onClose,
  onImported,
  t,
}) => {
  const baseId = useId();
  const [provider, setProvider] = useState<CloudProviderKind>(() =>
    document.documentElement.lang.startsWith('zh') ? 'aliyun_ecs' : 'aws_ssm',
  );
  const source = PROVIDERS[provider];
  const tool = provider === 'aliyun_ecs' ? t('cloud.aliyunCli') : source.tool;
  const [cli, setCli] = useState<CloudCliStatus | null>(null);
  const [checkError, setCheckError] = useState('');
  const [justInstalled, setJustInstalled] = useState(false);
  const [copied, setCopied] = useState(false);
  const [region, setRegion] = useState('');
  const [customRegion, setCustomRegion] = useState(false);
  const [profile, setProfile] = useState('');
  const [project, setProject] = useState('');
  const [usePrivateTunnel, setUsePrivateTunnel] = useState(true);
  const [discovery, setDiscovery] = useState<CloudDiscoveryResult | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [groupName, setGroupName] = useState(source.group);
  const [groupByEnvironment, setGroupByEnvironment] = useState(true);
  const [defaultUsername, setDefaultUsername] = useState('');
  const [applyRecommendedProxyCommand, setApplyRecommendedProxyCommand] = useState(true);
  const [filterText, setFilterText] = useState('');

  const discoverAction = useAsyncAction({ key: 'cloud-discover' });
  const importAction = useAsyncAction({ key: 'cloud-import' });
  const install = useAsyncAction({ key: 'cloud-install' });
  const help = useAsyncAction({ key: 'cloud-help' });
  const busy = discoverAction.pending || importAction.pending;

  useEffect(() => {
    if (!open) {
      setDiscovery(null);
      setCli(null);
      setCheckError('');
      return;
    }
    if (cli || checkError || install.pending) return;
    let active = true;
    void cloudCliStatus(provider).then(
      (status) => {
        if (active) setCli(status);
      },
      (err) => {
        if (active) setCheckError(extractIpcErrorMessage(err));
      },
    );
    return () => {
      active = false;
    };
  }, [open, provider, cli, checkError, install.pending]);

  // Match the same stable cloud tag as import_cloud_instances. Names and IPs can change.
  const existing = useMemo(() => {
    const map = new Map<string, string>();
    const prefix = `cloud:${provider}:`;
    if (!open) return map;
    for (const host of hosts) {
      for (const tag of host.tags) {
        if (tag.startsWith(prefix)) map.set(tag.slice(prefix.length), host.address);
      }
    }
    return map;
  }, [hosts, open, provider]);

  const clearPreview = () => {
    setDiscovery(null);
    setFilterText('');
    setSelectedIds(new Set());
    discoverAction.clearError();
    importAction.clearError();
  };

  const handleProviderChange = (next: CloudProviderKind) => {
    setProvider(next);
    setCli(null);
    setCheckError('');
    setRegion('');
    setCustomRegion(false);
    setProfile('');
    setProject('');
    setCopied(false);
    setJustInstalled(false);
    setGroupName(PROVIDERS[next].group);
    install.clearError();
    help.clearError();
    clearPreview();
  };

  const handleDiscover = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!cli?.installed || busy) return;
    clearPreview();
    void discoverAction.run(async () => {
      const res = await cloudDiscoverInstances({
        provider,
        region: region.trim() || null,
        profile: profile.trim() || null,
        project: project.trim() || null,
        usePrivateTunnel,
      });
      setDiscovery(res);
      setSelectedIds(
        new Set(res.instances.map((item) => item.instanceId).filter((id) => !existing.has(id))),
      );
    });
  };

  const filteredInstances = useMemo(() => {
    if (!discovery) return [];
    const q = filterText.trim().toLowerCase();
    if (!q) return discovery.instances;
    return discovery.instances.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.instanceId.toLowerCase().includes(q) ||
        item.address.toLowerCase().includes(q) ||
        item.tags.some((tg) => tg.toLowerCase().includes(q)),
    );
  }, [discovery, filterText]);

  const toggleItem = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectedItems: CloudInstanceItem[] = useMemo(() => {
    if (!discovery) return [];
    return discovery.instances.filter((item) => selectedIds.has(item.instanceId));
  }, [discovery, selectedIds]);

  const handleImport = () => {
    if (selectedItems.length === 0 || !cli?.installed || busy) return;
    void importAction.run(async () => {
      const res = await cloudImportInstances({
        provider,
        groupName: groupName.trim() || 'Cloud Hosts',
        groupByEnvironment,
        defaultUsername: defaultUsername.trim() || null,
        applyRecommendedProxyCommand,
        instances: selectedItems,
      });
      onImported(res);
      onClose();
    });
  };

  if (!open) return null;

  const canInstall = !!cli?.installCommand && !cli.installed;
  const recheck = () => {
    install.clearError();
    help.clearError();
    clearPreview();
    setCheckError('');
    setCli(null);
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      closeOnBackdrop={!busy}
      closeOnEscape={!busy}
      ariaLabelledBy={`${baseId}-title`}
      cardClassName="modal-card modal-card-wide"
    >
      <div className="modal-header">
        <h3
          id={`${baseId}-title`}
          style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}
        >
          <Cloud size={16} aria-hidden="true" />
          <span>{t('cloud.importTitle')}</span>
        </h3>
        <IconButton label={t('pane.close')} onClick={onClose} disabled={busy}>
          <X size={15} />
        </IconButton>
      </div>

      <div className="modal-body cloud-body">
        <div className="cloud-row cloud-source">
          <label className="cloud-platform">
            {t('cloud.providerLabel')}
            <select
              value={provider}
              disabled={busy || install.pending}
              onChange={(e) => handleProviderChange(e.target.value as CloudProviderKind)}
            >
              {Object.entries(PROVIDERS).map(([key, item]) => (
                <option key={key} value={key}>
                  {key === 'aliyun_ecs'
                    ? t('cloud.aliyun')
                    : key === 'tencent_cvm'
                      ? t('cloud.tencent')
                      : item.group}
                </option>
              ))}
            </select>
          </label>
          <span className="cloud-status" role="status">
            {cli?.installed && (
              <>
                <CheckCircle2 size={14} />
                {t('cloud.toolReady').replace('{tool}', tool)}
              </>
            )}
            {!cli && !checkError && !install.pending && t('cloud.checking')}
          </span>
        </div>
        {checkError && (
          <InlineBanner tone="error">
            {checkError}{' '}
            <button className="btn-secondary btn-sm" onClick={recheck}>
              {t('cloud.recheck')}
            </button>
          </InlineBanner>
        )}
        {(install.pending || (cli && !cli.installed)) && (
          <div className="cloud-setup">
            <strong>{t('cloud.toolMissing').replace('{tool}', tool)}</strong>
            <p className="muted-text">
              {install.pending
                ? t('cloud.installWait')
                : canInstall
                  ? t('cloud.installInfo')
                  : t('cloud.manualInstall')}
            </p>
            {canInstall && <code>{cli.installCommand}</code>}
            {!install.pending && (
              <div className="cloud-row">
                <button
                  className={canInstall ? 'btn-ghost btn-sm' : 'btn-secondary btn-sm'}
                  onClick={() => void help.run(() => openExternalUrl(source.install))}
                >
                  <ExternalLink size={13} /> {t('cloud.installGuide')}
                </button>
                <button className="btn-ghost btn-sm" onClick={recheck}>
                  <RefreshCw size={13} /> {t('cloud.recheck')}
                </button>
              </div>
            )}
          </div>
        )}
        {install.error && !cli?.installed && (
          <InlineBanner tone="error">
            {t('cloud.installFailed')}
            <details>
              <summary>{t('cloud.showError')}</summary>
              {install.error}
            </details>
          </InlineBanner>
        )}
        {help.error && <InlineBanner tone="error">{help.error}</InlineBanner>}
        {cli?.installed && (
          <>
            <details className="cloud-help" open={justInstalled}>
              <summary>{t('cloud.loginGuide')}</summary>
              <p>{provider === 'aliyun_ecs' ? t('cloud.loginAliyun') : t('cloud.loginHelp')}</p>
              <div className="cloud-row">
                {provider === 'aliyun_ecs' && (
                  <>
                    <code>{ALIYUN_LOGIN}</code>
                    <button
                      className="btn-secondary btn-sm"
                      onClick={() =>
                        void help.run(async () => {
                          await clipboardWriteText(ALIYUN_LOGIN);
                          setCopied(true);
                        })
                      }
                    >
                      {copied ? t('pane.copied') : t('ai.copyCommand')}
                    </button>
                  </>
                )}
                <button
                  className="btn-ghost btn-sm"
                  onClick={() => void help.run(() => openExternalUrl(source.login))}
                >
                  <ExternalLink size={13} /> {t('cloud.loginDocs')}
                </button>
              </div>
            </details>
            <form id={`${baseId}-discover`} onSubmit={handleDiscover} className="cloud-fields">
              {provider !== 'gcp_iap' && provider !== 'hetzner' && (
                <div className="form-row" style={{ margin: 0 }}>
                  <label htmlFor={`${baseId}-region`}>{t('cloud.regionLabel')}</label>
                  {provider === 'aliyun_ecs' && (
                    <select
                      id={`${baseId}-region`}
                      value={customRegion ? 'custom' : region}
                      disabled={busy}
                      onChange={(e) => {
                        clearPreview();
                        setCustomRegion(e.target.value === 'custom');
                        setRegion(e.target.value === 'custom' ? '' : e.target.value);
                      }}
                    >
                      <option value="">{t('cloud.regionDefault')}</option>
                      <option value="cn-hangzhou">{t('cloud.hangzhou')}</option>
                      <option value="cn-shanghai">{t('cloud.shanghai')}</option>
                      <option value="cn-beijing">{t('cloud.beijing')}</option>
                      <option value="cn-shenzhen">{t('cloud.shenzhen')}</option>
                      <option value="custom">{t('cloud.regionCustom')}</option>
                    </select>
                  )}
                  {(provider !== 'aliyun_ecs' || customRegion) && (
                    <input
                      id={`${baseId}-${customRegion ? 'custom-region' : 'region'}`}
                      aria-label={customRegion ? t('cloud.regionCustom') : undefined}
                      className="ui-input ui-input-sm mono-xs"
                      value={region}
                      required={customRegion}
                      disabled={busy}
                      onChange={(e) => {
                        clearPreview();
                        setRegion(e.target.value);
                      }}
                      placeholder={
                        customRegion ? t('cloud.regionCustom') : t('cloud.regionDefault')
                      }
                    />
                  )}
                </div>
              )}

              {provider !== 'gcp_iap' && provider !== 'hetzner' && (
                <div className="form-row" style={{ margin: 0 }}>
                  <label htmlFor={`${baseId}-profile`}>{t('cloud.profileLabel')}</label>
                  <input
                    id={`${baseId}-profile`}
                    className="ui-input ui-input-sm mono-xs"
                    value={profile}
                    disabled={busy}
                    onChange={(e) => {
                      clearPreview();
                      setProfile(e.target.value);
                    }}
                    placeholder={t('cloud.profileHint')}
                  />
                </div>
              )}

              {provider === 'gcp_iap' && (
                <div className="form-row" style={{ margin: 0 }}>
                  <label htmlFor={`${baseId}-project`}>{t('cloud.projectLabel')}</label>
                  <input
                    id={`${baseId}-project`}
                    className="ui-input ui-input-sm mono-xs"
                    value={project}
                    disabled={busy}
                    onChange={(e) => {
                      clearPreview();
                      setProject(e.target.value);
                    }}
                    placeholder="my-prod-project"
                  />
                </div>
              )}
            </form>
            {(provider === 'aws_ssm' || provider === 'gcp_iap') && (
              <div className="cloud-row">
                <Switch
                  checked={usePrivateTunnel}
                  disabled={busy}
                  ariaLabel={t('cloud.usePrivateTunnel')}
                  onChange={(next) => {
                    clearPreview();
                    setUsePrivateTunnel(next);
                  }}
                />
                <span>{t('cloud.usePrivateTunnel')}</span>
              </div>
            )}
            <p className="muted-text">{t('cloud.importSubtitle')}</p>
          </>
        )}

        {(discoverAction.error || importAction.error) && (
          <InlineBanner tone="error">{discoverAction.error || importAction.error}</InlineBanner>
        )}

        {discovery && !discovery.cliAvailable && (
          <InlineBanner tone="warn">
            {t('cloud.cliUnavailable')}{' '}
            <button className="btn-secondary btn-sm" onClick={recheck}>
              {t('cloud.recheck')}
            </button>
          </InlineBanner>
        )}
        {discovery?.cliAvailable &&
          discovery.warnings.map((w, idx) => (
            <InlineBanner key={idx} tone="warn">
              {w}
            </InlineBanner>
          ))}
        {discovery?.cliAvailable && !discovery.warnings.length && !discovery.instances.length && (
          <div className="empty-state muted-text">{t('cloud.noInstances')}</div>
        )}
        {!!discovery?.instances.length && (
          <>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() =>
                    setSelectedIds(new Set(filteredInstances.map((i) => i.instanceId)))
                  }
                >
                  {t('cloud.selectAll')}
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => setSelectedIds(new Set())}
                >
                  {t('cloud.selectNone')}
                </button>
                <span className="mini-tag">
                  {selectedItems.length} / {discovery.instances.length}
                </span>
              </div>
              <input
                aria-label={t('cloud.filter')}
                className="ui-input ui-input-sm"
                style={{ width: 240, maxWidth: '100%' }}
                placeholder={t('cloud.filter')}
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
              />
            </div>

            <div
              style={{
                maxHeight: 240,
                overflowY: 'auto',
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
                paddingRight: 2,
              }}
            >
              {filteredInstances.map((item) => {
                const checked = selectedIds.has(item.instanceId);
                const previous = existing.get(item.instanceId);
                const changed = previous !== undefined && previous !== item.address;
                return (
                  <label
                    key={item.instanceId}
                    className="entity-card"
                    style={{
                      cursor: 'pointer',
                      alignItems: 'flex-start',
                      gap: 10,
                      padding: '8px 10px',
                    }}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleItem(item.instanceId)}
                      style={{ marginTop: 3 }}
                    />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 6,
                          flexWrap: 'wrap',
                        }}
                      >
                        <strong>{item.name}</strong>
                        <span className="mini-tag">
                          {changed
                            ? t('cloud.changedHost')
                            : previous
                              ? t('cloud.existingHost')
                              : t('cloud.newHost')}
                        </span>
                        <span className="mini-tag mono-xs">{item.instanceId}</span>
                        <EnvironmentBadge env={item.inferredEnvironment} t={t} />
                        {item.inferredEnvironment === 'prod' && (
                          <span className="mini-tag" style={{ color: 'var(--ui-warn)' }}>
                            <ShieldCheck size={10} style={{ marginRight: 2 }} />
                            {t('cloud.guarded')}
                          </span>
                        )}
                        {item.regionOrZone && (
                          <span className="mini-tag mono-xs">{item.regionOrZone}</span>
                        )}
                      </div>
                      <div className="mono-xs muted-text" style={{ marginTop: 2 }}>
                        {changed && `${previous} → `}
                        {item.address}
                        {item.privateIp &&
                          item.privateIp !== item.address &&
                          ` · ${t('cloud.private')} ${item.privateIp}`}
                        {item.publicIp &&
                          item.publicIp !== item.address &&
                          ` · ${t('cloud.public')} ${item.publicIp}`}
                      </div>
                      {item.recommendedProxyCommand && (
                        <div
                          className="mono-xs muted-text"
                          style={{
                            marginTop: 2,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                          title={item.recommendedProxyCommand}
                        >
                          ProxyCommand: {item.recommendedProxyCommand}
                        </div>
                      )}
                    </div>
                  </label>
                );
              })}
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                gap: 8,
                paddingTop: 8,
                borderTop: '1px solid var(--ui-border)',
              }}
            >
              <div className="form-row" style={{ margin: 0 }}>
                <label htmlFor={`${baseId}-group`}>{t('cloud.groupNameLabel')}</label>
                <input
                  id={`${baseId}-group`}
                  className="ui-input ui-input-sm"
                  value={groupName}
                  disabled={busy}
                  onChange={(e) => setGroupName(e.target.value)}
                />
              </div>
              <div className="form-row" style={{ margin: 0 }}>
                <label htmlFor={`${baseId}-user`}>{t('cloud.defaultUserLabel')}</label>
                <input
                  id={`${baseId}-user`}
                  className="ui-input ui-input-sm mono-xs"
                  value={defaultUsername}
                  disabled={busy}
                  onChange={(e) => setDefaultUsername(e.target.value)}
                  placeholder="ubuntu / ec2-user"
                />
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Switch
                  checked={groupByEnvironment}
                  ariaLabel={t('cloud.groupByEnv')}
                  onChange={setGroupByEnvironment}
                />
                <span style={{ fontSize: 12 }}>{t('cloud.groupByEnv')}</span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Switch
                  checked={applyRecommendedProxyCommand}
                  ariaLabel={t('cloud.applyProxyCmd')}
                  onChange={setApplyRecommendedProxyCommand}
                />
                <span style={{ fontSize: 12 }}>{t('cloud.applyProxyCmd')}</span>
              </div>
            </div>
          </>
        )}
      </div>

      <div className="modal-footer cloud-footer">
        <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
          {install.pending ? t('pane.close') : t('auth.cancel')}
        </button>
        {(canInstall || install.pending) && (
          <button
            className="btn-primary"
            disabled={install.pending}
            onClick={() =>
              void install.run(async () => {
                setCli(await installCloudCli(provider));
                setJustInstalled(true);
              })
            }
          >
            {install.pending ? <RefreshCw className="spin" size={14} /> : <Download size={14} />}
            {install.pending ? t('cloud.installing') : t('cloud.install').replace('{tool}', tool)}
          </button>
        )}
        {cli?.installed && (
          <button
            type="submit"
            form={`${baseId}-discover`}
            className={discovery?.instances.length ? 'btn-secondary' : 'btn-primary'}
            disabled={busy}
          >
            <RefreshCw
              size={13}
              className={discoverAction.pending ? 'spin' : ''}
              aria-hidden="true"
            />
            {discoverAction.pending ? t('cloud.discovering') : t('cloud.discoverBtn')}
          </button>
        )}
        {!!discovery?.instances.length && (
          <button
            className="btn-primary"
            disabled={busy || selectedItems.length === 0}
            onClick={handleImport}
          >
            {importAction.pending
              ? t('cloud.importing')
              : `${t('cloud.importSubmit')} (${selectedItems.length})`}
          </button>
        )}
      </div>
    </Dialog>
  );
};
