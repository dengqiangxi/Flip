import React, { useId, useMemo, useState } from 'react';
import { Cloud, RefreshCw, ShieldCheck, X } from 'lucide-react';
import type {
  CloudDiscoveryResult,
  CloudImportResult,
  CloudInstanceItem,
  CloudProviderKind,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { useAsyncAction } from '../lib/actionGuard';
import { cloudDiscoverInstances, cloudImportInstances } from '../lib/ipc';
import { Dialog } from './ui/Dialog';
import { IconButton, InlineBanner, Segmented, Switch } from './ui/Controls';

interface CloudImportModalProps {
  open: boolean;
  onClose: () => void;
  onImported: (result: CloudImportResult) => void;
  t: (key: I18nKey) => string;
}

const PROVIDER_OPTIONS: Array<{ value: CloudProviderKind; label: string; defaultGroup: string }> = [
  { value: 'aws_ssm', label: 'AWS EC2 (SSM)', defaultGroup: 'AWS EC2' },
  { value: 'gcp_iap', label: 'GCP (IAP)', defaultGroup: 'GCP Compute' },
  { value: 'hetzner', label: 'Hetzner', defaultGroup: 'Hetzner Cloud' },
  { value: 'aliyun_ecs', label: 'Aliyun ECS', defaultGroup: 'Alibaba Cloud ECS' },
  { value: 'tencent_cvm', label: 'Tencent CVM', defaultGroup: 'Tencent Cloud CVM' },
];

export const CloudImportModal: React.FC<CloudImportModalProps> = ({
  open,
  onClose,
  onImported,
  t,
}) => {
  const baseId = useId();
  const [provider, setProvider] = useState<CloudProviderKind>('aws_ssm');
  const [region, setRegion] = useState('');
  const [profile, setProfile] = useState('');
  const [project, setProject] = useState('');
  const [usePrivateTunnel, setUsePrivateTunnel] = useState(true);
  const [discovery, setDiscovery] = useState<CloudDiscoveryResult | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [groupName, setGroupName] = useState('AWS EC2');
  const [groupByEnvironment, setGroupByEnvironment] = useState(true);
  const [defaultUsername, setDefaultUsername] = useState('');
  const [applyRecommendedProxyCommand, setApplyRecommendedProxyCommand] = useState(true);
  const [filterText, setFilterText] = useState('');

  const discoverAction = useAsyncAction({ key: 'cloud-discover' });
  const importAction = useAsyncAction({ key: 'cloud-import' });

  const handleProviderChange = (next: CloudProviderKind) => {
    setProvider(next);
    setDiscovery(null);
    setSelectedIds(new Set());
    const opt = PROVIDER_OPTIONS.find((o) => o.value === next);
    if (opt) setGroupName(opt.defaultGroup);
    discoverAction.clearError();
    importAction.clearError();
  };

  const handleDiscover = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    importAction.clearError();
    void discoverAction.run(async () => {
      const res = await cloudDiscoverInstances({
        provider,
        region: region.trim() || null,
        profile: profile.trim() || null,
        project: project.trim() || null,
        usePrivateTunnel,
      });
      setDiscovery(res);
      setSelectedIds(new Set(res.instances.map((item) => item.instanceId)));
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
    if (selectedItems.length === 0) return;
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

  const busy = discoverAction.pending || importAction.pending;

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

      <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <p className="muted-text" style={{ margin: 0, fontSize: 12 }}>
          {t('cloud.importSubtitle')}
        </p>

        <div>
          <Segmented<CloudProviderKind>
            value={provider}
            options={PROVIDER_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
            onChange={handleProviderChange}
          />
        </div>

        <form
          onSubmit={handleDiscover}
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
            gap: 8,
            alignItems: 'end',
          }}
        >
          {provider !== 'gcp_iap' && provider !== 'hetzner' && (
            <div className="form-row" style={{ margin: 0 }}>
              <label htmlFor={`${baseId}-region`}>{t('cloud.regionLabel')}</label>
              <input
                id={`${baseId}-region`}
                className="ui-input ui-input-sm mono-xs"
                value={region}
                disabled={busy}
                onChange={(e) => setRegion(e.target.value)}
                placeholder={
                  provider === 'aws_ssm'
                    ? 'ap-southeast-1'
                    : provider === 'aliyun_ecs'
                      ? 'cn-hangzhou'
                      : 'ap-singapore'
                }
              />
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
                onChange={(e) => setProfile(e.target.value)}
                placeholder="default"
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
                onChange={(e) => setProject(e.target.value)}
                placeholder="my-prod-project"
              />
            </div>
          )}

          <div>
            <button type="submit" className="btn-primary btn-sm" disabled={busy}>
              <RefreshCw
                size={13}
                className={discoverAction.pending ? 'spin' : ''}
                aria-hidden="true"
              />
              <span style={{ marginLeft: 5 }}>
                {discoverAction.pending ? t('cloud.discovering') : t('cloud.discoverBtn')}
              </span>
            </button>
          </div>
        </form>

        {(provider === 'aws_ssm' || provider === 'gcp_iap') && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Switch
              checked={usePrivateTunnel}
              ariaLabel={t('cloud.usePrivateTunnel')}
              onChange={setUsePrivateTunnel}
            />
            <span style={{ fontSize: 12 }}>{t('cloud.usePrivateTunnel')}</span>
          </div>
        )}

        {(discoverAction.error || importAction.error) && (
          <InlineBanner tone="error">
            {discoverAction.error || importAction.error}
          </InlineBanner>
        )}

        {discovery && !discovery.cliAvailable && (
          <InlineBanner tone="warn">
            {t('cloud.cliUnavailable')} (<code>{discovery.cliBinary}</code>)
          </InlineBanner>
        )}

        {discovery?.warnings.map((w, idx) => (
          <InlineBanner key={idx} tone="warn">
            {w}
          </InlineBanner>
        ))}

        {!discovery ? (
          <div className="empty-state muted-text" style={{ padding: 20 }}>
            {t('cloud.emptyHint')}
          </div>
        ) : discovery.instances.length === 0 ? (
          <div className="empty-state muted-text" style={{ padding: 20 }}>
            {t('cloud.noInstances')}
          </div>
        ) : (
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
                aria-label="Filter discovered cloud instances"
                className="ui-input ui-input-sm"
                style={{ maxWidth: 220 }}
                placeholder="Filter name / ID / tag…"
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
                        <span className="mini-tag mono-xs">{item.instanceId}</span>
                        <span className="pill-badge">{item.inferredEnvironment.toUpperCase()}</span>
                        {item.inferredEnvironment === 'prod' && (
                          <span className="mini-tag" style={{ color: 'var(--ui-warn)' }}>
                            <ShieldCheck size={10} style={{ marginRight: 2 }} />
                            guarded
                          </span>
                        )}
                        {item.regionOrZone && (
                          <span className="mini-tag mono-xs">{item.regionOrZone}</span>
                        )}
                      </div>
                      <div className="mono-xs muted-text" style={{ marginTop: 2 }}>
                        addr: {item.address}
                        {item.privateIp ? ` · priv: ${item.privateIp}` : ''}
                        {item.publicIp ? ` · pub: ${item.publicIp}` : ''}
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

      <div className="modal-footer">
        <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
          {t('auth.cancel')}
        </button>
        <button
          type="button"
          className="btn-primary"
          disabled={busy || selectedItems.length === 0}
          onClick={handleImport}
        >
          {importAction.pending
            ? t('cloud.importing')
            : `${t('cloud.importSubmit')} (${selectedItems.length})`}
        </button>
      </div>
    </Dialog>
  );
};
