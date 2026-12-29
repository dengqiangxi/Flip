// @vitest-environment jsdom
import React, { useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { AppSettings, IcloudSyncStatus, TeamCatalogSourceRecord } from '../types';

vi.mock('../lib/ipc', () => ({
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  icloudSyncClearPassphrase: vi.fn().mockResolvedValue(undefined),
  icloudSyncNow: vi.fn(),
  icloudSyncPull: vi.fn(),
  icloudSyncPush: vi.fn(),
  icloudSyncSetPassphrase: vi.fn().mockResolvedValue(undefined),
  icloudSyncStatus: vi.fn(),
  listGroups: vi.fn().mockResolvedValue([
    {
      id: 'grp-prod',
      label: 'Production',
      parentGroupId: null,
      sshConfig: {},
      environment: 'prod',
      protectionMode: 'guarded',
      hasProxyPassword: false,
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-01-01T00:00:00Z',
    },
  ]),
  pickLocalPath: vi.fn().mockResolvedValue(null),
  syncClearTransportSecret: vi.fn().mockResolvedValue(undefined),
  syncSetTransportSecret: vi.fn().mockResolvedValue(undefined),
  syncTestTransport: vi.fn(),
  teamCatalogApplySync: vi.fn(),
  teamCatalogDeleteSource: vi.fn().mockResolvedValue(true),
  teamCatalogExportSnapshot: vi.fn(),
  teamCatalogListSources: vi.fn(),
  teamCatalogPreviewSync: vi.fn(),
  teamCatalogSaveSource: vi.fn(),
}));

import {
  clipboardWriteText,
  icloudSyncStatus,
  syncSetTransportSecret,
  syncTestTransport,
  teamCatalogApplySync,
  teamCatalogExportSnapshot,
  teamCatalogListSources,
  teamCatalogPreviewSync,
  teamCatalogSaveSource,
} from '../lib/ipc';
import { DEFAULT_ICLOUD_SYNC_SETTINGS, SyncSettingsPanel } from './SyncSettingsPanel';

const t = createTranslator('en');

function makeStatus(overrides: Partial<IcloudSyncStatus> = {}): IcloudSyncStatus {
  return {
    enabled: true,
    transport: 'folder',
    locationLabel: '~/FlipSync/flip-sync.flip',
    folderPath: '~/FlipSync',
    icloudDriveAvailable: false,
    folderExists: true,
    remoteBundleExists: false,
    remoteBundleBytes: 0,
    remoteBundleSha256: null,
    remoteUpdatedAt: null,
    hasSyncPassphrase: true,
    hasTransportSecret: false,
    vaultUnlocked: true,
    lastSyncAt: null,
    lastSyncStatus: null,
    lastBundleSha256: null,
    ...overrides,
  };
}

const SAMPLE_SOURCE: TeamCatalogSourceRecord = {
  id: 'src-1',
  name: 'SRE Prod Catalog',
  repoUrl: 'git@github.com:acme/sre-catalog.git',
  branch: 'main',
  filePath: 'flip-team-catalog.json',
  sshKeyPath: null,
  username: null,
  hasToken: false,
  autoRefresh: false,
  lastCommitSha: 'abcdef123456',
  lastSyncedAt: '2026-12-29T00:00:00Z',
  lastStatus: 'ok',
  syncedGroupCount: 2,
  syncedHostCount: 8,
  createdAt: '2026-12-01T00:00:00Z',
  updatedAt: '2026-12-29T00:00:00Z',
};

const Harness: React.FC<{
  initial?: Partial<AppSettings>;
  onCommitSpy?: (next: AppSettings) => void;
  onDataImportedSpy?: () => void;
}> = ({ initial, onCommitSpy, onDataImportedSpy }) => {
  const base = {
    icloudSync: { ...DEFAULT_ICLOUD_SYNC_SETTINGS },
    ...initial,
  } as AppSettings;
  const [settings, setSettings] = useState<AppSettings>(base);
  const [draft, setDraft] = useState<AppSettings>(base);
  return (
    <SyncSettingsPanel
      draft={draft}
      settings={settings}
      setDraft={setDraft}
      onCommitSettings={async (next) => {
        onCommitSpy?.(next);
        setSettings(next);
        setDraft(next);
      }}
      onDataImported={async () => {
        onDataImportedSpy?.();
      }}
      t={t}
    />
  );
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(icloudSyncStatus).mockResolvedValue(makeStatus());
  vi.mocked(teamCatalogListSources).mockResolvedValue([SAMPLE_SOURCE]);
});

afterEach(() => {
  cleanup();
});

describe('SyncSettingsPanel', () => {
  it('switches transports (Folder -> Git -> WebDAV -> S3), saves Vault secret, and tests connection', async () => {
    const onCommitSpy = vi.fn();
    vi.mocked(syncTestTransport).mockResolvedValue({
      ok: true,
      transport: 'git',
      locationLabel: 'git@github.com:acme/flip-vault.git [main:flip-sync.flip]',
      remoteBundleExists: true,
      remoteBundleBytes: 2048,
      remoteBundleSha256: 'deadbeef01234567',
      latencyMs: 42,
      message: 'Connected to Git repository (remote bundle found)',
    });

    render(<Harness onCommitSpy={onCommitSpy} />);

    // Initially on folder transport with remoteBundleExists=false -> Pull is disabled
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Pull & Merge' })).toHaveProperty('disabled', true);
    });

    // Switch to Git transport
    vi.mocked(icloudSyncStatus).mockResolvedValue(
      makeStatus({ transport: 'git', locationLabel: 'git@github.com:acme/flip-vault.git' }),
    );
    fireEvent.click(screen.getByRole('radio', { name: 'Private Git Repo' }));

    await waitFor(() => {
      expect(onCommitSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          icloudSync: expect.objectContaining({ transport: 'git' }),
        }),
      );
    });

    // Pull is enabled for non-folder transports even before remote probe
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Pull & Merge' })).toHaveProperty('disabled', false);
    });

    // Fill Git repo URL and save HTTPS PAT into Vault
    fireEvent.change(screen.getByLabelText('Private Git Repository URL (HTTPS or SSH)'), {
      target: { value: 'https://github.com/acme/flip-vault.git' },
    });
    fireEvent.change(screen.getByLabelText('HTTPS Access Token (PAT, stored in local Vault only)'), {
      target: { value: 'ghp_super_secret_token' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save Credential' }));

    await waitFor(() => {
      expect(syncSetTransportSecret).toHaveBeenCalledWith('git', 'ghp_super_secret_token');
    });

    // Run Test Connection
    fireEvent.click(screen.getByRole('button', { name: 'Test Connection' }));
    await waitFor(() => {
      expect(syncTestTransport).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Connected to Git repository/)).toBeTruthy();
      expect(screen.getByText(/42 ms/)).toBeTruthy();
    });

    // Switch to WebDAV and S3 and verify contextual fields render
    fireEvent.click(screen.getByRole('radio', { name: 'WebDAV / NAS' }));
    await waitFor(() => {
      expect(screen.getByLabelText('WebDAV Base URL (HTTPS or loopback)')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('radio', { name: 'S3 / R2 / MinIO' }));
    await waitFor(() => {
      expect(screen.getByLabelText('Bucket Name')).toBeTruthy();
      expect(screen.getByLabelText('Access Key ID')).toBeTruthy();
    });
  });

  it('supports Git Team Catalog subscribe, preview diff, apply sync, and zero-secret JSON export', async () => {
    const onDataImportedSpy = vi.fn();
    vi.mocked(teamCatalogSaveSource).mockResolvedValue({
      ...SAMPLE_SOURCE,
      id: 'src-2',
      name: 'Staging Catalog',
      repoUrl: 'git@github.com:acme/staging.git',
    });
    vi.mocked(teamCatalogPreviewSync).mockResolvedValue({
      sourceId: 'src-1',
      sourceName: 'SRE Prod Catalog',
      catalogName: 'SRE Prod',
      commitSha: '998877665544',
      groupsToAdd: ['Edge'],
      groupsToUpdate: ['Production'],
      hostsToAdd: ['edge-01'],
      hostsToUpdate: ['api-01'],
      hostsToRemove: ['legacy-01'],
      knowledgeToUpsert: 2,
      warnings: [],
    });
    vi.mocked(teamCatalogApplySync).mockResolvedValue({
      sourceId: 'src-1',
      catalogName: 'SRE Prod',
      commitSha: '998877665544',
      groupsAdded: 1,
      groupsUpdated: 1,
      hostsAdded: 1,
      hostsUpdated: 1,
      hostsRemoved: 1,
      knowledgeUpserted: 2,
      warnings: [],
      syncedAt: '2026-12-29T06:00:00Z',
    });
    vi.mocked(teamCatalogExportSnapshot).mockResolvedValue({
      catalogName: 'Team Infrastructure Catalog',
      groupCount: 1,
      hostCount: 3,
      knowledgeCount: 2,
      redactedFieldCount: 1,
      json: '{"schemaVersion":1,"catalogName":"Team Infrastructure Catalog","groups":[],"hosts":[]}',
    });

    render(<Harness onDataImportedSpy={onDataImportedSpy} />);

    await waitFor(() => {
      expect(screen.getByText('SRE Prod Catalog')).toBeTruthy();
    });

    // Preview diff
    fireEvent.click(screen.getByRole('button', { name: 'Preview Changes' }));
    await waitFor(() => {
      expect(teamCatalogPreviewSync).toHaveBeenCalledWith('src-1');
      expect(screen.getByText(/\+ edge-01/)).toBeTruthy();
      expect(screen.getByText(/- legacy-01/)).toBeTruthy();
    });

    // Enable pruneRemoved and apply sync
    fireEvent.click(screen.getByLabelText('Prune hosts removed from remote catalog'));
    fireEvent.click(screen.getByRole('button', { name: 'Apply Sync' }));
    await waitFor(() => {
      expect(teamCatalogApplySync).toHaveBeenCalledWith('src-1', true);
      expect(onDataImportedSpy).toHaveBeenCalledTimes(1);
    });

    // Add a new catalog subscription
    const catalogNameInputs = screen.getAllByLabelText('Catalog Name');
    fireEvent.change(catalogNameInputs[0], { target: { value: 'Staging Catalog' } });
    fireEvent.change(screen.getByLabelText('Private Git Repository URL'), {
      target: { value: 'git@github.com:acme/staging.git' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save Subscription' }));

    await waitFor(() => {
      expect(teamCatalogSaveSource).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Staging Catalog',
          repoUrl: 'git@github.com:acme/staging.git',
          branch: 'main',
          filePath: 'flip-team-catalog.json',
        }),
      );
    });

    // Export sanitized JSON and copy
    fireEvent.click(screen.getByRole('button', { name: 'Generate Sanitized JSON' }));
    await waitFor(() => {
      expect(teamCatalogExportSnapshot).toHaveBeenCalledWith('Team Infrastructure Catalog', null);
      expect(screen.getByText(/Auto-redacted fields: 1/)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Copy JSON' }));
    await waitFor(() => {
      expect(clipboardWriteText).toHaveBeenCalledWith(
        '{"schemaVersion":1,"catalogName":"Team Infrastructure Catalog","groups":[],"hosts":[]}',
      );
    });
  });
});
