// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { AppSettings } from '../types';

vi.mock('../lib/ipc', () => ({
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  deleteNamedSecret: vi.fn().mockResolvedValue(undefined),
  listGroups: vi.fn().mockResolvedValue([]),
  listHosts: vi.fn().mockResolvedValue([]),
  listSecretNames: vi.fn().mockResolvedValue([]),
  mcpApplyClientConfig: vi.fn(),
  mcpClearAuditLogs: vi.fn().mockResolvedValue(undefined),
  mcpDeleteServer: vi.fn().mockResolvedValue(undefined),
  mcpExportServersJson: vi.fn().mockResolvedValue('{}'),
  mcpGenerateClientConfig: vi.fn().mockResolvedValue({
    client: 'claude',
    targetFileHint: '~/Library/Application Support/Claude/claude_desktop_config.json',
    commandResolved: 'flip',
    snippet: '{"mcpServers":{"flip":{"command":"flip","args":["mcp","serve","--stdio"]}}}',
    notes: [],
  }),
  mcpGetStatus: vi.fn().mockResolvedValue({
    enabled: true,
    running: true,
    port: 49152,
    controlPath: '/tmp/flip/control.json',
    activeClients: 1,
    token: 'tok-1234567890',
  }),
  mcpHealthCheckServer: vi.fn(),
  mcpImportServersJson: vi.fn(),
  mcpInspectClientConfigs: vi.fn(),
  mcpListAuditLogs: vi.fn().mockResolvedValue([]),
  mcpListClients: vi.fn(),
  mcpListServers: vi.fn().mockResolvedValue([]),
  mcpPreviewClientConfigApply: vi.fn(),
  mcpRevokeClient: vi.fn().mockResolvedValue(undefined),
  mcpSaveServer: vi.fn(),
  mcpTestHandshake: vi.fn(),
  mcpUpdateClientPolicy: vi.fn().mockResolvedValue({}),
  mcpUpdateClientScopes: vi.fn().mockResolvedValue(undefined),
  setNamedSecret: vi.fn().mockResolvedValue(undefined),
}));

import {
  mcpApplyClientConfig,
  mcpInspectClientConfigs,
  mcpListClients,
  mcpPreviewClientConfigApply,
  mcpTestHandshake,
  mcpUpdateClientPolicy,
  mcpUpdateClientScopes,
} from '../lib/ipc';
import { McpSettingsPanel } from './McpSettingsPanel';

const t = createTranslator('en');

const BASE_SETTINGS = {
  mcp: {
    serverEnabled: true,
    autoLaunch: false,
    approvalTimeoutSecs: 60,
    maxOutputLines: 2000,
    maxOutputBytes: 262144,
    maxSftpReadBytes: 1048576,
    commandTimeoutSecs: 30,
    exposeConfigTools: false,
    approvalPolicy: 'smart',
    autoSplitSameGroup: true,
  },
} as unknown as AppSettings;

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(mcpInspectClientConfigs).mockResolvedValue([
    {
      client: 'cursor',
      displayName: 'Cursor',
      configPath: '/home/dev/.cursor/mcp.json',
      configExists: true,
      clientDetected: true,
      status: 'not_configured',
      currentCommand: null,
      recommendedCommand: 'flip',
      canAutoApply: true,
      warning: null,
    },
  ]);
  vi.mocked(mcpListClients).mockResolvedValue([
    {
      id: 'client-1',
      clientName: 'Cursor',
      clientFingerprint: 'abcdef1234567890abcdef1234567890',
      scopes: ['hosts:read', 'sessions:read'],
      grantedAt: '2026-12-29T00:00:00Z',
      lastUsedAt: '2026-12-29T00:00:00Z',
      revokedAt: null,
      policy: { prodAccess: 'approve', targetScopeMode: 'all', allowLocalSessions: true },
      policyCorrupted: false,
    },
  ]);
});

afterEach(() => {
  cleanup();
});

describe('McpSettingsPanel auto-config, handshake self-test, and policy presets', () => {
  it('previews unified diff and applies client config with backup notice', async () => {
    vi.mocked(mcpPreviewClientConfigApply).mockResolvedValueOnce({
      client: 'cursor',
      displayName: 'Cursor',
      configPath: '/home/dev/.cursor/mcp.json',
      action: 'install',
      changed: true,
      fileExisted: true,
      beforeContent: '{}',
      afterContent: '{"mcpServers":{"flip":{"command":"flip","args":["mcp","serve","--stdio"]}}}',
      unifiedDiff: '--- a/mcp.json\n+++ b/mcp.json\n@@\n+"flip": {}',
      recommendedCommand: 'flip',
    });
    vi.mocked(mcpApplyClientConfig).mockResolvedValueOnce({
      client: 'cursor',
      configPath: '/home/dev/.cursor/mcp.json',
      action: 'install',
      applied: true,
      changed: true,
      backupPath: '/home/dev/.cursor/mcp.json.flip-bak.12345',
      status: {
        client: 'cursor',
        displayName: 'Cursor',
        configPath: '/home/dev/.cursor/mcp.json',
        configExists: true,
        clientDetected: true,
        status: 'configured',
        currentCommand: 'flip',
        recommendedCommand: 'flip',
        canAutoApply: true,
        warning: null,
      },
    });

    render(
      <McpSettingsPanel
        draft={BASE_SETTINGS}
        t={t}
        onCommitSettings={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const previewBtn = await screen.findByRole('button', { name: t('mcp.clientPreviewInstall') });
    fireEvent.click(previewBtn);

    const applyBtn = await screen.findByRole('button', { name: t('mcp.clientApplyConfirm') });
    fireEvent.click(applyBtn);

    await waitFor(() => {
      expect(vi.mocked(mcpApplyClientConfig)).toHaveBeenCalledWith('cursor', false);
    });
    expect(
      await screen.findByText(/mcp\.json\.flip-bak\.12345/),
    ).toBeTruthy();
  });

  it('runs live handshake self-test and applies policy preset to authorized client', async () => {
    vi.mocked(mcpTestHandshake).mockResolvedValueOnce({
      ok: true,
      serverEnabled: true,
      serverRunning: true,
      controlPort: 49152,
      controlPath: '/tmp/flip/control.json',
      serverVersion: '0.7.0',
      serverPid: 1234,
      resolvedCommand: 'flip',
      commandExecutable: true,
      latencyMs: 7,
      checks: [
        { id: 'loopback_handshake', label: 'Loopback Bearer Handshake', ok: true, detail: 'HTTP 200 OK' },
      ],
      summary: 'All MCP checks passed in 7ms',
    });

    render(
      <McpSettingsPanel
        draft={BASE_SETTINGS}
        t={t}
        onCommitSettings={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: t('mcp.handshakeTestBtn') }));
    expect(await screen.findByText(t('mcp.handshakePass'))).toBeTruthy();
    expect(screen.getByText(/HTTP 200 OK/)).toBeTruthy();

    // Apply "Read-Only Auditor" preset to Cursor client
    const presetBtn = await screen.findByRole('button', { name: t('mcp.presetReadonlyTitle') });
    fireEvent.click(presetBtn);

    await waitFor(() => {
      expect(vi.mocked(mcpUpdateClientScopes)).toHaveBeenCalledWith(
        'client-1',
        expect.arrayContaining(['hosts:read', 'sftp:read']),
      );
      expect(vi.mocked(mcpUpdateClientPolicy)).toHaveBeenCalledWith(
        'client-1',
        expect.objectContaining({
          prodAccess: 'readonly',
          autoApproveGroupIds: [],
          autoApproveHostIds: [],
        }),
      );
    });
  });
});
