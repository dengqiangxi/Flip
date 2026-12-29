// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { AppSettings, FaultHandoffBundle } from '../types';

vi.mock('../lib/ipc', () => ({
  aiExplainSelection: vi.fn(),
  aiGenerateCommand: vi.fn(),
  aiListBuiltinTools: vi.fn().mockResolvedValue([]),
  aiPreviewOutbound: vi.fn(),
  aiRunBuiltinTool: vi.fn(),
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  mcpCallExternalTool: vi.fn(),
  mcpListExternalTools: vi.fn().mockResolvedValue({ tools: [], errors: [] }),
  onAiStreamDelta: vi.fn().mockResolvedValue(() => {}),
}));

import {
  aiGenerateCommand,
  aiListBuiltinTools,
  aiPreviewOutbound,
  aiRunBuiltinTool,
  clipboardWriteText,
  mcpCallExternalTool,
} from '../lib/ipc';
import { AiAssistantModal } from './AiAssistantModal';

const t = createTranslator('en');

function makeSettings(aiEnabled: boolean): AppSettings {
  return {
    appearance: {
      themeId: 'flip-dark',
      language: 'en',
      fontFamily: 'monospace',
      fontSize: 13,
      lineHeight: 1.2,
      cursorStyle: 'block',
      cursorBlink: true,
      windowOpacity: 1,
    },
    terminal: {
      scrollback: 5000,
      copyOnSelect: false,
      rightClickPaste: false,
      confirmOnClose: true,
      bellMode: 'none',
      defaultShell: null,
      macOptionIsMeta: false,
      oscNotifications: false,
      idleSessionTimeoutMins: 0,
      commandBlockMinLines: 1,
    },
    ssh: {
      defaultPort: 22,
      keepaliveSecs: 30,
      strictHostKeyChecking: true,
      agentForwarding: false,
      compression: false,
      connectTimeoutSecs: 15,
    },
    ai: {
      enabled: aiEnabled,
      provider: 'openai',
      endpointUrl: 'https://api.openai.com/v1',
      model: 'gpt-4o-mini',
      hasApiKey: true,
      timeoutSecs: 30,
      enableExternalMcpTools: false,
    },
    sftp: {
      showHidden: false,
      confirmDelete: true,
      defaultLocalDir: null,
      maxConcurrentTransfers: 2,
    },
    shortcuts: {},
    customLenses: [],
  } as unknown as AppSettings;
}

const sampleHandoff: FaultHandoffBundle = {
  sourceKind: 'cluster_task',
  title: 'Cluster task failure',
  suggestedQuestion: 'Why did web-01 fail?',
  contextText: 'Host web-01 failed',
  markdown: '# Fault Handoff\nHost web-01 failed',
  exactOsc: false,
  outputTruncated: false,
  outputEvicted: false,
  altScreen: false,
  privateSession: false,
  includedOpsKnowledge: false,
  redactionHits: [],
  byteLen: 36,
};

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe('AiAssistantModal clipboard error feedback', () => {
  it('surfaces clipboardWriteText errors when copying fault handoff markdown with AI disabled', async () => {
    vi.mocked(clipboardWriteText).mockRejectedValueOnce({
      code: 'E_CLIPBOARD',
      detail: 'Clipboard access denied',
    });

    render(
      <AiAssistantModal
        open={true}
        settings={makeSettings(false)}
        activeSession={null}
        initialHandoff={sampleHandoff}
        t={t}
        onClose={vi.fn()}
        onOpenAiSettings={vi.fn()}
        onInsertCommand={vi.fn()}
        onGrabSelection={() => ''}
        onGrabLastOutput={() => ''}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: t('ai.copyFaultContext') }));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Clipboard access denied');
  });

  it('surfaces clipboardWriteText errors when copying a generated command and clears error on retry success', async () => {
    vi.mocked(aiPreviewOutbound).mockResolvedValueOnce({
      mode: 'generate',
      provider: 'openai',
      model: 'gpt-4o-mini',
      endpointUrl: 'https://api.openai.com/v1',
      userMessage: 'list disks',
      contextSummary: 'host=web-01',
      hadSecrets: false,
      manualUnredacted: false,
      redactionHits: [],
      confirmationToken: 'tok-1',
      payloadSha256: 'sha-1',
      expiresInSecs: 300,
    });
    vi.mocked(aiGenerateCommand).mockResolvedValueOnce({
      command: 'df -h',
      explanation: 'Show disk usage',
      isDangerous: false,
      dangerReason: null,
      suggestedToolCalls: [],
      contextSummary: 'host=web-01',
      model: 'gpt-4o-mini',
      provider: 'openai',
    });
    vi.mocked(clipboardWriteText).mockRejectedValueOnce(new Error('Clipboard unavailable'));

    render(
      <AiAssistantModal
        open={true}
        settings={makeSettings(true)}
        activeSession={null}
        t={t}
        onClose={vi.fn()}
        onOpenAiSettings={vi.fn()}
        onInsertCommand={vi.fn()}
        onGrabSelection={() => ''}
        onGrabLastOutput={() => ''}
      />,
    );

    const promptBox = screen.getByPlaceholderText(t('ai.promptPlaceholder'));
    fireEvent.change(promptBox, { target: { value: 'list disks' } });
    fireEvent.click(screen.getByRole('button', { name: t('ai.previewAndGenerateBtn') }));

    const confirmBtn = await screen.findByRole('button', { name: t('ai.previewConfirmSend') });
    fireEvent.click(confirmBtn);

    const copyBtn = await screen.findByRole('button', { name: t('ai.copyCommand') });
    fireEvent.click(copyBtn);

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Clipboard unavailable');

    // Retry succeeds -> error clears
    vi.mocked(clipboardWriteText).mockResolvedValueOnce(undefined);
    fireEvent.click(copyBtn);
    await waitFor(() => {
      expect(screen.queryByRole('alert')).toBeNull();
    });
  });

  it('allows switching AI provider profile in the modal header and forwards profileId on preview and generate', async () => {
    const settingsWithProfiles = makeSettings(true);
    settingsWithProfiles.ai = {
      ...settingsWithProfiles.ai!,
      profiles: [
        {
          id: 'prof-claude',
          name: 'Work Claude',
          provider: 'anthropic',
          baseUrl: 'https://api.anthropic.com',
          model: 'claude-3-5-sonnet-latest',
          apiKeySecretName: 'FLIP_AI_KEY_CLAUDE',
        },
      ],
      activeProfileId: null,
    };

    vi.mocked(aiPreviewOutbound).mockResolvedValueOnce({
      mode: 'generate',
      provider: 'anthropic',
      model: 'claude-3-5-sonnet-latest',
      endpointUrl: 'https://api.anthropic.com',
      userMessage: 'show open ports',
      contextSummary: 'OS=macOS',
      hadSecrets: false,
      manualUnredacted: false,
      redactionHits: [],
      confirmationToken: 'tok-claude',
      payloadSha256: 'sha-claude',
      expiresInSecs: 300,
    });
    vi.mocked(aiGenerateCommand).mockResolvedValueOnce({
      command: 'lsof -iTCP -sTCP:LISTEN',
      explanation: 'List listening TCP sockets',
      isDangerous: false,
      dangerReason: null,
      suggestedToolCalls: [],
      contextSummary: 'OS=macOS',
      model: 'claude-3-5-sonnet-latest',
      provider: 'anthropic',
    });

    render(
      <AiAssistantModal
        open={true}
        settings={settingsWithProfiles}
        activeSession={null}
        t={t}
        onClose={vi.fn()}
        onOpenAiSettings={vi.fn()}
        onInsertCommand={vi.fn()}
        onGrabSelection={() => ''}
        onGrabLastOutput={() => ''}
      />,
    );

    const select = screen.getByLabelText(t('ai.profileSwitch')) as HTMLSelectElement;
    fireEvent.change(select, { target: { value: 'prof-claude' } });
    expect(select.value).toBe('prof-claude');

    fireEvent.change(screen.getByPlaceholderText(t('ai.promptPlaceholder')), {
      target: { value: 'show open ports' },
    });
    fireEvent.click(screen.getByRole('button', { name: t('ai.previewAndGenerateBtn') }));

    const confirmBtn = await screen.findByRole('button', { name: t('ai.previewConfirmSend') });
    expect(vi.mocked(aiPreviewOutbound)).toHaveBeenCalledWith(
      expect.objectContaining({
        mode: 'generate',
        request: expect.objectContaining({ profileId: 'prof-claude' }),
      }),
    );

    fireEvent.click(confirmBtn);
    await waitFor(() =>
      expect(vi.mocked(aiGenerateCommand)).toHaveBeenCalledWith(
        expect.objectContaining({ profileId: 'prof-claude' }),
      ),
    );
  });

  it('routes __flip_local__ suggested tools to aiRunBuiltinTool and requires re-preview before resending', async () => {
    vi.mocked(aiListBuiltinTools).mockResolvedValue([
      {
        serverId: '__flip_local__',
        serverName: 'Flip Local (Read-Only)',
        toolName: 'get_host_stats',
        description: 'Collect live host stats',
        inputSchema: { type: 'object', properties: {} },
        readOnlyHint: true,
        destructiveHint: false,
      },
    ]);
    vi.mocked(aiPreviewOutbound).mockResolvedValue({
      mode: 'generate',
      provider: 'openai',
      model: 'gpt-4o-mini',
      endpointUrl: 'https://api.openai.com/v1',
      userMessage: 'preview payload',
      contextSummary: 'host=web-01',
      hadSecrets: false,
      manualUnredacted: false,
      redactionHits: [],
      confirmationToken: 'tok-local',
      payloadSha256: 'sha-local',
      expiresInSecs: 300,
    });
    vi.mocked(aiGenerateCommand).mockResolvedValueOnce({
      command: '',
      explanation: 'Need host stats first',
      isDangerous: false,
      dangerReason: null,
      suggestedToolCalls: [
        {
          serverId: '__flip_local__',
          serverName: 'Flip Local (Read-Only)',
          toolName: 'get_host_stats',
          arguments: {},
          reason: 'Check CPU and memory pressure',
        },
      ],
      contextSummary: 'host=web-01',
      model: 'gpt-4o-mini',
      provider: 'openai',
    });
    vi.mocked(aiRunBuiltinTool).mockResolvedValueOnce({
      serverId: '__flip_local__',
      serverName: 'Flip Local (Read-Only)',
      toolName: 'get_host_stats',
      isError: false,
      outputText: '{"cpuUsagePct": 88.2}',
      truncated: false,
      redacted: false,
      latencyMs: 42,
    });

    const sshSession: import('../types').SessionInfo = {
      sessionId: 'sess-ssh-1',
      kind: 'ssh',
      title: 'web-01',
      shell: '/bin/bash',
      cwd: '/srv/app',
      hostId: 'host-1',
      state: 'running',
      connectionStage: null,
      exitCode: null,
      error: null,
      errorPayload: null,
      negotiatedKex: null,
      autoReconnect: false,
      reconnectAttempt: 0,
      cols: 120,
      rows: 34,
      pid: null,
      shellIntegrationStatus: 'active',
      recordingLogId: null,
      createdAt: '2026-12-29T00:00:00Z',
      privateMode: false,
    };

    render(
      <AiAssistantModal
        open={true}
        settings={makeSettings(true)}
        activeSession={sshSession}
        t={t}
        onClose={vi.fn()}
        onOpenAiSettings={vi.fn()}
        onInsertCommand={vi.fn()}
        onGrabSelection={() => ''}
        onGrabLastOutput={() => ''}
      />,
    );

    await waitFor(() => expect(vi.mocked(aiListBuiltinTools)).toHaveBeenCalled());

    fireEvent.change(screen.getByPlaceholderText(t('ai.promptPlaceholder')), {
      target: { value: 'why is server slow?' },
    });
    fireEvent.click(screen.getByRole('button', { name: t('ai.previewAndGenerateBtn') }));
    fireEvent.click(await screen.findByRole('button', { name: t('ai.previewConfirmSend') }));

    const runLocalBtn = await screen.findByRole('button', { name: t('ai.builtinApproveRun') });
    fireEvent.click(runLocalBtn);

    await waitFor(() => {
      expect(vi.mocked(aiRunBuiltinTool)).toHaveBeenCalledWith({
        sessionId: 'sess-ssh-1',
        hostId: 'host-1',
        toolName: 'get_host_stats',
        args: {},
      });
    });
    expect(vi.mocked(mcpCallExternalTool)).not.toHaveBeenCalled();
    expect(await screen.findByText('{"cpuUsagePct": 88.2}')).toBeTruthy();

    // Clicking re-generate must open outbound preview again with toolResults attached (never bypass gate)
    fireEvent.click(screen.getByRole('button', { name: t('ai.mcpRegenerateWithTools') }));
    await waitFor(() => {
      expect(vi.mocked(aiPreviewOutbound)).toHaveBeenLastCalledWith(
        expect.objectContaining({
          mode: 'generate',
          request: expect.objectContaining({
            toolResults: expect.arrayContaining([
              expect.objectContaining({
                serverId: '__flip_local__',
                toolName: 'get_host_stats',
                outputText: '{"cpuUsagePct": 88.2}',
              }),
            ]),
          }),
        }),
      );
    });
  });

  it('blocks built-in local tools on private sessions', async () => {
    vi.mocked(aiListBuiltinTools).mockResolvedValue([
      {
        serverId: '__flip_local__',
        serverName: 'Flip Local (Read-Only)',
        toolName: 'read_recent_command_blocks',
        description: 'Read blocks',
        inputSchema: { type: 'object', properties: {} },
        readOnlyHint: true,
        destructiveHint: false,
      },
    ]);
    vi.mocked(aiPreviewOutbound).mockResolvedValueOnce({
      mode: 'generate',
      provider: 'openai',
      model: 'gpt-4o-mini',
      endpointUrl: 'https://api.openai.com/v1',
      userMessage: 'preview',
      contextSummary: 'private',
      hadSecrets: false,
      manualUnredacted: false,
      redactionHits: [],
      confirmationToken: 'tok-p',
      payloadSha256: 'sha-p',
      expiresInSecs: 300,
    });

    render(
      <AiAssistantModal
        open={true}
        settings={makeSettings(true)}
        activeSession={{
          sessionId: 'sess-priv',
          kind: 'ssh',
          title: 'secret-prod',
          shell: '/bin/bash',
          cwd: '/',
          hostId: 'host-p',
          state: 'running',
          connectionStage: null,
          exitCode: null,
          error: null,
          errorPayload: null,
          negotiatedKex: null,
          autoReconnect: false,
          reconnectAttempt: 0,
          cols: 120,
          rows: 34,
          pid: null,
          shellIntegrationStatus: 'active',
          recordingLogId: null,
          createdAt: '2026-12-29T00:00:00Z',
          privateMode: true,
        }}
        t={t}
        onClose={vi.fn()}
        onOpenAiSettings={vi.fn()}
        onInsertCommand={vi.fn()}
        onGrabSelection={() => ''}
        onGrabLastOutput={() => ''}
      />,
    );

    const toggle = screen.getByLabelText(t('ai.builtinToolsToggle')) as HTMLInputElement;
    expect(toggle.disabled).toBe(true);
    expect(toggle.checked).toBe(false);

    fireEvent.change(screen.getByPlaceholderText(t('ai.promptPlaceholder')), {
      target: { value: 'check memory' },
    });
    fireEvent.click(screen.getByRole('button', { name: t('ai.previewAndGenerateBtn') }));
    await waitFor(() => {
      expect(vi.mocked(aiPreviewOutbound)).toHaveBeenCalledWith(
        expect.objectContaining({
          mode: 'generate',
          request: expect.objectContaining({
            availableMcpTools: [],
          }),
        }),
      );
    });
  });
});
