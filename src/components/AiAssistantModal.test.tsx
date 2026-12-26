// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { AppSettings, FaultHandoffBundle } from '../types';

vi.mock('../lib/ipc', () => ({
  aiExplainSelection: vi.fn(),
  aiGenerateCommand: vi.fn(),
  aiPreviewOutbound: vi.fn(),
  clipboardWriteText: vi.fn().mockResolvedValue(undefined),
  mcpCallExternalTool: vi.fn(),
  mcpListExternalTools: vi.fn().mockResolvedValue([]),
  onAiStreamDelta: vi.fn().mockResolvedValue(() => {}),
}));

import { aiGenerateCommand, aiPreviewOutbound, clipboardWriteText } from '../lib/ipc';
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
});
