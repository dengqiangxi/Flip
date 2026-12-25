// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { AppSettings } from '../types';

vi.mock('../lib/ipc', () => ({
  aiClearApiKey: vi.fn(),
  aiGetStatus: vi.fn().mockResolvedValue({
    enabled: true,
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    apiKeySecretName: 'FLIP_AI_API_KEY',
    apiKeyConfigured: false,
    enableExternalMcpTools: false,
    vaultUnlocked: true,
    activeProfileId: null,
    profilesCount: 0,
  }),
  aiSetApiKey: vi.fn(),
  aiTestConnection: vi.fn().mockResolvedValue({
    ok: true,
    provider: 'openai',
    model: 'gpt-4o-mini',
    endpointUrl: 'https://api.openai.com/v1/models',
    latencyMs: 42,
    message: 'Connected successfully (HTTP 200)',
  }),
  mcpListExternalTools: vi.fn().mockResolvedValue({ tools: [], errors: [] }),
}));

import { aiTestConnection } from '../lib/ipc';
import { AiSettingsPanel } from './AiSettingsPanel';

const t = createTranslator('en');

function makeDraft(overrides?: Partial<NonNullable<AppSettings['ai']>>): AppSettings {
  return {
    ai: {
      enabled: true,
      provider: 'openai',
      baseUrl: 'https://api.openai.com/v1',
      model: 'gpt-4o-mini',
      apiKeySecretName: 'FLIP_AI_API_KEY',
      enableExternalMcpTools: false,
      profiles: [],
      activeProfileId: null,
      ...overrides,
    },
  } as unknown as AppSettings;
}

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe('AiSettingsPanel multi-provider profiles & connectivity test', () => {
  it('adds a new profile and selects it via onCommitSettings', async () => {
    const onCommit = vi.fn().mockResolvedValue(undefined);
    render(<AiSettingsPanel draft={makeDraft()} t={t} onCommitSettings={onCommit} />);

    fireEvent.click(screen.getByRole('button', { name: t('ai.profileAdd') }));

    await waitFor(() => expect(onCommit).toHaveBeenCalledTimes(1));
    const committed = onCommit.mock.calls[0][0] as AppSettings;
    expect(committed.ai?.profiles).toHaveLength(1);
    const created = committed.ai!.profiles![0];
    expect(committed.ai?.activeProfileId).toBe(created.id);
    expect(created.apiKeySecretName).toMatch(/^FLIP_AI_API_KEY_/);
  });

  it('switches active profile and runs connectivity test against selected profileId', async () => {
    const onCommit = vi.fn().mockResolvedValue(undefined);
    const draft = makeDraft({
      profiles: [
        {
          id: 'prof-ollama',
          name: 'Local Ollama',
          provider: 'ollama',
          baseUrl: 'http://127.0.0.1:11434/v1',
          model: 'qwen2.5-coder:7b',
          apiKeySecretName: 'FLIP_AI_KEY_OLLAMA',
        },
      ],
      activeProfileId: 'prof-ollama',
    });

    render(<AiSettingsPanel draft={draft} t={t} onCommitSettings={onCommit} />);

    expect(screen.getByDisplayValue('Local Ollama')).toBeTruthy();
    expect(screen.getByDisplayValue('qwen2.5-coder:7b')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: t('ai.testConnection') }));

    await waitFor(() => expect(aiTestConnection).toHaveBeenCalledWith('prof-ollama'));
    await waitFor(() =>
      expect(screen.getByText(/Connected successfully \(HTTP 200\)/)).toBeTruthy(),
    );
  });

  it('deletes the active profile and falls back to default', async () => {
    const onCommit = vi.fn().mockResolvedValue(undefined);
    const draft = makeDraft({
      profiles: [
        {
          id: 'prof-1',
          name: 'Work Anthropic',
          provider: 'anthropic',
          baseUrl: 'https://api.anthropic.com',
          model: 'claude-3-5-sonnet-latest',
          apiKeySecretName: 'FLIP_AI_KEY_1',
        },
      ],
      activeProfileId: 'prof-1',
    });

    render(<AiSettingsPanel draft={draft} t={t} onCommitSettings={onCommit} />);

    fireEvent.click(screen.getByRole('button', { name: t('ai.profileDelete') }));

    await waitFor(() => expect(onCommit).toHaveBeenCalledTimes(1));
    const committed = onCommit.mock.calls[0][0] as AppSettings;
    expect(committed.ai?.profiles).toHaveLength(0);
    expect(committed.ai?.activeProfileId).toBeNull();
  });
});
