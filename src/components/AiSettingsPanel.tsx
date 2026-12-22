import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck, Sparkles, Wrench } from 'lucide-react';
import type {
  AiProvider,
  AiSettings,
  AiStatus,
  AppSettings,
  ExternalMcpToolListResult,
  FlipErrorPayload,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  aiClearApiKey,
  aiGetStatus,
  aiSetApiKey,
  mcpListExternalTools,
} from '../lib/ipc';
import { FormField, Segmented, Switch } from './ui/Controls';
import { isInsecureRemoteHttpUrl } from '../lib/aiHelpers';

export const DEFAULT_AI_SETTINGS: AiSettings = {
  enabled: false,
  provider: 'openai',
  baseUrl: 'https://api.openai.com/v1',
  model: 'gpt-4o-mini',
  apiKeySecretName: 'FLIP_AI_API_KEY',
  enableExternalMcpTools: false,
};

const PROVIDER_DEFAULTS: Record<AiProvider, { baseUrl: string; model: string }> = {
  openai: { baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
  anthropic: { baseUrl: 'https://api.anthropic.com', model: 'claude-3-5-sonnet-latest' },
  ollama: { baseUrl: 'http://127.0.0.1:11434/v1', model: 'qwen2.5-coder:7b' },
  custom: { baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
};

interface AiSettingsPanelProps {
  draft: AppSettings;
  t: (key: I18nKey) => string;
  onCommitSettings: (next: AppSettings) => Promise<void>;
}

export const AiSettingsPanel: React.FC<AiSettingsPanelProps> = ({
  draft,
  t,
  onCommitSettings,
}) => {
  const aiCfg: AiSettings = {
    ...DEFAULT_AI_SETTINGS,
    ...(draft.ai ?? {}),
  };

  const [localBaseUrl, setLocalBaseUrl] = useState(aiCfg.baseUrl);
  const [localModel, setLocalModel] = useState(aiCfg.model);
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [mcpTools, setMcpTools] = useState<ExternalMcpToolListResult | null>(null);
  const [discoveringTools, setDiscoveringTools] = useState(false);

  useEffect(() => {
    setLocalBaseUrl(aiCfg.baseUrl);
    setLocalModel(aiCfg.model);
  }, [aiCfg.baseUrl, aiCfg.model]);

  const refreshStatus = useCallback(async () => {
    try {
      const s = await aiGetStatus();
      setStatus(s);
    } catch {
      // ignore initial read errors
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const updateAi = async (patch: Partial<AiSettings>) => {
    setErr(null);
    setMsg(null);
    const nextAi: AiSettings = {
      ...aiCfg,
      baseUrl: localBaseUrl.trim() || aiCfg.baseUrl,
      model: localModel.trim() || aiCfg.model,
      ...patch,
    };
    try {
      await onCommitSettings({ ...draft, ai: nextAi });
      await refreshStatus();
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    }
  };

  const handleSelectProvider = (provider: AiProvider) => {
    const preset = PROVIDER_DEFAULTS[provider];
    setLocalBaseUrl(preset.baseUrl);
    setLocalModel(preset.model);
    void updateAi({
      provider,
      baseUrl: preset.baseUrl,
      model: preset.model,
    });
  };

  const handleSaveKey = async () => {
    const k = apiKeyInput.trim();
    if (!k) return;
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const next = await aiSetApiKey(k);
      setStatus(next);
      setApiKeyInput('');
      setMsg(`${t('ai.apiKeyConfigured')} (${next.apiKeySecretName})`);
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleClearKey = async () => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const next = await aiClearApiKey();
      setStatus(next);
      setMsg(t('ai.apiKeyMissing'));
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDiscoverTools = async () => {
    setDiscoveringTools(true);
    setErr(null);
    try {
      const res = await mcpListExternalTools();
      setMcpTools(res);
    } catch (e) {
      setErr((e as FlipErrorPayload)?.detail || String(e));
    } finally {
      setDiscoveringTools(false);
    }
  };

  const insecureHttpWarning = isInsecureRemoteHttpUrl(localBaseUrl);

  return (
    <div className="form-grid">
      <div className="settings-subcard">
        <div className="settings-subcard-head">
          <h4 style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Sparkles size={14} /> {t('ai.title')}
          </h4>
          <span className={`pill ${aiCfg.enabled ? 'pill-ok' : ''}`}>
            {aiCfg.enabled ? 'ON · ⌘I' : 'OFF'}
          </span>
        </div>
        <p className="hint-text" style={{ marginTop: 4 }}>
          {t('ai.enableDesc')}
        </p>

        <label className="check-row" style={{ marginTop: 10 }}>
          <Switch
            checked={aiCfg.enabled}
            ariaLabel={t('ai.enableToggle')}
            onChange={(checked) => void updateAi({ enabled: checked })}
          />
          <span>{t('ai.enableToggle')}</span>
        </label>
      </div>

      <div className="settings-subcard">
        <div className="form-field">
          <span>{t('ai.provider')}</span>
          <Segmented
            value={aiCfg.provider}
            ariaLabel={t('ai.provider')}
            options={[
              { value: 'openai', label: 'OpenAI' },
              { value: 'anthropic', label: 'Anthropic' },
              { value: 'ollama', label: 'Ollama' },
              { value: 'custom', label: 'Custom' },
            ]}
            onChange={(v) => handleSelectProvider(v as AiProvider)}
          />
        </div>

        <FormField label={t('ai.baseUrl')} className="form-field" style={{ marginTop: 10 }}>
          {(fieldId) => (
            <>
              <input
                id={fieldId}
                value={localBaseUrl}
                placeholder="https://api.openai.com/v1"
                onChange={(e) => setLocalBaseUrl(e.target.value)}
                onBlur={() => {
                  if (localBaseUrl.trim() !== aiCfg.baseUrl) {
                    void updateAi({ baseUrl: localBaseUrl.trim() });
                  }
                }}
              />
              {insecureHttpWarning && (
                <p className="hint-text text-danger" style={{ marginTop: 4 }}>
                  HTTPS is required for remote endpoints; plaintext http:// is allowed for loopback
                  (127.0.0.1 / localhost / [::1]) only.
                </p>
              )}
            </>
          )}
        </FormField>

        <FormField label={t('ai.model')} className="form-field" style={{ marginTop: 8 }}>
          {(fieldId) => (
            <input
              id={fieldId}
              value={localModel}
              placeholder="gpt-4o-mini"
              onChange={(e) => setLocalModel(e.target.value)}
              onBlur={() => {
                if (localModel.trim() !== aiCfg.model) {
                  void updateAi({ model: localModel.trim() });
                }
              }}
            />
          )}
        </FormField>

        <div className="form-field" style={{ marginTop: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <label htmlFor="ai-api-key-input">{t('ai.apiKey')}</label>
            <span
              className={`pill ${status?.apiKeyConfigured ? 'pill-ok' : ''}`}
              style={{ fontSize: 11 }}
            >
              <ShieldCheck size={11} style={{ marginRight: 4, verticalAlign: -1 }} />
              {status?.apiKeyConfigured
                ? t('ai.apiKeyConfigured')
                : aiCfg.provider === 'ollama'
                  ? t('ai.apiKeyOptional')
                  : t('ai.apiKeyMissing')}
            </span>
          </div>
          <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
            <input
              id="ai-api-key-input"
              type="password"
              value={apiKeyInput}
              placeholder={
                status?.apiKeyConfigured
                  ? '•••••••••••••••• (enter new key to replace)'
                  : aiCfg.provider === 'anthropic'
                    ? 'sk-ant-...'
                    : 'sk-...'
              }
              onChange={(e) => setApiKeyInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && apiKeyInput.trim()) {
                  e.preventDefault();
                  void handleSaveKey();
                }
              }}
              style={{ flex: 1 }}
            />
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={busy || !apiKeyInput.trim()}
              onClick={() => void handleSaveKey()}
            >
              {t('ai.saveKey')}
            </button>
            {status?.apiKeyConfigured && (
              <button
                type="button"
                className="btn-ghost btn-xs text-danger"
                disabled={busy}
                onClick={() => void handleClearKey()}
              >
                {t('ai.clearKey')}
              </button>
            )}
          </div>
          {status && !status.vaultUnlocked && (
            <p className="hint-text text-danger" style={{ marginTop: 4 }}>
              Vault is locked — unlock in Security tab before saving or using your API key.
            </p>
          )}
        </div>
      </div>

      <div className="settings-subcard">
        <div className="settings-subcard-head">
          <h4 style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Wrench size={14} /> External MCP Tools
          </h4>
          <button
            type="button"
            className="btn-secondary btn-xs"
            disabled={discoveringTools}
            onClick={() => void handleDiscoverTools()}
          >
            <RefreshCw size={11} /> {discoveringTools ? '...' : t('ai.refreshTools')}
          </button>
        </div>

        <label className="check-row" style={{ marginTop: 8 }}>
          <Switch
            checked={aiCfg.enableExternalMcpTools}
            ariaLabel={t('ai.enableMcpTools')}
            onChange={(checked) => void updateAi({ enableExternalMcpTools: checked })}
          />
          <span>{t('ai.enableMcpTools')}</span>
        </label>
        <p className="hint-text" style={{ marginTop: 4 }}>
          {t('ai.enableMcpToolsDesc')}
        </p>

        {mcpTools && (
          <div className="info-card" style={{ marginTop: 10 }}>
            <div className="info-kv">
              <span>Discovered Tools</span>
              <strong>{mcpTools.tools.length}</strong>
            </div>
            {mcpTools.tools.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginTop: 6 }}>
                {mcpTools.tools.slice(0, 16).map((tl) => (
                  <span key={`${tl.serverId}:${tl.toolName}`} className="mini-tag">
                    {tl.serverName}/{tl.toolName}
                  </span>
                ))}
                {mcpTools.tools.length > 16 && (
                  <span className="mini-tag">+{mcpTools.tools.length - 16} more</span>
                )}
              </div>
            )}
            {mcpTools.errors.length > 0 && (
              <div className="hint-text text-danger" style={{ marginTop: 6 }}>
                {mcpTools.errors.join(' · ')}
              </div>
            )}
          </div>
        )}
      </div>

      {msg && <div className="hint-text text-ok">{msg}</div>}
      {err && <div className="hint-text text-danger">{err}</div>}
    </div>
  );
};
