import { Channel, invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AppSettings,
  AttachSessionResponse,
  BootstrapState,
  RuntimeMetrics,
  SessionEvent,
  SessionInfo,
  VaultStatus,
} from '../types';

const textEncoder = new TextEncoder();

export function getBootstrapState(): Promise<BootstrapState> {
  return invoke<BootstrapState>('get_bootstrap_state');
}

export function saveSettings(settings: AppSettings): Promise<AppSettings> {
  return invoke<AppSettings>('save_settings', { settings });
}

export function saveWorkspace(layoutJson: string): Promise<void> {
  return invoke<void>('save_workspace', { layoutJson });
}

export function unlockVaultPassphrase(passphrase: string): Promise<VaultStatus> {
  return invoke<VaultStatus>('unlock_vault_passphrase', { passphrase });
}

export function rotateVaultKek(): Promise<VaultStatus> {
  return invoke<VaultStatus>('rotate_vault_kek');
}

export function createLocalSession(opts?: {
  shell?: string | null;
  cwd?: string | null;
  cols?: number;
  rows?: number;
}): Promise<SessionInfo> {
  return invoke<SessionInfo>('create_local_session', {
    shell: opts?.shell ?? null,
    cwd: opts?.cwd ?? null,
    cols: opts?.cols ?? 120,
    rows: opts?.rows ?? 34,
  });
}

export function sessionAttach(
  sessionId: string,
  onChunk: (chunk: Uint8Array) => void,
): Promise<AttachSessionResponse> {
  const onOutput = new Channel<ArrayBuffer>();
  onOutput.onmessage = (buf: ArrayBuffer) => {
    if (buf instanceof ArrayBuffer) {
      onChunk(new Uint8Array(buf));
    } else if (ArrayBuffer.isView(buf)) {
      const view = buf as ArrayBufferView;
      onChunk(new Uint8Array(view.buffer, view.byteOffset, view.byteLength));
    } else if (Array.isArray(buf)) {
      onChunk(new Uint8Array(buf));
    }
  };
  return invoke<AttachSessionResponse>('session_attach', {
    sessionId,
    onOutput,
  });
}

export function sessionDetach(sessionId: string): Promise<void> {
  return invoke<void>('session_detach', { sessionId });
}

export function ackTerminalOutput(sessionId: string, bytes: number): Promise<void> {
  return invoke<void>('ack_terminal_output', { sessionId, bytes });
}

export function sendTerminalInput(
  sessionId: string,
  input: string | Uint8Array,
): Promise<void> {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  return invoke<void>('send_terminal_input', {
    sessionId,
    data: Array.from(bytes),
  });
}

export function resizeSession(
  sessionId: string,
  cols: number,
  rows: number,
): Promise<void> {
  return invoke<void>('resize_session', { sessionId, cols, rows });
}

export function closeSession(sessionId: string): Promise<void> {
  return invoke<void>('close_session', { sessionId });
}

export function listSessions(): Promise<SessionInfo[]> {
  return invoke<SessionInfo[]>('list_sessions');
}

export function openExternalUrl(url: string): Promise<void> {
  return invoke<void>('open_external_url', { url });
}

export function clipboardReadText(): Promise<string> {
  return invoke<string>('clipboard_read_text');
}

export function clipboardWriteText(text: string): Promise<void> {
  return invoke<void>('clipboard_write_text', { text });
}

export function getUptimeMs(): Promise<number> {
  return invoke<number>('get_uptime_ms');
}

export function getRuntimeMetrics(): Promise<RuntimeMetrics> {
  return invoke<RuntimeMetrics>('get_runtime_metrics');
}

export function finishSmokeTest(report: Record<string, unknown>): Promise<void> {
  return invoke<void>('finish_smoke_test', { report });
}

export function onSessionStateChanged(
  handler: (event: SessionEvent) => void,
): Promise<UnlistenFn> {
  return listen<SessionEvent>('session_state_changed', (ev) => handler(ev.payload));
}
