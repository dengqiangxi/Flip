import type { TmuxHostInventory, TmuxSessionInfo } from '../types';

const SESSION_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const SOCKET_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const ABS_TMUX_BIN_RE = /^\/[A-Za-z0-9_./+-]{1,240}\/tmux$/;

export function validateClientTmuxSessionName(raw: string): string | null {
  const s = raw.trim();
  if (!s) return 'empty';
  if (s.length > 64) return 'too_long';
  if (s.includes('.')) return 'dot_disallowed';
  if (s.includes('#') || s.includes(':')) return 'syntax_disallowed';
  if (!SESSION_NAME_RE.test(s)) return 'invalid_chars';
  return null;
}

export function validateClientTmuxWindowName(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.length > 64) return 'too_long';
  if (/[#$`\0\r\n]/.test(s)) return 'format_disallowed';
  return null;
}

export function validateClientTmuxStartDir(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.length > 512) return 'too_long';
  if (/[#\0\r\n]/.test(s)) return 'format_disallowed';
  return null;
}

export function validateClientTmuxSocketName(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.startsWith('-') || s.includes('..') || !SOCKET_NAME_RE.test(s)) {
    return 'invalid_socket';
  }
  return null;
}

export function validateClientTmuxBinaryPath(raw: string): string | null {
  const s = raw.trim();
  if (!s || s === 'tmux') return null;
  if (s.split('/').includes('..') || !ABS_TMUX_BIN_RE.test(s)) {
    return 'invalid_binary';
  }
  return null;
}

export function isTmuxAttachAllowed(inv: Pick<TmuxHostInventory, 'protectionMode'>): boolean {
  return inv.protectionMode !== 'strict_readonly';
}

export function isTmuxMutationAllowed(
  inv: Pick<TmuxHostInventory, 'protectionMode'>,
): boolean {
  return inv.protectionMode !== 'strict_readonly';
}

export function isTmuxKillAllowed(
  inv: Pick<TmuxHostInventory, 'protectionMode' | 'incomplete'>,
): boolean {
  return inv.protectionMode !== 'strict_readonly' && !inv.incomplete;
}

export function requiresTypedTmuxKillConfirm(
  inv: Pick<TmuxHostInventory, 'environment' | 'protectionMode'>,
): boolean {
  return inv.environment === 'prod' || inv.protectionMode === 'guarded';
}

export function formatTmuxRelativeTime(
  epochSecs: number | null | undefined,
  nowMs: number,
  isZh: boolean,
): string {
  if (!epochSecs || !Number.isFinite(epochSecs)) return '-';
  const diffSec = Math.max(0, Math.floor(nowMs / 1000 - epochSecs));
  if (diffSec < 60) return isZh ? `${diffSec} 秒前` : `${diffSec}s ago`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return isZh ? `${min} 分钟前` : `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return isZh ? `${hr} 小时前` : `${hr}h ago`;
  const days = Math.floor(hr / 24);
  return isZh ? `${days} 天前` : `${days}d ago`;
}

export function summarizeSessionCommands(session: TmuxSessionInfo, max = 4): string[] {
  const cmds: string[] = [];
  for (const w of session.windows) {
    for (const p of w.panes) {
      const cmd = p.currentCommand?.trim();
      if (cmd && !cmds.includes(cmd)) {
        cmds.push(cmd);
        if (cmds.length >= max) return cmds;
      }
    }
  }
  return cmds;
}
