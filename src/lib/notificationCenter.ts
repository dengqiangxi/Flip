import type { ToastMessage } from '../components/ui/Controls';
import { clipboardWriteText } from './ipc';

export type NotificationTone = 'ok' | 'info' | 'warn' | 'danger';
export type NotificationFilter = 'all' | 'danger' | 'warn';

export interface NotificationEntry {
  id: string;
  text: string;
  tone: NotificationTone;
  timestamp: number;
  source: string;
  read: boolean;
}

export const NOTIFICATION_HISTORY_LIMIT = 200;

export const MAX_VISIBLE_TOASTS = 5;

export function enqueueToast(current: ToastMessage[], next: ToastMessage): ToastMessage[] {
  if (current.length < MAX_VISIBLE_TOASTS) return [...current, next];
  const oldest = current.findIndex((item) => item.tone !== 'danger');
  return [...current.filter((_, i) => i !== Math.max(0, oldest)), next];
}

export function getToastDurationMs(tone: NotificationTone = 'info'): number | null {
  if (tone === 'danger') return null;
  if (tone === 'warn') return 6000;
  return 2400;
}

export function shouldLogToNotificationCenter(tone: NotificationTone = 'info'): boolean {
  return tone === 'danger' || tone === 'warn';
}

export function appendNotification(
  entries: NotificationEntry[],
  entry: NotificationEntry,
  maxEntries: number = NOTIFICATION_HISTORY_LIMIT,
): NotificationEntry[] {
  const next = [entry, ...entries];
  if (next.length > maxEntries) {
    return next.slice(0, maxEntries);
  }
  return next;
}

export function filterNotifications(
  entries: NotificationEntry[],
  filter: NotificationFilter,
): NotificationEntry[] {
  if (filter === 'all') return entries;
  return entries.filter((entry) => entry.tone === filter);
}

export function countUnreadNotifications(entries: NotificationEntry[]): number {
  let count = 0;
  for (const entry of entries) {
    if (!entry.read) count += 1;
  }
  return count;
}

export function countUnreadErrors(entries: NotificationEntry[]): number {
  let count = 0;
  for (const entry of entries) {
    if (!entry.read && entry.tone === 'danger') count += 1;
  }
  return count;
}

export function markAllNotificationsRead(entries: NotificationEntry[]): NotificationEntry[] {
  let changed = false;
  const next = entries.map((entry) => {
    if (entry.read) return entry;
    changed = true;
    return { ...entry, read: true };
  });
  return changed ? next : entries;
}

export function formatNotificationTime(timestamp: number): string {
  const d = new Date(timestamp);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    await clipboardWriteText(text);
    return true;
  } catch {
    // Fallback to browser Clipboard API when running outside Tauri webview
  }
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // ignore
  }
  return false;
}
