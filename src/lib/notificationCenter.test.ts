import type { ToastMessage } from '../components/ui/Controls';
import { describe, expect, it } from 'vitest';
import {
  NOTIFICATION_HISTORY_LIMIT,
  appendNotification,
  countUnreadErrors,
  countUnreadNotifications,
  filterNotifications,
  formatNotificationTime,
  getToastDurationMs,
  enqueueToast,
  MAX_VISIBLE_TOASTS,
  markAllNotificationsRead,
  shouldLogToNotificationCenter,
  type NotificationEntry,
} from './notificationCenter';

function makeEntry(
  id: string,
  tone: NotificationEntry['tone'],
  read = false,
): NotificationEntry {
  return {
    id,
    text: `Message ${id}`,
    tone,
    timestamp: 1700000000000,
    source: 'Test',
    read,
  };
}

describe('notificationCenter helpers', () => {
  it('uses persistent duration for danger, 6000ms for warn, and 2400ms for info/ok', () => {
    expect(getToastDurationMs('danger')).toBeNull();
    expect(getToastDurationMs('warn')).toBe(6000);
    expect(getToastDurationMs('info')).toBe(2400);
    expect(getToastDurationMs('ok')).toBe(2400);
  });

  it('logs only danger and warn toasts to notification center', () => {
    expect(shouldLogToNotificationCenter('danger')).toBe(true);
    expect(shouldLogToNotificationCenter('warn')).toBe(true);
    expect(shouldLogToNotificationCenter('info')).toBe(false);
    expect(shouldLogToNotificationCenter('ok')).toBe(false);
  });

  it('caps ring buffer at 200 entries keeping newest first', () => {
    let entries: NotificationEntry[] = [];
    for (let i = 1; i <= 215; i += 1) {
      entries = appendNotification(entries, makeEntry(String(i), 'danger'));
    }
    expect(entries).toHaveLength(NOTIFICATION_HISTORY_LIMIT);
    expect(entries[0].id).toBe('215');
    expect(entries[entries.length - 1].id).toBe('16');
  });

  it('filters by all, danger, and warn', () => {
    const entries = [
      makeEntry('1', 'danger'),
      makeEntry('2', 'warn'),
      makeEntry('3', 'danger', true),
    ];
    expect(filterNotifications(entries, 'all')).toHaveLength(3);
    expect(filterNotifications(entries, 'danger').map((e) => e.id)).toEqual(['1', '3']);
    expect(filterNotifications(entries, 'warn').map((e) => e.id)).toEqual(['2']);
  });

  it('counts unread entries and unread errors and marks all read', () => {
    const entries = [
      makeEntry('1', 'danger', false),
      makeEntry('2', 'warn', false),
      makeEntry('3', 'danger', true),
    ];
    expect(countUnreadNotifications(entries)).toBe(2);
    expect(countUnreadErrors(entries)).toBe(1);

    const marked = markAllNotificationsRead(entries);
    expect(countUnreadNotifications(marked)).toBe(0);
    expect(countUnreadErrors(marked)).toBe(0);
    // Idempotent when already all read
    expect(markAllNotificationsRead(marked)).toBe(marked);
  });

  it('formats notification timestamp as HH:MM:SS', () => {
    const formatted = formatNotificationTime(new Date(2026, 4, 14, 9, 44, 12).getTime());
    expect(formatted).toBe('09:44:12');
  });
});

describe('toast eviction', () => {
  it('caps visible toasts at 5 and evicts oldest non-danger toast first', () => {
    const initial: ToastMessage[] = [
      { id: 'd1', text: 'err 1', tone: 'danger' },
      { id: 'i1', text: 'info 1', tone: 'info' },
      { id: 'd2', text: 'err 2', tone: 'danger' },
      { id: 'w1', text: 'warn 1', tone: 'warn' },
      { id: 'o1', text: 'ok 1', tone: 'ok' },
    ];
    expect(initial).toHaveLength(MAX_VISIBLE_TOASTS);

    const after1 = enqueueToast(initial, { id: 'i2', text: 'info 2', tone: 'info' });
    expect(after1.map((t) => t.id)).toEqual(['d1', 'd2', 'w1', 'o1', 'i2']);

    const after2 = enqueueToast(after1, { id: 'd3', text: 'err 3', tone: 'danger' });
    expect(after2.map((t) => t.id)).toEqual(['d1', 'd2', 'o1', 'i2', 'd3']);
  });

  it('evicts the oldest danger toast only when all existing toasts are danger', () => {
    const allDanger: ToastMessage[] = [
      { id: 'd1', text: 'err 1', tone: 'danger' },
      { id: 'd2', text: 'err 2', tone: 'danger' },
      { id: 'd3', text: 'err 3', tone: 'danger' },
      { id: 'd4', text: 'err 4', tone: 'danger' },
      { id: 'd5', text: 'err 5', tone: 'danger' },
    ];

    const next = enqueueToast(allDanger, { id: 'd6', text: 'err 6', tone: 'danger' });
    expect(next.map((t) => t.id)).toEqual(['d2', 'd3', 'd4', 'd5', 'd6']);
  });
});
