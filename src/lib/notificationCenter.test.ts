import { describe, expect, it } from 'vitest';
import {
  NOTIFICATION_HISTORY_LIMIT,
  appendNotification,
  countUnreadErrors,
  countUnreadNotifications,
  filterNotifications,
  formatNotificationTime,
  getToastDurationMs,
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
