import { useCallback, useEffect, useRef, useState } from 'react';
import type { NavSection } from '../types';
import type { ToastMessage } from '../components/ui/Controls';
import {
  appendNotification,
  enqueueToast,
  getToastDurationMs,
  markAllNotificationsRead,
  shouldLogToNotificationCenter,
  type NotificationEntry,
} from '../lib/notificationCenter';
import { nextUiId } from '../state/workspace';

/**
 * Manages transient toasts (with hover pause/resume timers) and the persistent
 * in-memory Notification Center drawer entries.
 */
export function useToastNotifications(activeSectionRef: React.MutableRefObject<NavSection>) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [notifications, setNotifications] = useState<NotificationEntry[]>([]);
  const [notifDrawerOpen, setNotifDrawerOpen] = useState(false);
  const notifDrawerOpenRef = useRef(false);
  notifDrawerOpenRef.current = notifDrawerOpen;

  const toastTimersRef = useRef<
    Map<string, { timerId: number | null; remainingMs: number; startedAt: number; paused: boolean }>
  >(new Map());

  const dismissToast = useCallback((id: string) => {
    const entry = toastTimersRef.current.get(id);
    if (entry?.timerId !== null && entry?.timerId !== undefined) {
      window.clearTimeout(entry.timerId);
    }
    toastTimersRef.current.delete(id);
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pauseToast = useCallback((id: string) => {
    const entry = toastTimersRef.current.get(id);
    if (!entry || entry.paused) return;
    if (entry.timerId !== null) {
      window.clearTimeout(entry.timerId);
      entry.timerId = null;
    }
    const elapsed = Date.now() - entry.startedAt;
    entry.remainingMs = Math.max(250, entry.remainingMs - elapsed);
    entry.paused = true;
  }, []);

  const resumeToast = useCallback(
    (id: string) => {
      const entry = toastTimersRef.current.get(id);
      if (!entry || !entry.paused) return;
      entry.paused = false;
      entry.startedAt = Date.now();
      entry.timerId = window.setTimeout(() => {
        dismissToast(id);
      }, entry.remainingMs);
    },
    [dismissToast],
  );

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      for (const entry of timers.values()) {
        if (entry.timerId !== null) {
          window.clearTimeout(entry.timerId);
        }
      }
      timers.clear();
    };
  }, []);

  useEffect(() => {
    for (const [id, entry] of toastTimersRef.current) {
      if (toasts.some((toast) => toast.id === id)) continue;
      if (entry.timerId !== null) window.clearTimeout(entry.timerId);
      toastTimersRef.current.delete(id);
    }
  }, [toasts]);

  const pushToast = useCallback(
    (text: string, tone: ToastMessage['tone'] = 'info', source?: string) => {
      const id = nextUiId('toast');
      const resolvedSource =
        source ??
        (activeSectionRef.current === 'aiOps'
          ? 'AI Ops'
          : activeSectionRef.current === 'cluster'
            ? 'Cluster'
            : activeSectionRef.current === 'sftp'
              ? 'SFTP'
              : activeSectionRef.current === 'terminals'
                ? 'Terminal'
                : 'System');

      setToasts((prev) => enqueueToast(prev, { id, text, tone, source: resolvedSource }));

      const durationMs = getToastDurationMs(tone);
      if (durationMs !== null) {
        const timerId = window.setTimeout(() => {
          dismissToast(id);
        }, durationMs);
        toastTimersRef.current.set(id, {
          timerId,
          remainingMs: durationMs,
          startedAt: Date.now(),
          paused: false,
        });
      }

      if (shouldLogToNotificationCenter(tone)) {
        setNotifications((prev) =>
          appendNotification(prev, {
            id: nextUiId('notif'),
            text,
            tone: tone ?? 'info',
            timestamp: Date.now(),
            source: resolvedSource,
            read: notifDrawerOpenRef.current,
          }),
        );
      }
    },
    [activeSectionRef, dismissToast],
  );

  const handleToggleNotifDrawer = useCallback(() => {
    setNotifDrawerOpen((prev) => {
      if (!prev) setNotifications(markAllNotificationsRead);
      return !prev;
    });
  }, []);

  const clearNotifications = useCallback(() => {
    setNotifications([]);
  }, []);

  return {
    toasts,
    notifications,
    notifDrawerOpen,
    setNotifDrawerOpen,
    dismissToast,
    pauseToast,
    resumeToast,
    pushToast,
    handleToggleNotifDrawer,
    clearNotifications,
  };
}
