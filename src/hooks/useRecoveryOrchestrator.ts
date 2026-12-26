import { useCallback, useEffect, useRef, useState } from 'react';
import type { RecoveryProgressEvent } from '../types';
import type { ToastMessage } from '../components/ui/Controls';
import { runGuardedAction } from '../lib/actionGuard';
import {
  dismissRecoveryStatus,
  getRecoveryStatus,
  onRecoveryProgress,
  recoverHostInteractive,
  triggerNetworkRecovery,
} from '../lib/ipc';

/**
 * Manages Sleep/Wake & Network-Online Rust Recovery Orchestrator state, actions,
 * and browser online/wall-clock-gap fallback triggers.
 */
export function useRecoveryOrchestrator(
  isSecondaryWindow: boolean,
  pushToast: (text: string, tone?: ToastMessage['tone'], source?: string) => void,
) {
  const [recoveryEvent, setRecoveryEvent] = useState<RecoveryProgressEvent | null>(null);
  const [recoveryRetryBusy, setRecoveryRetryBusy] = useState(false);
  const [recoveryHostBusy, setRecoveryHostBusy] = useState<Record<string, boolean>>({});
  const [recoveryHostErrors, setRecoveryHostErrors] = useState<Record<string, string>>({});
  const recoveryInFlightRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    if (!recoveryEvent) return;
    setRecoveryHostErrors((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const h of recoveryEvent.hosts) {
        if ((h.overall === 'healthy' || h.overall === 'recovered') && h.groupKey in next) {
          delete next[h.groupKey];
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [recoveryEvent]);

  const handleRetryFailedRecovery = useCallback(() => {
    setRecoveryHostErrors({});
    void runGuardedAction({
      key: 'recovery:retry_all',
      inFlightKeys: recoveryInFlightRef.current,
      onPendingChange: (_k, pending) => setRecoveryRetryBusy(pending),
      action: () => triggerNetworkRecovery('manual_retry'),
      onError: (msg) => {
        pushToast(msg, 'danger', 'Recovery');
      },
    });
  }, [pushToast]);

  const handleAuthRecoveryHost = useCallback(
    (groupKey: string) => {
      setRecoveryHostErrors((prev) => {
        if (!(groupKey in prev)) return prev;
        const next = { ...prev };
        delete next[groupKey];
        return next;
      });
      void runGuardedAction({
        key: `recovery:host:${groupKey}`,
        inFlightKeys: recoveryInFlightRef.current,
        onPendingChange: (_k, pending) =>
          setRecoveryHostBusy((prev) => {
            if (pending) return { ...prev, [groupKey]: true };
            if (!(groupKey in prev)) return prev;
            const next = { ...prev };
            delete next[groupKey];
            return next;
          }),
        action: () => recoverHostInteractive(groupKey),
        onError: (msg) => {
          setRecoveryHostErrors((prev) => ({ ...prev, [groupKey]: msg }));
          pushToast(msg, 'danger', 'Recovery');
        },
      });
    },
    [pushToast],
  );

  const handleDismissRecovery = useCallback(() => {
    setRecoveryEvent(null);
    setRecoveryHostErrors({});
    void runGuardedAction({
      key: 'recovery:dismiss',
      inFlightKeys: recoveryInFlightRef.current,
      action: () => dismissRecoveryStatus(),
      onError: (msg) => {
        pushToast(msg, 'danger', 'Recovery');
      },
    });
  }, [pushToast]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void onRecoveryProgress((ev) => {
      setRecoveryEvent(ev);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    void getRecoveryStatus()
      .then((snap) => {
        if (snap) setRecoveryEvent(snap);
      })
      .catch(() => {});

    if (isSecondaryWindow) {
      return () => {
        unlisten?.();
      };
    }

    let lastWall = Date.now();
    const onOnline = () => {
      void triggerNetworkRecovery('network_online').catch(() => {});
    };
    window.addEventListener('online', onOnline);
    const timer = window.setInterval(() => {
      const now = Date.now();
      const gap = now - lastWall;
      lastWall = now;
      if (gap > 20_000) {
        void triggerNetworkRecovery('wall_clock_gap').catch(() => {});
      }
    }, 10_000);
    return () => {
      unlisten?.();
      window.removeEventListener('online', onOnline);
      window.clearInterval(timer);
    };
  }, [isSecondaryWindow]);

  return {
    recoveryEvent,
    recoveryRetryBusy,
    recoveryHostBusy,
    recoveryHostErrors,
    handleRetryFailedRecovery,
    handleAuthRecoveryHost,
    handleDismissRecovery,
  };
}
