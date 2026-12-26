import { useCallback, useEffect, useState } from 'react';
import { onOpenSshUrl, takePendingOpenUrls } from '../lib/ipc';
import { parseSshUrl, type ParsedSshUrl } from '../lib/sshUrl';

/**
 * Listens for external `ssh://` URLs opened via macOS LaunchServices (both cold-start
 * and warm-start) and queues parsed targets for explicit user confirmation before connecting.
 */
export function useSshUrlHandler(enabled: boolean): {
  pendingSshUrl: ParsedSshUrl | null;
  dismissPendingSshUrl: () => void;
} {
  const [queue, setQueue] = useState<ParsedSshUrl[]>([]);

  const drainPending = useCallback(async () => {
    try {
      const rawUrls = await takePendingOpenUrls();
      if (!rawUrls || rawUrls.length === 0) return;
      const valid = rawUrls
        .map((u) => parseSshUrl(u))
        .filter((item): item is ParsedSshUrl => item !== null);
      if (valid.length === 0) return;
      setQueue((prev) => [...prev, ...valid].slice(0, 16));
    } catch {
      // Non-fatal in tests / browser preview without Tauri runtime
    }
  }, []);

  useEffect(() => {
    if (!enabled) return;
    let active = true;
    void drainPending();
    let unlisten: (() => void) | null = null;
    void onOpenSshUrl(() => {
      if (active) {
        void drainPending();
      }
    }).then((fn) => {
      if (!active) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [enabled, drainPending]);

  const dismissPendingSshUrl = useCallback(() => {
    setQueue((prev) => prev.slice(1));
  }, []);

  return {
    pendingSshUrl: queue[0] ?? null,
    dismissPendingSshUrl,
  };
}
