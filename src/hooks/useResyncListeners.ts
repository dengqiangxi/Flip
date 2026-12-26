import { useEffect } from 'react';
import type { PortForwardState, SessionInfo } from '../types';
import {
  listPfStates,
  listSessions,
  onPfStateResync,
  onSessionStateResync,
} from '../lib/ipc';

/**
 * Reconciles frontend session and port-forward state snapshots whenever the Rust
 * broadcast event forwarder detects channel lag and emits a resync signal.
 */
export function useResyncListeners(
  onSessionsSnapshot: (list: SessionInfo[]) => void,
  onPfStatesSnapshot: (list: PortForwardState[]) => void,
) {
  useEffect(() => {
    let active = true;
    let unlistenSessions: (() => void) | null = null;
    let unlistenPf: (() => void) | null = null;

    void onSessionStateResync(() => {
      if (!active) return;
      void listSessions()
        .then((list) => {
          if (active) onSessionsSnapshot(list);
        })
        .catch(() => {});
    }).then((fn) => {
      if (!active) fn();
      else unlistenSessions = fn;
    });

    void onPfStateResync(() => {
      if (!active) return;
      void listPfStates()
        .then((list) => {
          if (active) onPfStatesSnapshot(list);
        })
        .catch(() => {});
    }).then((fn) => {
      if (!active) fn();
      else unlistenPf = fn;
    });

    return () => {
      active = false;
      unlistenSessions?.();
      unlistenPf?.();
    };
  }, [onSessionsSnapshot, onPfStatesSnapshot]);
}
