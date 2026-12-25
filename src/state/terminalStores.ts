import type { CommandBlock, ConnectionLogEntry, SessionInfo } from '../types';
import { createKeyedValueStore } from '../lib/keyedStore';

export interface TerminalDims {
  cols: number;
  rows: number;
}

/**
 * Per-session external stores synchronized from `App` (or updated directly by `TerminalPane`)
 * so high-frequency session metadata, command blocks, connection logs, and live terminal
 * dimensions never force sibling panes or `App` to re-render.
 */
export const sessionInfoStore = createKeyedValueStore<SessionInfo>();
export const connectionLogsStore = createKeyedValueStore<ConnectionLogEntry[]>();
export const commandBlocksStore = createKeyedValueStore<CommandBlock[]>();
export const terminalDimsStore = createKeyedValueStore<TerminalDims>(
  (a, b) => a?.cols === b?.cols && a?.rows === b?.rows,
);
