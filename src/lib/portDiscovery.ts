import { clusterRunTask } from './ipc';

export interface DiscoveredListener {
  /** Loopback target host to forward to on the remote side (`127.0.0.1` or `::1`). */
  host: '127.0.0.1' | '::1';
  /** Remote listening TCP port (1–65535). */
  port: number;
  /** Optional well-known service hint inferred solely from port number. */
  hint?: string;
}

const COMMON_PORT_HINTS: Readonly<Record<number, string>> = {
  80: 'HTTP',
  443: 'HTTPS',
  3000: 'HTTP',
  3306: 'MySQL',
  5173: 'Vite',
  5432: 'PostgreSQL',
  6379: 'Redis',
  8000: 'HTTP',
  8080: 'HTTP',
  8443: 'HTTPS',
  9200: 'Elasticsearch',
  27017: 'MongoDB',
};

export function getCommonPortHint(port: number): string | undefined {
  return COMMON_PORT_HINTS[port];
}

/**
 * Parse `ss -H -ltn` output into forwardable loopback TCP listeners.
 * Wildcard binds (`0.0.0.0`, `*`, `[::]`) are mapped to their local loopback address.
 */
export function parseTcpListeners(output: string): DiscoveredListener[] {
  const found = new Map<string, DiscoveredListener>();
  for (const rawLine of output.split(/\r?\n/)) {
    const columns = rawLine.trim().split(/\s+/);
    if (columns[0] !== 'LISTEN' || columns.length < 4) continue;
    const match = /^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::1?\]):(\d{1,5})$/.exec(columns[3]);
    if (!match) continue;
    const port = Number(match[2]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
    const host: '127.0.0.1' | '::1' = match[1].startsWith('[') ? '::1' : '127.0.0.1';
    const key = `${host}:${port}`;
    if (!found.has(key)) {
      const hint = getCommonPortHint(port);
      found.set(key, hint ? { host, port, hint } : { host, port });
    }
  }
  return [...found.values()].sort((a, b) => a.port - b.port || a.host.localeCompare(b.host));
}

/**
 * Probe forwardable TCP listeners on an active, non-private SSH session via `exec_only`.
 * Excluded from cluster task history (`omitHistory: true`) and never falls back to PTY.
 */
export async function discoverSessionListeners(
  sessionId: string,
  hostId: string,
): Promise<DiscoveredListener[]> {
  if (!sessionId || !hostId) {
    throw new Error('Missing active SSH target');
  }
  const report = await clusterRunTask({
    sessionIds: [sessionId],
    command: 'ss -H -ltn',
    omitHistory: true,
    execMode: 'exec_only',
    allowPtyFallback: false,
    onDemandConnect: false,
    acceptNewHostKeys: false,
    perHostTimeoutSecs: 15,
    maxBytesPerHost: 128 * 1024,
    stripAnsi: true,
  });
  const row = report.results[0];
  if (report.results.length !== 1 || row?.hostId !== hostId || row?.sessionId !== sessionId) {
    throw new Error('SSH target changed during listener discovery');
  }
  if (row.status !== 'succeeded' || row.exitCode !== 0) {
    throw new Error(
      [row.status, row.error || row.stderr].filter(Boolean).join(' · ').slice(0, 240),
    );
  }
  if (row.truncated || row.stdoutTruncated) {
    throw new Error('Incomplete listener output (>128 KiB)');
  }
  return parseTcpListeners(row.stdout.trimEnd());
}
