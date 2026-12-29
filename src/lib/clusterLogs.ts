export const MAX_CLUSTER_LOG_HOSTS = 12;
export const MAX_CLUSTER_LOG_LINES_PER_HOST = 400;
export const MAX_CLUSTER_LOG_BYTES_PER_HOST = 128 * 1024;

export interface ClusterLogBatch {
  hostId: string;
  hostLabel: string;
  sessionId: string;
  text: string;
  warning?: string;
}

export interface FilteredClusterLogLine {
  hostId: string;
  hostLabel: string;
  sessionId: string;
  line: string;
  lineIndex: number;
  timestampMs: number;
}

const LOG_PATH_REGEX = /^\/(?:[\w.-]+\/)*[\w.-]+\.log(?:\.\d+)?$/;

/**
 * Build a safe, read-only command for either `journalctl` (empty path) or an absolute `.log` file.
 * Returns `null` when the path or time window is invalid.
 */
export function buildClusterLogCommand(path: string, from = '', to = ''): string | null {
  const start = from ? Date.parse(from) : undefined;
  const end = to ? Date.parse(to) : undefined;
  if (
    [start, end].some((n) => n != null && (!Number.isSafeInteger(n) || n < 0)) ||
    (start != null && end != null && start > end)
  ) {
    return null;
  }
  const trimmed = path.trim();
  if (!trimmed) {
    return (
      `journalctl -q --no-pager --utc -o short-iso -n ${MAX_CLUSTER_LOG_LINES_PER_HOST}` +
      (start == null ? '' : ` --since=@${Math.floor(start / 1000)}`) +
      (end == null ? '' : ` --until=@${Math.floor(end / 1000)}`)
    );
  }
  if (
    trimmed.length > 512 ||
    !LOG_PATH_REGEX.test(trimmed) ||
    trimmed.split('/').includes('..')
  ) {
    return null;
  }
  return `test -f '${trimmed}' && tail -n ${MAX_CLUSTER_LOG_LINES_PER_HOST} -- '${trimmed}'`;
}

/**
 * Parse ISO-8601 (with space or `T`) or common Nginx/Apache bracketed timestamps from a log line.
 */
export function parseLogTimestamp(text: string): number {
  const iso = text.match(
    /\b(\d{4}[-/]\d\d[-/]\d\d)[ T](\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)/,
  );
  if (iso) {
    return Date.parse(`${iso[1].replaceAll('/', '-')}T${iso[2]}`);
  }
  const nginx = text.match(/\[(\d\d)\/(\w{3})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\]/);
  return nginx ? Date.parse(nginx.slice(1).join(' ')) : NaN;
}

/**
 * Filter and chronologically merge log lines across multiple hosts.
 * Undated lines sort last and are excluded whenever a start or end time filter is active.
 */
export function filterClusterLogLines(
  batches: ClusterLogBatch[],
  keyword: string,
  requestId: string,
  from = '',
  to = '',
): FilteredClusterLogLine[] {
  const search = keyword.trim().toLowerCase();
  const reqId = requestId.trim();
  const start = from ? Date.parse(from) : undefined;
  const end = to ? Date.parse(to) : undefined;

  return batches
    .flatMap(({ hostId, hostLabel, sessionId, text }) =>
      text.split(/\r?\n/).flatMap((line, lineIndex) => {
        if (!line) return [];
        if (search && !line.toLowerCase().includes(search)) return [];
        if (reqId && !line.includes(reqId)) return [];
        const ts = parseLogTimestamp(line);
        if (start != null && !(ts >= start)) return [];
        if (end != null && !(ts <= end)) return [];
        return [
          {
            hostId,
            hostLabel,
            sessionId,
            line,
            lineIndex,
            timestampMs: Number.isFinite(ts) ? ts : Infinity,
          },
        ];
      }),
    )
    .sort((a, b) => a.timestampMs - b.timestampMs || a.lineIndex - b.lineIndex);
}
