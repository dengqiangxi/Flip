import type { ClusterLensKind, CommandBlock, StructuredTable } from '../types';
import { sanitizeCsvCellClient } from './clusterHelpers';

export const DEFAULT_AI_ERROR_MAX_BYTES = 16 * 1024;
export const DEFAULT_AI_ERROR_HEAD_BYTES = 4 * 1024;
export const DEFAULT_AI_ERROR_TAIL_BYTES = 12 * 1024;

function utf8ByteLen(text: string): number {
  return new TextEncoder().encode(text).byteLength;
}

function sliceHeadBytes(text: string, maxBytes: number): string {
  const enc = new TextEncoder();
  const bytes = enc.encode(text);
  if (bytes.byteLength <= maxBytes) return text;
  // Walk back to avoid splitting a multi-byte UTF-8 sequence
  let cut = maxBytes;
  while (cut > 0 && (bytes[cut] & 0b1100_0000) === 0b1000_0000) {
    cut -= 1;
  }
  return new TextDecoder().decode(bytes.subarray(0, cut));
}

function sliceTailBytes(text: string, maxBytes: number): string {
  const enc = new TextEncoder();
  const bytes = enc.encode(text);
  if (bytes.byteLength <= maxBytes) return text;
  let start = bytes.byteLength - maxBytes;
  while (start < bytes.byteLength && (bytes[start] & 0b1100_0000) === 0b1000_0000) {
    start += 1;
  }
  return new TextDecoder().decode(bytes.subarray(start));
}

/**
 * Bound block output for AI error explanation (v0.3 M3):
 * Keeps head 4 KiB + tail 12 KiB (total <= 16 KiB) so both initial failure context
 * and final stacktrace/exit reason are preserved before passing through v0.2 redaction.
 */
export function boundBlockOutputForAi(
  rawOutput: string,
  maxBytes = DEFAULT_AI_ERROR_MAX_BYTES,
  headBytes = DEFAULT_AI_ERROR_HEAD_BYTES,
  tailBytes = DEFAULT_AI_ERROR_TAIL_BYTES,
): { text: string; truncated: boolean; omittedBytes: number } {
  const trimmed = rawOutput.trim();
  const totalBytes = utf8ByteLen(trimmed);
  if (totalBytes <= maxBytes) {
    return { text: trimmed, truncated: false, omittedBytes: 0 };
  }
  const head = sliceHeadBytes(trimmed, headBytes);
  const tail = sliceTailBytes(trimmed, tailBytes);
  const omitted = Math.max(0, totalBytes - utf8ByteLen(head) - utf8ByteLen(tail));
  return {
    text: `${head}\n... [truncated ${omitted} bytes] ...\n${tail}`,
    truncated: true,
    omittedBytes: omitted,
  };
}

/**
 * Format structured failure context for AiAssistantModal (`explain` mode).
 * Output ALWAYS passes through `ai_preview_outbound` redaction + single-use token gate.
 */
export function buildFailedBlockExplainContext(
  blk: Pick<CommandBlock, 'command' | 'exitCode' | 'cwd'>,
  rawOutput: string,
): string {
  const bounded = boundBlockOutputForAi(rawOutput);
  return [
    `Command: ${blk.command}`,
    `Exit code: ${blk.exitCode ?? 'unknown'}`,
    `CWD: ${blk.cwd || '(unknown)'}`,
    '--- Output ---',
    bounded.text || '(no captured output in scrollback buffer)',
  ].join('\n');
}

export interface FoldedBlockPreview {
  folded: boolean;
  previewText: string;
  totalLines: number;
  omittedLines: number;
}

/**
 * Collapse long command block outputs (> 6 lines) into head 4 lines + tail 2 lines by default.
 */
export function formatFoldedBlockPreview(
  rawOutput: string,
  maxLines = 6,
  headLines = 4,
  tailLines = 2,
): FoldedBlockPreview {
  const lines = rawOutput.split(/\r?\n/);
  if (lines.length <= maxLines) {
    return {
      folded: false,
      previewText: rawOutput,
      totalLines: lines.length,
      omittedLines: 0,
    };
  }
  const omitted = Math.max(0, lines.length - headLines - tailLines);
  const preview = [
    ...lines.slice(0, headLines),
    `… (${omitted} lines hidden) …`,
    ...lines.slice(lines.length - tailLines),
  ].join('\n');
  return {
    folded: true,
    previewText: preview,
    totalLines: lines.length,
    omittedLines: omitted,
  };
}

export interface DiffLine {
  kind: 'same' | 'del' | 'add';
  text: string;
  lineA?: number;
  lineB?: number;
}

export interface LineDiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  unchanged: number;
  truncated: boolean;
}

/**
 * Pure frontend line-level LCS unified diff for 2-block output comparison (v0.3 M3).
 * Caps each side at `maxLines` (default 500) so large logs stay responsive (< 2ms).
 */
export function computeLineDiff(
  textA: string,
  textB: string,
  maxLines = 500,
): LineDiffResult {
  const rawA = textA ? textA.split(/\r?\n/) : [];
  const rawB = textB ? textB.split(/\r?\n/) : [];
  const truncated = rawA.length > maxLines || rawB.length > maxLines;
  const a = rawA.slice(0, maxLines);
  const b = rawB.slice(0, maxLines);

  const n = a.length;
  const m = b.length;
  // Flat Uint32Array DP table for fast, low-GC LCS computation
  const cols = m + 1;
  const dp = new Uint32Array((n + 1) * cols);

  for (let i = n - 1; i >= 0; i -= 1) {
    const rowOff = i * cols;
    const nextOff = (i + 1) * cols;
    const ai = a[i];
    for (let j = m - 1; j >= 0; j -= 1) {
      if (ai === b[j]) {
        dp[rowOff + j] = dp[nextOff + j + 1] + 1;
      } else {
        const down = dp[nextOff + j];
        const right = dp[rowOff + j + 1];
        dp[rowOff + j] = down >= right ? down : right;
      }
    }
  }

  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;
  let unchanged = 0;

  while (i < n && j < m) {
    if (a[i] === b[j]) {
      lines.push({ kind: 'same', text: a[i], lineA: i + 1, lineB: j + 1 });
      unchanged += 1;
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
      lines.push({ kind: 'del', text: a[i], lineA: i + 1 });
      removed += 1;
      i += 1;
    } else {
      lines.push({ kind: 'add', text: b[j], lineB: j + 1 });
      added += 1;
      j += 1;
    }
  }
  while (i < n) {
    lines.push({ kind: 'del', text: a[i], lineA: i + 1 });
    removed += 1;
    i += 1;
  }
  while (j < m) {
    lines.push({ kind: 'add', text: b[j], lineB: j + 1 });
    added += 1;
    j += 1;
  }

  return { lines, added, removed, unchanged, truncated };
}

export function getLensShortLabel(lens: ClusterLensKind): string {
  switch (lens) {
    case 'disk_usage':
      return 'df';
    case 'docker_ps':
      return 'docker';
    case 'kubectl_pods':
      return 'k8s pods';
    case 'kubectl_resources':
      return 'k8s';
    case 'systemctl_services':
      return 'systemd';
    case 'listening_ports':
      return 'ss';
    case 'memory_usage':
      return 'free';
    case 'process_list':
      return 'ps';
    case 'json_document':
      return 'JSON';
    case 'journalctl_logs':
      return 'journalctl';
    case 'open_files':
      return 'lsof';
    case 'git_status':
      return 'git status';
    case 'git_log':
      return 'git log';
    case 'git_diff':
      return 'git diff';
    case 'terraform_plan':
      return 'terraform';
    case 'helm_releases':
      return 'helm';
    case 'network_diag':
      return 'net';
    case 'custom':
      return 'custom';
  }
}

export function getLensDisplayTitle(lens: ClusterLensKind): string {
  switch (lens) {
    case 'disk_usage':
      return 'Disk Usage (df)';
    case 'docker_ps':
      return 'Containers (docker ps)';
    case 'kubectl_pods':
      return 'Kubernetes Pods';
    case 'kubectl_resources':
      return 'Kubernetes Resources';
    case 'systemctl_services':
      return 'Systemd Services';
    case 'listening_ports':
      return 'Listening Ports (ss)';
    case 'memory_usage':
      return 'Memory Usage (free)';
    case 'process_list':
      return 'Process List (ps)';
    case 'json_document':
      return 'JSON Data';
    case 'journalctl_logs':
      return 'Systemd Journal (journalctl)';
    case 'open_files':
      return 'Open Files / Sockets (lsof)';
    case 'git_status':
      return 'Git Status';
    case 'git_log':
      return 'Git Log';
    case 'git_diff':
      return 'Git Diff';
    case 'terraform_plan':
      return 'Terraform Plan';
    case 'helm_releases':
      return 'Helm Releases';
    case 'network_diag':
      return 'Network Diagnostics (ping / dig)';
    case 'custom':
      return 'Custom Lens';
  }
}

export function buildSinglePaneLensCsvFallback(table: StructuredTable): string {
  const header = [
    sanitizeCsvCellClient('Severity'),
    sanitizeCsvCellClient('Anomaly'),
    ...table.columns.map((c) => sanitizeCsvCellClient(c.label)),
  ];
  const lines = [header.join(',')];
  for (const row of table.rows) {
    lines.push(
      [
        sanitizeCsvCellClient(row.severity),
        sanitizeCsvCellClient(row.anomalyReason ?? ''),
        ...row.cells.map((c) => sanitizeCsvCellClient(c)),
      ].join(','),
    );
  }
  return lines.join('\n');
}

export interface StickyCommandMatch {
  block: CommandBlock;
  startLine: number;
}

export interface LiveOscCommandSpan {
  blockId?: string;
  command?: string;
  exitCode?: number | null;
  startLine: number;
  endLine?: number;
}

/**
 * Decode `SetUserVar=flip_command=<base64>` from OSC 1337 payload as UTF-8.
 * Returns null for unrelated OSC 1337 payloads (e.g. `File=...` inline images).
 */
export function decodeOsc1337FlipCommand(data: string): string | null {
  const prefix = 'SetUserVar=flip_command=';
  if (!data.startsWith(prefix)) return null;
  const b64 = data.slice(prefix.length).replace(/\s+/g, '');
  if (!b64 || b64.length > 8192) return null;
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes).trim();
    return decoded || null;
  } catch {
    return null;
  }
}

/**
 * Resolve the OSC 133 command block whose header has scrolled above `viewportY` while its output
 * still spans `viewportY` (normal buffer only; always returns null in alt-screen apps like vim/top).
 * Falls back to live xterm OSC 133/1337 spans so fast commands whose `CommandFinished` IPC event
 * raced ahead of xterm's async write buffer still pin accurately.
 */
export function findStickyCommandBlock(
  blocks: CommandBlock[],
  blockLines: Map<string, { start: number; end?: number }>,
  viewportY: number,
  isAltScreen: boolean,
  bufferLength: number,
  liveSpans?: LiveOscCommandSpan[],
  sessionId = '',
): StickyCommandMatch | null {
  if (isAltScreen || viewportY <= 0) return null;
  for (let i = blocks.length - 1; i >= 0; i -= 1) {
    const block = blocks[i];
    if (!block.command || !block.command.trim()) continue;
    const range = blockLines.get(block.id);
    if (!range) continue;
    if (range.start < 0 || range.start >= bufferLength) continue;
    if (range.start < viewportY && (range.end === undefined || range.end >= viewportY)) {
      return { block, startLine: range.start };
    }
  }
  if (liveSpans && liveSpans.length > 0) {
    const blockById = new Map(blocks.map((b) => [b.id, b]));
    for (let i = liveSpans.length - 1; i >= 0; i -= 1) {
      const sp = liveSpans[i];
      if (sp.startLine < 0 || sp.startLine >= bufferLength) continue;
      if (!(sp.startLine < viewportY && (sp.endLine === undefined || sp.endLine >= viewportY))) {
        continue;
      }
      const linked = sp.blockId ? blockById.get(sp.blockId) : undefined;
      if (linked && linked.command.trim()) {
        return { block: linked, startLine: sp.startLine };
      }
      const cmd = sp.command?.trim();
      if (!cmd) continue;
      // Try matching the newest CommandBlock with the same command text so durationMs/AI handoff work
      let matched: CommandBlock | undefined;
      for (let j = blocks.length - 1; j >= 0; j -= 1) {
        if (blocks[j].command.trim() === cmd) {
          matched = blocks[j];
          break;
        }
      }
      if (matched) {
        return { block: matched, startLine: sp.startLine };
      }
      return {
        block: {
          id: `osc-live-${sp.startLine}`,
          sessionId,
          blockSeq: i + 1,
          hostId: null,
          command: cmd,
          commandSource: 'osc1337',
          cwd: '',
          exitCode: sp.exitCode ?? null,
          startedAt: '',
          endedAt: sp.endLine !== undefined ? '' : null,
          durationMs: 0,
          outputTruncated: false,
          shell: null,
          secretFiltered: false,
        },
        startLine: sp.startLine,
      };
    }
  }
  return null;
}
