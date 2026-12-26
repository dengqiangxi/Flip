import { describe, expect, it } from 'vitest';
import {
  boundBlockOutputForAi,
  buildFailedBlockExplainContext,
  buildSinglePaneLensCsvFallback,
  computeLineDiff,
  decodeOsc1337FlipCommand,
  findStickyCommandBlock,
  formatFoldedBlockPreview,
  getLensDisplayTitle,
  getLensShortLabel,
} from './commandBlocks';

describe('V3-T3: Failed command block context, folding preview & 2-block LCS diff', () => {
  it('bounds large AI error output to head 4 KiB + tail 12 KiB cleanly on UTF-8 boundaries', () => {
    const headMarker = 'HEAD_START_诊断头\n';
    const middle = '中'.repeat(10_000); // 30,000 bytes of multi-byte UTF-8
    const tailMarker = '\nTAIL_END_FATAL_PORT_80_IN_USE';
    const huge = headMarker + middle + tailMarker;

    const bounded = boundBlockOutputForAi(huge);
    expect(bounded.truncated).toBe(true);
    expect(bounded.omittedBytes).toBeGreaterThan(10_000);
    expect(bounded.text.startsWith(headMarker)).toBe(true);
    expect(bounded.text.endsWith(tailMarker)).toBe(true);
    expect(bounded.text).toContain('truncated');
    // Verify no invalid UTF-8 replacement characters were produced when slicing CJK
    expect(bounded.text.includes('\uFFFD')).toBe(false);
  });

  it('builds structured failed-block explain context for AI outbound redaction modal', () => {
    const ctx = buildFailedBlockExplainContext(
      {
        command: 'systemctl start nginx',
        exitCode: 1,
        cwd: '/etc/nginx',
      },
      'nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)',
    );
    expect(ctx).toContain('Command: systemctl start nginx');
    expect(ctx).toContain('Exit code: 1');
    expect(ctx).toContain('CWD: /etc/nginx');
    expect(ctx).toContain('Address already in use');
  });

  it('folds outputs longer than 6 lines into head 4 + omitted marker + tail 2', () => {
    const short = 'a\nb\nc\nd\ne\nf';
    expect(formatFoldedBlockPreview(short).folded).toBe(false);

    const long = Array.from({ length: 12 }, (_, i) => `line-${i + 1}`).join('\n');
    const preview = formatFoldedBlockPreview(long);
    expect(preview.folded).toBe(true);
    expect(preview.totalLines).toBe(12);
    expect(preview.omittedLines).toBe(6);
    expect(preview.previewText).toContain('line-1');
    expect(preview.previewText).toContain('line-4');
    expect(preview.previewText).toContain('6 lines hidden');
    expect(preview.previewText).toContain('line-11');
    expect(preview.previewText).toContain('line-12');
    expect(preview.previewText).not.toContain('line-7');
  });

  it('computes accurate line-level LCS unified diff between two command outputs', () => {
    const outA = ['active', 'port 80 listening', 'workers: 4', 'ok'].join('\n');
    const outB = ['active', 'port 443 listening', 'workers: 8', 'ok', 'tls enabled'].join('\n');
    const diff = computeLineDiff(outA, outB);

    expect(diff.truncated).toBe(false);
    expect(diff.unchanged).toBe(2);
    expect(diff.removed).toBe(2);
    expect(diff.added).toBe(3);
    expect(diff.lines.some((l) => l.kind === 'del' && l.text === 'port 80 listening')).toBe(true);
    expect(diff.lines.some((l) => l.kind === 'add' && l.text === 'port 443 listening')).toBe(true);
    expect(diff.lines.some((l) => l.kind === 'add' && l.text === 'tls enabled')).toBe(true);

    const same = computeLineDiff('hello\nworld', 'hello\nworld');
    expect(same.added).toBe(0);
    expect(same.removed).toBe(0);
    expect(same.unchanged).toBe(2);
  });

  it('formats single-pane Command Lens labels and exports formula-safe CSV without Host column', () => {
    expect(getLensShortLabel('disk_usage')).toBe('df');
    expect(getLensShortLabel('kubectl_pods')).toBe('k8s pods');
    expect(getLensDisplayTitle('json_document')).toBe('JSON Data');

    const csv = buildSinglePaneLensCsvFallback({
      lens: 'disk_usage',
      title: 'Disk Usage (df)',
      columns: [
        { key: 'mount', label: 'Mount', align: 'left', numeric: false },
        { key: 'usePct', label: 'Use %', align: 'right', numeric: true },
      ],
      rows: [
        {
          hostLabel: '',
          targetKey: '',
          environment: 'unknown',
          severity: 'danger',
          anomalyReason: '=HYPERLINK("http://evil")',
          cells: ['/data', '96%'],
        },
      ],
      parsedHostCount: 1,
      fallbackHostCount: 0,
      skippedIncompleteHosts: [],
      anomalyRowCount: 1,
    });
    expect(csv.startsWith('Severity,Anomaly,Mount,Use %')).toBe(true);
    expect(csv).toContain("'=HYPERLINK(");
  });

  it('finds the active sticky command block when scrolled past its header and hides on alt-screen', () => {
    const blocks = [
      {
        id: 'b1',
        sessionId: 's1',
        blockSeq: 1,
        hostId: null,
        command: 'cargo test --workspace',
        commandSource: 'osc1337' as const,
        cwd: '/repo',
        exitCode: 0,
        startedAt: '2026-01-01T00:00:00Z',
        endedAt: '2026-01-01T00:00:01Z',
        durationMs: 1200,
        outputPreview: '',
        outputTruncated: false,
        shell: 'zsh',
        secretFiltered: false,
      },
      {
        id: 'b2',
        sessionId: 's1',
        blockSeq: 2,
        hostId: null,
        command: 'kubectl logs -f deploy/api',
        commandSource: 'osc1337' as const,
        cwd: '/repo',
        exitCode: null,
        startedAt: '2026-01-01T00:01:00Z',
        endedAt: null,
        durationMs: 0,
        outputPreview: '',
        outputTruncated: false,
        shell: 'zsh',
        secretFiltered: false,
      },
    ];
    const lines = new Map<string, { start: number; end?: number }>([
      ['b1', { start: 10, end: 80 }],
      ['b2', { start: 85 }],
    ]);

    expect(findStickyCommandBlock(blocks, lines, 5, false, 200)).toBeNull();
    expect(findStickyCommandBlock(blocks, lines, 45, false, 200)?.block.id).toBe('b1');
    expect(findStickyCommandBlock(blocks, lines, 85, false, 200)).toBeNull();
    expect(findStickyCommandBlock(blocks, lines, 120, false, 200)?.block.id).toBe('b2');
    expect(findStickyCommandBlock(blocks, lines, 120, true, 200)).toBeNull();
  });

  it('decodes OSC 1337 flip_command UTF-8 and falls back to live OSC spans when fast command raced', () => {
    expect(decodeOsc1337FlipCommand('SetUserVar=flip_command=bHM=')).toBe('ls');
    expect(decodeOsc1337FlipCommand('File=inline=1:AAAA')).toBeNull();

    const blocks = [
      {
        id: 'b-fast',
        sessionId: 's1',
        blockSeq: 7,
        hostId: null,
        command: 'll',
        commandSource: 'osc1337' as const,
        cwd: '/tmp',
        exitCode: 0,
        startedAt: '2026-01-01T00:00:00Z',
        endedAt: '2026-01-01T00:00:00Z',
        durationMs: 4,
        outputTruncated: false,
        shell: 'zsh',
        secretFiltered: false,
      },
    ];
    // Simulate a stale/premature blockLines entry alongside the true live OSC 133/1337 span
    const staleLines = new Map([['b-fast', { start: 10, end: 10 }]]);
    const liveSpans = [{ command: 'll', exitCode: 0, startLine: 10, endLine: 65 }];
    const hit = findStickyCommandBlock(blocks, staleLines, 22, false, 80, liveSpans, 's1');
    expect(hit?.block.id).toBe('b-fast');
    expect(hit?.block.command).toBe('ll');
    expect(hit?.startLine).toBe(10);
  });
});
