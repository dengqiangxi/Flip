import { describe, expect, it } from 'vitest';
import type { IBuffer, IBufferCell, IBufferLine } from '@xterm/xterm';
import {
  classifyHttpUrl,
  classifyPreviewableMediaKind,
  extractLogicalLineWithCoords,
  formatMediaByteSize,
  isSvgMediaPath,
  logicalSpanToBufferRange,
  MAX_MEDIA_PREVIEW_BYTES,
  parseLogicalLineLinks,
  resolveClickedPath,
  rewriteUrlForLocalForward,
} from './terminalLinks';

interface FakeCell {
  chars: string;
  width: number;
}

function makeFakeBuffer(rows: Array<{ cells: FakeCell[]; isWrapped?: boolean }>): IBuffer {
  const lines: IBufferLine[] = rows.map((row) => ({
    isWrapped: Boolean(row.isWrapped),
    length: row.cells.length,
    getCell(x: number, cell?: IBufferCell): IBufferCell | undefined {
      const item = row.cells[x];
      if (!item) return undefined;
      const target = (cell ?? {}) as unknown as {
        _chars: string;
        _width: number;
        getChars: () => string;
        getWidth: () => number;
      };
      target._chars = item.chars;
      target._width = item.width;
      target.getChars = () => target._chars;
      target.getWidth = () => target._width;
      return target as unknown as IBufferCell;
    },
    translateToString() {
      return row.cells.map((c) => c.chars || ' ').join('');
    },
  })) as unknown as IBufferLine[];

  return {
    type: 'normal',
    cursorY: 0,
    cursorX: 0,
    viewportY: 0,
    baseY: 0,
    length: lines.length,
    getLine: (y: number) => lines[y],
    getNullCell: () =>
      ({
        getChars: () => '',
        getWidth: () => 1,
      }) as unknown as IBufferCell,
  } as unknown as IBuffer;
}

function toCells(input: string): FakeCell[] {
  const cells: FakeCell[] = [];
  for (const cp of Array.from(input)) {
    const code = cp.codePointAt(0) ?? 0;
    const isWide =
      (code >= 0x4e00 && code <= 0x9fff) ||
      (code >= 0x3000 && code <= 0x303f) ||
      code >= 0x1f300;
    if (isWide) {
      cells.push({ chars: cp, width: 2 });
      cells.push({ chars: '', width: 0 });
    } else {
      cells.push({ chars: cp, width: 1 });
    }
  }
  return cells;
}

describe('terminalLinks parser & URL rewriter (M2 / P2-03)', () => {
  it('parses URLs with balanced parentheses, loopback URLs, and preserves full path/query/hash on port rewrite', () => {
    const line =
      'Docs: https://en.wikipedia.org/wiki/Rust_(programming_language). Health: http://127.0.0.1:8080/health?v=1&ok=true#top,';
    const links = parseLogicalLineLinks(line);
    expect(links.length).toBe(2);
    expect(links[0]).toMatchObject({
      kind: 'url',
      target: 'https://en.wikipedia.org/wiki/Rust_(programming_language)',
    });
    expect(links[1]).toMatchObject({
      kind: 'loopback_url',
      target: 'http://127.0.0.1:8080/health?v=1&ok=true#top',
      remoteHost: '127.0.0.1',
      remotePort: 8080,
    });

    const rewritten = rewriteUrlForLocalForward(links[1].target, 54321);
    expect(rewritten).toBe('http://127.0.0.1:54321/health?v=1&ok=true#top');

    const zeroHost = classifyHttpUrl('http://0.0.0.0:3000/api/v2?debug=1');
    expect(zeroHost?.kind).toBe('loopback_url');
    expect(zeroHost?.remoteHost).toBe('127.0.0.1');
    expect(zeroHost?.remotePort).toBe(3000);
    expect(rewriteUrlForLocalForward('http://0.0.0.0:3000/api/v2?debug=1', 51234)).toBe(
      'http://127.0.0.1:51234/api/v2?debug=1',
    );
    expect(classifyHttpUrl('javascript:alert(1)')).toBeNull();
  });

  it('parses file/dir paths with :line:col while excluding dates, HTTP/1.1, fractions, and MIME types', () => {
    const line =
      '2026/12/21 HTTP/1.1 3/5 application/json text/html 120KB/s -> /var/log/nginx/error.log:42:7 ./src/lib/pf.ts:18 ~/notes.md';
    const links = parseLogicalLineLinks(line);
    expect(links.map((l) => ({ target: l.target, line: l.line, col: l.col }))).toEqual([
      { target: '/var/log/nginx/error.log', line: 42, col: 7 },
      { target: './src/lib/pf.ts', line: 18, col: undefined },
      { target: '~/notes.md', line: undefined, col: undefined },
    ]);
  });

  it('maps wide CJK characters and Emoji surrogate pairs to exact 1-based terminal cell columns', () => {
    // '中文 ' = 2 + 2 + 1 = 5 cells -> '/etc/hosts' starts at col 6, ends at col 15
    // '🚀 ' = 2 + 1 = 3 cells -> 'https://a.co' starts at col 4, ends at col 15
    const buf = makeFakeBuffer([
      { cells: toCells('中文 /etc/hosts') },
      { cells: toCells('🚀 https://a.co') },
    ]);

    const snap1 = extractLogicalLineWithCoords(buf, 1)!;
    const links1 = parseLogicalLineLinks(snap1.text);
    expect(links1.length).toBe(1);
    const range1 = logicalSpanToBufferRange(snap1.coords, links1[0].startIndex, links1[0].endIndex);
    expect(range1).toEqual({ start: { x: 6, y: 1 }, end: { x: 15, y: 1 } });

    const snap2 = extractLogicalLineWithCoords(buf, 2)!;
    const links2 = parseLogicalLineLinks(snap2.text);
    expect(links2.length).toBe(1);
    const range2 = logicalSpanToBufferRange(snap2.coords, links2[0].startIndex, links2[0].endIndex);
    expect(range2).toEqual({ start: { x: 4, y: 2 }, end: { x: 15, y: 2 } });
  });

  it('stitches wrapped multi-line URLs and paths across buffer rows accurately', () => {
    const buf = makeFakeBuffer([
      { cells: toCells('See https://example.com/very/long'), isWrapped: false },
      { cells: toCells('/path/file.log?a=1#sec done'), isWrapped: true },
    ]);

    const snap = extractLogicalLineWithCoords(buf, 2)!;
    const links = parseLogicalLineLinks(snap.text);
    expect(links.length).toBe(1);
    expect(links[0].target).toBe('https://example.com/very/long/path/file.log?a=1#sec');
    const range = logicalSpanToBufferRange(snap.coords, links[0].startIndex, links[0].endIndex);
    expect(range).toEqual({
      start: { x: 5, y: 1 },
      end: { x: 22, y: 2 },
    });
  });

  it('resolves relative vs absolute/home paths cleanly', () => {
    expect(resolveClickedPath('./src/App.tsx', '/repo')).toEqual({
      resolvedPath: '/repo/src/App.tsx',
      isRelative: true,
    });
    expect(resolveClickedPath('../README.md', '/repo/src')).toEqual({
      resolvedPath: '/repo/README.md',
      isRelative: true,
    });
    expect(resolveClickedPath('/etc/nginx/nginx.conf', '/repo')).toEqual({
      resolvedPath: '/etc/nginx/nginx.conf',
      isRelative: false,
    });
    expect(resolveClickedPath('~/app.log', '/repo')).toEqual({
      resolvedPath: '~/app.log',
      isRelative: false,
    });
  });

  it('classifies previewable image and PDF paths and scans Unicode / Retina @2x filenames without matching emails', () => {
    expect(MAX_MEDIA_PREVIEW_BYTES).toBe(50 * 1024 * 1024);
    expect(classifyPreviewableMediaKind('128x128@2x.png')).toBe('image');
    expect(classifyPreviewableMediaKind('/tmp/photo.HEIC')).toBe('image');
    expect(classifyPreviewableMediaKind('./assets/icon.webp')).toBe('image');
    expect(classifyPreviewableMediaKind('./logo.svg')).toBe('image');
    expect(isSvgMediaPath('./logo.SVG')).toBe(true);
    expect(classifyPreviewableMediaKind('~/docs/架构文档.pdf')).toBe('pdf');
    expect(classifyPreviewableMediaKind('src/main.rs')).toBeNull();
    expect(classifyPreviewableMediaKind('C:\\Users\\demo\\report.pdf')).toBe('pdf');
    expect(isSvgMediaPath('C:\\assets\\logo.SVG')).toBe(true);
    expect(formatMediaByteSize(512)).toBe('512 B');
    expect(formatMediaByteSize(2048)).toBe('2.0 KB');
    expect(formatMediaByteSize(50 * 1024 * 1024)).toBe('50.0 MB');

    const line =
      'contact alice@example.com or view 128x128@2x.png 架构图.png ./docs/报告.pdf ~/Desktop/shot.heic c++.cpp +ignored.png';
    const links = parseLogicalLineLinks(line);
    expect(links.map((l) => l.target)).toEqual([
      '128x128@2x.png',
      '架构图.png',
      './docs/报告.pdf',
      '~/Desktop/shot.heic',
      'c++.cpp',
    ]);
  });
});
