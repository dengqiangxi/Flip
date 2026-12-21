import type { IBuffer, IBufferCell, IBufferLine, IBufferRange } from '@xterm/xterm';
import { normalizePosixPath } from './pathCompletion';

export type TerminalLinkKind = 'url' | 'loopback_url' | 'path';

export interface ParsedTerminalLink {
  kind: TerminalLinkKind;
  /** Raw matched text in the logical line. */
  rawText: string;
  /** Canonical URL (for url / loopback_url) or path without :line:col (for path). */
  target: string;
  /** True when the matched link came from an OSC 8 escape sequence. */
  isOsc8?: boolean;
  /** Parsed line number (1-based) for file paths like `foo.rs:42:10`. */
  line?: number;
  /** Parsed column number (1-based) for file paths like `foo.rs:42:10`. */
  col?: number;
  /** Normalized remote host for loopback URLs (`127.0.0.1` or `::1`). */
  remoteHost?: string;
  /** Remote port for loopback URLs. */
  remotePort?: number;
  /** Start offset in logical text (UTF-16 index). */
  startIndex: number;
  /** End offset (exclusive) in logical text (UTF-16 index). */
  endIndex: number;
}

export interface CharCellCoord {
  /** 1-based buffer line number. */
  y: number;
  /** 1-based start cell column. */
  x: number;
  /** 1-based end cell column (x + width - 1, so width-2 chars cover both cells). */
  endX: number;
}

export interface LogicalLineSnapshot {
  text: string;
  coords: CharCellCoord[];
  startRow: number;
  endRow: number;
}

const MAX_WRAP_SPAN = 12;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]', '::', '[::]']);

const MIME_PREFIXES = new Set([
  'application',
  'text',
  'image',
  'audio',
  'video',
  'font',
  'multipart',
  'message',
  'model',
]);

const PROTOCOL_PREFIXES = new Set([
  'http',
  'https',
  'tls',
  'ssl',
  'ssh',
  'sftp',
  'tcp',
  'udp',
  'grpc',
  'ws',
  'wss',
  'ftp',
  'dns',
  'smtp',
  'imap',
]);

const KNOWN_EXTENSIONLESS_FILES = new Set([
  'Makefile',
  'GNUmakefile',
  'Dockerfile',
  'Containerfile',
  'Vagrantfile',
  'Jenkinsfile',
  'Procfile',
  'Gemfile',
  'Rakefile',
  'Justfile',
  'LICENSE',
  'README',
  'CHANGELOG',
  'CONTRIBUTING',
]);

const KNOWN_FILE_EXTENSIONS = new Set([
  'ts',
  'tsx',
  'js',
  'jsx',
  'mjs',
  'cjs',
  'mts',
  'cts',
  'rs',
  'go',
  'py',
  'rb',
  'php',
  'java',
  'kt',
  'kts',
  'scala',
  'swift',
  'c',
  'h',
  'cc',
  'cpp',
  'cxx',
  'hpp',
  'hh',
  'cs',
  'lua',
  'pl',
  'pm',
  'r',
  'ex',
  'exs',
  'erl',
  'zig',
  'nim',
  'dart',
  'vue',
  'svelte',
  'astro',
  'json',
  'jsonc',
  'json5',
  'yaml',
  'yml',
  'toml',
  'ini',
  'cfg',
  'conf',
  'cnf',
  'properties',
  'env',
  'xml',
  'html',
  'htm',
  'css',
  'scss',
  'sass',
  'less',
  'sql',
  'graphql',
  'gql',
  'proto',
  'tf',
  'tfvars',
  'hcl',
  'nix',
  'md',
  'mdx',
  'rst',
  'txt',
  'log',
  'out',
  'err',
  'csv',
  'tsv',
  'diff',
  'patch',
  'sh',
  'bash',
  'zsh',
  'fish',
  'ps1',
  'bat',
  'cmd',
  'service',
  'socket',
  'timer',
  'target',
  'mount',
  'unit',
  'nginx',
  'lock',
  'sum',
  'mod',
  'pem',
  'pub',
  'crt',
  'cer',
  'key',
  'csr',
  'p12',
  'tar',
  'gz',
  'tgz',
  'bz2',
  'xz',
  'zst',
  'zip',
  '7z',
  'rar',
  'pdf',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'svg',
  'ico',
  'bmp',
  'avif',
  'heic',
  'heif',
  'tif',
  'tiff',
  'wasm',
  'so',
  'dylib',
  'dll',
  'exe',
  'dmg',
  'pkg',
  'deb',
  'rpm',
  'apk',
  'bin',
]);

export const MAX_MEDIA_PREVIEW_BYTES = 50 * 1024 * 1024;

const PREVIEWABLE_IMAGE_EXTENSIONS = new Set([
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'bmp',
  'ico',
  'svg',
  'avif',
  'heic',
  'heif',
  'tif',
  'tiff',
]);

export function classifyPreviewableMediaKind(path: string): 'image' | 'pdf' | null {
  const clean = path.replace(/[\\/]+$/, '');
  const base = clean.split(/[\\/]/).pop() ?? '';
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return null;
  const ext = base.slice(dot + 1).toLowerCase();
  if (ext === 'pdf') return 'pdf';
  if (PREVIEWABLE_IMAGE_EXTENSIONS.has(ext)) return 'image';
  return null;
}

export function isSvgMediaPath(path: string): boolean {
  return /\.svg$/i.test(path.replace(/[\\/]+$/, ''));
}

export function formatMediaByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(bytes >= 10 * 1024 * 1024 ? 1 : 2)} MB`;
}

const URL_SCAN_RE = /https?:\/\/[^\s<>"'`\u0000-\u001f]+/g;

// Matches candidate paths (ASCII, Unicode filenames, Retina `@2x` assets) with optional `:line` or `:line:col`
const PATH_SCAN_RE =
  /(?:^|[\s([{"'=,;])((?:~\/|\.\.\/|\.\/|\/|[\p{L}\p{N}._-]+(?:\/[\p{L}\p{N}._@+\-~]+)+|[\p{L}\p{N}._-][\p{L}\p{N}._+-]*(?:@\d+x)?\.[A-Za-z0-9]{1,12}|(?:Makefile|GNUmakefile|Dockerfile|Containerfile|Vagrantfile|Jenkinsfile|Procfile|Gemfile|Rakefile|Justfile|LICENSE|README|CHANGELOG))[^\s<>()[\]{}"'`,;]*)/gu;

/**
 * Trim unbalanced trailing punctuation from a scanned URL while keeping balanced parentheses
 * (e.g. `https://en.wikipedia.org/wiki/Rust_(programming_language)`).
 */
export function trimTrailingUrlPunctuation(raw: string): string {
  let s = raw;
  while (s.length > 0) {
    const last = s[s.length - 1];
    if (last === '.' || last === ',' || last === ';' || last === ':' || last === '!' || last === '?' || last === "'" || last === '"') {
      s = s.slice(0, -1);
      continue;
    }
    if (last === ')') {
      const opens = (s.match(/\(/g) ?? []).length;
      const closes = (s.match(/\)/g) ?? []).length;
      if (closes > opens) {
        s = s.slice(0, -1);
        continue;
      }
    }
    if (last === ']') {
      const opens = (s.match(/\[/g) ?? []).length;
      const closes = (s.match(/\]/g) ?? []).length;
      if (closes > opens) {
        s = s.slice(0, -1);
        continue;
      }
    }
    if (last === '}') {
      const opens = (s.match(/\{/g) ?? []).length;
      const closes = (s.match(/\}/g) ?? []).length;
      if (closes > opens) {
        s = s.slice(0, -1);
        continue;
      }
    }
    break;
  }
  return s;
}

/**
 * Classify an HTTP/HTTPS URL as either `'url'` or `'loopback_url'` (with remoteHost + remotePort).
 * Rejects all non-HTTP(S) protocols.
 */
export function classifyHttpUrl(
  rawUrl: string,
  opts?: { isOsc8?: boolean },
): Omit<ParsedTerminalLink, 'startIndex' | 'endIndex'> | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  const hostLower = parsed.hostname.toLowerCase();
  if (LOOPBACK_HOSTS.has(hostLower)) {
    const remoteHost =
      hostLower === '::1' || hostLower === '[::1]' || hostLower === '::' || hostLower === '[::]'
        ? '::1'
        : '127.0.0.1';
    const remotePort = parsed.port
      ? Number(parsed.port)
      : parsed.protocol === 'https:'
        ? 443
        : 80;
    if (Number.isInteger(remotePort) && remotePort >= 1 && remotePort <= 65535) {
      return {
        kind: 'loopback_url',
        rawText: rawUrl,
        target: rawUrl,
        isOsc8: opts?.isOsc8,
        remoteHost,
        remotePort,
      };
    }
  }
  return {
    kind: 'url',
    rawText: rawUrl,
    target: rawUrl,
    isOsc8: opts?.isOsc8,
  };
}

/**
 * Rewrite only hostname (`127.0.0.1`) and port on a loopback URL after creating a local forward,
 * preserving protocol, pathname, query string, and hash fragment intact (v0.6.1 P2-03).
 */
export function rewriteUrlForLocalForward(originalUrl: string, localPort: number): string {
  const u = new URL(originalUrl);
  u.hostname = '127.0.0.1';
  u.port = String(localPort);
  return u.toString();
}

function isFalsePositivePath(pathOnly: string, hasExplicitPrefix: boolean, hasLineCol: boolean): boolean {
  if (!pathOnly || pathOnly === '/' || pathOnly.startsWith('//')) return true;
  // Dates like 2026/12/21, 2026/12, 12/21/2026
  if (/^\d{2,4}\/\d{1,2}(?:\/\d{1,4})?$/.test(pathOnly)) return true;
  // Pure numeric ratios/fractions like 3/5, 12/100, 10/20/30
  if (/^\d+(?:\/\d+)+$/.test(pathOnly)) return true;
  // Protocol/version tokens like HTTP/1.1, TLS/1.3, SSH/2.0
  const firstSlash = pathOnly.indexOf('/');
  if (firstSlash > 0) {
    const head = pathOnly.slice(0, firstSlash).toLowerCase();
    const rest = pathOnly.slice(firstSlash + 1);
    if (PROTOCOL_PREFIXES.has(head) && /^\d+(?:\.\d+)*$/.test(rest)) {
      return true;
    }
    // Common MIME types like application/json, text/html, multipart/form-data
    if (!hasExplicitPrefix && !hasLineCol && MIME_PREFIXES.has(head) && !rest.includes('/')) {
      return true;
    }
    // Unit rates like KB/s, MB/s, req/s, ops/s, ms/op
    if (!hasExplicitPrefix && !hasLineCol && /^(?:[kmgt]?i?b|req|ops|msg|pkt|ms|us|ns)\/(?:s|sec|min|op|req)$/i.test(pathOnly)) {
      return true;
    }
    // Common prose slash pairs like N/A, yes/no, on/off, true/false, read/write
    if (
      !hasExplicitPrefix &&
      !hasLineCol &&
      /^(?:n\/a|w\/o|c\/o|yes\/no|on\/off|true\/false|read\/write|in\/out|up\/down|amd64\/arm64|x86_64\/arm64|http\/https|tcp\/udp)$/i.test(
        pathOnly,
      )
    ) {
      return true;
    }
  }
  // Avoid matching bare version strings like v0.6.1 or 1.2.3.4 (IPv4) as filenames
  if (!hasExplicitPrefix && !pathOnly.includes('/')) {
    if (/^\d+(?:\.\d+)+$/.test(pathOnly)) return true;
    if (/^v\d+(?:\.\d+)+$/i.test(pathOnly)) return true;
  }
  return false;
}

function splitPathAndLineCol(rawCandidate: string): {
  trimmedRaw: string;
  path: string;
  line?: number;
  col?: number;
} {
  // Trim trailing punctuation that is clearly sentence-level (keep trailing / for directories)
  let trimmedRaw = rawCandidate.replace(/[.,;!?]+$/, '');
  // Trim trailing colon unless it's part of :line(:col)
  const lineColMatch = /^(.*?):(\d{1,7})(?::(\d{1,6}))?$/.exec(trimmedRaw);
  if (lineColMatch && lineColMatch[1].length > 0) {
    const line = Number(lineColMatch[2]);
    const col = lineColMatch[3] ? Number(lineColMatch[3]) : undefined;
    if (line >= 1 && line <= 10_000_000) {
      return {
        trimmedRaw,
        path: lineColMatch[1],
        line,
        col: col && col >= 1 ? col : undefined,
      };
    }
  }
  trimmedRaw = trimmedRaw.replace(/:+$/, '');
  return { trimmedRaw, path: trimmedRaw };
}

function hasKnownFileExtension(path: string): boolean {
  const base = path.split('/').pop() ?? '';
  if (!base || base.endsWith('.')) return false;
  if (KNOWN_EXTENSIONLESS_FILES.has(base)) return true;
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return false;
  const ext = base.slice(dot + 1).toLowerCase();
  return KNOWN_FILE_EXTENSIONS.has(ext);
}

/**
 * Scan a logical terminal line for URLs, loopback URLs, and file/directory paths (+ optional `:line:col`).
 * Pure function suitable for unit tests and xterm `ILinkProvider`.
 */
export function parseLogicalLineLinks(text: string): ParsedTerminalLink[] {
  const results: ParsedTerminalLink[] = [];
  const occupied: Array<[number, number]> = [];

  const overlaps = (start: number, end: number) =>
    occupied.some(([s, e]) => start < e && end > s);

  // 1. Scan HTTP/HTTPS URLs first (highest priority)
  URL_SCAN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = URL_SCAN_RE.exec(text)) !== null) {
    const cleaned = trimTrailingUrlPunctuation(m[0]);
    if (!cleaned) continue;
    const classified = classifyHttpUrl(cleaned);
    if (!classified) continue;
    const startIndex = m.index;
    const endIndex = startIndex + cleaned.length;
    occupied.push([startIndex, endIndex]);
    results.push({
      ...classified,
      startIndex,
      endIndex,
    });
  }

  // 2. Scan file/directory paths
  PATH_SCAN_RE.lastIndex = 0;
  while ((m = PATH_SCAN_RE.exec(text)) !== null) {
    const fullMatch = m[0];
    const captured = m[1];
    if (!captured) continue;
    const captureOffset = fullMatch.length - captured.length;
    const startIndex = m.index + captureOffset;

    const { trimmedRaw, path, line, col } = splitPathAndLineCol(captured);
    if (!trimmedRaw || !path) continue;
    const endIndex = startIndex + trimmedRaw.length;
    if (overlaps(startIndex, endIndex)) continue;

    // Skip URLs or protocol schemes like `ssh://foo` or `mailto:foo`
    if (trimmedRaw.includes('://')) continue;
    // Skip paths immediately preceded by `@` (emails/git remotes like `user@host:path`) unless absolute `/`
    if (startIndex > 0 && text[startIndex - 1] === '@' && !path.startsWith('/')) continue;

    const hasExplicitPrefix =
      path.startsWith('/') ||
      path.startsWith('~/') ||
      path.startsWith('./') ||
      path.startsWith('../');
    const hasLineCol = line !== undefined;

    if (isFalsePositivePath(path, hasExplicitPrefix, hasLineCol)) {
      continue;
    }

    if (!hasExplicitPrefix) {
      const slashCount = (path.match(/\//g) ?? []).length;
      const knownExt = hasKnownFileExtension(path);
      // Bare relative token must have either :line, a known file extension/name, or >= 2 slashes
      if (!hasLineCol && !knownExt && slashCount < 2) {
        continue;
      }
      // Exclude `foo.bar` single-segment hostnames unless extension is a known file extension
      if (slashCount === 0 && !knownExt) {
        continue;
      }
    }

    occupied.push([startIndex, endIndex]);
    results.push({
      kind: 'path',
      rawText: trimmedRaw,
      target: path,
      line,
      col,
      startIndex,
      endIndex,
    });
  }

  results.sort((a, b) => a.startIndex - b.startIndex);
  return results;
}

/**
 * Assemble the complete logical line (stitching wrapped rows) around 1-based `bufferLineNumber`
 * with exact cell-column coordinates for every UTF-16 character (CJK width-2 and Emoji surrogate safe).
 */
export function extractLogicalLineWithCoords(
  buffer: IBuffer,
  bufferLineNumber: number,
): LogicalLineSnapshot | null {
  const row0 = bufferLineNumber - 1;
  const center = buffer.getLine(row0);
  if (!center) return null;

  let startRow = row0;
  let stepsUp = 0;
  while (startRow > 0 && stepsUp < MAX_WRAP_SPAN) {
    const cur = buffer.getLine(startRow);
    if (!cur || !cur.isWrapped) break;
    startRow -= 1;
    stepsUp += 1;
  }

  let endRow = row0;
  let stepsDown = 0;
  while (endRow + 1 < buffer.length && stepsDown < MAX_WRAP_SPAN) {
    const next = buffer.getLine(endRow + 1);
    if (!next || !next.isWrapped) break;
    endRow += 1;
    stepsDown += 1;
  }

  const nullCell: IBufferCell = buffer.getNullCell();
  const nextLineFirstCell: IBufferCell = buffer.getNullCell();
  let text = '';
  const coords: CharCellCoord[] = [];

  for (let r = startRow; r <= endRow; r += 1) {
    const line: IBufferLine | undefined = buffer.getLine(r);
    if (!line) break;
    const isLastRow = r === endRow;

    // On the last row, trim trailing empty cells to match visual content
    let effectiveLen = line.length;
    if (isLastRow) {
      while (effectiveLen > 0) {
        const c = line.getCell(effectiveLen - 1, nullCell);
        if (!c) {
          effectiveLen -= 1;
          continue;
        }
        const ch = c.getChars();
        const w = c.getWidth();
        if (w === 1 && (ch === '' || ch === ' ')) {
          effectiveLen -= 1;
          continue;
        }
        break;
      }
    }

    for (let col = 0; col < effectiveLen; col += 1) {
      const cell = line.getCell(col, nullCell);
      if (!cell) continue;
      const w = cell.getWidth();
      if (w === 0) {
        // Trailing half of a wide character: already covered by previous cell's endX
        continue;
      }
      const chars = cell.getChars();
      if (chars === '') {
        // Check if this is an xterm wrap-padding blank cell before a wide char on the next row
        if (!isLastRow && col === effectiveLen - 1) {
          const nextLine = buffer.getLine(r + 1);
          const firstNext = nextLine?.getCell(0, nextLineFirstCell);
          if (firstNext && firstNext.getWidth() === 2) {
            continue;
          }
        }
        text += ' ';
        coords.push({ y: r + 1, x: col + 1, endX: col + 1 });
        continue;
      }
      const startX = col + 1;
      const endX = col + Math.max(1, w);
      text += chars;
      for (let i = 0; i < chars.length; i += 1) {
        coords.push({ y: r + 1, x: startX, endX });
      }
    }
  }

  return { text, coords, startRow, endRow };
}

/**
 * Convert a logical-line `[startIndex, endIndex)` span into an xterm `IBufferRange`
 * using the exact cell coordinate table.
 */
export function logicalSpanToBufferRange(
  coords: CharCellCoord[],
  startIndex: number,
  endIndex: number,
): IBufferRange | null {
  if (startIndex < 0 || endIndex <= startIndex || endIndex > coords.length) {
    return null;
  }
  const first = coords[startIndex];
  const last = coords[endIndex - 1];
  return {
    start: { x: first.x, y: first.y },
    end: { x: last.endX, y: last.y },
  };
}

/**
 * Resolve a clicked path against the session's current working directory.
 */
export function resolveClickedPath(
  rawPath: string,
  cwd: string | null | undefined,
): { resolvedPath: string; isRelative: boolean } {
  if (rawPath.startsWith('/')) {
    return { resolvedPath: normalizePosixPath(rawPath), isRelative: false };
  }
  if (rawPath === '~' || rawPath.startsWith('~/')) {
    return { resolvedPath: rawPath, isRelative: false };
  }
  if (cwd && cwd.trim().length > 0) {
    const base = cwd.endsWith('/') ? cwd : `${cwd}/`;
    return {
      resolvedPath: normalizePosixPath(`${base}${rawPath}`),
      isRelative: true,
    };
  }
  return { resolvedPath: rawPath, isRelative: true };
}
