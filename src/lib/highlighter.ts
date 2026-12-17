import type { HighlightSettings } from '../types';

interface CompiledRule {
  regex: RegExp;
  prefix: string;
  suffix: string;
}

const MAX_HIGHLIGHT_CHUNK_CHARS = 65_536;
// Matches CSI, OSC (BEL or ST), DCS, or 2-byte ESC sequences so we NEVER rewrite inside escape codes.
const ANSI_SPLIT_RE = /(\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1bP[^\x1b]*\x1b\\|\x1b[@-Z\\-_])/g;

function hexToRgb(hex: string): [number, number, number] | null {
  const clean = hex.trim().replace(/^#/, '');
  const full =
    clean.length === 3
      ? clean
          .split('')
          .map((c) => c + c)
          .join('')
      : clean;
  if (!/^[0-9a-fA-F]{6}$/.test(full)) return null;
  return [
    parseInt(full.slice(0, 2), 16),
    parseInt(full.slice(2, 4), 16),
    parseInt(full.slice(4, 6), 16),
  ];
}

export function compileHighlightRules(
  settings: HighlightSettings | undefined,
  hostId: string | null | undefined,
): CompiledRule[] {
  if (!settings?.enabled || !settings.rules?.length) return [];
  const compiled: CompiledRule[] = [];
  for (const r of settings.rules) {
    if (!r.enabled || !r.pattern.trim()) continue;
    if (r.hostId && r.hostId !== hostId) continue;
    const rgb = hexToRgb(r.color);
    if (!rgb) continue;
    try {
      const regex = new RegExp(r.pattern, 'g');
      const [red, green, blue] = rgb;
      const prefix = r.bold
        ? `\x1b[1;38;2;${red};${green};${blue}m`
        : `\x1b[38;2;${red};${green};${blue}m`;
      const suffix = r.bold ? '\x1b[22;39m' : '\x1b[39m';
      compiled.push({ regex, prefix, suffix });
    } catch {
      // Ignore invalid user regex gracefully
    }
  }
  return compiled;
}

/**
 * Applies compiled keyword highlighting rules ONLY to plain text runs outside ANSI/OSC escape sequences.
 * Uses single-pass non-overlapping interval merging per plain-text run so later rules can NEVER match
 * or corrupt SGR escape codes inserted by earlier rules.
 * Automatically bypasses bulk chunks (> 64 KiB) to preserve 10 MiB/s throughput guarantees.
 */
export function applyAnsiHighlight(text: string, rules: CompiledRule[]): string {
  if (!rules.length || !text || text.length > MAX_HIGHLIGHT_CHUNK_CHARS) {
    return text;
  }
  const parts = text.split(ANSI_SPLIT_RE);
  let changed = false;
  for (let i = 0; i < parts.length; i += 2) {
    const seg = parts[i];
    if (!seg) continue;

    const spans: Array<{
      start: number;
      end: number;
      ruleIdx: number;
      prefix: string;
      suffix: string;
    }> = [];

    for (let rIdx = 0; rIdx < rules.length; rIdx += 1) {
      const rule = rules[rIdx];
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(seg)) !== null) {
        const len = match[0].length;
        if (len === 0) {
          rule.regex.lastIndex += 1;
          if (rule.regex.lastIndex > seg.length) break;
          continue;
        }
        spans.push({
          start: match.index,
          end: match.index + len,
          ruleIdx: rIdx,
          prefix: rule.prefix,
          suffix: rule.suffix,
        });
        if (!rule.regex.global) break;
      }
    }

    if (spans.length === 0) continue;

    spans.sort((a, b) => a.start - b.start || a.ruleIdx - b.ruleIdx || b.end - a.end);

    let out = '';
    let cursor = 0;
    for (const sp of spans) {
      if (sp.start < cursor) continue;
      if (sp.start > cursor) {
        out += seg.slice(cursor, sp.start);
      }
      out += `${sp.prefix}${seg.slice(sp.start, sp.end)}${sp.suffix}`;
      cursor = sp.end;
    }
    if (cursor < seg.length) {
      out += seg.slice(cursor);
    }
    parts[i] = out;
    changed = true;
  }
  return changed ? parts.join('') : text;
}

export const DEFAULT_HIGHLIGHT_SETTINGS: HighlightSettings = {
  enabled: false,
  rules: [
    {
      id: 'hl-error',
      name: 'Errors & Fatals',
      pattern: '\\b(ERROR|FATAL|CRITICAL|PANIC|EXCEPTION|FAILED)\\b',
      color: '#f87171',
      bold: true,
      enabled: true,
      hostId: null,
    },
    {
      id: 'hl-warn',
      name: 'Warnings',
      pattern: '\\b(WARN|WARNING|DEPRECATED|TIMEOUT)\\b',
      color: '#fbbf24',
      bold: true,
      enabled: true,
      hostId: null,
    },
    {
      id: 'hl-http-err',
      name: 'HTTP 4xx / 5xx',
      pattern: '\\b(40[0-9]|429|50[0-9])\\b',
      color: '#fb7185',
      bold: false,
      enabled: true,
      hostId: null,
    },
    {
      id: 'hl-ipv4',
      name: 'IPv4 Addresses',
      pattern: '\\b\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d{1,5})?\\b',
      color: '#38bdf8',
      bold: false,
      enabled: true,
      hostId: null,
    },
    {
      id: 'hl-latency',
      name: 'Latency (ms / us)',
      pattern: '\\b\\d+(?:\\.\\d+)?(?:ms|µs|us)\\b',
      color: '#34d399',
      bold: false,
      enabled: true,
      hostId: null,
    },
  ],
};

export interface SnippetVarSpec {
  name: string;
  defaultValue: string;
}

const BUILTIN_VAR_NAMES = new Set(['host.label', 'host.address', 'host.username', 'session.cwd']);
const MUSTACHE_VAR_RE = /\{\{\s*([a-zA-Z0-9_.-]+)(?::([^}]*))?\s*\}\}/g;
const DANGEROUS_SNIPPET_RE =
  /(rm\s+-[^\n]*r[^\n]*f|mkfs\.|dd\s+if=|shutdown\b|reboot\b|kubectl\s+delete\b|DROP\s+(DATABASE|TABLE)|TRUNCATE\s+TABLE)/i;

export function extractSnippetCustomVars(script: string): SnippetVarSpec[] {
  const seen = new Map<string, string>();
  let m: RegExpExecArray | null;
  MUSTACHE_VAR_RE.lastIndex = 0;
  while ((m = MUSTACHE_VAR_RE.exec(script)) !== null) {
    const name = m[1];
    if (BUILTIN_VAR_NAMES.has(name)) continue;
    if (!seen.has(name)) {
      seen.set(name, (m[2] ?? '').trim());
    }
  }
  return Array.from(seen.entries()).map(([name, defaultValue]) => ({ name, defaultValue }));
}

export function isDangerousSnippet(script: string): boolean {
  return DANGEROUS_SNIPPET_RE.test(script);
}

export function expandSnippetVariables(
  script: string,
  ctx: {
    hostLabel?: string | null;
    hostAddress?: string | null;
    hostUsername?: string | null;
    sessionCwd?: string | null;
  },
  customValues: Record<string, string>,
): string {
  const out = script
    .replace(/\$\{host\.label\}/g, ctx.hostLabel ?? '')
    .replace(/\$\{host\.address\}/g, ctx.hostAddress ?? '')
    .replace(/\$\{host\.username\}/g, ctx.hostUsername ?? '')
    .replace(/\$\{session\.cwd\}/g, ctx.sessionCwd ?? '');
  return out.replace(MUSTACHE_VAR_RE, (_full, name: string, defVal?: string) => {
    if (name === 'host.label') return ctx.hostLabel ?? '';
    if (name === 'host.address') return ctx.hostAddress ?? '';
    if (name === 'host.username') return ctx.hostUsername ?? '';
    if (name === 'session.cwd') return ctx.sessionCwd ?? '';
    const v = customValues[name];
    return v !== undefined ? v : (defVal ?? '').trim();
  });
}

export function posixQuotePath(p: string): string {
  if (/^[a-zA-Z0-9_./:-]+$/.test(p)) return p;
  return `'${p.replace(/'/g, "'\\''")}'`;
}

// Matches zsh's PROMPT_SP end-of-line marker probe:
// `\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m` + (COLUMNS - 1) spaces + `\r \r`
// (also covers root `#` and variants omitting the second `1m`).
const ZSH_PROMPT_SP_RE =
  /(\x1b\[1m\x1b\[7m[^\x1b\r\n]{1,4}\x1b\[27m\x1b\[(?:1m\x1b\[)?0m)( {2,})(\r \r)/g;

/**
 * Prevents stale-width zsh PROMPT_SP probes from wrapping and leaving an inverted `%`
 * behind when a split pane narrows milliseconds after zsh started rendering its prompt.
 *
 * Clamping the probe's space padding from stale old `$COLUMNS` down to `max(0, cols - 1)`
 * preserves exact zsh semantics:
 * - On an empty line (col 0): `%` + (cols - 1) spaces stays on row 0 and `\r \r` erases it.
 * - After partial output without newline (col >= 1): `%` + (cols - 1) spaces still wraps
 *   onto the next row so `%` remains visible right after the partial line.
 */
export function normalizeStaleZshPromptSp(text: string, cols: number): string {
  if (cols < 2 || !text.includes('\x1b[7m')) return text;
  const maxSpaces = cols - 1;
  ZSH_PROMPT_SP_RE.lastIndex = 0;
  return text.replace(ZSH_PROMPT_SP_RE, (full, prefix: string, spaces: string, suffix: string) =>
    spaces.length > maxSpaces ? `${prefix}${' '.repeat(maxSpaces)}${suffix}` : full,
  );
}
