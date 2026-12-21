import { extractTypedCommandFromLine } from './autocomplete';
import type { PathCompletionEntry } from '../types';

/**
 * Pure-path shell commands where bare argument tokens (without explicit `./`, `../`, `/`, `~/`)
 * are strictly filesystem paths (v0.6.1 P2-02).
 * Commands whose arguments may be branches, patterns, modes, containers, URLs, etc.
 * (e.g. `git`, `docker`, `kubectl`, `grep`, `rg`, `chmod`, `chown`, `find`, `tar`,
 * `python`, `node`, `ssh`, `scp`, `systemctl`, `curl`) are intentionally excluded here
 * and only trigger path completion when an explicit path prefix (`./`, `../`, `/`, `~/`) is typed.
 */
export const PURE_PATH_COMMANDS = new Set<string>([
  'cd',
  'pushd',
  'rmdir',
  'ls',
  'll',
  'la',
  'cat',
  'head',
  'tail',
  'less',
  'more',
  'vim',
  'nvim',
  'vi',
  'nano',
  'stat',
  'file',
  'rm',
  'cp',
  'mv',
  'du',
  'wc',
  'diff',
  'source',
  '.',
]);

export const DIRS_ONLY_COMMANDS = new Set<string>(['cd', 'pushd', 'rmdir']);

const SHELL_GLOB_OR_EXPANSION_RE = /[*?[$`]/;
const POSIX_UNSAFE_CHAR_RE = /[\s\\'"()[\]{};&|<>*?$`!#]/g;

/**
 * Rejects any filename containing CR, LF, ESC, NUL, DEL, or any C0 (0x00–0x1F)
 * or C1 (0x80–0x9F) control character so terminal injection via hostile filenames is impossible (P1-01).
 */
export function hasForbiddenControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

/**
 * POSIX-safe backslash escaping for a single path segment (never adds surrounding quotes
 * so suffix-only insertion remains valid on an unquoted token).
 */
export function escapePosixPathSegment(name: string): string {
  const escaped = name.replace(POSIX_UNSAFE_CHAR_RE, '\\$&');
  return escaped.startsWith('~') ? `\\${escaped}` : escaped;
}

/**
 * Unescape POSIX backslash escapes (e.g. `My\ Docs` -> `My Docs`) for filesystem lookup.
 */
export function unescapePosixSegment(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      out += raw[i + 1];
      i += 1;
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Normalize a POSIX path, resolving `.` and `..` segments cleanly.
 */
export function normalizePosixPath(path: string): string {
  if (!path) return '/';
  const isAbs = path.startsWith('/');
  const parts = path.split('/');
  const stack: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else if (!isAbs) {
        stack.push('..');
      }
    } else {
      stack.push(part);
    }
  }
  const joined = stack.join('/');
  return isAbs ? `/${joined}` : joined || '.';
}

export function resolveDirAgainstCwd(dirPart: string, cwd: string | null | undefined): string | null {
  const unescaped = unescapePosixSegment(dirPart);
  if (!unescaped || unescaped === './') {
    return cwd && cwd.trim().length > 0 ? normalizePosixPath(cwd) : null;
  }
  if (unescaped === '~' || unescaped === '~/') {
    return '~';
  }
  if (unescaped.startsWith('~/')) {
    const rest = unescaped.slice(2).replace(/\/+$/, '');
    return rest ? `~/${rest}` : '~';
  }
  if (unescaped.startsWith('/')) {
    return normalizePosixPath(unescaped);
  }
  if (!cwd || cwd.trim().length === 0) {
    return null;
  }
  const base = cwd.endsWith('/') ? cwd : `${cwd}/`;
  return normalizePosixPath(`${base}${unescaped}`);
}

export interface ParsedPathTabContext {
  typedCommand: string;
  commandName: string;
  rawToken: string;
  rawDirPrefix: string;
  rawBasePrefix: string;
  unescapedBasePrefix: string;
  queryDir: string;
  dirsOnly: boolean;
  explicitPathPrefix: boolean;
}

/**
 * Find the active command segment after the last unquoted command separator (`&&`, `||`, `;`, `|`).
 * Returns `null` if the line contains an unclosed single or double quote.
 */
function extractLastUnquotedSegment(typed: string): string | null {
  let quote: "'" | '"' | null = null;
  let segmentStart = 0;
  for (let i = 0; i < typed.length; i += 1) {
    const ch = typed[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < typed.length) {
        i += 1;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < typed.length) {
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === ';' || ch === '|') {
      segmentStart = i + 1;
    } else if (ch === '&' && typed[i + 1] === '&') {
      segmentStart = i + 2;
      i += 1;
    }
  }
  if (quote !== null) {
    return null;
  }
  return typed.slice(segmentStart);
}

/**
 * Split an unquoted command segment into raw whitespace-separated tokens, respecting `\ ` escapes.
 */
function splitRawShellTokens(segment: string): {
  tokens: string[];
  trailingSpace: boolean;
} {
  const tokens: string[] = [];
  let cur = '';
  let trailingSpace = false;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (ch === '\\' && i + 1 < segment.length) {
      cur += ch + segment[i + 1];
      i += 1;
      trailingSpace = false;
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
      trailingSpace = true;
    } else {
      cur += ch;
      trailingSpace = false;
    }
  }
  if (cur.length > 0) {
    tokens.push(cur);
  }
  return { tokens, trailingSpace };
}

/**
 * Strict path-position parser for Tab completion (v0.6.1 §3.2 / P2-02).
 * Returns `null` whenever native shell `\t` should handle completion instead.
 */
export function parsePathTabContext(params: {
  lineBeforeCursor: string;
  lineAfterCursor: string;
  oscPromptCol: number | null;
  cwd: string | null | undefined;
}): ParsedPathTabContext | null {
  const { lineBeforeCursor, lineAfterCursor, oscPromptCol, cwd } = params;

  // Cursor must be at logical end-of-line (only whitespace to the right)
  if (lineAfterCursor.trim().length > 0) {
    return null;
  }

  const typed = extractTypedCommandFromLine(lineBeforeCursor, oscPromptCol);
  if (typed === null) {
    return null;
  }

  const segment = extractLastUnquotedSegment(typed);
  if (segment === null) {
    return null;
  }

  const trimmedSegment = segment.trimStart();
  if (!trimmedSegment) {
    return null;
  }

  const { tokens, trailingSpace } = splitRawShellTokens(trimmedSegment);
  if (tokens.length === 0) {
    return null;
  }

  const commandName = tokens[0];
  const isArgPosition = tokens.length >= 2 || (tokens.length === 1 && trailingSpace);
  const rawToken = trailingSpace ? '' : tokens[tokens.length - 1];

  // Do not interfere with quoted tokens, globs/vars, flags, or control chars
  if (
    rawToken.includes("'") ||
    rawToken.includes('"') ||
    rawToken.startsWith('-') ||
    SHELL_GLOB_OR_EXPANSION_RE.test(rawToken) ||
    hasForbiddenControlChars(rawToken)
  ) {
    return null;
  }

  // Trailing lone backslash is incomplete escape -> let shell handle
  let trailingBackslashes = 0;
  for (let i = rawToken.length - 1; i >= 0 && rawToken[i] === '\\'; i -= 1) {
    trailingBackslashes += 1;
  }
  if (trailingBackslashes % 2 === 1) {
    return null;
  }

  const explicitPathPrefix =
    rawToken.startsWith('./') ||
    rawToken.startsWith('../') ||
    rawToken.startsWith('/') ||
    rawToken.startsWith('~/');

  const isPurePathCmd = isArgPosition && PURE_PATH_COMMANDS.has(commandName);

  // Also allow explicit executable path in command position (e.g. `./scr<Tab>` or `/usr/local/bin/fl<Tab>`)
  if (!explicitPathPrefix && !isPurePathCmd) {
    return null;
  }

  const lastSlash = rawToken.lastIndexOf('/');
  const rawDirPrefix = lastSlash >= 0 ? rawToken.slice(0, lastSlash + 1) : '';
  const rawBasePrefix = lastSlash >= 0 ? rawToken.slice(lastSlash + 1) : rawToken;
  const unescapedBasePrefix = unescapePosixSegment(rawBasePrefix);

  const queryDir = resolveDirAgainstCwd(rawDirPrefix, cwd);
  if (!queryDir) {
    return null;
  }

  const dirsOnly = isArgPosition && DIRS_ONLY_COMMANDS.has(commandName);

  return {
    typedCommand: typed,
    commandName,
    rawToken,
    rawDirPrefix,
    rawBasePrefix,
    unescapedBasePrefix,
    queryDir,
    dirsOnly,
    explicitPathPrefix,
  };
}

/**
 * Compute exact POSIX-escaped suffix delta to inject after the user's already-typed `rawBasePrefix`.
 * Enforces exact case-sensitive prefix match (P2-02) and rejects control characters (P1-01).
 * Returns `null` if the entry cannot be safely appended without corrupting the existing prefix.
 */
export function computePathInsertDelta(
  entry: PathCompletionEntry,
  rawBasePrefix: string,
): string | null {
  if (hasForbiddenControlChars(entry.name)) {
    return null;
  }
  const escaped = escapePosixPathSegment(entry.name);
  if (!escaped.startsWith(rawBasePrefix)) {
    return null;
  }
  const suffix = escaped.slice(rawBasePrefix.length);
  return entry.isDir ? `${suffix}/` : suffix;
}

export type PathTabDecision =
  | { kind: 'fallback' }
  | { kind: 'direct'; entry: PathCompletionEntry; insertDelta: string }
  | { kind: 'popup'; entries: PathCompletionEntry[]; truncated: boolean };

/**
 * Filter raw directory entries against `rawBasePrefix` / `dirsOnly` and apply D1 + P2-01 + P2-02 rules:
 * - Reject control-character filenames.
 * - Require case-sensitive exact prefix match against `rawBasePrefix` (so `./do` does NOT auto-append
 *   to `Downloads` producing `./downloads/`).
 * - Hide dotfiles unless `rawBasePrefix` starts with `.`.
 * - Single exact match ONLY auto-completes when `!truncated`; if `truncated === true`, show popup
 *   with truncation banner rather than assuming uniqueness.
 */
export function decidePathTabOutcome(params: {
  entries: PathCompletionEntry[];
  rawBasePrefix: string;
  dirsOnly: boolean;
  truncated: boolean;
}): PathTabDecision {
  const { entries, rawBasePrefix, dirsOnly, truncated } = params;
  const showHidden = rawBasePrefix.startsWith('.');

  const matched: PathCompletionEntry[] = [];
  for (const entry of entries) {
    if (!entry.name || entry.name === '.' || entry.name === '..') continue;
    if (hasForbiddenControlChars(entry.name)) continue;
    if (dirsOnly && !entry.isDir) continue;
    if (!showHidden && entry.name.startsWith('.')) continue;

    // Exact case-sensitive prefix check on the POSIX-escaped representation
    const delta = computePathInsertDelta(entry, rawBasePrefix);
    if (delta === null) continue;
    matched.push(entry);
  }

  if (matched.length === 0) {
    return { kind: 'fallback' };
  }

  matched.sort((a, b) => {
    if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }) || a.name.localeCompare(b.name);
  });

  if (matched.length === 1 && !truncated) {
    const only = matched[0];
    const insertDelta = computePathInsertDelta(only, rawBasePrefix);
    if (insertDelta === null) {
      return { kind: 'fallback' };
    }
    return { kind: 'direct', entry: only, insertDelta };
  }

  return { kind: 'popup', entries: matched, truncated };
}

/**
 * Live filter for `PathCompletionPopup` search input.
 * Operates strictly on the already-exact-prefix-matched `entries` without touching the PTY.
 */
export function filterPathPopupEntries(
  entries: PathCompletionEntry[],
  rawBasePrefix: string,
  filterInput: string,
): PathCompletionEntry[] {
  if (!filterInput) return entries;
  const baseLen = unescapePosixSegment(rawBasePrefix).length;
  const lowerQuery = filterInput.toLowerCase();

  const exactPrefix: PathCompletionEntry[] = [];
  const ciPrefix: PathCompletionEntry[] = [];
  const contains: PathCompletionEntry[] = [];

  for (const entry of entries) {
    const rest = entry.name.slice(baseLen);
    if (rest.startsWith(filterInput)) {
      exactPrefix.push(entry);
    } else if (rest.toLowerCase().startsWith(lowerQuery)) {
      ciPrefix.push(entry);
    } else if (rest.toLowerCase().includes(lowerQuery)) {
      contains.push(entry);
    }
  }
  return [...exactPrefix, ...ciPrefix, ...contains];
}

export interface PathTabSnapshot {
  reqSeq: number;
  sessionId: string;
  sshConnEpoch: number;
  userInputSeq: number;
  absLine: number;
  cursorX: number;
  lineBeforeCursor: string;
  rawToken: string;
  rawBasePrefix: string;
  cwd: string;
}

export interface PathTabLiveState {
  reqSeq: number;
  sessionId: string;
  sshConnEpoch: number;
  userInputSeq: number;
  absLine: number;
  cursorX: number;
  lineBeforeCursor: string;
  isBroadcastTarget: boolean;
  isFocused: boolean;
  isNormalBuffer: boolean;
}

/**
 * Second-stage verification before writing any completion suffix into the PTY (v0.6.1 P1-01).
 * Any divergence in request sequence, connection epoch, input sequence, cursor position,
 * prompt line text, focus, broadcast mode, or buffer type aborts the write silently.
 */
export function isPathTabSnapshotStillValid(
  snapshot: PathTabSnapshot,
  live: PathTabLiveState,
): boolean {
  return (
    snapshot.reqSeq === live.reqSeq &&
    snapshot.sessionId === live.sessionId &&
    snapshot.sshConnEpoch === live.sshConnEpoch &&
    snapshot.userInputSeq === live.userInputSeq &&
    snapshot.absLine === live.absLine &&
    snapshot.cursorX === live.cursorX &&
    snapshot.lineBeforeCursor === live.lineBeforeCursor &&
    !live.isBroadcastTarget &&
    live.isFocused &&
    live.isNormalBuffer
  );
}
