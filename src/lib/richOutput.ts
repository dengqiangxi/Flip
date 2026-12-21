/**
 * Rich terminal & AI output parsing/sanitization utilities (v0.5.2 M1).
 *
 * Security invariants:
 * - Zero `dangerouslySetInnerHTML` for Diff and Markdown (100% controlled React text nodes).
 * - Links strictly allowlist `http://` and `https://` (reject `javascript:`, `data:`, `file:`, etc.).
 * - Markdown images NEVER emit `<img>` tags (zero external network fetches / tracking pixels).
 * - Mermaid SVG output is scrubbed through a strict tag/attribute/URI allowlist before rendering.
 */

export const MAX_DIFF_LINES = 4000;
export const MAX_DIFF_FILES = 100;
export const MAX_MERMAID_CHARS = 20_000;

export type DiffLineKind = 'context' | 'add' | 'del' | 'meta';

export interface ParsedDiffLine {
  kind: DiffLineKind;
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

export interface ParsedDiffHunk {
  header: string;
  oldStart: number;
  newStart: number;
  lines: ParsedDiffLine[];
}

export interface ParsedDiffFile {
  path: string;
  oldPath?: string;
  status: 'modified' | 'added' | 'deleted' | 'renamed' | 'binary';
  added: number;
  removed: number;
  hunks: ParsedDiffHunk[];
}

export interface ParsedUnifiedDiff {
  files: ParsedDiffFile[];
  totalAdded: number;
  totalRemoved: number;
  totalLines: number;
  truncated: boolean;
}

export interface SplitDiffRow {
  left: ParsedDiffLine | null;
  right: ParsedDiffLine | null;
}

function cleanDiffPath(raw: string): string {
  const first = raw.split('\t')[0].trim();
  if (first === '/dev/null') return '';
  if (first.startsWith('a/') || first.startsWith('b/')) {
    return first.slice(2);
  }
  return first;
}

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/;

export function parseUnifiedDiff(raw: string): ParsedUnifiedDiff {
  const rawLines = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const files: ParsedDiffFile[] = [];
  let curFile: ParsedDiffFile | null = null;
  let curHunk: ParsedDiffHunk | null = null;
  let oldCursor = 0;
  let newCursor = 0;
  let totalAdded = 0;
  let totalRemoved = 0;
  let totalLines = 0;
  let truncated = false;

  const flushFile = () => {
    if (!curFile) return;
    if (curHunk) {
      curFile.hunks.push(curHunk);
      curHunk = null;
    }
    if (curFile.path || curFile.hunks.length > 0) {
      if (files.length < MAX_DIFF_FILES) {
        files.push(curFile);
      } else {
        truncated = true;
      }
    }
    curFile = null;
  };

  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i];
    if (totalLines >= MAX_DIFF_LINES) {
      truncated = true;
      break;
    }

    if (line.startsWith('diff --git ')) {
      flushFile();
      if (files.length >= MAX_DIFF_FILES) {
        truncated = true;
        break;
      }
      const rest = line.slice('diff --git '.length).trim();
      const parts = rest.split(/\s+/);
      const aPath = cleanDiffPath(parts[0] ?? '');
      const bPath = cleanDiffPath(parts[1] ?? parts[0] ?? '');
      curFile = {
        path: bPath || aPath || '(unknown)',
        oldPath: aPath && aPath !== bPath ? aPath : undefined,
        status: 'modified',
        added: 0,
        removed: 0,
        hunks: [],
      };
      continue;
    }

    if (line.startsWith('--- ')) {
      const rest = line.slice(4).trim();
      if (!curFile || curFile.hunks.length > 0 || curHunk !== null) {
        flushFile();
        if (files.length >= MAX_DIFF_FILES) {
          truncated = true;
          break;
        }
        curFile = {
          path: cleanDiffPath(rest) || '(patch)',
          status: rest === '/dev/null' ? 'added' : 'modified',
          added: 0,
          removed: 0,
          hunks: [],
        };
      } else if (rest === '/dev/null') {
        curFile.status = 'added';
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      const rest = line.slice(4).trim();
      if (curFile) {
        if (rest === '/dev/null') {
          curFile.status = 'deleted';
        } else {
          const p = cleanDiffPath(rest);
          if (p) curFile.path = p;
        }
      }
      continue;
    }

    if (!curFile) {
      // Allow standalone `@@ ... @@` snippets (e.g. compact preview diffs)
      const standaloneHunk = HUNK_HEADER_RE.exec(line);
      if (standaloneHunk) {
        curFile = {
          path: '(diff)',
          status: 'modified',
          added: 0,
          removed: 0,
          hunks: [],
        };
      } else {
        continue;
      }
    }

    if (line.startsWith('new file mode ')) {
      curFile.status = 'added';
      continue;
    }
    if (line.startsWith('deleted file mode ')) {
      curFile.status = 'deleted';
      continue;
    }
    if (line.startsWith('rename from ')) {
      curFile.status = 'renamed';
      curFile.oldPath = line.slice('rename from '.length).trim();
      continue;
    }
    if (line.startsWith('rename to ')) {
      curFile.status = 'renamed';
      const target = line.slice('rename to '.length).trim();
      if (target) curFile.path = target;
      continue;
    }
    if (line.startsWith('Binary files ') || line === 'GIT binary patch') {
      curFile.status = 'binary';
      continue;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      if (curHunk) curFile.hunks.push(curHunk);
      oldCursor = Number.parseInt(hunkMatch[1], 10) || 1;
      newCursor = Number.parseInt(hunkMatch[2], 10) || 1;
      curHunk = {
        header: line,
        oldStart: oldCursor,
        newStart: newCursor,
        lines: [],
      };
      continue;
    }

    if (!curHunk) continue;

    if (line.startsWith('+')) {
      curHunk.lines.push({
        kind: 'add',
        oldLine: null,
        newLine: newCursor,
        text: line.slice(1),
      });
      newCursor += 1;
      curFile.added += 1;
      totalAdded += 1;
      totalLines += 1;
    } else if (line.startsWith('-')) {
      curHunk.lines.push({
        kind: 'del',
        oldLine: oldCursor,
        newLine: null,
        text: line.slice(1),
      });
      oldCursor += 1;
      curFile.removed += 1;
      totalRemoved += 1;
      totalLines += 1;
    } else if (line.startsWith('\\')) {
      curHunk.lines.push({
        kind: 'meta',
        oldLine: null,
        newLine: null,
        text: line,
      });
      totalLines += 1;
    } else if (line.startsWith(' ') || line === '') {
      // Avoid attaching trailing empty line after EOF
      if (line === '' && i === rawLines.length - 1) continue;
      curHunk.lines.push({
        kind: 'context',
        oldLine: oldCursor,
        newLine: newCursor,
        text: line.startsWith(' ') ? line.slice(1) : '',
      });
      oldCursor += 1;
      newCursor += 1;
      totalLines += 1;
    }
  }

  flushFile();

  return { files, totalAdded, totalRemoved, totalLines, truncated };
}

export function buildSplitDiffRows(hunk: ParsedDiffHunk): SplitDiffRow[] {
  const rows: SplitDiffRow[] = [];
  const lines = hunk.lines;
  let i = 0;

  while (i < lines.length) {
    const cur = lines[i];
    if (cur.kind === 'context' || cur.kind === 'meta') {
      rows.push({ left: cur, right: cur });
      i += 1;
      continue;
    }

    // Group contiguous deletions followed by contiguous additions so modified lines align side-by-side.
    const dels: ParsedDiffLine[] = [];
    const adds: ParsedDiffLine[] = [];
    while (i < lines.length && lines[i].kind === 'del') {
      dels.push(lines[i]);
      i += 1;
    }
    while (i < lines.length && lines[i].kind === 'add') {
      adds.push(lines[i]);
      i += 1;
    }
    const maxLen = Math.max(dels.length, adds.length);
    for (let k = 0; k < maxLen; k += 1) {
      rows.push({
        left: dels[k] ?? null,
        right: adds[k] ?? null,
      });
    }
  }

  return rows;
}

// ============================================================================
// Safe Markdown AST Parser (Zero raw HTML, Zero external image fetches)
// ============================================================================

export type MdInlineNode =
  | { type: 'text'; value: string }
  | { type: 'strong'; children: MdInlineNode[] }
  | { type: 'em'; children: MdInlineNode[] }
  | { type: 'code'; value: string }
  | { type: 'link'; label: string; href: string }
  | { type: 'image_blocked'; alt: string; url: string };

export type MdBlockNode =
  | { type: 'heading'; level: 1 | 2 | 3 | 4 | 5 | 6; children: MdInlineNode[] }
  | { type: 'paragraph'; children: MdInlineNode[] }
  | { type: 'code'; lang: string; code: string }
  | { type: 'mermaid'; code: string }
  | { type: 'blockquote'; children: MdInlineNode[] }
  | { type: 'list'; ordered: boolean; items: MdInlineNode[][] }
  | { type: 'table'; headers: MdInlineNode[][]; rows: MdInlineNode[][][] }
  | { type: 'hr' };

export function isSafeHttpUrl(raw: string): boolean {
  const cleaned = raw.trim();
  if (!cleaned || /[\u0000-\u001f\s]/.test(cleaned)) return false;
  try {
    const parsed = new URL(cleaned);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function parseInlineMarkdown(text: string): MdInlineNode[] {
  const nodes: MdInlineNode[] = [];
  let i = 0;
  let plain = '';

  const flushPlain = () => {
    if (plain) {
      nodes.push({ type: 'text', value: plain });
      plain = '';
    }
  };

  while (i < text.length) {
    const ch = text[i];

    // Inline code `...`
    if (ch === '`') {
      const end = text.indexOf('`', i + 1);
      if (end > i + 1) {
        flushPlain();
        nodes.push({ type: 'code', value: text.slice(i + 1, end) });
        i = end + 1;
        continue;
      }
    }

    // Blocked image `![alt](url)` — never emit <img>
    if (ch === '!' && text[i + 1] === '[') {
      const closeBracket = text.indexOf(']', i + 2);
      if (closeBracket > i + 1 && text[closeBracket + 1] === '(') {
        const closeParen = text.indexOf(')', closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          flushPlain();
          const alt = text.slice(i + 2, closeBracket).trim();
          const url = text.slice(closeBracket + 2, closeParen).trim();
          nodes.push({ type: 'image_blocked', alt: alt || 'image', url });
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Safe link `[label](url)`
    if (ch === '[') {
      const closeBracket = text.indexOf(']', i + 1);
      if (closeBracket > i + 1 && text[closeBracket + 1] === '(') {
        const closeParen = text.indexOf(')', closeBracket + 2);
        if (closeParen > closeBracket + 2) {
          const label = text.slice(i + 1, closeBracket);
          const href = text.slice(closeBracket + 2, closeParen).trim();
          flushPlain();
          if (isSafeHttpUrl(href)) {
            nodes.push({ type: 'link', label, href });
          } else {
            // Strip dangerous protocols (javascript:, data:, file:, etc.) to safe literal text
            nodes.push({ type: 'text', value: `${label} (blocked unsafe link)` });
          }
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Bold `**...**`
    if (ch === '*' && text[i + 1] === '*') {
      const end = text.indexOf('**', i + 2);
      if (end > i + 2) {
        flushPlain();
        nodes.push({ type: 'strong', children: parseInlineMarkdown(text.slice(i + 2, end)) });
        i = end + 2;
        continue;
      }
    }

    // Italic `*...*`
    if (ch === '*' && text[i + 1] !== '*' && text[i + 1] !== ' ') {
      const end = text.indexOf('*', i + 1);
      if (end > i + 1 && text[end - 1] !== ' ') {
        flushPlain();
        nodes.push({ type: 'em', children: parseInlineMarkdown(text.slice(i + 1, end)) });
        i = end + 1;
        continue;
      }
    }

    plain += ch;
    i += 1;
  }

  flushPlain();
  return nodes;
}

function splitMarkdownTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  return trimmed.split('|').map((c) => c.trim());
}

function isMarkdownTableSeparator(line: string): boolean {
  const cells = splitMarkdownTableRow(line);
  return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
}

export function parseSafeMarkdown(raw: string): MdBlockNode[] {
  const lines = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const blocks: MdBlockNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block (``` or ~~~)
    const fenceMatch = /^(`{3,}|~{3,})\s*([a-zA-Z0-9_+-]*)\s*$/.exec(trimmed);
    if (fenceMatch) {
      const fenceChar = fenceMatch[1][0];
      const fenceLen = fenceMatch[1].length;
      const lang = (fenceMatch[2] || '').toLowerCase();
      const body: string[] = [];
      i += 1;
      while (i < lines.length) {
        const closeTrim = lines[i].trim();
        if (
          closeTrim.length >= fenceLen &&
          [...closeTrim].every((c) => c === fenceChar)
        ) {
          i += 1;
          break;
        }
        body.push(lines[i]);
        i += 1;
      }
      const code = body.join('\n');
      if (lang === 'mermaid') {
        blocks.push({ type: 'mermaid', code });
      } else {
        blocks.push({ type: 'code', lang, code });
      }
      continue;
    }

    // Horizontal rule
    if (/^(?:---+|\*\*\*+|___+)$/.test(trimmed)) {
      blocks.push({ type: 'hr' });
      i += 1;
      continue;
    }

    // Heading (# .. ######)
    const headMatch = /^(#{1,6})\s+(.+)$/.exec(trimmed);
    if (headMatch) {
      const level = headMatch[1].length as 1 | 2 | 3 | 4 | 5 | 6;
      blocks.push({
        type: 'heading',
        level,
        children: parseInlineMarkdown(headMatch[2].replace(/\s+#+\s*$/, '').trim()),
      });
      i += 1;
      continue;
    }

    // GFM Table
    if (
      trimmed.includes('|') &&
      i + 1 < lines.length &&
      isMarkdownTableSeparator(lines[i + 1])
    ) {
      const headers = splitMarkdownTableRow(line).map((c) => parseInlineMarkdown(c));
      i += 2;
      const rows: MdInlineNode[][][] = [];
      while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
        const cells = splitMarkdownTableRow(lines[i]);
        const normalized: MdInlineNode[][] = [];
        for (let c = 0; c < headers.length; c += 1) {
          normalized.push(parseInlineMarkdown(cells[c] ?? ''));
        }
        rows.push(normalized);
        i += 1;
      }
      blocks.push({ type: 'table', headers, rows });
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push({
        type: 'blockquote',
        children: parseInlineMarkdown(quoteLines.join(' ')),
      });
      continue;
    }

    // Unordered or ordered list
    const ulMatch = /^[-*+]\s+(.+)$/.exec(trimmed);
    const olMatch = /^\d+\.\s+(.+)$/.exec(trimmed);
    if (ulMatch || olMatch) {
      const ordered = Boolean(olMatch);
      const items: MdInlineNode[][] = [];
      while (i < lines.length) {
        const t = lines[i].trim();
        const m = ordered ? /^\d+\.\s+(.+)$/.exec(t) : /^[-*+]\s+(.+)$/.exec(t);
        if (!m) break;
        items.push(parseInlineMarkdown(m[1]));
        i += 1;
      }
      blocks.push({ type: 'list', ordered, items });
      continue;
    }

    // Paragraph (collect until blank line or block starter)
    const paraLines: string[] = [line];
    i += 1;
    while (i < lines.length) {
      const next = lines[i].trim();
      if (
        !next ||
        /^(?:```|~~~|#{1,6}\s|>|[-*+]\s|\d+\.\s|---+$|\*\*\*+$)/.test(next) ||
        (next.includes('|') && i + 1 < lines.length && isMarkdownTableSeparator(lines[i + 1]))
      ) {
        break;
      }
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push({
      type: 'paragraph',
      children: parseInlineMarkdown(paraLines.join('\n')),
    });
  }

  return blocks;
}

// ============================================================================
// Mermaid SVG Allowlist Sanitizer (Blocks XSS, foreignObject, external URIs)
// ============================================================================

const SVG_FORBIDDEN_TAGS = new Set([
  'script',
  'foreignobject',
  'iframe',
  'object',
  'embed',
  'applet',
  'audio',
  'video',
  'image',
  'animate',
  'animatemotion',
  'animatetransform',
  'set',
  'a',
]);

function scrubCssText(css: string): string {
  // Strip `@import` and any non-internal `url(...)` so styles can never fetch remote assets
  return css
    .replace(/@import[^;]*;?/gi, '')
    .replace(/url\(\s*(['"]?)(?!#)[^)]*\1\s*\)/gi, 'none')
    .replace(/expression\s*\([^)]*\)/gi, 'none');
}

function isSafeSvgHref(val: string): boolean {
  const t = val.trim();
  // ONLY allow internal fragment references like `#arrowhead` (no http/https/javascript/data)
  return t.startsWith('#') && !/[\s"'<>]/.test(t);
}

export function sanitizeMermaidSvg(rawSvg: string): string {
  if (!rawSvg.trim()) return '';

  // Browser / jsdom DOMParser path (exact XML tree sanitization)
  if (typeof DOMParser !== 'undefined' && typeof XMLSerializer !== 'undefined') {
    const parser = new DOMParser();
    const doc = parser.parseFromString(rawSvg, 'image/svg+xml');
    const root = doc.documentElement;
    if (!root || root.tagName.toLowerCase() !== 'svg' || doc.querySelector('parsererror')) {
      return '';
    }

    const walk = (el: Element) => {
      const children = Array.from(el.children);
      for (const child of children) {
        const tag = child.localName.toLowerCase();
        if (SVG_FORBIDDEN_TAGS.has(tag)) {
          child.remove();
          continue;
        }
        if (tag === 'style') {
          child.textContent = scrubCssText(child.textContent ?? '');
        }
        for (const attr of Array.from(child.attributes)) {
          const name = attr.name.toLowerCase();
          const val = attr.value;
          if (name.startsWith('on')) {
            child.removeAttribute(attr.name);
            continue;
          }
          if (name === 'href' || name === 'xlink:href') {
            if (!isSafeSvgHref(val)) {
              child.removeAttribute(attr.name);
            }
            continue;
          }
          if (name === 'style') {
            child.setAttribute(attr.name, scrubCssText(val));
            continue;
          }
          if (/javascript:|data:|vbscript:/i.test(val)) {
            child.removeAttribute(attr.name);
            continue;
          }
          if (/url\(\s*(['"]?)(?!#)/i.test(val)) {
            child.setAttribute(attr.name, scrubCssText(val));
          }
        }
        walk(child);
      }
    };

    for (const attr of Array.from(root.attributes)) {
      const name = attr.name.toLowerCase();
      if (name.startsWith('on') || /javascript:|data:|vbscript:/i.test(attr.value)) {
        root.removeAttribute(attr.name);
      }
    }
    walk(root);

    return new XMLSerializer().serializeToString(root);
  }

  // Deterministic non-DOM fallback (used in pure Node unit tests)
  let cleaned = rawSvg;
  for (const tag of SVG_FORBIDDEN_TAGS) {
    cleaned = cleaned.replace(
      new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}>`, 'gi'),
      '',
    );
    cleaned = cleaned.replace(new RegExp(`<${tag}\\b[^>]*\\/?>`, 'gi'), '');
  }
  cleaned = cleaned.replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  cleaned = cleaned.replace(
    /\s(?:xlink:)?href\s*=\s*(?:"(?!#)[^"]*"|'(?!#)[^']*')/gi,
    '',
  );
  cleaned = cleaned.replace(/<style\b[^>]*>([\s\S]*?)<\/style>/gi, (_m, css: string) => {
    return `<style>${scrubCssText(css)}</style>`;
  });
  return cleaned.trim();
}

// ============================================================================
// Rich Output Feature Detection (Display-Only)
// ============================================================================

const MERMAID_HEAD_RE =
  /^\s*(?:graph\s+(?:TB|TD|BT|RL|LR)|flowchart\s+(?:TB|TD|BT|RL|LR)|sequenceDiagram|classDiagram|stateDiagram(?:-v2)?|erDiagram|gantt|pie(?:\s+title|\s+showData)?|mindmap|timeline|gitGraph|xychart-beta)\b/m;

export interface RichOutputDetection {
  hasDiff: boolean;
  hasMermaid: boolean;
  hasMarkdown: boolean;
  standaloneMermaid: boolean;
  recommended: 'diff' | 'markdown' | 'mermaid' | null;
}

export function detectRichOutputFormat(command: string, rawText: string): RichOutputDetection {
  const text = rawText.trim();
  if (!text) {
    return {
      hasDiff: false,
      hasMermaid: false,
      hasMarkdown: false,
      standaloneMermaid: false,
      recommended: null,
    };
  }

  const lines = text.split('\n');
  const hasDiff =
    lines.some((l) => l.startsWith('diff --git ')) ||
    (lines.some((l) => l.startsWith('--- ')) &&
      lines.some((l) => l.startsWith('+++ ')) &&
      lines.some((l) => l.startsWith('@@ -')));

  const cmdLower = command.trim().toLowerCase();
  const looksLikeMermaidCmd = /\.(?:mmd|mermaid)(?:\s|$|"|')/.test(cmdLower);
  const hasMermaidFence = /```mermaid\b/i.test(text);
  const standaloneMermaid =
    !hasDiff &&
    !hasMermaidFence &&
    MERMAID_HEAD_RE.test(text) &&
    (looksLikeMermaidCmd || lines.length >= 2);
  const hasMermaid = hasMermaidFence || standaloneMermaid;

  const looksLikeMdCmd =
    /\.md(?:\s|$|"|')/.test(cmdLower) ||
    /\b(?:gh\s+(?:issue|pr)\s+view|glow|mdcat)\b/.test(cmdLower);
  const hasHeading = /^#{1,6}\s+\S/m.test(text);
  const hasFence = /^```[a-zA-Z0-9_+-]*\s*$/m.test(text);
  const hasMdList = /^\s*(?:[-*+]|\d+\.)\s+\S/m.test(text);
  const hasMdTable = /^\|.+\|\s*\n\|(?:\s*:?-{3,}:?\s*\|)+/m.test(text);
  const hasMarkdown =
    !hasDiff &&
    (looksLikeMdCmd ||
      hasMermaidFence ||
      (hasHeading && (hasFence || hasMdList || hasMdTable)) ||
      (hasMdTable && hasMdList));

  let recommended: 'diff' | 'markdown' | 'mermaid' | null = null;
  if (hasDiff) {
    recommended = 'diff';
  } else if (standaloneMermaid) {
    recommended = 'mermaid';
  } else if (hasMarkdown) {
    recommended = 'markdown';
  }

  return { hasDiff, hasMermaid, hasMarkdown, standaloneMermaid, recommended };
}
