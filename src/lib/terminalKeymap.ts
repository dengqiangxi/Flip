export interface TerminalKeyEventLike {
  type: string;
  key: string;
  code?: string;
  altKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  isComposing?: boolean;
  keyCode?: number;
}

export interface TerminalKeyContext {
  bufferType: 'normal' | 'alternate';
  isCommandExecuting: boolean;
  isTmuxAttached: boolean;
}

export type TerminalKeyAction =
  | { kind: 'send'; data: string; clearGhost?: boolean }
  | { kind: 'jump-prompt'; direction: 'prev' | 'next'; fallback: 'edge' | 'half-page' }
  | null;

/**
 * Context-aware macOS terminal keymap for xterm.js:
 * - In normal screen: translates macOS natural line-editing shortcuts into universal shell
 *   sequences (`Option+Left/Right` -> `ESC b` / `ESC f`, `Option+Delete` -> `ESC d`,
 *   `Cmd+Left/Right` -> `Ctrl+A` / `Ctrl+E`, `Cmd+Backspace/Delete` -> `Ctrl+U` / `Ctrl+K`)
 *   and maps `Cmd/Option + Up/Down` to OSC 133 Command Block navigation (preventing xterm's
 *   `\x1b[1;3A/B/C/D` from leaking raw `A/B/C/D` letters into macOS zsh / remote shells).
 * - Preserves `Control + Arrow*` pass-through (`\x1b[1;5*]`) identically to standard Terminal.
 * - In alternate screen (`vim`, `nvim`, `htop`, `less`, `tmux`, TUIs): strictly passes through
 *   so full-screen apps never receive unintended `ESC` or `Ctrl+U` sequences.
 */
export function resolveTerminalKeyAction(
  ev: TerminalKeyEventLike,
  ctx: TerminalKeyContext,
): TerminalKeyAction {
  if (ev.type !== 'keydown' || ev.isComposing || ev.keyCode === 229) {
    return null;
  }

  // Never rewrite shortcuts inside alternate-screen TUIs (vim, less, htop, tmux, etc.)
  if (ctx.bufferType !== 'normal') {
    return null;
  }

  // Pure Option (Alt) shortcuts without Cmd/Ctrl/Shift
  if (ev.altKey && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey) {
    switch (ev.key) {
      case 'ArrowLeft':
        return { kind: 'send', data: '\x1bb', clearGhost: true };
      case 'ArrowRight':
        return { kind: 'send', data: '\x1bf', clearGhost: true };
      case 'Delete':
        return { kind: 'send', data: '\x1bd', clearGhost: true };
      case 'ArrowUp':
        return { kind: 'jump-prompt', direction: 'prev', fallback: 'half-page' };
      case 'ArrowDown':
        return { kind: 'jump-prompt', direction: 'next', fallback: 'half-page' };
      default:
        return null;
    }
  }

  // Pure Cmd (Meta) line-editing & Command Block navigation shortcuts without Alt/Ctrl/Shift
  if (ev.metaKey && !ev.altKey && !ev.ctrlKey && !ev.shiftKey) {
    switch (ev.key) {
      case 'ArrowLeft':
        return { kind: 'send', data: '\x01', clearGhost: true };
      case 'ArrowRight':
        return { kind: 'send', data: '\x05', clearGhost: true };
      case 'Backspace':
        return { kind: 'send', data: '\x15', clearGhost: true };
      case 'Delete':
        return { kind: 'send', data: '\x0b', clearGhost: true };
      case 'ArrowUp':
        return { kind: 'jump-prompt', direction: 'prev', fallback: 'edge' };
      case 'ArrowDown':
        return { kind: 'jump-prompt', direction: 'next', fallback: 'edge' };
      default:
        return null;
    }
  }

  // Control + Arrow* and all other chords pass straight through to xterm.js
  return null;
}

export interface PromptJumpQuery {
  promptLines: number[];
  currentViewportY: number;
  baseY: number;
  cursorAbsLine: number;
  activePromptLine: number | null;
  direction: 'prev' | 'next';
}

export type PromptJumpResult =
  | { kind: 'fallback' }
  | { kind: 'bottom' }
  | { kind: 'prompt'; targetLine: number; scrollLine: number; index: number; total: number };

/**
 * Computes the next OSC 133 prompt / Command Block line to jump to on `Cmd/Option + Up/Down`.
 */
export function findNextPromptJumpTarget(query: PromptJumpQuery): PromptJumpResult {
  const uniqueSorted = Array.from(
    new Set(query.promptLines.filter((n) => Number.isInteger(n) && n >= 0)),
  ).sort((a, b) => a - b);

  if (uniqueSorted.length === 0) {
    return { kind: 'fallback' };
  }

  const total = uniqueSorted.length;
  const scrollLineFor = (line: number) =>
    line <= 1 ? 0 : Math.max(0, Math.min(query.baseY, line - 1));

  // If continuing a consecutive jump chain, step directly by marker index
  if (query.activePromptLine !== null) {
    const exactIdx = uniqueSorted.indexOf(query.activePromptLine);
    if (exactIdx !== -1) {
      if (query.direction === 'prev') {
        const nextIdx = Math.max(0, exactIdx - 1);
        const targetLine = uniqueSorted[nextIdx];
        return {
          kind: 'prompt',
          targetLine,
          scrollLine: scrollLineFor(targetLine),
          index: nextIdx,
          total,
        };
      }
      if (exactIdx < total - 1) {
        const nextIdx = exactIdx + 1;
        const targetLine = uniqueSorted[nextIdx];
        return {
          kind: 'prompt',
          targetLine,
          scrollLine: scrollLineFor(targetLine),
          index: nextIdx,
          total,
        };
      }
      return { kind: 'bottom' };
    }
  }

  if (query.direction === 'prev') {
    const atBottom = query.baseY - query.currentViewportY <= 1;
    const ceiling = atBottom ? query.cursorAbsLine : query.currentViewportY + 1;
    for (let i = total - 1; i >= 0; i -= 1) {
      if (uniqueSorted[i] < ceiling) {
        const targetLine = uniqueSorted[i];
        return {
          kind: 'prompt',
          targetLine,
          scrollLine: scrollLineFor(targetLine),
          index: i,
          total,
        };
      }
    }
    // Already at or above the earliest recorded prompt
    const firstLine = uniqueSorted[0];
    return {
      kind: 'prompt',
      targetLine: firstLine,
      scrollLine: scrollLineFor(firstLine),
      index: 0,
      total,
    };
  }

  // direction === 'next'
  const floor = query.currentViewportY + 1;
  for (let i = 0; i < total; i += 1) {
    if (uniqueSorted[i] > floor) {
      const targetLine = uniqueSorted[i];
      return {
        kind: 'prompt',
        targetLine,
        scrollLine: scrollLineFor(targetLine),
        index: i,
        total,
      };
    }
  }
  return { kind: 'bottom' };
}

export interface BufferCellLike {
  getChars(): string;
  getWidth(): number;
}

export interface BufferLineLike {
  readonly isWrapped: boolean;
  readonly length: number;
  getCell(x: number): BufferCellLike | undefined;
  translateToString(trimRight?: boolean, startColumn?: number, endColumn?: number): string;
}

export interface BufferLike {
  readonly type?: string;
  readonly baseY: number;
  readonly viewportY: number;
  readonly cursorY: number;
  readonly cursorX: number;
  readonly length: number;
  getLine(y: number): BufferLineLike | undefined;
}

export interface OptionClickCursorQuery {
  buffer: BufferLike;
  clickAbsLine: number;
  clickCol: number;
  oscPromptAnchor: { absLine: number; col: number } | null;
  maxMoves?: number;
}

export interface OptionClickCursorMove {
  delta: number;
  sequence: string;
}

const PASSWORD_LINE_RE =
  /(?:password|passphrase|pin\s*code|verification\s*code|passcode|otp)\s*[:?]\s*$/i;

const FALLBACK_PROMPT_PREFIX_PATTERNS: RegExp[] = [
  /^\[[^\]]+@[^\]]+\][#$%]\s+/,
  /^[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+:[^#$%]*[#$%]\s+/,
  /^(?:➜|❯|λ|▶)\s+\S+(?:\s+\([^)]+\))?\s+/,
  /^(?:➜|❯|λ|▶)\s+/,
  /^[^#$%\n]{0,48}[#$%]\s+/,
];

function inferFallbackPromptEndCol(line: BufferLineLike, cursorCol: number): number {
  const beforeCursor = line.translateToString(false, 0, cursorCol);
  for (const re of FALLBACK_PROMPT_PREFIX_PATTERNS) {
    const m = re.exec(beforeCursor);
    if (m) {
      // Convert matched JS string prefix length to buffer cell column
      let charCount = 0;
      const targetChars = m[0].length;
      for (let x = 0; x < line.length; x += 1) {
        const cell = line.getCell(x);
        if (!cell) break;
        const w = cell.getWidth();
        if (w === 0) continue;
        const ch = cell.getChars();
        charCount += ch.length > 0 ? ch.length : 1;
        if (charCount >= targetChars) {
          return Math.min(line.length, x + w);
        }
      }
    }
  }
  return 0;
}

function findLineEffectiveEndCol(
  line: BufferLineLike,
  isLastLine: boolean,
  cursorColIfOnLine: number | null,
): number {
  if (!isLastLine) {
    return line.length;
  }
  let lastNonBlankEnd = 0;
  for (let x = 0; x < line.length; x += 1) {
    const cell = line.getCell(x);
    if (!cell) continue;
    const w = cell.getWidth();
    if (w === 0) continue;
    const ch = cell.getChars();
    if (ch !== '' && ch !== ' ') {
      lastNonBlankEnd = Math.min(line.length, x + w);
    }
  }
  return cursorColIfOnLine !== null
    ? Math.max(lastNonBlankEnd, cursorColIfOnLine)
    : lastNonBlankEnd;
}

/**
 * Computes exact character-count Left/Right arrow escape sequences for `Option + Click`
 * cursor positioning on the active shell command line.
 * - Respects OSC 133;B prompt boundary (never steps into prompt prefix; ignores clicks on
 *   prior output lines).
 * - Correctly handles multi-line soft-wrapped commands and double-width CJK/Emoji cells.
 * - Refuses password prompts, scrolled-up viewports, and alternate screens.
 */
export function computeOptionClickCursorMoves(
  query: OptionClickCursorQuery,
): OptionClickCursorMove | null {
  const { buffer, clickAbsLine, clickCol, oscPromptAnchor } = query;
  const maxMoves = query.maxMoves ?? 512;

  if (buffer.type && buffer.type !== 'normal') {
    return null;
  }
  if (buffer.viewportY !== buffer.baseY) {
    return null;
  }

  const cursorAbsLine = buffer.baseY + buffer.cursorY;
  const cursorCol = Math.max(0, buffer.cursorX);
  const cursorLine = buffer.getLine(cursorAbsLine);
  if (!cursorLine) {
    return null;
  }

  // Locate wrapped logical command line boundaries containing cursor
  let logicalStartLine = cursorAbsLine;
  while (logicalStartLine > 0) {
    const cur = buffer.getLine(logicalStartLine);
    if (!cur || !cur.isWrapped) break;
    logicalStartLine -= 1;
  }
  let logicalEndLine = cursorAbsLine;
  while (logicalEndLine + 1 < buffer.length) {
    const next = buffer.getLine(logicalEndLine + 1);
    if (!next || !next.isWrapped) break;
    logicalEndLine += 1;
  }

  // Reject password prompts
  const startLineObj = buffer.getLine(logicalStartLine);
  if (startLineObj) {
    const textBeforeCursor =
      logicalStartLine === cursorAbsLine
        ? startLineObj.translateToString(false, 0, cursorCol)
        : startLineObj.translateToString(true);
    if (PASSWORD_LINE_RE.test(textBeforeCursor)) {
      return null;
    }
  }

  let promptStartLine: number;
  let promptStartCol: number;

  const hasValidOscAnchor =
    oscPromptAnchor !== null &&
    oscPromptAnchor.absLine >= logicalStartLine &&
    oscPromptAnchor.absLine <= logicalEndLine;

  if (hasValidOscAnchor && oscPromptAnchor) {
    promptStartLine = oscPromptAnchor.absLine;
    promptStartCol = Math.max(0, oscPromptAnchor.col);
    if (clickAbsLine < promptStartLine || clickAbsLine > logicalEndLine) {
      return null;
    }
  } else {
    // Conservative fallback without OSC 133;B: only move within the cursor's current visual line
    if (clickAbsLine !== cursorAbsLine) {
      return null;
    }
    promptStartLine = cursorAbsLine;
    promptStartCol = inferFallbackPromptEndCol(cursorLine, cursorCol);
    logicalEndLine = cursorAbsLine;
  }

  let charCount = 0;
  let cursorCharIndex: number | null = null;
  let targetCharIndex: number | null = null;

  for (let y = promptStartLine; y <= logicalEndLine; y += 1) {
    const line = buffer.getLine(y);
    if (!line) return null;

    const startCol = y === promptStartLine ? promptStartCol : 0;
    const isLast = y === logicalEndLine;
    const endCol = findLineEffectiveEndCol(line, isLast, y === cursorAbsLine ? cursorCol : null);

    if (y === clickAbsLine && clickCol <= startCol) {
      targetCharIndex = charCount;
    }
    if (y === cursorAbsLine && cursorCol <= startCol) {
      cursorCharIndex = charCount;
    }

    for (let x = startCol; x < endCol; x += 1) {
      const cell = line.getCell(x);
      if (!cell) break;
      const w = cell.getWidth();
      if (w === 0) continue;

      if (y === cursorAbsLine && cursorCharIndex === null && cursorCol <= x) {
        cursorCharIndex = charCount;
      }
      if (y === clickAbsLine && targetCharIndex === null && clickCol <= x) {
        targetCharIndex = charCount;
      }
      // Clicking on the right half of a double-width character places cursor after it
      if (y === clickAbsLine && targetCharIndex === null && w === 2 && clickCol === x + 1) {
        targetCharIndex = charCount + 1;
      }

      charCount += 1;
    }

    if (y === cursorAbsLine && cursorCharIndex === null) {
      cursorCharIndex = charCount;
    }
    if (y === clickAbsLine && targetCharIndex === null) {
      targetCharIndex = charCount;
    }
  }

  if (cursorCharIndex === null || targetCharIndex === null) {
    return null;
  }

  const delta = targetCharIndex - cursorCharIndex;
  if (delta === 0 || Math.abs(delta) > maxMoves) {
    return null;
  }

  const sequence = delta > 0 ? '\x1b[C'.repeat(delta) : '\x1b[D'.repeat(-delta);
  return { delta, sequence };
}
