import { describe, expect, it } from 'vitest';
import {
  computeOptionClickCursorMoves,
  findNextPromptJumpTarget,
  resolveTerminalKeyAction,
  type BufferCellLike,
  type BufferLike,
  type BufferLineLike,
  type TerminalKeyContext,
  type TerminalKeyEventLike,
} from './terminalKeymap';

function makeKey(overrides: Partial<TerminalKeyEventLike>): TerminalKeyEventLike {
  return {
    type: 'keydown',
    key: '',
    altKey: false,
    ctrlKey: false,
    metaKey: false,
    shiftKey: false,
    isComposing: false,
    keyCode: 0,
    ...overrides,
  };
}

const NORMAL_CTX: TerminalKeyContext = {
  bufferType: 'normal',
  isCommandExecuting: false,
  isTmuxAttached: false,
};

const ALT_CTX: TerminalKeyContext = {
  bufferType: 'alternate',
  isCommandExecuting: true,
  isTmuxAttached: false,
};

function makeCell(ch: string, width: number): BufferCellLike {
  return {
    getChars: () => ch,
    getWidth: () => width,
  };
}

function makeBufferLine(text: string, cols: number, isWrapped = false): BufferLineLike {
  const cells: BufferCellLike[] = [];
  for (const ch of Array.from(text)) {
    const cp = ch.codePointAt(0) ?? 0;
    const isWide =
      (cp >= 0x4e00 && cp <= 0x9fff) ||
      (cp >= 0x3000 && cp <= 0x303f) ||
      (cp >= 0xff00 && cp <= 0xffef);
    if (isWide) {
      cells.push(makeCell(ch, 2));
      cells.push(makeCell('', 0));
    } else {
      cells.push(makeCell(ch, 1));
    }
  }
  while (cells.length < cols) {
    cells.push(makeCell('', 1));
  }
  return {
    isWrapped,
    length: cols,
    getCell: (x: number) => cells[x],
    translateToString(trimRight = false, startCol = 0, endCol = cols) {
      let out = '';
      for (let x = startCol; x < Math.min(endCol, cells.length); x += 1) {
        if (cells[x].getWidth() === 0) continue;
        out += cells[x].getChars() || ' ';
      }
      return trimRight ? out.trimEnd() : out;
    },
  };
}

function makeBuffer(
  lines: BufferLineLike[],
  opts: { baseY?: number; viewportY?: number; cursorY: number; cursorX: number; type?: string },
): BufferLike {
  const baseY = opts.baseY ?? 0;
  return {
    type: opts.type ?? 'normal',
    baseY,
    viewportY: opts.viewportY ?? baseY,
    cursorY: opts.cursorY,
    cursorX: opts.cursorX,
    length: lines.length,
    getLine: (y: number) => lines[y],
  };
}

describe('resolveTerminalKeyAction', () => {
  it('translates macOS Option/Cmd line-editing chords in normal screen', () => {
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowLeft', altKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x1bb',
      clearGhost: true,
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowRight', altKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x1bf',
      clearGhost: true,
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'Delete', altKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x1bd',
      clearGhost: true,
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowLeft', metaKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x01',
      clearGhost: true,
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowRight', metaKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x05',
      clearGhost: true,
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'Backspace', metaKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x15',
      clearGhost: true,
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'Delete', metaKey: true }), NORMAL_CTX)).toEqual({
      kind: 'send',
      data: '\x0b',
      clearGhost: true,
    });
  });

  it('maps Cmd/Option + Up/Down to Command Block jump instead of leaking CSI letters', () => {
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowUp', altKey: true }), NORMAL_CTX)).toEqual({
      kind: 'jump-prompt',
      direction: 'prev',
      fallback: 'half-page',
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowDown', altKey: true }), NORMAL_CTX)).toEqual({
      kind: 'jump-prompt',
      direction: 'next',
      fallback: 'half-page',
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowUp', metaKey: true }), NORMAL_CTX)).toEqual({
      kind: 'jump-prompt',
      direction: 'prev',
      fallback: 'edge',
    });
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowDown', metaKey: true }), NORMAL_CTX)).toEqual({
      kind: 'jump-prompt',
      direction: 'next',
      fallback: 'edge',
    });
  });

  it('keeps Control + Arrow keys and Cmd+Option+Arrow strictly untouched', () => {
    for (const key of ['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown']) {
      expect(resolveTerminalKeyAction(makeKey({ key, ctrlKey: true }), NORMAL_CTX)).toBeNull();
      expect(
        resolveTerminalKeyAction(makeKey({ key, metaKey: true, altKey: true }), NORMAL_CTX),
      ).toBeNull();
    }
  });

  it('passes all chords through unchanged in alternate screen (vim/less/htop/tmux)', () => {
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowLeft', altKey: true }), ALT_CTX)).toBeNull();
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowRight', altKey: true }), ALT_CTX)).toBeNull();
    expect(resolveTerminalKeyAction(makeKey({ key: 'ArrowUp', metaKey: true }), ALT_CTX)).toBeNull();
    expect(resolveTerminalKeyAction(makeKey({ key: 'Backspace', metaKey: true }), ALT_CTX)).toBeNull();
  });

  it('ignores IME composing and non-keydown events', () => {
    expect(
      resolveTerminalKeyAction(makeKey({ key: 'ArrowLeft', altKey: true, isComposing: true }), NORMAL_CTX),
    ).toBeNull();
    expect(
      resolveTerminalKeyAction(makeKey({ type: 'keyup', key: 'ArrowLeft', altKey: true }), NORMAL_CTX),
    ).toBeNull();
  });
});

describe('findNextPromptJumpTarget', () => {
  it('returns fallback when no OSC 133 prompt markers exist', () => {
    expect(
      findNextPromptJumpTarget({
        promptLines: [],
        currentViewportY: 10,
        baseY: 10,
        cursorAbsLine: 25,
        activePromptLine: null,
        direction: 'prev',
      }),
    ).toEqual({ kind: 'fallback' });
  });

  it('jumps strictly above the active live prompt when starting from bottom, then steps cleanly', () => {
    const markers = [0, 20, 45, 80];
    const first = findNextPromptJumpTarget({
      promptLines: markers,
      currentViewportY: 60,
      baseY: 60,
      cursorAbsLine: 80,
      activePromptLine: null,
      direction: 'prev',
    });
    expect(first).toEqual({ kind: 'prompt', targetLine: 45, scrollLine: 44, index: 2, total: 4 });

    const second = findNextPromptJumpTarget({
      promptLines: markers,
      currentViewportY: 44,
      baseY: 60,
      cursorAbsLine: 80,
      activePromptLine: 45,
      direction: 'prev',
    });
    expect(second).toEqual({ kind: 'prompt', targetLine: 20, scrollLine: 19, index: 1, total: 4 });

    const forward = findNextPromptJumpTarget({
      promptLines: markers,
      currentViewportY: 19,
      baseY: 60,
      cursorAbsLine: 80,
      activePromptLine: 20,
      direction: 'next',
    });
    expect(forward).toEqual({ kind: 'prompt', targetLine: 45, scrollLine: 44, index: 2, total: 4 });

    const toBottom = findNextPromptJumpTarget({
      promptLines: markers,
      currentViewportY: 60,
      baseY: 60,
      cursorAbsLine: 80,
      activePromptLine: 80,
      direction: 'next',
    });
    expect(toBottom).toEqual({ kind: 'bottom' });
  });
});

describe('computeOptionClickCursorMoves', () => {
  it('moves cursor accurately within OSC 133 prompt bounds and clamps prompt clicks to col 0', () => {
    const line = makeBufferLine('~ % git status --short', 40);
    // Prompt is "~ % " (col 4), command is "git status --short" (len 18 -> EOL at col 22)
    const buf = makeBuffer([line], { cursorY: 0, cursorX: 22 });

    // Click on 's' in 'status' (col 8) -> move left 14 chars
    expect(
      computeOptionClickCursorMoves({
        buffer: buf,
        clickAbsLine: 0,
        clickCol: 8,
        oscPromptAnchor: { absLine: 0, col: 4 },
      }),
    ).toEqual({ delta: -14, sequence: '\x1b[D'.repeat(14) });

    // Click inside prompt prefix (col 1) -> clamps to prompt col 4 (move left 18, never into prompt)
    expect(
      computeOptionClickCursorMoves({
        buffer: buf,
        clickAbsLine: 0,
        clickCol: 1,
        oscPromptAnchor: { absLine: 0, col: 4 },
      }),
    ).toEqual({ delta: -18, sequence: '\x1b[D'.repeat(18) });
  });

  it('handles double-width CJK characters by counting logical chars rather than raw columns', () => {
    // Prompt "~ % " (4 cells), "echo 你好世界" -> 'echo ' (5) + '你'(2) + '好'(2) + '世'(2) + '界'(2) = col 17
    const line = makeBufferLine('~ % echo 你好世界', 40);
    const buf = makeBuffer([line], { cursorY: 0, cursorX: 17 });

    // Click on '世' (col 13, 2 logical chars left of EOL: '世' and '界')
    expect(
      computeOptionClickCursorMoves({
        buffer: buf,
        clickAbsLine: 0,
        clickCol: 13,
        oscPromptAnchor: { absLine: 0, col: 4 },
      }),
    ).toEqual({ delta: -2, sequence: '\x1b[D\x1b[D' });
  });

  it('supports soft-wrapped multi-line commands and ignores prior output lines', () => {
    const prior = makeBufferLine('previous output', 20, false);
    const l1 = makeBufferLine('$ curl -X POST https', 20, false);
    const l2 = makeBufferLine('://example.com/api', 20, true);
    const buf = makeBuffer([prior, l1, l2], { cursorY: 2, cursorX: 18 });

    // Clicking prior output line is ignored
    expect(
      computeOptionClickCursorMoves({
        buffer: buf,
        clickAbsLine: 0,
        clickCol: 5,
        oscPromptAnchor: { absLine: 1, col: 2 },
      }),
    ).toBeNull();

    // Clicking 'P' on line 1 (col 10) from end of line 2 (col 18):
    // remaining on line 1 = 20 - 10 = 10, plus 18 on line 2 = 28 chars left
    expect(
      computeOptionClickCursorMoves({
        buffer: buf,
        clickAbsLine: 1,
        clickCol: 10,
        oscPromptAnchor: { absLine: 1, col: 2 },
      }),
    ).toEqual({ delta: -28, sequence: '\x1b[D'.repeat(28) });
  });

  it('refuses password prompts, scrolled-up viewports, and alternate screens', () => {
    const pw = makeBufferLine('Password: ', 30);
    expect(
      computeOptionClickCursorMoves({
        buffer: makeBuffer([pw], { cursorY: 0, cursorX: 10 }),
        clickAbsLine: 0,
        clickCol: 3,
        oscPromptAnchor: null,
      }),
    ).toBeNull();

    const normal = makeBufferLine('~ % echo hi', 30);
    expect(
      computeOptionClickCursorMoves({
        buffer: makeBuffer([normal], { baseY: 10, viewportY: 4, cursorY: 0, cursorX: 11 }),
        clickAbsLine: 10,
        clickCol: 5,
        oscPromptAnchor: { absLine: 10, col: 4 },
      }),
    ).toBeNull();

    expect(
      computeOptionClickCursorMoves({
        buffer: makeBuffer([normal], { type: 'alternate', cursorY: 0, cursorX: 11 }),
        clickAbsLine: 0,
        clickCol: 5,
        oscPromptAnchor: null,
      }),
    ).toBeNull();
  });
});
