/**
 * Pure line-based unified diff builder (standard `--- a/...` / `+++ b/...` / `@@ -s,c +s,c @@`
 * format consumed directly by `RichDiffViewer` / `parseUnifiedDiff`).
 */

type DiffOp =
  | { type: 'ctx'; line: string }
  | { type: 'del'; line: string }
  | { type: 'add'; line: string };

function splitLines(text: string): string[] {
  if (!text) return [];
  const normalized = text.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

/**
 * Computes line edits via LCS with prefix/suffix trimming and a quadratic cell cap
 * so huge files fall back cleanly to block replace without hanging the UI thread.
 */
function computeLineOps(oldLines: string[], newLines: string[]): DiffOp[] {
  let prefix = 0;
  const minLen = Math.min(oldLines.length, newLines.length);
  while (prefix < minLen && oldLines[prefix] === newLines[prefix]) {
    prefix += 1;
  }

  let oldEnd = oldLines.length;
  let newEnd = newLines.length;
  while (oldEnd > prefix && newEnd > prefix && oldLines[oldEnd - 1] === newLines[newEnd - 1]) {
    oldEnd -= 1;
    newEnd -= 1;
  }

  const ops: DiffOp[] = [];
  for (let i = 0; i < prefix; i += 1) {
    ops.push({ type: 'ctx', line: oldLines[i] });
  }

  const midOld = oldLines.slice(prefix, oldEnd);
  const midNew = newLines.slice(prefix, newEnd);
  const m = midOld.length;
  const n = midNew.length;

  const MAX_DP_CELLS = 400_000;
  if (m === 0) {
    for (const line of midNew) ops.push({ type: 'add', line });
  } else if (n === 0) {
    for (const line of midOld) ops.push({ type: 'del', line });
  } else if (m * n > MAX_DP_CELLS) {
    for (const line of midOld) ops.push({ type: 'del', line });
    for (const line of midNew) ops.push({ type: 'add', line });
  } else {
    const stride = n + 1;
    const dp = new Uint32Array((m + 1) * stride);
    for (let i = m - 1; i >= 0; i -= 1) {
      const row = i * stride;
      const nextRow = (i + 1) * stride;
      for (let j = n - 1; j >= 0; j -= 1) {
        if (midOld[i] === midNew[j]) {
          dp[row + j] = dp[nextRow + j + 1] + 1;
        } else {
          const down = dp[nextRow + j];
          const right = dp[row + j + 1];
          dp[row + j] = down >= right ? down : right;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midOld[i] === midNew[j]) {
        ops.push({ type: 'ctx', line: midOld[i] });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
        ops.push({ type: 'del', line: midOld[i] });
        i += 1;
      } else {
        ops.push({ type: 'add', line: midNew[j] });
        j += 1;
      }
    }
    while (i < m) {
      ops.push({ type: 'del', line: midOld[i] });
      i += 1;
    }
    while (j < n) {
      ops.push({ type: 'add', line: midNew[j] });
      j += 1;
    }
  }

  for (let k = oldEnd; k < oldLines.length; k += 1) {
    ops.push({ type: 'ctx', line: oldLines[k] });
  }
  return ops;
}

export function buildUnifiedDiff(
  oldLabel: string,
  newLabel: string,
  oldText: string,
  newText: string,
  contextLines = 3,
): string {
  const oldLines = splitLines(oldText);
  const newLines = splitLines(newText);
  const ops = computeLineOps(oldLines, newLines);

  const changeIndices: number[] = [];
  for (let i = 0; i < ops.length; i += 1) {
    if (ops[i].type !== 'ctx') changeIndices.push(i);
  }
  if (changeIndices.length === 0) {
    return '';
  }

  // Group nearby changes into hunks separated by > 2 * contextLines unchanged lines
  const hunkRanges: Array<{ start: number; end: number }> = [];
  for (const idx of changeIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length, idx + contextLines + 1);
    const last = hunkRanges[hunkRanges.length - 1];
    if (last && start <= last.end) {
      last.end = Math.max(last.end, end);
    } else {
      hunkRanges.push({ start, end });
    }
  }

  // Precompute 1-based old/new line numbers at each op index
  const oldLineAt = new Array<number>(ops.length + 1);
  const newLineAt = new Array<number>(ops.length + 1);
  let ol = 1;
  let nl = 1;
  for (let i = 0; i < ops.length; i += 1) {
    oldLineAt[i] = ol;
    newLineAt[i] = nl;
    if (ops[i].type === 'ctx') {
      ol += 1;
      nl += 1;
    } else if (ops[i].type === 'del') {
      ol += 1;
    } else {
      nl += 1;
    }
  }
  oldLineAt[ops.length] = ol;
  newLineAt[ops.length] = nl;

  const out: string[] = [
    `diff --git a/${oldLabel} b/${newLabel}`,
    `--- a/${oldLabel}`,
    `+++ b/${newLabel}`,
  ];

  for (const { start, end } of hunkRanges) {
    let oldCount = 0;
    let newCount = 0;
    const body: string[] = [];
    for (let i = start; i < end; i += 1) {
      const op = ops[i];
      if (op.type === 'ctx') {
        oldCount += 1;
        newCount += 1;
        body.push(` ${op.line}`);
      } else if (op.type === 'del') {
        oldCount += 1;
        body.push(`-${op.line}`);
      } else {
        newCount += 1;
        body.push(`+${op.line}`);
      }
    }
    const oldStart = oldCount === 0 ? Math.max(0, oldLineAt[start] - 1) : oldLineAt[start];
    const newStart = newCount === 0 ? Math.max(0, newLineAt[start] - 1) : newLineAt[start];
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    out.push(...body);
  }

  return out.join('\n');
}
