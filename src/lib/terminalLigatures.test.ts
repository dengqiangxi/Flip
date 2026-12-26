import { describe, expect, it } from 'vitest';
import { findLigatureRanges } from './terminalLigatures';

describe('findLigatureRanges', () => {
  it('matches longest programming ligatures without overlapping spans', () => {
    const line = 'if (a !== b && c === d) => fn->ret >= 0';
    const ranges = findLigatureRanges(line);
    const matched = ranges.map(([s, e]) => line.slice(s, e));
    expect(matched).toEqual(['!==', '&&', '===', '=>', '->', '>=']);
  });

  it('returns empty list for plain ASCII prose without ligature operators', () => {
    expect(findLigatureRanges('hello world 12345')).toEqual([]);
  });
});
