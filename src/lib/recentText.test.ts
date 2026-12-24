import { describe, expect, it } from 'vitest';
import {
  appendRecentText,
  createRecentTextBuffer,
  readRecentText,
  resetRecentText,
} from './recentText';

/** Reference implementation: the previous eager concat + slice behaviour. */
function eager(chunks: string[], limit: number): string {
  let s = '';
  for (const c of chunks) {
    const next = s + c;
    s = next.length > limit ? next.slice(next.length - limit) : next;
  }
  return s;
}

describe('recentText', () => {
  it('matches the eager concat+slice window for mixed chunk sizes', () => {
    const limit = 64;
    const chunks: string[] = [];
    for (let i = 0; i < 600; i += 1) {
      const size = (i * 7) % 23;
      chunks.push(String.fromCharCode(97 + (i % 26)).repeat(size));
      if (i % 50 === 0) chunks.push('X'.repeat(limit + 5));
    }
    const buf = createRecentTextBuffer();
    const seen: string[] = [];
    for (const c of chunks) {
      appendRecentText(buf, c, limit);
      seen.push(c);
      expect(readRecentText(buf, limit)).toBe(eager(seen, limit));
    }
    expect(buf.parts.length).toBeLessThanOrEqual(257);
  });

  it('bounds part count under many tiny echo chunks', () => {
    const buf = createRecentTextBuffer();
    for (let i = 0; i < 5000; i += 1) appendRecentText(buf, 'a');
    expect(buf.parts.length).toBeLessThanOrEqual(257);
    expect(readRecentText(buf)).toBe('a'.repeat(5000));
  });

  it('resets', () => {
    const buf = createRecentTextBuffer();
    appendRecentText(buf, 'hello');
    resetRecentText(buf);
    expect(readRecentText(buf)).toBe('');
    expect(buf.length).toBe(0);
  });
});
