/**
 * Rolling "recent output" text window for a terminal pane.
 *
 * The output hot path used to do `recent = (recent + chunk).slice(-16384)` on every chunk, which
 * allocates/flattens a ~16 KiB string per chunk (i.e. per keystroke echo and per output frame).
 * The window is only *read* rarely (e.g. waiting for a needle after sending a snippet), so we keep
 * cheap appended parts and materialize the joined tail lazily on read.
 */
export const RECENT_TEXT_LIMIT = 16384;
const MAX_PARTS_BEFORE_COMPACT = 256;

export interface RecentTextBuffer {
  parts: string[];
  length: number;
}

export function createRecentTextBuffer(): RecentTextBuffer {
  return { parts: [], length: 0 };
}

export function resetRecentText(buf: RecentTextBuffer): void {
  buf.parts = [];
  buf.length = 0;
}

export function readRecentText(buf: RecentTextBuffer, limit = RECENT_TEXT_LIMIT): string {
  if (buf.parts.length === 0) return '';
  const joined = buf.parts.length === 1 ? buf.parts[0] : buf.parts.join('');
  return joined.length > limit ? joined.slice(joined.length - limit) : joined;
}

export function appendRecentText(
  buf: RecentTextBuffer,
  text: string,
  limit = RECENT_TEXT_LIMIT,
): void {
  if (!text) return;
  if (text.length >= limit) {
    buf.parts = [text.slice(text.length - limit)];
    buf.length = buf.parts[0].length;
    return;
  }
  buf.parts.push(text);
  buf.length += text.length;
  // Drop leading parts that fall entirely outside the window.
  while (buf.parts.length > 1 && buf.length - buf.parts[0].length >= limit) {
    buf.length -= (buf.parts.shift() as string).length;
  }
  // Many tiny chunks (keystroke echo): compact occasionally to bound the part count.
  if (buf.parts.length > MAX_PARTS_BEFORE_COMPACT) {
    const tail = readRecentText(buf, limit);
    buf.parts = [tail];
    buf.length = tail.length;
  }
}
