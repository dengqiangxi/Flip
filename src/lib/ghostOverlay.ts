export interface GhostOverlayState {
  insertText: string;
  fullText: string;
  left: number;
  top: number;
  maxWidth: number;
  cellHeight: number;
}

export function ghostOverlayStatesEqual(
  a: GhostOverlayState | null,
  b: GhostOverlayState | null,
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.insertText === b.insertText &&
    a.fullText === b.fullText &&
    a.left === b.left &&
    a.top === b.top &&
    a.maxWidth === b.maxWidth &&
    a.cellHeight === b.cellHeight
  );
}
