import type { SftpBookmark } from '../types';

export function normalizeSftpBookmarkPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '/';
  if (trimmed === '/') return '/';
  return trimmed.replace(/\/+$/, '') || '/';
}

export function deriveBookmarkLabel(path: string): string {
  const norm = normalizeSftpBookmarkPath(path);
  if (norm === '/') return '/';
  const parts = norm.split('/').filter(Boolean);
  if (parts.length <= 2) return norm;
  return `…/${parts.slice(-2).join('/')}`;
}

export function getVisibleSftpBookmarks(
  bookmarks: SftpBookmark[] | undefined,
  hostId: string | null | undefined,
): SftpBookmark[] {
  const list = bookmarks ?? [];
  const hostScoped = hostId ? list.filter((b) => b.hostId === hostId) : [];
  const globalScoped = list.filter((b) => !b.hostId);
  return [...hostScoped, ...globalScoped];
}

export function isSftpPathBookmarked(
  bookmarks: SftpBookmark[] | undefined,
  hostId: string | null | undefined,
  rawPath: string,
): boolean {
  const norm = normalizeSftpBookmarkPath(rawPath);
  const targetHost = hostId || null;
  return (bookmarks ?? []).some(
    (b) => (b.hostId || null) === targetHost && normalizeSftpBookmarkPath(b.path) === norm,
  );
}

export function toggleSftpBookmark(
  bookmarks: SftpBookmark[] | undefined,
  hostId: string | null | undefined,
  rawPath: string,
  customLabel?: string,
): { next: SftpBookmark[]; added: boolean } {
  const list = bookmarks ?? [];
  const norm = normalizeSftpBookmarkPath(rawPath);
  const targetHost = hostId || null;
  const idx = list.findIndex(
    (b) => (b.hostId || null) === targetHost && normalizeSftpBookmarkPath(b.path) === norm,
  );
  if (idx >= 0) {
    return { next: list.filter((_, i) => i !== idx), added: false };
  }
  const entry: SftpBookmark = {
    id: `bm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    hostId: targetHost,
    label: (customLabel?.trim() || deriveBookmarkLabel(norm)).slice(0, 64),
    path: norm,
  };
  return { next: [...list, entry], added: true };
}

export function removeSftpBookmark(
  bookmarks: SftpBookmark[] | undefined,
  id: string,
): SftpBookmark[] {
  return (bookmarks ?? []).filter((b) => b.id !== id);
}
