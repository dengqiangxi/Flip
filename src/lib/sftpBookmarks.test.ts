import { describe, expect, it } from 'vitest';
import {
  getVisibleSftpBookmarks,
  isSftpPathBookmarked,
  normalizeSftpBookmarkPath,
  removeSftpBookmark,
  toggleSftpBookmark,
} from './sftpBookmarks';

describe('SFTP host-scoped path bookmarks', () => {
  it('normalizes trailing slashes and toggles host-scoped bookmarks cleanly', () => {
    expect(normalizeSftpBookmarkPath('/var/log/nginx///')).toBe('/var/log/nginx');
    expect(normalizeSftpBookmarkPath('/')).toBe('/');

    const first = toggleSftpBookmark([], 'host-a', '/var/log/nginx/');
    expect(first.added).toBe(true);
    expect(first.next).toHaveLength(1);
    expect(first.next[0].path).toBe('/var/log/nginx');
    expect(first.next[0].label).toBe('…/log/nginx');
    expect(isSftpPathBookmarked(first.next, 'host-a', '/var/log/nginx')).toBe(true);
    expect(isSftpPathBookmarked(first.next, 'host-b', '/var/log/nginx')).toBe(false);

    const toggledOff = toggleSftpBookmark(first.next, 'host-a', '/var/log/nginx');
    expect(toggledOff.added).toBe(false);
    expect(toggledOff.next).toHaveLength(0);
  });

  it('orders active host bookmarks before global bookmarks and supports deletion by id', () => {
    const list = [
      { id: 'g1', hostId: null, label: '/etc', path: '/etc' },
      { id: 'b1', hostId: 'host-b', label: '/opt', path: '/opt' },
      { id: 'a1', hostId: 'host-a', label: '/var/log', path: '/var/log' },
    ];
    const visible = getVisibleSftpBookmarks(list, 'host-a');
    expect(visible.map((b) => b.id)).toEqual(['a1', 'g1']);
    expect(removeSftpBookmark(list, 'a1').map((b) => b.id)).toEqual(['g1', 'b1']);
  });
});
