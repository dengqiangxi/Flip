import { describe, expect, it } from 'vitest';
import {
  computePathInsertDelta,
  decidePathTabOutcome,
  escapePosixPathSegment,
  filterPathPopupEntries,
  hasForbiddenControlChars,
  isPathTabSnapshotStillValid,
  normalizePosixPath,
  parsePathTabContext,
  resolveDirAgainstCwd,
  type PathTabSnapshot,
} from './pathCompletion';
import type { PathCompletionEntry } from '../types';

function entry(name: string, opts?: Partial<PathCompletionEntry>): PathCompletionEntry {
  return {
    name,
    isDir: opts?.isDir ?? false,
    isSymlink: opts?.isSymlink ?? false,
    isExecutable: opts?.isExecutable ?? false,
    size: opts?.size ?? 128,
  };
}

describe('pathCompletion grammar (P2-02)', () => {
  it('triggers on pure-path commands and explicit path prefixes', () => {
    const cdCtx = parsePathTabContext({
      lineBeforeCursor: 'user@host:~$ cd Do',
      lineAfterCursor: '',
      oscPromptCol: 13,
      cwd: '/home/user',
    });
    expect(cdCtx).not.toBeNull();
    expect(cdCtx?.dirsOnly).toBe(true);
    expect(cdCtx?.queryDir).toBe('/home/user');
    expect(cdCtx?.rawBasePrefix).toBe('Do');

    const explicitCtx = parsePathTabContext({
      lineBeforeCursor: 'user@host:~$ git diff ./src/co',
      lineAfterCursor: '',
      oscPromptCol: 13,
      cwd: '/repo',
    });
    expect(explicitCtx).not.toBeNull();
    expect(explicitCtx?.explicitPathPrefix).toBe(true);
    expect(explicitCtx?.dirsOnly).toBe(false);
    expect(explicitCtx?.queryDir).toBe('/repo/src');
    expect(explicitCtx?.rawBasePrefix).toBe('co');

    const homeCtx = parsePathTabContext({
      lineBeforeCursor: 'user@host:~$ python ~/scripts/de',
      lineAfterCursor: '',
      oscPromptCol: 13,
      cwd: null,
    });
    expect(homeCtx).not.toBeNull();
    expect(homeCtx?.queryDir).toBe('~/scripts');
    expect(homeCtx?.rawBasePrefix).toBe('de');

    const chainedCtx = parsePathTabContext({
      lineBeforeCursor: 'user@host:~$ echo ok && cd ../ba',
      lineAfterCursor: '',
      oscPromptCol: 13,
      cwd: '/var/www/app',
    });
    expect(chainedCtx).not.toBeNull();
    expect(chainedCtx?.dirsOnly).toBe(true);
    expect(chainedCtx?.queryDir).toBe('/var/www');
    expect(chainedCtx?.rawBasePrefix).toBe('ba');
  });

  it('falls through to native Tab for non-pure-path bare arguments (git, grep, chmod, docker, kubectl)', () => {
    const cases = [
      'user@host:~$ git checkout feature/pay',
      'user@host:~$ grep pattern/foo',
      'user@host:~$ rg foo/bar',
      'user@host:~$ chmod 755 script',
      'user@host:~$ docker logs web',
      'user@host:~$ kubectl get po',
      'user@host:~$ curl https://example.com',
      'user@host:~$ systemctl restart ng',
    ];
    for (const line of cases) {
      const ctx = parsePathTabContext({
        lineBeforeCursor: line,
        lineAfterCursor: '',
        oscPromptCol: 13,
        cwd: '/home/user',
      });
      expect(ctx, `expected native fallback for: ${line}`).toBeNull();
    }
  });

  it('falls through when cursor is mid-line, inside unclosed quotes, flags, globs, or relative without cwd', () => {
    expect(
      parsePathTabContext({
        lineBeforeCursor: 'user@host:~$ cd Do',
        lineAfterCursor: ' && ls',
        oscPromptCol: 13,
        cwd: '/home/user',
      }),
    ).toBeNull();

    expect(
      parsePathTabContext({
        lineBeforeCursor: 'user@host:~$ cd "My Dir',
        lineAfterCursor: '',
        oscPromptCol: 13,
        cwd: '/home/user',
      }),
    ).toBeNull();

    expect(
      parsePathTabContext({
        lineBeforeCursor: 'user@host:~$ ls -la',
        lineAfterCursor: '',
        oscPromptCol: 13,
        cwd: '/home/user',
      }),
    ).toBeNull();

    expect(
      parsePathTabContext({
        lineBeforeCursor: 'user@host:~$ cat ./foo*.log',
        lineAfterCursor: '',
        oscPromptCol: 13,
        cwd: '/home/user',
      }),
    ).toBeNull();

    expect(
      parsePathTabContext({
        lineBeforeCursor: 'user@host:~$ cd ./Do',
        lineAfterCursor: '',
        oscPromptCol: 13,
        cwd: null,
      }),
    ).toBeNull();
  });
});

describe('pathCompletion exact-case, truncation, control-char, and POSIX escaping', () => {
  it('escapes POSIX metacharacters and computes exact suffixes', () => {
    expect(escapePosixPathSegment('My Docs (2026)')).toBe('My\\ Docs\\ \\(2026\\)');
    expect(escapePosixPathSegment('中文目录')).toBe('中文目录');
    expect(computePathInsertDelta(entry('My Docs', { isDir: true }), 'My')).toBe('\\ Docs/');
    expect(computePathInsertDelta(entry('My Docs', { isDir: true }), 'My\\ D')).toBe('ocs/');
    expect(computePathInsertDelta(entry('Downloads', { isDir: true }), 'do')).toBeNull();
  });

  it('rejects filenames containing CR, LF, ESC, NUL, or C0/C1 control characters (P1-01)', () => {
    expect(hasForbiddenControlChars('evil\nrm -rf /')).toBe(true);
    expect(hasForbiddenControlChars('evil\rname')).toBe(true);
    expect(hasForbiddenControlChars('ansi\x1b[31mred')).toBe(true);
    expect(hasForbiddenControlChars('null\0byte')).toBe(true);
    expect(hasForbiddenControlChars('c1\x9bctrl')).toBe(true);
    expect(hasForbiddenControlChars('normal-file_01.txt')).toBe(false);

    const decision = decidePathTabOutcome({
      entries: [
        entry('ok\nrm -rf /', { isDir: false }),
        entry('ok\x1b[2J', { isDir: false }),
        entry('ok.txt', { isDir: false }),
      ],
      rawBasePrefix: 'ok',
      dirsOnly: false,
      truncated: false,
    });
    expect(decision.kind).toBe('direct');
    if (decision.kind === 'direct') {
      expect(decision.entry.name).toBe('ok.txt');
      expect(decision.insertDelta).toBe('.txt');
    }
  });

  it('falls back on case mismatch (`./do` vs `Downloads`) and never auto-completes when truncated (P2-01/P2-02)', () => {
    const mismatch = decidePathTabOutcome({
      entries: [entry('Downloads', { isDir: true }), entry('Documents', { isDir: true })],
      rawBasePrefix: 'do',
      dirsOnly: true,
      truncated: false,
    });
    expect(mismatch.kind).toBe('fallback');

    const multi = decidePathTabOutcome({
      entries: [entry('Downloads', { isDir: true }), entry('Documents', { isDir: true }), entry('Docker.txt')],
      rawBasePrefix: 'Do',
      dirsOnly: true,
      truncated: false,
    });
    expect(multi.kind).toBe('popup');
    if (multi.kind === 'popup') {
      expect(multi.entries.map((e) => e.name)).toEqual(['Documents', 'Downloads']);
    }

    const truncatedSingle = decidePathTabOutcome({
      entries: [entry('Downloads', { isDir: true })],
      rawBasePrefix: 'Do',
      dirsOnly: true,
      truncated: true,
    });
    expect(truncatedSingle.kind).toBe('popup');
    if (truncatedSingle.kind === 'popup') {
      expect(truncatedSingle.truncated).toBe(true);
      expect(truncatedSingle.entries.length).toBe(1);
    }
  });

  it('filters popup entries cleanly while keeping hidden files hidden unless dot-prefixed', () => {
    const decision = decidePathTabOutcome({
      entries: [entry('.git', { isDir: true }), entry('src', { isDir: true }), entry('scripts', { isDir: true })],
      rawBasePrefix: '',
      dirsOnly: true,
      truncated: false,
    });
    expect(decision.kind).toBe('popup');
    if (decision.kind === 'popup') {
      expect(decision.entries.map((e) => e.name)).toEqual(['scripts', 'src']);
      const narrowed = filterPathPopupEntries(decision.entries, '', 'sc');
      expect(narrowed.map((e) => e.name)).toEqual(['scripts']);
    }

    const dotDecision = decidePathTabOutcome({
      entries: [entry('.git', { isDir: true }), entry('.github', { isDir: true })],
      rawBasePrefix: '.g',
      dirsOnly: true,
      truncated: false,
    });
    expect(dotDecision.kind).toBe('popup');
    if (dotDecision.kind === 'popup') {
      expect(dotDecision.entries.map((e) => e.name)).toEqual(['.git', '.github']);
    }
  });

  it('normalizes POSIX paths and validates frozen Tab snapshots strictly (P1-01)', () => {
    expect(normalizePosixPath('/a/b/../c/./d/')).toBe('/a/c/d');
    expect(resolveDirAgainstCwd('../etc/', '/usr/local')).toBe('/usr/etc');

    const snap: PathTabSnapshot = {
      reqSeq: 7,
      sessionId: 'sess-1',
      sshConnEpoch: 3,
      userInputSeq: 42,
      absLine: 100,
      cursorX: 20,
      lineBeforeCursor: 'user@host:~$ cd ./Do',
      rawToken: './Do',
      rawBasePrefix: 'Do',
      cwd: '/home/user',
    };
    const baseLive = {
      reqSeq: 7,
      sessionId: 'sess-1',
      sshConnEpoch: 3,
      userInputSeq: 42,
      absLine: 100,
      cursorX: 20,
      lineBeforeCursor: 'user@host:~$ cd ./Do',
      isBroadcastTarget: false,
      isFocused: true,
      isNormalBuffer: true,
    };
    expect(isPathTabSnapshotStillValid(snap, baseLive)).toBe(true);
    expect(isPathTabSnapshotStillValid(snap, { ...baseLive, userInputSeq: 43 })).toBe(false);
    expect(isPathTabSnapshotStillValid(snap, { ...baseLive, sshConnEpoch: 4 })).toBe(false);
    expect(isPathTabSnapshotStillValid(snap, { ...baseLive, isBroadcastTarget: true })).toBe(false);
    expect(isPathTabSnapshotStillValid(snap, { ...baseLive, isFocused: false })).toBe(false);
    expect(isPathTabSnapshotStillValid(snap, { ...baseLive, cursorX: 21 })).toBe(false);
  });
});
