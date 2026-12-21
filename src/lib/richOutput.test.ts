import { describe, expect, it } from 'vitest';
import {
  buildSplitDiffRows,
  detectRichOutputFormat,
  isSafeHttpUrl,
  parseSafeMarkdown,
  parseUnifiedDiff,
  sanitizeMermaidSvg,
} from './richOutput';

describe('richOutput (v0.5.2 M1)', () => {
  it('parses git unified diffs, computes line numbers, and pairs split rows', () => {
    const diff = [
      'diff --git a/src/app.ts b/src/app.ts',
      'index 1111111..2222222 100644',
      '--- a/src/app.ts',
      '+++ b/src/app.ts',
      '@@ -10,3 +10,4 @@ function boot() {',
      ' const a = 1;',
      '-const b = 2;',
      '+const b = 3;',
      '+const c = 4;',
      'diff --git a/old.txt b/old.txt',
      'deleted file mode 100644',
      '--- a/old.txt',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-bye',
    ].join('\n');

    const parsed = parseUnifiedDiff(diff);
    expect(parsed.truncated).toBe(false);
    expect(parsed.files).toHaveLength(2);
    expect(parsed.files[0].path).toBe('src/app.ts');
    expect(parsed.files[0].status).toBe('modified');
    expect(parsed.files[0].added).toBe(2);
    expect(parsed.files[0].removed).toBe(1);
    expect(parsed.files[1].status).toBe('deleted');
    expect(parsed.totalAdded).toBe(2);
    expect(parsed.totalRemoved).toBe(2);

    const split = buildSplitDiffRows(parsed.files[0].hunks[0]);
    expect(split).toHaveLength(3);
    expect(split[0].left?.oldLine).toBe(10);
    expect(split[0].right?.newLine).toBe(10);
    expect(split[1].left?.kind).toBe('del');
    expect(split[1].right?.kind).toBe('add');
    expect(split[2].left).toBeNull();
    expect(split[2].right?.text).toBe('const c = 4;');
  });

  it('blocks XSS, unsafe URLs, and external image fetches in Safe Markdown', () => {
    expect(isSafeHttpUrl('https://github.com/dengqiangxi/Flip')).toBe(true);
    expect(isSafeHttpUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeHttpUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(isSafeHttpUrl('file:///etc/passwd')).toBe(false);

    const md = [
      '# Incident Summary',
      '',
      'Raw HTML <script>alert(1)</script> stays literal.',
      '',
      '[Safe](https://example.com) and [Evil](javascript:alert(1)) and ![Beacon](https://evil.test/pixel.png)',
      '',
      '```mermaid',
      'flowchart LR',
      '  A[Client] --> B[Proxy]',
      '```',
      '',
      '| Host | Status |',
      '| --- | --- |',
      '| prod-01 | **OK** |',
    ].join('\n');

    const blocks = parseSafeMarkdown(md);
    expect(blocks[0].type).toBe('heading');
    expect(blocks[1].type).toBe('paragraph');
    if (blocks[1].type === 'paragraph') {
      expect(blocks[1].children[0]).toEqual({
        type: 'text',
        value: 'Raw HTML <script>alert(1)</script> stays literal.',
      });
    }
    expect(blocks[2].type).toBe('paragraph');
    if (blocks[2].type === 'paragraph') {
      expect(blocks[2].children.some((n) => n.type === 'link' && n.href === 'https://example.com')).toBe(true);
      expect(blocks[2].children.some((n) => n.type === 'link' && n.href.includes('javascript:'))).toBe(false);
      expect(blocks[2].children.some((n) => n.type === 'image_blocked' && n.alt === 'Beacon')).toBe(true);
    }
    expect(blocks[3].type).toBe('mermaid');
    expect(blocks[4].type).toBe('table');
  });

  it('scrubs script, foreignObject, event handlers, and external hrefs from Mermaid SVG', () => {
    const maliciousSvg =
      '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">' +
      '<style>@import url("https://evil.test/x.css"); .node { fill: #fff; background: url(https://evil.test/a.png); }</style>' +
      '<script>alert(2)</script>' +
      '<foreignObject><div><img src="https://evil.test/p.gif" onerror="alert(3)"/></div></foreignObject>' +
      '<a href="javascript:alert(4)"><rect width="10" height="10"/></a>' +
      '<path d="M0 0 L10 10" marker-end="url(#arrowhead)" onclick="alert(5)"/>' +
      '<use href="#good-ref" xlink:href="https://evil.test/x.svg#id"/>' +
      '</svg>';

    const safe = sanitizeMermaidSvg(maliciousSvg);
    expect(safe).not.toMatch(/<script/i);
    expect(safe).not.toMatch(/<foreignObject/i);
    expect(safe).not.toMatch(/onload|onclick|onerror/i);
    expect(safe).not.toMatch(/javascript:/i);
    expect(safe).not.toMatch(/evil\.test/i);
    expect(safe).toContain('marker-end="url(#arrowhead)"');
    expect(safe).toContain('href="#good-ref"');
  });

  it('detects diff, standalone mermaid, and markdown outputs cleanly', () => {
    expect(
      detectRichOutputFormat(
        'git diff',
        'diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n-old\n+new',
      ).recommended,
    ).toBe('diff');

    expect(
      detectRichOutputFormat('cat arch.mmd', 'flowchart TD\n  A[API] --> B[DB]').recommended,
    ).toBe('mermaid');

    expect(
      detectRichOutputFormat(
        'cat README.md',
        '# Flip\n\n- Zero telemetry\n- Fast SSH\n',
      ).recommended,
    ).toBe('markdown');
  });
});
