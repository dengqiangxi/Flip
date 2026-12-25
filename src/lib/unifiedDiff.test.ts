import { describe, expect, it } from 'vitest';
import { buildUnifiedDiff } from './unifiedDiff';
import { parseUnifiedDiff } from './richOutput';

describe('buildUnifiedDiff', () => {
  it('returns empty string for identical texts', () => {
    expect(buildUnifiedDiff('a.conf', 'a.conf', 'line1\nline2\n', 'line1\nline2\n')).toBe('');
  });

  it('produces valid unified diff parseable by RichDiffViewer / parseUnifiedDiff', () => {
    const oldText = [
      'worker_processes auto;',
      'events {',
      '  worker_connections 1024;',
      '}',
      'http {',
      '  keepalive_timeout 30;',
      '  gzip on;',
      '}',
    ].join('\n');
    const newText = [
      'worker_processes auto;',
      'events {',
      '  worker_connections 4096;',
      '}',
      'http {',
      '  keepalive_timeout 65;',
      '  gzip on;',
      '  server_tokens off;',
      '}',
    ].join('\n');

    const diff = buildUnifiedDiff('nginx.conf (remote)', 'nginx.conf (draft)', oldText, newText);
    const parsed = parseUnifiedDiff(diff);
    expect(parsed.files).toHaveLength(1);
    expect(parsed.totalAdded).toBe(3);
    expect(parsed.totalRemoved).toBe(2);
    expect(diff).toContain('-  worker_connections 1024;');
    expect(diff).toContain('+  worker_connections 4096;');
    expect(diff).toContain('+  server_tokens off;');
  });
});
