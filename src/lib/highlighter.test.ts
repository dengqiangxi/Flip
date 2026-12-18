import { describe, expect, it } from 'vitest';
import {
  applyAnsiHighlight,
  compileHighlightRules,
  DEFAULT_HIGHLIGHT_SETTINGS,
  expandSnippetVariables,
  extractSnippetCustomVars,
  isDangerousSnippet,
  normalizeStaleZshPromptSp,
  posixQuotePath,
} from './highlighter';

describe('highlighter & snippet guards', () => {
  it('highlights plain text without corrupting ANSI CSI/OSC escape sequences', () => {
    const rules = compileHighlightRules({ ...DEFAULT_HIGHLIGHT_SETTINGS, enabled: true }, null);
    const input = '\x1b]7;file://ERROR-host/tmp\x07Request ERROR 503 from 10.0.1.5 in 42ms\x1b[0m';
    const out = applyAnsiHighlight(input, rules);

    // OSC 7 sequence must stay intact
    expect(out.startsWith('\x1b]7;file://ERROR-host/tmp\x07')).toBe(true);
    // ERROR, 503, IP, and latency are wrapped with SGR color codes
    expect(out).toContain('\x1b[1;38;2;248;113;113mERROR\x1b[22;39m');
    expect(out).toContain('503');
    expect(out).toContain('10.0.1.5');
    expect(out).toContain('42ms');
  });

  it('bypasses chunks over 64 KiB for lossless throughput', () => {
    const rules = compileHighlightRules({ ...DEFAULT_HIGHLIGHT_SETTINGS, enabled: true }, null);
    const huge = 'ERROR '.repeat(12_000); // > 65536 chars
    expect(applyAnsiHighlight(huge, rules)).toBe(huge);
  });

  it('detects destructive commands reliably while allowing safe inspection commands', () => {
    expect(isDangerousSnippet('rm -rf /var/data')).toBe(true);
    expect(isDangerousSnippet('sudo mkfs.ext4 /dev/sdb')).toBe(true);
    expect(isDangerousSnippet('kubectl delete pod web-0')).toBe(true);
    expect(isDangerousSnippet('DROP TABLE users;')).toBe(true);
    expect(isDangerousSnippet('sudo reboot')).toBe(true);

    expect(isDangerousSnippet('systemctl status nginx')).toBe(false);
    expect(isDangerousSnippet('tail -n 100 /var/log/nginx/error.log')).toBe(false);
    expect(isDangerousSnippet('df -h && free -m')).toBe(false);
  });

  it('extracts and expands custom snippet mustache & built-in variables', () => {
    const script = 'ssh ${host.username}@${host.address} "journalctl -u {{service:nginx}} -n {{lines:50}}"';
    expect(extractSnippetCustomVars(script)).toEqual([
      { name: 'service', defaultValue: 'nginx' },
      { name: 'lines', defaultValue: '50' },
    ]);
    const expanded = expandSnippetVariables(
      script,
      { hostUsername: 'deploy', hostAddress: '10.0.1.8' },
      { service: 'api-gateway' },
    );
    expect(expanded).toBe('ssh deploy@10.0.1.8 "journalctl -u api-gateway -n 50"');
  });

  it('quotes unsafe POSIX paths safely', () => {
    expect(posixQuotePath('/var/log/app.log')).toBe('/var/log/app.log');
    expect(posixQuotePath("/tmp/my file's.txt")).toBe("'/tmp/my file'\\''s.txt'");
  });

  it('clamps stale zsh PROMPT_SP probes to current pane width', () => {
    const stale = `\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m${' '.repeat(119)}\r \r`;
    const fixed = normalizeStaleZshPromptSp(stale, 60);
    expect(fixed).toBe(`\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m${' '.repeat(59)}\r \r`);
  });
});
