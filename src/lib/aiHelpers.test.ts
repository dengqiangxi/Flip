import { describe, expect, it } from 'vitest';
import { isInsecureRemoteHttpUrl, sanitizeAiCommandForInsert } from './aiHelpers';

describe('sanitizeAiCommandForInsert', () => {
  it('strips trailing CR and LF so commands never auto-execute', () => {
    const plan = sanitizeAiCommandForInsert('ls -la /var/log\r\n\n');
    expect(plan.kind).toBe('single_line');
    expect(plan.text).toBe('ls -la /var/log');
    expect(plan.lineCount).toBe(1);
  });

  it('routes multi-line scripts to paste confirmation instead of raw send', () => {
    const plan = sanitizeAiCommandForInsert('echo one\necho two\n');
    expect(plan.kind).toBe('multi_line_confirm');
    expect(plan.text).toBe('echo one\necho two');
    expect(plan.lineCount).toBe(2);
  });

  it('returns empty plan for whitespace-only input', () => {
    expect(sanitizeAiCommandForInsert('   \n\r ').kind).toBe('empty');
  });
});

describe('isInsecureRemoteHttpUrl', () => {
  it('allows https and strict loopback http URLs', () => {
    expect(isInsecureRemoteHttpUrl('https://api.openai.com/v1')).toBe(false);
    expect(isInsecureRemoteHttpUrl('http://127.0.0.1:11434/v1')).toBe(false);
    expect(isInsecureRemoteHttpUrl('http://localhost:11434/v1')).toBe(false);
    expect(isInsecureRemoteHttpUrl('http://[::1]:8080/v1')).toBe(false);
  });

  it('flags plaintext http to non-loopback hosts', () => {
    expect(isInsecureRemoteHttpUrl('http://api.openai.com/v1')).toBe(true);
    expect(isInsecureRemoteHttpUrl('http://192.168.1.10:8080/v1')).toBe(true);
    expect(isInsecureRemoteHttpUrl('http://localhost.evil.com/v1')).toBe(true);
  });
});
