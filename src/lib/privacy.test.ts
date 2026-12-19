import { describe, expect, it } from 'vitest';
import {
  filterPersistableSnippetVars,
  isSensitiveSnippetVarName,
  looksLikeSecretValue,
  runLegacyPrivacyStorageCleanup,
} from './privacy';

class MemoryStorage implements Storage {
  private map = new Map<string, string>();
  get length(): number {
    return this.map.size;
  }
  clear(): void {
    this.map.clear();
  }
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  key(index: number): string | null {
    return Array.from(this.map.keys())[index] ?? null;
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
}

describe('privacy helpers (v0.2 M3)', () => {
  it('classifies sensitive snippet variable names accurately', () => {
    expect(isSensitiveSnippetVarName('password')).toBe(true);
    expect(isSensitiveSnippetVarName('db_pass')).toBe(true);
    expect(isSensitiveSnippetVarName('apiKey')).toBe(true);
    expect(isSensitiveSnippetVarName('auth_token')).toBe(true);
    expect(isSensitiveSnippetVarName('SSH_KEY')).toBe(true);
    expect(isSensitiveSnippetVarName('namespace')).toBe(false);
    expect(isSensitiveSnippetVarName('service')).toBe(false);
    expect(isSensitiveSnippetVarName('keyboard_layout')).toBe(false);
  });

  it('detects secret-like values while allowing vault references', () => {
    expect(looksLikeSecretValue('sk-proj-abcdefghijklmnopqrstuvwxyz123456')).toBe(true);
    const syntheticStripeKey = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWxYz1234567890'].join('_');
    expect(looksLikeSecretValue(syntheticStripeKey)).toBe(true);
    expect(looksLikeSecretValue('postgres://admin:S3cr3t@db.internal:5432/app')).toBe(true);
    expect(looksLikeSecretValue('-----BEGIN OPENSSH PRIVATE KEY-----\nabc')).toBe(true);
    expect(looksLikeSecretValue('${secret:DB_PASSWORD}')).toBe(false);
    expect(looksLikeSecretValue('default')).toBe(false);
  });

  it('filters sensitive names and secret-like values from persisted snippet vars', () => {
    const out = filterPersistableSnippetVars({
      namespace: 'payments',
      db_pass: 'hunter2',
      arg1: 'ghp_1234567890abcdefghijklmnopqrstuvwx',
      vaultRef: '${secret:MY_TOKEN}',
    });
    expect(out).toEqual({
      namespace: 'payments',
      vaultRef: '${secret:MY_TOKEN}',
    });
  });

  it('cleans up legacy batch history and scrubs sensitive snippet vars once', () => {
    const st = new MemoryStorage();
    st.setItem('flip.batchCommandHistory.v1', JSON.stringify(['export TOKEN=abc', 'ls']));
    st.setItem(
      'flip.snippetVars.s1',
      JSON.stringify({ namespace: 'prod', db_password: 'secret', raw: 'AKIAIOSFODNN7EXAMPLE' }),
    );
    st.setItem('flip.snippetVars.s2', JSON.stringify({ api_token: 'xyz' }));

    const report = runLegacyPrivacyStorageCleanup(st);
    expect(report.removedBatchHistory).toBe(true);
    expect(report.sanitizedSnippetKeys).toBe(2);
    expect(st.getItem('flip.batchCommandHistory.v1')).toBeNull();
    expect(JSON.parse(st.getItem('flip.snippetVars.s1')!)).toEqual({ namespace: 'prod' });
    expect(st.getItem('flip.snippetVars.s2')).toBeNull();
  });
});
