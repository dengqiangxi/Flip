import { describe, expect, it } from 'vitest';
import { inferEnvFromText, inferHostEnv } from './Sidebar';
import type { HostRecord } from '../types';

function makeHost(label: string, tags: string[] = []): HostRecord {
  return {
    id: 'h1',
    label,
    address: '10.0.0.1',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: null,
    sshConfig: {},
    hasProxyPassword: false,
    tags,
    createdAt: '2026-12-19T00:00:00Z',
    updatedAt: '2026-12-19T00:00:00Z',
    lastUsedAt: null,
  };
}

describe('PROD environment detection guards', () => {
  it('classifies prod/prd/online labels and tags as prod', () => {
    expect(inferEnvFromText('prod-api-01')).toBe('prod');
    expect(inferEnvFromText('us-east-prd-db')).toBe('prod');
    expect(inferEnvFromText('online-gateway')).toBe('prod');
    expect(inferHostEnv(makeHost('web-01', ['production']))).toBe('prod');
  });

  it('classifies staging/pre/uat as staging and defaults to dev', () => {
    expect(inferEnvFromText('staging-worker')).toBe('staging');
    expect(inferEnvFromText('pre-release-02')).toBe('staging');
    expect(inferEnvFromText('uat-db')).toBe('staging');
    expect(inferHostEnv(makeHost('sandbox-box', ['dev']))).toBe('dev');
  });
});
