import { describe, expect, it } from 'vitest';
import { inferEnvFromText, inferHostEnv } from './Sidebar';
import type { HostEnvironment, HostRecord } from '../types';

function makeHost(
  label: string,
  tags: string[] = [],
  opts?: { environment?: HostEnvironment | null; effectiveEnvironment?: HostEnvironment },
): HostRecord {
  return {
    id: 'h1',
    label,
    address: '10.0.0.1',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: null,
    sshConfig: {},
    environment: opts?.environment ?? null,
    effectiveEnvironment: opts?.effectiveEnvironment,
    hasProxyPassword: false,
    tags,
    createdAt: '2026-12-19T00:00:00Z',
    updatedAt: '2026-12-19T00:00:00Z',
    lastUsedAt: null,
  };
}

describe('PROD environment detection guards (v0.2 M2)', () => {
  it('uses word boundaries and Chinese production terms without misclassifying product-test', () => {
    expect(inferEnvFromText('prod-api-01')).toBe('prod');
    expect(inferEnvFromText('us-east-prd-db')).toBe('prod');
    expect(inferEnvFromText('online-gateway')).toBe('prod');
    expect(inferEnvFromText('生产服务器01')).toBe('prod');
    expect(inferEnvFromText('正式环境-支付')).toBe('prod');
    expect(inferEnvFromText('product-test')).toBe('dev');
    expect(inferEnvFromText('web-01')).toBe('unknown');
  });

  it('classifies staging/pre/uat as staging and unmatched as unknown', () => {
    expect(inferEnvFromText('staging-worker')).toBe('staging');
    expect(inferEnvFromText('pre-release-02')).toBe('staging');
    expect(inferEnvFromText('uat-db')).toBe('staging');
    expect(inferEnvFromText('sandbox-box dev')).toBe('dev');
    expect(inferEnvFromText('generic-node-09')).toBe('unknown');
  });

  it('prefers authoritative effectiveEnvironment / environment on saved hosts', () => {
    expect(
      inferHostEnv(makeHost('web-01', [], { effectiveEnvironment: 'prod' })),
    ).toBe('prod');
    expect(
      inferHostEnv(makeHost('prod-looking-name', ['prod'], { effectiveEnvironment: 'dev' })),
    ).toBe('dev');
    expect(inferHostEnv(makeHost('prod-unclassified', ['prod']))).toBe('unknown');
  });
});
