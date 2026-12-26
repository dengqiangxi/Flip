import { describe, expect, it } from 'vitest';
import type { HostRecord } from '../types';
import { matchSavedHostForSshUrl, parseSshUrl } from './sshUrl';

const makeHost = (overrides: Partial<HostRecord>): HostRecord =>
  ({
    id: 'h1',
    label: 'Prod Web',
    address: '10.0.0.5',
    port: 22,
    sshConfig: { username: 'deploy' },
    ...overrides,
  }) as HostRecord;

describe('parseSshUrl', () => {
  it('parses standard ssh://user@host:port and IPv6 URLs', () => {
    expect(parseSshUrl('ssh://deploy@10.0.0.5:2222')).toEqual({
      raw: 'ssh://deploy@10.0.0.5:2222',
      hostname: '10.0.0.5',
      port: 2222,
      username: 'deploy',
    });

    expect(parseSshUrl('SSH://prod.example.com')).toEqual({
      raw: 'SSH://prod.example.com',
      hostname: 'prod.example.com',
      port: 22,
      username: undefined,
    });

    expect(parseSshUrl('ssh://root@[::1]:2200')).toEqual({
      raw: 'ssh://root@[::1]:2200',
      hostname: '::1',
      port: 2200,
      username: 'root',
    });
  });

  it('rejects embedded passwords, shell injection, option injection, and invalid ports', () => {
    expect(parseSshUrl('ssh://user:secret@example.com')).toBeNull();
    expect(parseSshUrl('ssh://-oProxyCommand=id@example.com')).toBeNull();
    expect(parseSshUrl('ssh://-oProxyCommand=id')).toBeNull();
    expect(parseSshUrl('ssh://host.com;rm -rf /')).toBeNull();
    expect(parseSshUrl('ssh://host.com:70000')).toBeNull();
    expect(parseSshUrl('https://example.com')).toBeNull();
    expect(parseSshUrl('ssh://user@host\nid')).toBeNull();
  });

  it('matches saved host inventory accurately', () => {
    const hosts = [
      makeHost({ id: 'h1', address: '10.0.0.5', port: 22, sshConfig: { username: 'deploy' } }),
      makeHost({ id: 'h2', address: '10.0.0.5', port: 22, sshConfig: { username: 'root' } }),
    ];
    const parsed = parseSshUrl('ssh://root@10.0.0.5')!;
    expect(matchSavedHostForSshUrl(parsed, hosts)?.id).toBe('h2');

    const ambiguous = parseSshUrl('ssh://10.0.0.5')!;
    expect(matchSavedHostForSshUrl(ambiguous, hosts)).toBeNull();
  });
});
