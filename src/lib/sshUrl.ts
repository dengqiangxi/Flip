import type { HostRecord } from '../types';

export interface ParsedSshUrl {
  raw: string;
  hostname: string;
  port: number;
  username?: string;
}

const MAX_SSH_URL_LEN = 512;
const DISALLOWED_CHARS = /[\x00-\x1f\x7f\s;&|`$<>\\'"()]/;
const VALID_USERNAME = /^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$/;
const VALID_HOSTNAME = /^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/;
const VALID_IPV6 = /^[0-9A-Fa-f:.%]{2,64}$/;

/**
 * Strictly parses an external `ssh://[user@]host[:port][/...]` URL.
 * Rejects embedded passwords, control characters, whitespace, shell metacharacters,
 * and leading-dash hostnames/usernames (preventing SSH option injection).
 */
export function parseSshUrl(raw: string): ParsedSshUrl | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_SSH_URL_LEN) return null;
  if (DISALLOWED_CHARS.test(trimmed)) return null;
  if (!/^ssh:\/\//i.test(trimmed)) return null;

  let parsed: URL;
  try {
    parsed = new URL(`http://${trimmed.slice(6)}`);
  } catch {
    return null;
  }

  if (parsed.password) return null;

  let username: string | undefined;
  if (parsed.username) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(parsed.username);
    } catch {
      return null;
    }
    if (!VALID_USERNAME.test(decoded)) return null;
    username = decoded;
  }

  let hostname = parsed.hostname;
  if (!hostname) return null;
  const isBracketedV6 = hostname.startsWith('[') && hostname.endsWith(']');
  if (isBracketedV6) {
    hostname = hostname.slice(1, -1);
    if (!VALID_IPV6.test(hostname) || !hostname.includes(':')) return null;
  } else if (hostname.includes(':')) {
    if (!VALID_IPV6.test(hostname)) return null;
  } else if (!VALID_HOSTNAME.test(hostname)) {
    return null;
  }

  let port = 22;
  if (parsed.port) {
    const n = Number(parsed.port);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return null;
    port = n;
  }

  return {
    raw: trimmed,
    hostname,
    port,
    username,
  };
}

/**
 * Matches a parsed `ssh://` URL against saved hosts in Flip's inventory.
 * Prefers exact `(address, port, sshConfig.username)` match; falls back to
 * `(address, port)` only when there is a single unambiguous host entry.
 */
export function matchSavedHostForSshUrl(
  parsed: ParsedSshUrl,
  hosts: HostRecord[],
): HostRecord | null {
  const targetHost = parsed.hostname.toLowerCase();
  const candidates = hosts.filter(
    (h) => h.address.trim().toLowerCase() === targetHost && (h.port || 22) === parsed.port,
  );
  if (candidates.length === 0) return null;
  if (parsed.username) {
    const exact = candidates.find(
      (h) => (h.sshConfig?.username || '').trim() === parsed.username,
    );
    if (exact) return exact;
  }
  return candidates.length === 1 ? candidates[0] : null;
}
