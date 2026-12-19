const LEGACY_BATCH_HISTORY_KEY = 'flip.batchCommandHistory.v1';
const SNIPPET_VARS_PREFIX = 'flip.snippetVars.';
const PRIVACY_CLEANUP_MARKER_KEY = 'flip.privacyCleanup.v2';

const EXACT_SENSITIVE_VAR_TOKENS = new Set([
  'pass',
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'key',
  'apikey',
  'auth',
  'cookie',
  'credential',
  'credentials',
  'passphrase',
  'private',
  'bearer',
  'jwt',
]);

/** Mirror of `flip_core::redact::is_sensitive_var_name` for immediate UI masking & persistence blocking. */
export function isSensitiveSnippetVarName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  if (!lower) return false;
  const tokens = lower.split(/[^a-z0-9]+/).filter(Boolean);
  if (tokens.some((t) => EXACT_SENSITIVE_VAR_TOKENS.has(t))) {
    return true;
  }
  return (
    lower.includes('password') ||
    lower.includes('passwd') ||
    lower.includes('passphrase') ||
    lower.includes('secret') ||
    lower.includes('token') ||
    lower.includes('apikey') ||
    lower.includes('api_key') ||
    lower.includes('access_key') ||
    lower.includes('private_key') ||
    lower.includes('credential') ||
    lower.includes('cookie') ||
    lower.endsWith('pass') ||
    lower.endsWith('pwd') ||
    lower.endsWith('key')
  );
}

/** Fast client-side check for secret-like values before touching `localStorage` (backed by Rust `redactCheckText`). */
export function looksLikeSecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('${secret:') && trimmed.endsWith('}')) return false;
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(trimmed)) return true;
  if (/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(trimmed)) return true;
  if (/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/.test(trimmed)) return true;
  if (/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/.test(trimmed)) return true;
  if (/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b/.test(trimmed)) {
    return true;
  }
  if (/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/.test(trimmed)) {
    return true;
  }
  if (/(?:https?|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps|ftp|sftp):\/\/[^:@/\s"']+:[^@/\s"']+@/i.test(trimmed)) {
    return true;
  }
  if (/\b(?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token|Digest)\s+\S+/i.test(trimmed)) {
    return true;
  }
  if (/\b(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|MYSQL_PWD|PGPASSWORD)\s*[:=]\s*\S+/i.test(trimmed)) {
    return true;
  }
  return false;
}

/** Filter a snippet variable map down to non-sensitive entries safe for local convenience memory. */
export function filterPersistableSnippetVars(
  values: Record<string, string>,
): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const [k, v] of Object.entries(values)) {
    if (typeof v !== 'string') continue;
    if (isSensitiveSnippetVarName(k)) continue;
    if (looksLikeSecretValue(v)) continue;
    safe[k] = v;
  }
  return safe;
}

/**
 * One-time migration cleanup (v0.2 M3):
 * 1) Permanently removes legacy plaintext `flip.batchCommandHistory.v1` from `localStorage`.
 * 2) Scrubs sensitive variable names and secret-like values from existing `flip.snippetVars.*` entries.
 */
export function runLegacyPrivacyStorageCleanup(
  storage: Storage | null = typeof window !== 'undefined' ? window.localStorage : null,
): { removedBatchHistory: boolean; sanitizedSnippetKeys: number } {
  if (!storage) return { removedBatchHistory: false, sanitizedSnippetKeys: 0 };
  let removedBatchHistory = false;
  let sanitizedSnippetKeys = 0;

  try {
    if (storage.getItem(LEGACY_BATCH_HISTORY_KEY) !== null) {
      storage.removeItem(LEGACY_BATCH_HISTORY_KEY);
      removedBatchHistory = true;
    }

    if (storage.getItem(PRIVACY_CLEANUP_MARKER_KEY) !== 'done') {
      const keys: string[] = [];
      for (let i = 0; i < storage.length; i += 1) {
        const k = storage.key(i);
        if (k && k.startsWith(SNIPPET_VARS_PREFIX)) {
          keys.push(k);
        }
      }
      for (const key of keys) {
        const raw = storage.getItem(key);
        if (!raw) continue;
        try {
          const parsed = JSON.parse(raw) as unknown;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            storage.removeItem(key);
            sanitizedSnippetKeys += 1;
            continue;
          }
          const orig = parsed as Record<string, string>;
          const safe = filterPersistableSnippetVars(orig);
          const origCount = Object.keys(orig).length;
          const safeCount = Object.keys(safe).length;
          if (safeCount === 0) {
            storage.removeItem(key);
            if (origCount > 0) sanitizedSnippetKeys += 1;
          } else if (safeCount < origCount) {
            storage.setItem(key, JSON.stringify(safe));
            sanitizedSnippetKeys += 1;
          }
        } catch {
          storage.removeItem(key);
          sanitizedSnippetKeys += 1;
        }
      }
      storage.setItem(PRIVACY_CLEANUP_MARKER_KEY, 'done');
    }
  } catch {
    // Ignore storage access/quota errors
  }

  return { removedBatchHistory, sanitizedSnippetKeys };
}
