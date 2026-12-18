/**
 * Pure safety helpers for the built-in BYO-Key AI Assistant UI.
 */

export interface SanitizedInsertPlan {
  kind: 'empty' | 'single_line' | 'multi_line_confirm';
  text: string;
  lineCount: number;
  byteLength: number;
}

/**
 * Strip trailing CR/LF characters so an AI-generated command NEVER auto-executes
 * on insertion. Multi-line commands are routed to the Paste Confirmation modal.
 */
export function sanitizeAiCommandForInsert(rawCommand: string): SanitizedInsertPlan {
  const cleaned = rawCommand.replace(/[\r\n]+$/g, '');
  if (!cleaned.trim()) {
    return { kind: 'empty', text: '', lineCount: 0, byteLength: 0 };
  }
  const byteLength = new TextEncoder().encode(cleaned).byteLength;
  if (/[\r\n]/.test(cleaned)) {
    return {
      kind: 'multi_line_confirm',
      text: cleaned,
      lineCount: cleaned.split(/\r?\n/).length,
      byteLength,
    };
  }
  return {
    kind: 'single_line',
    text: cleaned,
    lineCount: 1,
    byteLength,
  };
}

/**
 * Returns true if the URL uses plaintext `http://` targeting a non-loopback host.
 * Mirrors backend `validate_ai_base_url` rules for immediate inline feedback.
 */
export function isInsecureRemoteHttpUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed.toLowerCase().startsWith('http://')) {
    return false;
  }
  return !/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(\/|$)/i.test(trimmed);
}
