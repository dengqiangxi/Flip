export interface WebglPoolClient {
  id: string;
  isVisible: () => boolean;
  /** Attempt to attach a WebGL renderer. Return `true` on success. */
  attach: () => boolean;
  /** Dispose the WebGL renderer and fall back cleanly to DOM. */
  detach: () => void;
}

export interface WebglContextPoolOptions {
  maxContexts?: number;
  hideReleaseDelayMs?: number;
  recoveryBackoffMs?: number[];
  stableResetMs?: number;
}

interface PoolEntry {
  client: WebglPoolClient;
  attached: boolean;
  lastUsedSeq: number;
  hideTimer: ReturnType<typeof setTimeout> | null;
  recoveryTimer: ReturnType<typeof setTimeout> | null;
  stableTimer: ReturnType<typeof setTimeout> | null;
  consecutiveLosses: number;
  permanentlyDisabled: boolean;
}

const DEFAULT_MAX_CONTEXTS = 6;
const DEFAULT_HIDE_RELEASE_MS = 1500;
const DEFAULT_RECOVERY_BACKOFF_MS = [250, 750, 2000, 5000];
const DEFAULT_STABLE_RESET_MS = 10_000;

/**
 * Global LRU pool for xterm WebGL contexts.
 *
 * - Caps concurrent WebGL contexts (`maxContexts = 6`) so WKWebView/Chromium never
 *   silently kills active terminal canvases.
 * - Releases hidden panes after `hideReleaseDelayMs` (1.5s) and reattaches on visibility.
 * - Recovers from `onContextLoss` with exponential backoff instead of permanently locking
 *   a pane onto the DOM renderer.
 */
export class WebglContextPool {
  private readonly maxContexts: number;
  private readonly hideReleaseDelayMs: number;
  private readonly recoveryBackoffMs: number[];
  private readonly stableResetMs: number;
  private readonly entries = new Map<string, PoolEntry>();
  private seq = 0;

  constructor(opts: WebglContextPoolOptions = {}) {
    this.maxContexts = Math.max(1, opts.maxContexts ?? DEFAULT_MAX_CONTEXTS);
    this.hideReleaseDelayMs = Math.max(0, opts.hideReleaseDelayMs ?? DEFAULT_HIDE_RELEASE_MS);
    this.recoveryBackoffMs = opts.recoveryBackoffMs ?? DEFAULT_RECOVERY_BACKOFF_MS;
    this.stableResetMs = Math.max(100, opts.stableResetMs ?? DEFAULT_STABLE_RESET_MS);
  }

  private clearTimers(entry: PoolEntry): void {
    if (entry.hideTimer !== null) {
      clearTimeout(entry.hideTimer);
      entry.hideTimer = null;
    }
    if (entry.recoveryTimer !== null) {
      clearTimeout(entry.recoveryTimer);
      entry.recoveryTimer = null;
    }
    if (entry.stableTimer !== null) {
      clearTimeout(entry.stableTimer);
      entry.stableTimer = null;
    }
  }

  register(client: WebglPoolClient): () => void {
    const existing = this.entries.get(client.id);
    if (existing) {
      this.unregister(client.id);
    }
    const entry: PoolEntry = {
      client,
      attached: false,
      lastUsedSeq: ++this.seq,
      hideTimer: null,
      recoveryTimer: null,
      stableTimer: null,
      consecutiveLosses: 0,
      permanentlyDisabled: false,
    };
    this.entries.set(client.id, entry);
    return () => this.unregister(client.id);
  }

  unregister(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    this.clearTimers(entry);
    if (entry.attached) {
      entry.attached = false;
      try {
        entry.client.detach();
      } catch {
        // ignore cleanup errors
      }
    }
    this.entries.delete(id);
  }

  touch(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    entry.lastUsedSeq = ++this.seq;
  }

  markVisible(id: string): boolean {
    const entry = this.entries.get(id);
    if (!entry) return false;
    entry.lastUsedSeq = ++this.seq;
    if (entry.hideTimer !== null) {
      clearTimeout(entry.hideTimer);
      entry.hideTimer = null;
    }
    if (entry.attached) return true;
    if (entry.permanentlyDisabled) return false;
    if (entry.recoveryTimer !== null) {
      clearTimeout(entry.recoveryTimer);
      entry.recoveryTimer = null;
    }
    return this.attachEntry(entry);
  }

  markHidden(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    if (entry.recoveryTimer !== null) {
      clearTimeout(entry.recoveryTimer);
      entry.recoveryTimer = null;
    }
    if (!entry.attached) return;
    if (entry.hideTimer !== null) return;
    entry.hideTimer = setTimeout(() => {
      entry.hideTimer = null;
      const current = this.entries.get(id);
      if (!current || current !== entry || !current.attached) return;
      if (current.client.isVisible()) return;
      this.detachEntry(current);
    }, this.hideReleaseDelayMs);
  }

  notifyContextLost(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    if (entry.stableTimer !== null) {
      clearTimeout(entry.stableTimer);
      entry.stableTimer = null;
    }
    if (entry.hideTimer !== null) {
      clearTimeout(entry.hideTimer);
      entry.hideTimer = null;
    }
    if (entry.recoveryTimer !== null) {
      clearTimeout(entry.recoveryTimer);
      entry.recoveryTimer = null;
    }
    entry.attached = false;

    const attemptIdx = entry.consecutiveLosses;
    entry.consecutiveLosses += 1;
    if (attemptIdx >= this.recoveryBackoffMs.length) {
      entry.permanentlyDisabled = true;
      return;
    }
    const delay = this.recoveryBackoffMs[attemptIdx];
    entry.recoveryTimer = setTimeout(() => {
      entry.recoveryTimer = null;
      const current = this.entries.get(id);
      if (!current || current !== entry || current.attached || current.permanentlyDisabled) return;
      if (!current.client.isVisible()) return;
      this.attachEntry(current);
    }, delay);
  }

  getActiveCount(): number {
    let count = 0;
    for (const entry of this.entries.values()) {
      if (entry.attached) count += 1;
    }
    return count;
  }

  isAttached(id: string): boolean {
    return this.entries.get(id)?.attached ?? false;
  }

  private detachEntry(entry: PoolEntry): void {
    if (entry.stableTimer !== null) {
      clearTimeout(entry.stableTimer);
      entry.stableTimer = null;
    }
    if (!entry.attached) return;
    entry.attached = false;
    try {
      entry.client.detach();
    } catch {
      // ignore detach errors
    }
  }

  private evictLruIfNeeded(excludeId: string): void {
    while (this.getActiveCount() >= this.maxContexts) {
      // Prefer evicting hidden attached entries first, then oldest LRU visible entry.
      let victim: PoolEntry | null = null;
      let victimVisible = true;
      for (const candidate of this.entries.values()) {
        if (!candidate.attached || candidate.client.id === excludeId) continue;
        const candVisible = candidate.client.isVisible();
        if (!victim) {
          victim = candidate;
          victimVisible = candVisible;
          continue;
        }
        if (victimVisible && !candVisible) {
          victim = candidate;
          victimVisible = false;
        } else if (victimVisible === candVisible && candidate.lastUsedSeq < victim.lastUsedSeq) {
          victim = candidate;
        }
      }
      if (!victim) break;
      this.detachEntry(victim);
    }
  }

  private attachEntry(entry: PoolEntry): boolean {
    this.evictLruIfNeeded(entry.client.id);
    let ok = false;
    try {
      ok = entry.client.attach();
    } catch {
      ok = false;
    }
    entry.attached = ok;
    if (ok) {
      if (entry.stableTimer !== null) {
        clearTimeout(entry.stableTimer);
      }
      entry.stableTimer = setTimeout(() => {
        entry.stableTimer = null;
        if (entry.attached) {
          entry.consecutiveLosses = 0;
        }
      }, this.stableResetMs);
    }
    return ok;
  }
}

export const sharedWebglContextPool = new WebglContextPool();
