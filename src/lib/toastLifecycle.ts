import type { ToastMessage } from '../components/ui/Controls';

export const MAX_VISIBLE_TOASTS = 5;

export function getToastTimeoutMs(tone: ToastMessage['tone'] = 'info'): number | null {
  switch (tone) {
    case 'danger':
      return null;
    case 'warn':
      return 6000;
    case 'ok':
    case 'info':
    default:
      return 3200;
  }
}

/**
 * Appends a new toast while capping the visible stack at `maxVisible` items.
 * When eviction is required, evicts the oldest non-danger toast first so
 * persistent operational errors are not pushed off-screen by routine info toasts.
 */
export function enqueueToast(
  current: ToastMessage[],
  next: ToastMessage,
  maxVisible: number = MAX_VISIBLE_TOASTS,
): ToastMessage[] {
  const combined = [...current, next];
  if (combined.length <= maxVisible) {
    return combined;
  }
  const result = [...combined];
  while (result.length > maxVisible) {
    // Only consider existing items (before the newly appended toast) for eviction
    const evictableLimit = result.length - 1;
    let evictIdx = -1;
    for (let i = 0; i < evictableLimit; i++) {
      if (result[i].tone !== 'danger') {
        evictIdx = i;
        break;
      }
    }
    if (evictIdx === -1) {
      evictIdx = 0;
    }
    result.splice(evictIdx, 1);
  }
  return result;
}
