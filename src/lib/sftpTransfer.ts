import type { SftpConflictPolicy, SftpTransferProgress } from '../types';
import { sftpCheckConflicts, sftpDownloadPath, sftpUploadPath } from './ipc';

type Direction = SftpTransferProgress['direction'];

export function checkTransfer(id: string, direction: Direction, paths: string[], destDir: string) {
  return sftpCheckConflicts(id, direction, paths.map((sourcePath) => ({ sourcePath, destDir })));
}

export async function transferBatch(
  id: string, direction: Direction, paths: string[], destDir: string, conflictPolicy: SftpConflictPolicy,
  options?: { allowNonAtomicFallback?: boolean; allowOwnershipChange?: boolean },
) {
  let files = 0, dirs = 0, skipped = 0, failed = 0;
  let cancelled = false;
  let firstError = '';
  for (const path of paths) {
    const result = direction === 'upload'
      ? await sftpUploadPath(id, path, destDir, {
          conflictPolicy,
          allowNonAtomicFallback: options?.allowNonAtomicFallback ?? false,
          allowOwnershipChange: options?.allowOwnershipChange ?? false,
        })
      : await sftpDownloadPath(id, path, destDir, conflictPolicy);
    files += result.filesTransferred;
    dirs += result.dirsCreated;
    skipped += result.skipped;
    failed += result.failedCount || (['failed', 'partial_completed'].includes(result.outcome) ? 1 : 0);
    const failure = result.failures?.[0];
    if (!firstError && failure) firstError = failure.path + ': ' + failure.error;
    if (result.cancelled || result.outcome === 'cancelled') {
      cancelled = true;
      break;
    }
  }
  const op = direction === 'upload' ? 'Upload' : 'Download';
  const level = failed ? 'danger' : cancelled || skipped ? 'warn' : 'ok';
  const status = cancelled ? ' cancelled' : failed ? (files || dirs ? ' partially completed' : ' failed') : 'ed';
  const detail = [files + ' file(s)', dirs && dirs + ' folder(s)', skipped && skipped + ' skipped',
    failed && failed + ' failed', firstError].filter(Boolean).join(', ');
  return {level, message: op + status + ' ' + detail + ' → ' + destDir} as const;
}

export function recordTransfer(prev: Record<string, SftpTransferProgress>, progress: SftpTransferProgress) {
  const next = { ...prev, [progress.transferId]: progress };
  if (progress.status === 'running') return next;
  // Keep the live transfers and the latest attempt for each resume checkpoint.
  let recent = 0;
  const checkpoints = new Set<string>();
  for (const item of Object.values(next).reverse()) {
    if (item.status === 'running') continue;
    if (item.resumable && item.checkpointId && !checkpoints.has(item.checkpointId)) {
      checkpoints.add(item.checkpointId);
      continue;
    }
    if (++recent > 12) delete next[item.transferId];
  }
  return next;
}
