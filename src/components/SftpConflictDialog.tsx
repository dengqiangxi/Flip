import type { SftpConflictEntry, SftpConflictPolicy } from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function SftpConflictDialog({host, conflicts, t, onChoose}: {
  host?: string;
  conflicts: SftpConflictEntry[];
  t: (key: I18nKey) => string;
  onChoose: (policy: SftpConflictPolicy | null) => void;
}) {
  return (
    <Dialog open role="alertdialog" onClose={() => onChoose(null)}
      ariaLabelledBy="sftp-conflict-transfer-title" cardClassName="modal-card">
      <div className="modal-header">
        <h3 id="sftp-conflict-transfer-title">{t('sftp.conflictModalTitle')}</h3>
      </div>
      <div className="modal-body form-grid">
        <strong>{host}</strong>
        <p>{t('sftp.conflictModalDesc')}</p>
        <div className="diff-list" style={{maxHeight:220}}>
          {conflicts.map(c => (
            <div className="diff-row mono-xs" key={c.sourcePath}>
              <span title={c.destPath}>{c.destPath} ({formatBytes(c.existingSize)})</span>
              <span className="muted-text">→ {c.suggestedRename}</span>
            </div>
          ))}
        </div>
      </div>
      <div className="modal-footer" style={{flexWrap:'wrap',gap:8}}>
        <button type="button" className="btn-ghost" onClick={() => onChoose(null)}>{t('auth.cancel')}</button>
        <button type="button" className="btn-secondary" onClick={() => onChoose('skip')}>{t('sftp.conflictSkip')}</button>
        <button type="button" className="btn-secondary" onClick={() => onChoose('rename')}>{t('sftp.conflictRename')}</button>
        <button type="button" className="btn-danger" onClick={() => onChoose('overwrite')}>{t('sftp.conflictOverwrite')}</button>
      </div>
    </Dialog>
  );
}
