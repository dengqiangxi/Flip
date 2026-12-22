import React, { useEffect } from 'react';
import type { PasteConfirmation } from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog } from './ui/Dialog';

interface PasteConfirmModalProps {
  request: PasteConfirmation | null;
  t: (key: I18nKey) => string;
  onCancel: () => void;
  onConfirm: () => void;
}

export const PasteConfirmModal: React.FC<PasteConfirmModalProps> = ({
  request,
  t,
  onCancel,
  onConfirm,
}) => {
  useEffect(() => {
    if (!request) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        onConfirm();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [request, onConfirm]);

  if (!request) return null;

  const preview =
    request.text.length > 600 ? `${request.text.slice(0, 600)}\n…` : request.text;

  return (
    <Dialog
      open
      role="alertdialog"
      onClose={onCancel}
      ariaLabelledBy="paste-confirm-title"
      cardClassName="modal-card modal-sm"
    >
        <div className="modal-header">
          <h3 id="paste-confirm-title">{t('paste.title')}</h3>
        </div>
        <div className="modal-body">
          <p className="muted-text">{t('paste.desc')}</p>
          <div className="paste-meta-row">
            <span>
              {t('paste.lines')}: <strong>{request.lineCount}</strong>
            </span>
            <span>
              {t('paste.bytes')}: <strong>{request.byteLength}</strong>
            </span>
            {request.bracketed && (
              <span className="tag-pill">{t('paste.bracketed')}</span>
            )}
          </div>
          <pre className="paste-preview">{preview}</pre>
        </div>
        <div className="modal-footer">
          <button className="btn-ghost" onClick={onCancel}>
            {t('paste.cancel')}
          </button>
          <button className="btn-primary" onClick={onConfirm}>
            {t('paste.confirm')}
          </button>
        </div>
    </Dialog>
  );
};
