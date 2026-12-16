import React, { useEffect } from 'react';
import type { PasteConfirmation } from '../types';
import type { I18nKey } from '../lib/i18n';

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
      if (e.key === 'Escape') {
        e.preventDefault();
        onCancel();
      } else if (e.key === 'Enter') {
        e.preventDefault();
        onConfirm();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [request, onCancel, onConfirm]);

  if (!request) return null;

  const preview =
    request.text.length > 600 ? `${request.text.slice(0, 600)}\n…` : request.text;

  return (
    <div className="modal-backdrop" onMouseDown={onCancel}>
      <div className="modal-card modal-sm" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{t('paste.title')}</h3>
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
      </div>
    </div>
  );
};
