import React, { useId, useRef } from 'react';
import { AlertTriangle } from 'lucide-react';
import { Dialog } from './ui/Dialog';

export interface ConfirmActionCheckbox {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

export interface ConfirmActionModalProps {
  open: boolean;
  title: string;
  description?: string;
  items?: string[];
  confirmLabel: string;
  cancelLabel: string;
  tone?: 'danger' | 'primary';
  busy?: boolean;
  checkbox?: ConfirmActionCheckbox;
  onCancel: () => void;
  onConfirm: () => void | Promise<void>;
}

export const ConfirmActionModal: React.FC<ConfirmActionModalProps> = ({
  open,
  title,
  description,
  items,
  confirmLabel,
  cancelLabel,
  tone = 'danger',
  busy = false,
  checkbox,
  onCancel,
  onConfirm,
}) => {
  const titleId = useId();
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);

  return (
    <Dialog
      open={open}
      role="alertdialog"
      onClose={busy ? undefined : onCancel}
      closeOnBackdrop={!busy}
      closeOnEscape={!busy}
      ariaLabelledBy={titleId}
      initialFocusRef={cancelBtnRef}
      cardClassName="modal-card modal-sm"
    >
      <div className="modal-header">
        <h3 id={titleId}>{title}</h3>
      </div>
      <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {description && (
          <p className="muted-text" style={{ margin: 0, fontSize: 12.5 }}>
            {description}
          </p>
        )}
        {items && items.length > 0 && (
          <div className="warn-box mono-xs confirm-warn-list">
            {items.map((item, idx) => (
              <div key={`${idx}-${item}`} className="confirm-warn-item">
                <AlertTriangle size={13} className="confirm-warn-icon" aria-hidden="true" />
                <span>{item}</span>
              </div>
            ))}
          </div>
        )}
        {checkbox && (
          <label className="check-row" style={{ fontSize: 12 }}>
            <input
              type="checkbox"
              checked={checkbox.checked}
              disabled={busy}
              onChange={(e) => checkbox.onChange(e.target.checked)}
            />
            <span>{checkbox.label}</span>
          </label>
        )}
      </div>
      <div className="modal-footer" style={{ justifyContent: 'space-between' }}>
        <button
          ref={cancelBtnRef}
          type="button"
          className="btn-secondary"
          disabled={busy}
          onClick={onCancel}
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          className={tone === 'danger' ? 'btn-danger' : 'btn-primary'}
          disabled={busy}
          onClick={() => void onConfirm()}
        >
          {confirmLabel}
        </button>
      </div>
    </Dialog>
  );
};
