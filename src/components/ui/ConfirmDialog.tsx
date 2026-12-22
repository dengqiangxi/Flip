import React, { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import { Dialog } from './Dialog';
import { useAsyncAction } from '../../lib/actionGuard';

export interface ConfirmDialogProps {
  /** Logical open state. */
  open: boolean;
  /** Dialog heading text. */
  title: React.ReactNode;
  /** Warning or explanation message rendered in a `warn-box`. */
  message?: React.ReactNode;
  /** Optional target summary slot (resource name, address, or batch item list). */
  targetSummary?: React.ReactNode;
  /** Label for the confirm action button. */
  confirmLabel: string;
  /** Optional label shown while an async `onConfirm` is in flight. */
  pendingLabel?: string;
  /** Label for the cancel button. */
  cancelLabel: string;
  /** Visual variant for the confirm button (default: 'danger'). */
  variant?: 'danger' | 'primary';
  /** Optional external error message to display. */
  error?: string | null;
  /** Called when the user confirms; may be async. */
  onConfirm: () => Promise<void> | void;
  /** Called when the user cancels via Escape, backdrop click, or Cancel button. */
  onCancel: () => void;
}

/**
 * Shared accessible confirmation modal built on Dialog with `role="alertdialog"`,
 * target summary slot, danger confirm button, async pending lock, and focus restoration.
 */
export const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  open,
  title,
  message,
  targetSummary,
  confirmLabel,
  pendingLabel,
  cancelLabel,
  variant = 'danger',
  error: externalError,
  onConfirm,
  onCancel,
}) => {
  const id = useId();
  const titleId = `confirm-dialog-title-${id}`;
  const descId = `confirm-dialog-desc-${id}`;
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const confirmAction = useAsyncAction({ key: `confirm-${id}` });
  const { clearError } = confirmAction;

  useEffect(() => {
    if (!open) {
      clearError();
    }
  }, [open, clearError]);

  const effectiveError = externalError || confirmAction.error;
  const isPending = confirmAction.pending;

  const handleConfirm = () => {
    void confirmAction.run(async () => {
      await onConfirm();
    });
  };

  return (
    <Dialog
      open={open}
      role="alertdialog"
      onClose={isPending ? undefined : onCancel}
      closeOnBackdrop={!isPending}
      closeOnEscape={!isPending}
      ariaLabelledBy={titleId}
      ariaDescribedBy={message ? descId : undefined}
      cardClassName="modal-card modal-sm"
      initialFocusRef={cancelBtnRef}
    >
      <div className="modal-header">
        <h3 id={titleId}>{title}</h3>
        <button
          type="button"
          className="icon-btn"
          aria-label={cancelLabel}
          disabled={isPending}
          onClick={onCancel}
        >
          <X size={14} />
        </button>
      </div>
      <div className="modal-body form-grid">
        {effectiveError && (
          <div className="err-box" role="alert">
            {effectiveError}
          </div>
        )}
        {message && (
          <div id={descId} className="warn-box">
            {message}
          </div>
        )}
        {targetSummary}
      </div>
      <div className="modal-footer">
        <button
          ref={cancelBtnRef}
          type="button"
          className="btn-ghost"
          disabled={isPending}
          onClick={onCancel}
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          className={variant === 'danger' ? 'btn-danger' : 'btn-primary'}
          disabled={isPending}
          onClick={handleConfirm}
        >
          {isPending ? (pendingLabel ?? confirmLabel) : confirmLabel}
        </button>
      </div>
    </Dialog>
  );
};
