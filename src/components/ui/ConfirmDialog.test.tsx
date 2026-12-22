// @vitest-environment jsdom
import React, { useState } from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfirmDialog } from './ConfirmDialog';
import { overlayStack } from '../../lib/overlayStack';

afterEach(() => {
  cleanup();
  overlayStack.clear();
});

describe('ConfirmDialog', () => {
  it('renders alertdialog semantics with target summary and aborts safely on Escape or Cancel', () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();

    render(
      <ConfirmDialog
        open
        title="Confirm Delete"
        message="This action cannot be undone."
        targetSummary={<div data-testid="target-summary">prod-api-01 (10.0.0.12:22)</div>}
        confirmLabel="Delete"
        cancelLabel="Cancel"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />,
    );

    const dialog = screen.getByRole('alertdialog');
    expect(dialog).toBeTruthy();
    expect(screen.getByTestId('target-summary').textContent).toBe('prod-api-01 (10.0.0.12:22)');

    // Pressing Escape calls onCancel, never onConfirm
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onConfirm).not.toHaveBeenCalled();

    // Clicking Cancel calls onCancel, never onConfirm
    fireEvent.click(screen.getByText('Cancel'));
    expect(onCancel).toHaveBeenCalledTimes(2);
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it('locks buttons during async confirm, ignores duplicate clicks, and restores focus on close', async () => {
    let resolveConfirm!: () => void;
    const onConfirm = vi.fn(
      () =>
        new Promise<void>((res) => {
          resolveConfirm = res;
        }),
    );

    const Harness: React.FC = () => {
      const [open, setOpen] = useState(false);
      return (
        <div>
          <button type="button" onClick={() => setOpen(true)}>
            Delete Host
          </button>
          <ConfirmDialog
            open={open}
            title="Confirm Delete"
            message="Irreversible delete"
            confirmLabel="Delete"
            pendingLabel="Deleting…"
            cancelLabel="Cancel"
            onCancel={() => setOpen(false)}
            onConfirm={async () => {
              await onConfirm();
              setOpen(false);
            }}
          />
        </div>
      );
    };

    render(<Harness />);
    const trigger = screen.getByText('Delete Host');
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    fireEvent.click(trigger);
    const confirmBtn = screen.getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
    const cancelBtns = screen.getAllByRole('button', { name: 'Cancel' }) as HTMLButtonElement[];

    // Click confirm twice rapidly
    act(() => {
      fireEvent.click(confirmBtn);
      fireEvent.click(confirmBtn);
    });

    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(confirmBtn.disabled).toBe(true);
    expect(cancelBtns.length).toBeGreaterThanOrEqual(2);
    for (const btn of cancelBtns) {
      expect(btn.disabled).toBe(true);
    }
    expect(confirmBtn.textContent).toBe('Deleting…');

    // Escape should be blocked while async confirm is pending
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByRole('alertdialog')).toBeTruthy();

    await act(async () => {
      resolveConfirm();
    });

    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('displays error message inline when async confirm rejects', async () => {
    const onConfirm = vi.fn().mockRejectedValue({ detail: 'Permission denied' });
    const onCancel = vi.fn();

    render(
      <ConfirmDialog
        open
        title="Confirm Delete"
        message="Irreversible delete"
        confirmLabel="Delete"
        cancelLabel="Cancel"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />,
    );

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    });

    expect(screen.getByRole('alert').textContent).toContain('Permission denied');
    expect(onCancel).not.toHaveBeenCalled();
  });
});
