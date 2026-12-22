// @vitest-environment jsdom
import React, { useState } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Dialog, Drawer } from './Dialog';
import { overlayStack } from '../../lib/overlayStack';

afterEach(() => {
  cleanup();
  overlayStack.clear();
});

describe('Dialog and Drawer primitives (ARIA semantics & animated presence)', () => {
  it('renders Dialog with role="dialog", aria-modal="true", aria-labelledby, and preserved CSS classes', () => {
    const html = renderToStaticMarkup(
      <Dialog
        open
        ariaLabelledBy="settings-title"
        cardClassName="modal-card modal-settings-2col"
      >
        <h3 id="settings-title">Settings</h3>
      </Dialog>,
    );

    expect(html).toContain('class="modal-backdrop"');
    expect(html).toContain('class="modal-card modal-settings-2col"');
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-labelledby="settings-title"');
    expect(html).toContain('tabindex="-1"');
  });

  it('renders alertdialog role for critical confirmation dialogs', () => {
    const html = renderToStaticMarkup(
      <Dialog
        open
        role="alertdialog"
        ariaLabel="Confirm production broadcast"
        cardClassName="modal-card modal-sm"
      >
        <p>Warning</p>
      </Dialog>,
    );

    expect(html).toContain('role="alertdialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-label="Confirm production broadcast"');
  });

  it('renders nothing when closed and not exiting', () => {
    const html = renderToStaticMarkup(
      <Dialog open={false} ariaLabel="Closed">
        Hidden
      </Dialog>,
    );
    expect(html).toBe('');
  });

  it('freezes interactions and omits aria-modal during exiting animation phase', () => {
    const html = renderToStaticMarkup(
      <Dialog
        open={false}
        externalPhase="exiting"
        ariaLabel="Exiting modal"
        backdropClassName="palette-backdrop"
        cardClassName="palette-card"
      >
        Content
      </Dialog>,
    );

    expect(html).toContain('class="modal-backdrop palette-backdrop anim-modal-backdrop is-exiting"');
    expect(html).toContain('class="palette-card anim-modal-card is-exiting"');
    expect(html).toContain('aria-hidden="true"');
    expect(html).toContain('pointer-events:none');
    expect(html).not.toContain('aria-modal="true"');
  });

  it('renders Drawer with configurable modal mode and exiting state', () => {
    const modalDrawerHtml = renderToStaticMarkup(
      <Drawer open modal ariaLabel="Pending Approvals">
        Queue
      </Drawer>,
    );
    expect(modalDrawerHtml).toContain('role="dialog"');
    expect(modalDrawerHtml).toContain('aria-modal="true"');
    expect(modalDrawerHtml).toContain('aria-label="Pending Approvals"');

    const nonModalExitingHtml = renderToStaticMarkup(
      <Drawer
        open={false}
        modal={false}
        externalPhase="exiting"
        ariaLabel="Link Actions"
        className="term-link-popover anim-popover"
      >
        Actions
      </Drawer>,
    );
    expect(nonModalExitingHtml).toContain('role="dialog"');
    expect(nonModalExitingHtml).not.toContain('aria-modal="true"');
    expect(nonModalExitingHtml).toContain('aria-hidden="true"');
    expect(nonModalExitingHtml).toContain('pointer-events:none');
    expect(nonModalExitingHtml).toContain('term-link-popover anim-popover is-exiting');
  });
});

describe('Dialog dirty-dismissal guard', () => {
  const DirtyFormHarness: React.FC<{ onClose: () => void; initialDirty?: boolean }> = ({
    onClose,
    initialDirty = false,
  }) => {
    const [text, setText] = useState(initialDirty ? 'edited' : '');
    const dirty = text.length > 0;
    return (
      <Dialog
        open
        dirty={dirty}
        onClose={onClose}
        ariaLabel="Edit Form"
        confirmDiscardMessage="Discard unsaved changes?"
        confirmDiscardLabel="Discard"
        keepEditingLabel="Keep Editing"
      >
        {(_phase, requestClose) => (
          <div>
            <input
              aria-label="Field"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <button type="button" onClick={requestClose}>
              Cancel
            </button>
          </div>
        )}
      </Dialog>
    );
  };

  it('closes a clean dialog immediately on backdrop click, Escape, or requestClose', () => {
    const onClose = vi.fn();
    const { container, unmount } = render(<DirtyFormHarness onClose={onClose} />);

    // Clean backdrop click closes immediately
    const backdrop = container.querySelector('.modal-backdrop') as HTMLElement;
    fireEvent.mouseDown(backdrop);
    expect(onClose).toHaveBeenCalledTimes(1);

    // Clean Escape closes immediately
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);

    // Clean Cancel (requestClose) closes immediately
    fireEvent.click(screen.getByText('Cancel'));
    expect(onClose).toHaveBeenCalledTimes(3);
    expect(screen.queryByRole('alert')).toBeNull();
    unmount();
  });

  it('intercepts backdrop click, Escape, and Cancel when dirty and preserves input on Keep Editing or second Escape', () => {
    const onClose = vi.fn();
    const { container } = render(<DirtyFormHarness onClose={onClose} />);

    const input = screen.getByLabelText('Field') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'prod-web-01' } });

    // Backdrop click opens inline discard banner instead of closing
    const backdrop = container.querySelector('.modal-backdrop') as HTMLElement;
    fireEvent.mouseDown(backdrop);
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('alert').textContent).toContain('Discard unsaved changes?');

    // Second Escape dismisses ONLY the banner and keeps dialog & typed value intact
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(input.value).toBe('prod-web-01');

    // First Escape while dirty opens banner again
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('alert').textContent).toContain('Discard unsaved changes?');

    // Clicking Keep Editing dismisses banner and preserves value
    fireEvent.click(screen.getByText('Keep Editing'));
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(input.value).toBe('prod-web-01');

    // Clicking Cancel (requestClose) while dirty opens banner, and Discard invokes onClose
    fireEvent.click(screen.getByText('Cancel'));
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('alert').textContent).toContain('Discard unsaved changes?');

    fireEvent.click(screen.getByText('Discard'));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
