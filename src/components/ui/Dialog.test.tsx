// @vitest-environment jsdom
import React, { useState } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Dialog, Drawer } from './Dialog';
import { NotificationCenterDrawer } from '../NotificationCenterDrawer';
import { ApprovalDrawer } from '../ApprovalDrawer';
import { CommandLensCard } from '../CommandLensCard';
import { createTranslator } from '../../lib/i18n';
import { overlayStack } from '../../lib/overlayStack';

afterEach(() => {
  cleanup();
  overlayStack.clear();
  document.documentElement.removeAttribute('data-reduce-motion');
  vi.useRealTimers();
});

describe('Dialog and Drawer primitives (ARIA semantics & animated presence)', () => {
  it('renders Dialog with role="dialog", aria-modal="true", aria-labelledby, and animated classes by default', () => {
    const html = renderToStaticMarkup(
      <Dialog
        open
        ariaLabelledBy="settings-title"
        cardClassName="modal-card modal-settings-2col"
      >
        <h3 id="settings-title">Settings</h3>
      </Dialog>,
    );

    expect(html).toContain('class="modal-backdrop anim-modal-backdrop is-entering"');
    expect(html).toContain('class="modal-card modal-settings-2col anim-modal-card is-entering"');
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-labelledby="settings-title"');
    expect(html).toContain('tabindex="-1"');
  });

  it('supports opting out of animation via animated={false}', () => {
    const html = renderToStaticMarkup(
      <Dialog
        open
        animated={false}
        ariaLabelledBy="settings-title"
        cardClassName="modal-card modal-settings-2col"
      >
        <h3 id="settings-title">Settings</h3>
      </Dialog>,
    );

    expect(html).toContain('class="modal-backdrop"');
    expect(html).toContain('class="modal-card modal-settings-2col"');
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
    expect(modalDrawerHtml).toContain('is-entering');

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

  it('animates Dialog enter/exit by default and unmounts immediately under reduced motion', () => {
    vi.useFakeTimers();
    const { container, rerender } = render(
      <Dialog open ariaLabel="Animated Dialog" exitMs={140}>
        <p>Body</p>
      </Dialog>,
    );

    const backdrop = container.querySelector('.modal-backdrop');
    expect(backdrop?.className).toContain('anim-modal-backdrop');
    expect(backdrop?.className).toContain('is-entering');

    rerender(
      <Dialog open={false} ariaLabel="Animated Dialog" exitMs={140}>
        <p>Body</p>
      </Dialog>,
    );

    const exitingBackdrop = container.querySelector('.modal-backdrop') as HTMLElement | null;
    expect(exitingBackdrop).not.toBeNull();
    expect(exitingBackdrop?.className).toContain('is-exiting');
    expect(exitingBackdrop?.getAttribute('aria-hidden')).toBe('true');
    expect(exitingBackdrop?.style.pointerEvents).toBe('none');
    expect(overlayStack.size()).toBe(0);

    act(() => {
      vi.advanceTimersByTime(140);
    });
    expect(container.querySelector('.modal-backdrop')).toBeNull();

    // Under reduced motion, Dialog opens directly in is-open and unmounts synchronously on close
    document.documentElement.setAttribute('data-reduce-motion', 'true');
    rerender(
      <Dialog open ariaLabel="Reduced Dialog" exitMs={140}>
        <p>Body</p>
      </Dialog>,
    );
    expect(container.querySelector('.modal-backdrop')?.className).toContain('is-open');

    rerender(
      <Dialog open={false} ariaLabel="Reduced Dialog" exitMs={140}>
        <p>Body</p>
      </Dialog>,
    );
    expect(container.querySelector('.modal-backdrop')).toBeNull();
  });

  it('animates NotificationCenterDrawer and ApprovalDrawer enter/exit transitions', () => {
    vi.useFakeTimers();
    const t = createTranslator('en');

    const notif = render(
      <NotificationCenterDrawer
        open
        entries={[]}
        t={t}
        onClose={() => {}}
        onClearAll={() => {}}
      />,
    );
    expect(notif.container.querySelector('.notif-drawer')?.className).toContain('anim-drawer');
    expect(notif.container.querySelector('.notif-drawer')?.className).toContain('is-entering');

    notif.rerender(
      <NotificationCenterDrawer
        open={false}
        entries={[]}
        t={t}
        onClose={() => {}}
        onClearAll={() => {}}
      />,
    );
    const exitingNotif = notif.container.querySelector('.notif-drawer') as HTMLElement | null;
    expect(exitingNotif).not.toBeNull();
    expect(exitingNotif?.className).toContain('is-exiting');
    expect(exitingNotif?.getAttribute('aria-hidden')).toBe('true');

    act(() => {
      vi.advanceTimersByTime(150);
    });
    expect(notif.container.querySelector('.notif-drawer')).toBeNull();

    const approval = render(
      <ApprovalDrawer
        open
        queue={[]}
        t={t}
        onClose={() => {}}
        onInspect={() => {}}
        onRespond={async () => {}}
        onDenyAll={async () => {}}
        onOpenAiOpsCenter={() => {}}
      />,
    );
    const approvalEl = approval.container.querySelector('[role="dialog"]');
    expect(approvalEl?.className).toContain('anim-drawer');
    expect(approvalEl?.className).toContain('is-entering');

    approval.rerender(
      <ApprovalDrawer
        open={false}
        queue={[]}
        t={t}
        onClose={() => {}}
        onInspect={() => {}}
        onRespond={async () => {}}
        onDenyAll={async () => {}}
        onOpenAiOpsCenter={() => {}}
      />,
    );
    expect(approval.container.querySelector('.anim-drawer.is-exiting')).not.toBeNull();
    act(() => {
      vi.advanceTimersByTime(150);
    });
    expect(approval.container.querySelector('.anim-drawer')).toBeNull();
  });

  it('registers migrated overlays in overlayStack and dismisses in LIFO order on Escape', () => {
    const t = createTranslator('en');
    const closeOrder: string[] = [];

    const Harness: React.FC = () => {
      const [timelineOpen, setTimelineOpen] = useState(true);
      const [lensOpen, setLensOpen] = useState(true);
      const [menuOpen, setMenuOpen] = useState(true);

      return (
        <>
          <Drawer
            open={timelineOpen}
            modal={false}
            ariaLabel="Timeline"
            className="pane-blocks-drawer anim-drawer"
            onClose={() => {
              closeOrder.push('timeline');
              setTimelineOpen(false);
            }}
          >
            <span>Timeline</span>
          </Drawer>
          <CommandLensCard
            open={lensOpen}
            sessionId="sess-1"
            detail={null}
            loading={false}
            t={t}
            onClose={() => {
              closeOrder.push('lens');
              setLensOpen(false);
            }}
          />
          <Drawer
            open={menuOpen}
            modal={false}
            closeOnClickOutside
            autoFocus={false}
            ariaLabel="Context menu"
            className="ui-ctx-menu anim-popover"
            onClose={() => {
              closeOrder.push('menu');
              setMenuOpen(false);
            }}
          >
            <button type="button">Copy</button>
          </Drawer>
        </>
      );
    };

    render(<Harness />);
    expect(overlayStack.size()).toBe(3);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(closeOrder).toEqual(['menu']);
    expect(overlayStack.size()).toBe(2);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(closeOrder).toEqual(['menu', 'lens']);
    expect(overlayStack.size()).toBe(1);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(closeOrder).toEqual(['menu', 'lens', 'timeline']);
    expect(overlayStack.size()).toBe(0);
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

  it('keeps the child dialog on top when the parent finishes saving', () => {
    const parentClose = vi.fn();
    const childClose = vi.fn();
    const dialogs = (saving: boolean) => (
      <>
        <Dialog open onClose={parentClose} closeOnEscape={!saving}>Parent</Dialog>
        <Dialog open onClose={childClose}>Child</Dialog>
      </>
    );
    const { rerender } = render(dialogs(true));
    rerender(dialogs(false));
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(childClose).toHaveBeenCalledOnce();
    expect(parentClose).not.toHaveBeenCalled();
  });

  it('blocks an already open discard prompt while submitting', () => {
    const onClose = vi.fn();
    const dialog = (saving: boolean) => (
      <Dialog open dirty onClose={onClose} closeOnEscape={!saving} closeOnBackdrop={!saving}>
        <input />
      </Dialog>
    );
    const { rerender } = render(dialog(false));
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByText('Discard')).toBeTruthy();
    rerender(dialog(true));
    expect(screen.queryByText('Discard')).toBeNull();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
  });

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
