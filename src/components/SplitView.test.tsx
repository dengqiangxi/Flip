// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppSettings, SplitNode, ThemeDefinition } from '../types';
import { createTranslator } from '../lib/i18n';

const terminalPaneRenderSpy = vi.fn();

vi.mock('./TerminalPane', async () => {
  const ReactMod = await import('react');
  const MockTerminalPane = ReactMod.memo(
    (props: { paneId: string; sessionId: string }) => {
      terminalPaneRenderSpy(props.paneId);
      return <div data-testid={`pane-${props.paneId}`}>{props.sessionId}</div>;
    },
  );
  MockTerminalPane.displayName = 'TerminalPane';
  return { TerminalPane: MockTerminalPane };
});

import { SplitView } from './SplitView';
import { CommandPalette, type PaletteCommand } from './CommandPalette';

const t = createTranslator('en');

const mockSettings = {
  appearance: { language: 'en', reduceMotion: false },
} as unknown as AppSettings;

const mockTheme = {
  id: 'obsidian',
  name: 'Obsidian',
} as unknown as ThemeDefinition;

const twoPaneTree: SplitNode = {
  kind: 'split',
  id: 'split-1',
  direction: 'horizontal',
  ratio: 0.5,
  first: { kind: 'pane', id: 'pane-1', sessionId: 'sess-1', title: 'Pane 1' },
  second: { kind: 'pane', id: 'pane-2', sessionId: 'sess-2', title: 'Pane 2' },
};

const emptySessions = {};
const emptyLogs = {};
const emptyBlocks = {};

function makeStableCallbacks() {
  return {
    onFocusPane: vi.fn(),
    onResizeSplit: vi.fn(),
    onCloseSearch: vi.fn(),
    onRequestPasteConfirm: vi.fn(),
    onReopenPane: vi.fn(),
    onReconnectSsh: vi.fn(),
    onClosePane: vi.fn(),
    onToggleZoomPane: vi.fn(),
    onToggleBroadcastPane: vi.fn(),
    onBroadcastInput: vi.fn(),
    onParkPane: vi.fn(),
    onFloatPipPane: vi.fn(),
  };
}

beforeEach(() => {
  terminalPaneRenderSpy.mockClear();
  vi.restoreAllMocks();
});

afterEach(() => {
  cleanup();
});

describe('SplitView drag commit and memoization', () => {
  it('throttles live draggingRatio with rAF, updates flex styles, and commits onResizeSplit once on pointerup', () => {
    let nextRafId = 1;
    const rafCallbacks = new Map<number, FrameRequestCallback>();
    const rafSpy = vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
      const id = nextRafId++;
      rafCallbacks.set(id, cb);
      return id;
    });
    const cancelRafSpy = vi.spyOn(window, 'cancelAnimationFrame').mockImplementation((id) => {
      rafCallbacks.delete(id);
    });

    const cbs = makeStableCallbacks();
    const { container } = render(
      <SplitView
        node={twoPaneTree}
        activePaneId="pane-1"
        isTabActive
        searchOpen={false}
        sessions={emptySessions}
        connectionLogs={emptyLogs}
        commandBlocks={emptyBlocks}
        settings={mockSettings}
        theme={mockTheme}
        t={t}
        {...cbs}
      />,
    );

    expect(terminalPaneRenderSpy).toHaveBeenCalledTimes(2);
    terminalPaneRenderSpy.mockClear();

    const splitContainer = container.querySelector('.split-container') as HTMLDivElement;
    const divider = container.querySelector('.split-divider') as HTMLDivElement;
    const children = container.querySelectorAll('.split-child') as NodeListOf<HTMLDivElement>;

    vi.spyOn(splitContainer, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 1000,
      height: 500,
      right: 1000,
      bottom: 500,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    fireEvent.pointerDown(divider, { clientX: 500, pointerId: 1 });
    fireEvent.pointerMove(divider, { clientX: 250, pointerId: 2 });
    fireEvent.pointerUp(divider, { clientX: 250, pointerId: 2 });
    expect(cbs.onResizeSplit).not.toHaveBeenCalled();
    // Multiple pointermove events before the next animation frame coalesce into one rAF
    fireEvent.pointerMove(divider, { clientX: 600, pointerId: 1 });
    fireEvent.pointerMove(divider, { clientX: 700, pointerId: 1 });

    expect(rafSpy).toHaveBeenCalledTimes(1);
    expect(cbs.onResizeSplit).not.toHaveBeenCalled();

    // Flush the animation frame — local flex styles & HUD update, still zero parent commits
    act(() => {
      for (const cb of Array.from(rafCallbacks.values())) {
        cb(16);
      }
      rafCallbacks.clear();
    });

    expect(cbs.onResizeSplit).not.toHaveBeenCalled();
    expect(children[0].style.flex).toContain('0.7');
    expect(children[1].style.flex).toContain('0.3');
    expect(divider.textContent).toContain('70%');
    // Child panes must NOT re-render during live drag
    expect(terminalPaneRenderSpy).toHaveBeenCalledTimes(0);

    // Move again and release before the next rAF flushes — pending rAF is cancelled and final ratio committed once
    fireEvent.pointerMove(divider, { clientX: 750, pointerId: 1 });
    expect(rafCallbacks.size).toBe(1);

    fireEvent.pointerUp(divider, { clientX: 750, pointerId: 1 });
    expect(cancelRafSpy).toHaveBeenCalledTimes(1);
    expect(cbs.onResizeSplit).toHaveBeenCalledTimes(1);
    expect(cbs.onResizeSplit).toHaveBeenCalledWith('split-1', 0.75);
  });

  it('commits final ratio once on pointercancel and resets to 0.5 on double click', () => {
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
      cb(16);
      return 1;
    });
    vi.spyOn(window, 'cancelAnimationFrame').mockImplementation(() => {});

    const cbs = makeStableCallbacks();
    const { container } = render(
      <SplitView
        node={twoPaneTree}
        activePaneId="pane-1"
        isTabActive
        searchOpen={false}
        sessions={emptySessions}
        connectionLogs={emptyLogs}
        commandBlocks={emptyBlocks}
        settings={mockSettings}
        theme={mockTheme}
        t={t}
        {...cbs}
      />,
    );

    const splitContainer = container.querySelector('.split-container') as HTMLDivElement;
    const divider = container.querySelector('.split-divider') as HTMLDivElement;

    vi.spyOn(splitContainer, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 1000,
      height: 500,
      right: 1000,
      bottom: 500,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    fireEvent.pointerDown(divider, { clientX: 500, pointerId: 1 });
    fireEvent.pointerMove(divider, { clientX: 300, pointerId: 1 });
    expect(cbs.onResizeSplit).not.toHaveBeenCalled();

    fireEvent.pointerCancel(divider, { clientX: 300, pointerId: 1 });
    expect(cbs.onResizeSplit).toHaveBeenCalledTimes(1);
    expect(cbs.onResizeSplit).toHaveBeenCalledWith('split-1', 0.3);

    fireEvent.doubleClick(divider);
    expect(cbs.onResizeSplit).toHaveBeenCalledTimes(2);
    expect(cbs.onResizeSplit).toHaveBeenLastCalledWith('split-1', 0.5);
  });

  it('cancels pending rAF and skips commit if unmounted mid-drag', () => {
    const cancelRafSpy = vi.spyOn(window, 'cancelAnimationFrame').mockImplementation(() => {});
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation(() => 42);

    const cbs = makeStableCallbacks();
    const { container, unmount } = render(
      <SplitView
        node={twoPaneTree}
        activePaneId="pane-1"
        isTabActive
        searchOpen={false}
        sessions={emptySessions}
        connectionLogs={emptyLogs}
        commandBlocks={emptyBlocks}
        settings={mockSettings}
        theme={mockTheme}
        t={t}
        {...cbs}
      />,
    );

    const splitContainer = container.querySelector('.split-container') as HTMLDivElement;
    const divider = container.querySelector('.split-divider') as HTMLDivElement;

    vi.spyOn(splitContainer, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 1000,
      height: 500,
      right: 1000,
      bottom: 500,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    fireEvent.pointerDown(divider, { clientX: 500, pointerId: 1 });
    fireEvent.pointerMove(divider, { clientX: 650, pointerId: 1 });
    unmount();

    expect(cancelRafSpy).toHaveBeenCalledWith(42);
    expect(cbs.onResizeSplit).not.toHaveBeenCalled();
  });

  it('skips re-rendering unchanged panes when parent re-renders with stable props', () => {
    const cbs = makeStableCallbacks();
    const Parent: React.FC<{ unrelatedTick: number }> = ({ unrelatedTick }) => (
      <div data-tick={unrelatedTick}>
        <SplitView
          node={twoPaneTree}
          activePaneId="pane-1"
          isTabActive
          searchOpen={false}
          sessions={emptySessions}
          connectionLogs={emptyLogs}
          commandBlocks={emptyBlocks}
          settings={mockSettings}
          theme={mockTheme}
          t={t}
          {...cbs}
        />
      </div>
    );

    const { rerender } = render(<Parent unrelatedTick={0} />);
    expect(terminalPaneRenderSpy).toHaveBeenCalledTimes(2);
    terminalPaneRenderSpy.mockClear();

    rerender(<Parent unrelatedTick={1} />);
    expect(terminalPaneRenderSpy).toHaveBeenCalledTimes(0);
  });
});

describe('CommandPalette presence', () => {
  it('connects the input to the selected option when first opened from a closed state', () => {
    Element.prototype.scrollIntoView = vi.fn();
    const props = { t, onClose: vi.fn() };
    const { rerender } = render(<CommandPalette {...props} open={false} commands={[]} />);
    const command: PaletteCommand = { id: 'open', label: 'Open', category: 'action', run: vi.fn() };
    rerender(<CommandPalette {...props} open commands={[command]} />);
    const input = screen.getByRole('combobox');
    expect(input.getAttribute('aria-controls')).toBe(screen.getByRole('listbox').id);
    expect(input.getAttribute('aria-activedescendant')).toBe(screen.getByRole('option').id);
    fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
    fireEvent.keyDown(input, { key: 'Enter', repeat: true });
    expect(command.run).not.toHaveBeenCalled();
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(command.run).toHaveBeenCalledOnce();
  });

  it('retains rendered commands during exit transition when commands becomes empty on close', () => {
    Element.prototype.scrollIntoView = vi.fn();
    const sampleCommands: PaletteCommand[] = [
      {
        id: 'new-terminal',
        label: 'New Terminal Tab',
        category: 'action',
        run: vi.fn(),
      },
    ];

    const { rerender } = render(
      <CommandPalette
        open
        commands={sampleCommands}
        t={t}
        onClose={vi.fn()}
      />,
    );

    expect(screen.getByText('New Terminal Tab')).toBeTruthy();

    // Simulate App.tsx guarding paletteCommands to [] when paletteOpen flips false
    rerender(
      <CommandPalette
        open={false}
        commands={[]}
        t={t}
        onClose={vi.fn()}
      />,
    );

    // During the 140ms exit animation, the previous command stays visible instead of flashing empty
    expect(screen.getByText('New Terminal Tab')).toBeTruthy();
  });
});
