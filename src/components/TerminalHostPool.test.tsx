// @vitest-environment jsdom
import { useEffect } from 'react';
import { cleanup, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppSettings, SplitNode, ThemeDefinition } from '../types';
import { createTranslator } from '../lib/i18n';

const mountSpy = vi.fn();
const unmountSpy = vi.fn();
const renderSpy = vi.fn();

vi.mock('./TerminalPane', async () => {
  const ReactMod = await import('react');
  const MockTerminalPane = ReactMod.memo(
    (props: { sessionId: string; paneId: string; isPip?: boolean }) => {
      renderSpy(props.sessionId);
      useEffect(() => {
        mountSpy(props.sessionId);
        return () => unmountSpy(props.sessionId);
      }, [props.sessionId]);
      return (
        <div
          data-testid={`mock-term-${props.sessionId}`}
          data-pane-id={props.paneId}
          data-pip={props.isPip ? '1' : '0'}
        >
          {props.sessionId}
        </div>
      );
    },
  );
  MockTerminalPane.displayName = 'TerminalPane';
  return { TerminalPane: MockTerminalPane };
});

import { SplitView } from './SplitView';
import {
  TerminalHostPoolProvider,
  TerminalHostSlot,
  type PooledTerminalDescriptor,
  type PooledTerminalSharedCallbacks,
} from './TerminalHostPool';

const t = createTranslator('en');
const mockSettings = {
  appearance: { language: 'en', reduceMotion: false },
} as unknown as AppSettings;
const mockTheme = { id: 'obsidian', name: 'Obsidian' } as unknown as ThemeDefinition;

function makeShared(): PooledTerminalSharedCallbacks {
  return {
    settings: mockSettings,
    theme: mockTheme,
    t,
    onDropTabToSplit: vi.fn(),
    onDetachPaneToTab: vi.fn(),
    onMovePaneInSplit: vi.fn(),
    onPaneDragHover: vi.fn(),
    onFocusPane: vi.fn(),
    onToggleZoomPane: vi.fn(),
    onToggleBroadcastPane: vi.fn(),
    onBroadcastInput: vi.fn(),
    onCloseSearch: vi.fn(),
    onRequestPasteConfirm: vi.fn(),
    onReopenPane: vi.fn(),
    onReconnectSsh: vi.fn(),
    onClosePane: vi.fn(),
    onClosePipSession: vi.fn(),
    onOpenSftp: vi.fn(),
    onConfirmPendingTmuxRestore: vi.fn(),
    onOpenTmuxAttach: vi.fn(),
    onFocusExistingSession: vi.fn(),
    onToggleRecording: vi.fn(),
    onTogglePrivateMode: vi.fn(),
    onSplitRight: vi.fn(),
    onSplitDown: vi.fn(),
    onParkPane: vi.fn(),
    onFloatPipPane: vi.fn(),
    onOpenSearch: vi.fn(),
    onBell: vi.fn(),
    onBackgroundOutput: vi.fn(),
    onNotify: vi.fn(),
    onExplainError: vi.fn(),
    onFaultHandoff: vi.fn(),
    onSnippetSaved: vi.fn(),
    onRegisterHandle: vi.fn(),
    onFirstOutput: vi.fn(),
  };
}

function makeDescriptor(
  sessionId: string,
  paneId: string,
  overrides: Partial<PooledTerminalDescriptor> = {},
): PooledTerminalDescriptor {
  return {
    sessionId,
    paneId,
    tabId: 'tab-1',
    isTabActive: true,
    isPaneFocused: true,
    isSplitPane: false,
    isZoomed: false,
    isPip: false,
    broadcastMode: 'off',
    isBroadcastTarget: false,
    isDragOver: false,
    draggingTabId: null,
    tabDropPreviewPlacement: null,
    envTag: 'local',
    protectionMode: 'standard',
    mcpClientName: null,
    searchOpen: false,
    pendingTmuxRestore: null,
    ...overrides,
  };
}

beforeEach(() => {
  mountSpy.mockClear();
  unmountSpy.mockClear();
  renderSpy.mockClear();
});

afterEach(() => {
  cleanup();
});

describe('TerminalHostPool zero-rebuild reparenting', () => {
  it('never unmounts TerminalPane across split, merge, park, and PiP transitions', () => {
    const shared = makeShared();
    const onAfterReparent = vi.fn();
    const noopCbs = {
      onFocusPane: vi.fn(),
      onResizeSplit: vi.fn(),
      onCloseSearch: vi.fn(),
      onRequestPasteConfirm: vi.fn(),
      onReopenPane: vi.fn(),
      onReconnectSsh: vi.fn(),
      onClosePane: vi.fn(),
    };

    const singleNode: SplitNode = {
      kind: 'pane',
      id: 'p1',
      sessionId: 's1',
      title: 'S1',
    };

    const { rerender, getByTestId, container } = render(
      <TerminalHostPoolProvider
        descriptors={[makeDescriptor('s1', 'p1')]}
        shared={shared}
        onAfterReparent={onAfterReparent}
      >
        <SplitView
          node={singleNode}
          activePaneId="p1"
          isTabActive
          searchOpen={false}
          settings={mockSettings}
          theme={mockTheme}
          t={t}
          {...noopCbs}
        />
      </TerminalHostPoolProvider>,
    );

    const s1DomBefore = getByTestId('mock-term-s1');
    expect(mountSpy).toHaveBeenCalledTimes(1);
    expect(unmountSpy).not.toHaveBeenCalled();

    // 1. Split single pane into 2 panes (s1 + s2) -> s1 MUST NOT unmount/remount!
    const splitNode: SplitNode = {
      kind: 'split',
      id: 'sp-1',
      direction: 'horizontal',
      ratio: 0.5,
      first: singleNode,
      second: { kind: 'pane', id: 'p2', sessionId: 's2', title: 'S2' },
    };

    rerender(
      <TerminalHostPoolProvider
        descriptors={[
          makeDescriptor('s1', 'p1', { isSplitPane: true, isPaneFocused: false }),
          makeDescriptor('s2', 'p2', { isSplitPane: true, isPaneFocused: true }),
        ]}
        shared={shared}
        onAfterReparent={onAfterReparent}
      >
        <SplitView
          node={splitNode}
          activePaneId="p2"
          isTabActive
          searchOpen={false}
          settings={mockSettings}
          theme={mockTheme}
          t={t}
          {...noopCbs}
        />
      </TerminalHostPoolProvider>,
    );

    expect(getByTestId('mock-term-s1')).toBe(s1DomBefore);
    expect(mountSpy).toHaveBeenCalledWith('s2');
    expect(mountSpy.mock.calls.filter(([id]) => id === 's1')).toHaveLength(1);
    expect(unmountSpy).not.toHaveBeenCalled();

    // 2. Float s1 to a PiP slot & close s2 -> s1 STILL never unmounts and moves into PiP slot!
    rerender(
      <TerminalHostPoolProvider
        descriptors={[
          makeDescriptor('s1', 'pip-s1', {
            tabId: null,
            isPip: true,
            isSplitPane: false,
            isPaneFocused: true,
          }),
        ]}
        shared={shared}
        onAfterReparent={onAfterReparent}
      >
        <div data-testid="pip-host">
          <TerminalHostSlot sessionId="s1" isVisible isFocused />
        </div>
      </TerminalHostPoolProvider>,
    );

    expect(getByTestId('mock-term-s1')).toBe(s1DomBefore);
    expect(getByTestId('pip-host').contains(s1DomBefore)).toBe(true);
    expect(mountSpy.mock.calls.filter(([id]) => id === 's1')).toHaveLength(1);
    expect(unmountSpy).toHaveBeenCalledWith('s2');
    expect(unmountSpy).not.toHaveBeenCalledWith('s1');

    // 3. Park s1 (no visible slot) -> s1 moves to hidden parking root, still mounted!
    rerender(
      <TerminalHostPoolProvider
        descriptors={[
          makeDescriptor('s1', 'parked-s1', {
            tabId: null,
            isPip: false,
            isTabActive: false,
            isPaneFocused: false,
          }),
        ]}
        shared={shared}
        onAfterReparent={onAfterReparent}
      >
        <div />
      </TerminalHostPoolProvider>,
    );

    expect(getByTestId('mock-term-s1')).toBe(s1DomBefore);
    expect(
      container.querySelector('.terminal-host-parking')?.contains(s1DomBefore),
    ).toBe(true);
    expect(unmountSpy).not.toHaveBeenCalledWith('s1');

    // 4. Close s1 completely -> unmounts and removes hostEl
    rerender(
      <TerminalHostPoolProvider
        descriptors={[]}
        shared={shared}
        onAfterReparent={onAfterReparent}
      >
        <div />
      </TerminalHostPoolProvider>,
    );

    expect(unmountSpy).toHaveBeenCalledWith('s1');
    expect(container.querySelectorAll('.terminal-host-el')).toHaveLength(0);
  });
});
