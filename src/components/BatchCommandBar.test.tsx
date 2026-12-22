// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createTranslator } from '../lib/i18n';
import type { SessionInfo, TabState } from '../types';

vi.mock('../lib/ipc', () => ({
  clearCommandHistory: vi.fn().mockResolvedValue(undefined),
  listBatchCommandHistory: vi.fn().mockResolvedValue([]),
}));

import { clearCommandHistory, listBatchCommandHistory } from '../lib/ipc';
import { BatchCommandBar } from './BatchCommandBar';

const t = createTranslator('en');

function makeSession(sessionId: string): SessionInfo {
  return {
    sessionId,
    kind: 'ssh',
    title: 'web-01',
    shell: '/bin/zsh',
    cwd: null,
    hostId: null,
    state: 'running',
    connectionStage: null,
    exitCode: null,
    error: null,
    errorPayload: null,
    negotiatedKex: null,
    autoReconnect: false,
    reconnectAttempt: 0,
    cols: 120,
    rows: 34,
    pid: null,
    shellIntegrationStatus: 'active',
    recordingLogId: null,
    createdAt: '2026-12-20T00:00:00Z',
  };
}

const tabs: TabState[] = [
  {
    id: 'tab-1',
    title: 'web-01',
    activePaneId: 'pane-1',
    root: { kind: 'pane', id: 'pane-1', sessionId: 'sess-1', title: 'web-01' },
  },
];

const sessions: Record<string, SessionInfo> = {
  'sess-1': makeSession('sess-1'),
};

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe('BatchCommandBar history clear error handling', () => {
  it('preserves local batch history and reports error via onNotify when clearCommandHistory rejects', async () => {
    vi.mocked(listBatchCommandHistory).mockResolvedValue(['uptime', 'df -h']);
    vi.mocked(clearCommandHistory).mockRejectedValueOnce(new Error('SQLite busy'));
    const onNotify = vi.fn();

    render(
      <BatchCommandBar
        open={true}
        tabs={tabs}
        activeTabId="tab-1"
        sessions={sessions}
        broadcastByTab={{}}
        hosts={[]}
        groups={[]}
        snippets={[]}
        t={t}
        onSendBatch={vi.fn().mockResolvedValue({ ok: 1, failed: 0 })}
        onNotify={onNotify}
        onClose={vi.fn()}
      />,
    );

    const clearBtn = await screen.findByTitle(t('batch.clearHistory'));
    fireEvent.click(clearBtn);
    expect(clearCommandHistory).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: t('confirm.clearAction') }));

    await waitFor(() => {
      expect(onNotify).toHaveBeenCalledWith('SQLite busy', 'danger');
    });
    // Clear button stays rendered because history was NOT wiped on failure
    expect(screen.getByTitle(t('batch.clearHistory'))).toBeTruthy();

    // Subsequent successful clear empties history and hides the clear button
    vi.mocked(clearCommandHistory).mockResolvedValueOnce(2);
    fireEvent.click(clearBtn);
    fireEvent.click(screen.getByRole('button', { name: t('confirm.clearAction') }));

    await waitFor(() => {
      expect(screen.queryByTitle(t('batch.clearHistory'))).toBeNull();
    });
  });
});
