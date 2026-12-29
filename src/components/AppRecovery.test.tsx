// @vitest-environment jsdom
import { TEST_SETTINGS, TEST_THEME } from './terminalTestSetup';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

vi.mock('@tauri-apps/api/window', () => ({ getCurrentWindow: () => ({ label: 'main' }) }));

beforeEach(() => {
  vi.resetModules();
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const local = { title: 'local', root: { kind: 'pane', cwd: '/tmp/old' } };
const remote = { title: 'remote', root: { kind: 'pane', hostId: 'saved-host' } };

async function boot(tabs: unknown[], locked = false, conflict = false) {
  const { invoke } = await import('@tauri-apps/api/core');
  const { listen } = await import('@tauri-apps/api/event');
  const { getCurrentWebview } = await import('@tauri-apps/api/webview');
  const events: Record<string, (ev: {payload: unknown}) => void> = {};
  const writes: string[] = [];
  const commands: string[] = [];
  const snapshot = { items: [] as unknown[], snapshotVersion: 0 };
  let locals = 0;
  let drop!: (event: unknown) => void;
  vi.mocked(getCurrentWebview).mockReturnValue({
    onDragDropEvent: async (cb: typeof drop) => { drop = cb; return () => {}; },
  } as unknown as ReturnType<typeof getCurrentWebview>);
  vi.mocked(listen).mockImplementation(async (name, cb) => {
    events[name] = cb as typeof events[string];
    return () => {};
  });
  vi.mocked(invoke).mockImplementation((async (cmd: string, args?: {layoutJson: string}) => {
    commands.push(cmd);
    switch (cmd) {
      case 'get_bootstrap_state':
        return { settings: TEST_SETTINGS, themes: [TEST_THEME], version: '0.7.0', smokeMode: false,
          vault: { unlocked: !locked }, workspaceLayout: JSON.stringify({version: 1, activeTabIndex: 0, tabs}) };
      case 'get_live_window_layout': return {windowLabel:'main',seq:0,layoutJson:null};
      case 'create_local_session':
        return {kind:'local',sessionId:'local-' + ++locals,title:'local',cwd:'/tmp/new',state:'running'};
      case 'connect_ssh_session':
        if (locked) throw {code: 'VAULT_LOCKED'};
        return {kind:'ssh',sessionId:'remote',hostId:'saved-host',title:'remote',state:'running',cwd:'/srv/app'};
      case 'save_workspace': writes.push(args!.layoutJson); break;
      case 'get_uptime_ms': return 180;
      case 'sftp_open': return {sftpId:'sf',hostId:'saved-host',label:'remote'};
      case 'sftp_check_conflicts':
        return conflict ? [{sourcePath:'/tmp/item',destPath:'/srv/app/item',existingSize: 8, suggestedRename:'item (1)'}] : [];
      case 'sftp_upload_path':
        return {outcome:'failed',failedCount:1,failures:[{path:'item',error:'read failure'}],
          filesTransferred:0,dirsCreated:0,skipped:0,cancelled:false};
    }
    if (cmd.includes('get_recovery_status')) return null;
    if (cmd.includes('pending_approvals')) return structuredClone(snapshot);
    return [];
  }) as typeof invoke);
  const { App } = await import('../App');
  const ui = render(<App />);
  // The 25-tab restore can exceed the library's 1s wait on a busy runner. Startup timing has a native smoke test.
  await waitFor(() => expect(commands).toContain('show_main_window'), { timeout: 3000 });
  return { ui, writes, events, commands, snapshot, unlock() {
    locked = false;
    events.vault_status_changed({payload:{unlocked:true}});
  }, drop() {
    drop({payload:{type:'drop',position:{x:300,y:400},paths:['/tmp/item']}});
  }};
}

it('preserves a locked SSH pane and retries on unlock without starting a local shell', async () => {
  const app = await boot([remote], true);
  await app.ui.findByText(/Waiting for vault unlock/);
  expect(app.commands).not.toContain('create_local_session');
  act(() => app.unlock());
  await waitFor(() => expect(app.commands).toContain('connect_ssh_session'));
  await waitFor(() => expect(app.writes.length).toBeGreaterThan(0));
  for (const layout of app.writes) expect(JSON.parse(layout).tabs[0].root.hostId).toBe('saved-host');
  expect(app.commands.filter(cmd => cmd === 'connect_ssh_session')).toHaveLength(1);
});

it('preserves the 25th tab and its predecessors on a cold start', async () => {
  const app = await boot(Array.from({length:25}, (_, i) => ({...local, title:'item'+i})));
  await waitFor(() => expect(app.writes.length).toBeGreaterThan(0));
  expect(JSON.parse(app.writes.at(-1)!).tabs).toHaveLength(25);
});

it('saves other panes while tmux awaits confirmation', async () => {
  const tmuxRestore = {hostId:'saved-host',sessionName:'work'};
  const app = await boot([{...remote,root:{...remote.root,tmuxRestore}},local]);
  await waitFor(() => expect(app.writes.length).toBeGreaterThan(0));
  const {tabs} = JSON.parse(app.writes.at(-1)!);
  expect(tabs[0].root.tmuxRestore.sessionName).toBe('work');
  expect(tabs[1].root.cwd).toBe('/tmp/new');
});

it('deduplicates repeated tmux confirmations while a connection is pending', async () => {
  const tmuxRestore = { hostId: 'saved-host', sessionName: 'work' };
  const app = await boot([{ ...remote, root: { ...remote.root, tmuxRestore } }]);
  const confirm = await app.ui.findByRole('button', { name: 'Verify & Reattach' });
  act(() => {
    fireEvent.click(confirm);
    fireEvent.click(confirm);
  });
  await waitFor(() => expect(app.commands).toContain('connect_ssh_session'));
  expect(app.commands.filter((cmd) => cmd === 'connect_ssh_session')).toHaveLength(1);
});

it('resynchronizes after an approval resolution overtakes a different request', async () => {
  const {ui,events,snapshot} = await boot([local]);
  const req = (requestId:string, v:number) => ({requestId, queueSeq:v, snapshotVersion:v,
    createdAtMs:Date.now(), expiresAtMs:Date.now()+60000, timeoutSecs:60, priority:'normal',
    detail:{kind:'toolConfirm',clientName:'mock',tool:'focus_session',summary:'check',dangerous:false,
      isProdTarget:false,affectedHosts:[]}});
  const count = () => ui.container.querySelector('.tabbar-approval-count')?.textContent ?? '0';
  act(() => events.mcp_approval_requested({payload:req('A',1)}));
  await waitFor(() => expect(count()).toBe('1'));
  snapshot.items = [req('B',2)];
  snapshot.snapshotVersion = 3;
  act(() => {
    events.mcp_approval_resolved({payload:{requestId:'A',queueSeq:1,snapshotVersion:3}});
    events.mcp_approval_requested({payload:req('B',2)});
  });
  await waitFor(() => expect(count()).toBe('1'));
});

it('checks conflicts and reports terminal drop batch failures', async () => {
  const app = await boot([remote]);
  await waitFor(() => expect(app.commands).toContain('connect_ssh_session'));
  act(() => app.drop());
  await waitFor(() => expect(app.commands).toContain('sftp_close'));
  expect(app.commands).toContain('sftp_check_conflicts');
  expect(app.ui.queryByText(/Uploaded 0 file/)).toBeNull();
  expect(await app.ui.findByText(/read failure/)).toBeTruthy();
});

it('cancels a conflicting terminal drop before any upload', async () => {
  const app = await boot([remote], false, true);
  await waitFor(() => expect(app.commands).toContain('connect_ssh_session'));
  act(() => app.drop());
  const dialog = await app.ui.findByRole('alertdialog');
  expect(dialog.textContent).toContain('/srv/app/item');
  fireEvent.click(app.ui.getByRole('button',{ name: 'Cancel' }));
  await waitFor(() => expect(app.commands).toContain('sftp_close'));
  expect(app.commands).not.toContain('sftp_upload_path');
});
