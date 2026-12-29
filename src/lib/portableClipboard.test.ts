import { afterEach, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { clipboardReadText, clipboardWriteText } from './ipc';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

it.each(['Win32', 'Linux x86_64'])('uses the %s WebView clipboard and respects denial', async platform => {
  const clipboard = { readText: vi.fn().mockResolvedValue('sample'), writeText: vi.fn() };
  vi.stubGlobal('navigator', { platform, clipboard });
  expect(await clipboardReadText()).toBe('sample');
  clipboard.writeText.mockRejectedValue(new Error('Denied'));
  await expect(clipboardWriteText('report')).rejects.toThrow('Denied');
  expect(clipboard.writeText).toHaveBeenCalledWith('report');
  expect(invoke).not.toHaveBeenCalled();
});

it('uses the existing native macOS clipboard', async () => {
  vi.stubGlobal('navigator', { platform: 'MacIntel', clipboard: { writeText: vi.fn() } });
  await clipboardWriteText('report');
  expect(invoke).toHaveBeenCalledWith('clipboard_write_text', { text: 'report' });
});
