// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { createTranslator } from '../lib/i18n';
import { sftpReadText } from '../lib/ipc';
import { SftpEditorModal } from './SftpEditorModal';

vi.mock('../lib/ipc', () => ({
  sftpReadText: vi.fn().mockResolvedValue({ content: 'original', originalSize: 8 }),
  sftpWriteText: vi.fn().mockResolvedValue({ outcome: 'conflict', remoteSize: 12, originalSize: 8 }),
}));

afterEach(cleanup);

it('keeps a dirty SFTP draft through cancelled reload, Tab indentation, and Escape', async () => {
  const onClose = vi.fn();
  const t = createTranslator('zh-CN');
  render(<SftpEditorModal sftpId="test" remotePath="/sample.txt" t={t} onClose={onClose} />);
  const editor = await screen.findByRole('textbox', { name: 'sample.txt' });
  editor.focus();
  fireEvent.change(editor, { target: { value: 'draft' } });
  fireEvent.keyDown(editor, { key: 'Tab' });
  expect(document.activeElement?.tagName).toBe('BUTTON');
  editor.focus();
  fireEvent.keyDown(editor, { key: 'm', ctrlKey: true });
  expect(fireEvent.keyDown(editor, { key: 'Tab' })).toBe(false);
  expect((editor as HTMLTextAreaElement).value).toBe('draft  ');
  fireEvent.click(screen.getByRole('button', { name: t('sftp.refresh') }));
  expect(screen.getByText(t('sftp.confirmReload'))).toBeTruthy();
  fireEvent.keyDown(editor, { key: 'Escape' });
  expect(screen.queryByText(t('sftp.confirmReload'))).toBeNull();
  fireEvent.keyDown(editor, { key: 's', metaKey: true });
  const reload = await screen.findByText(t('sftp.refresh'));
  fireEvent.click(reload);
  expect(screen.getByText(t('sftp.confirmReload'))).toBeTruthy();
  fireEvent.keyDown(editor, { key: 'Escape' });
  expect(sftpReadText).toHaveBeenCalledTimes(1);
  fireEvent.keyDown(editor, { key: 'Escape' });
  expect(document.activeElement).not.toBe(editor);
  fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
  expect(screen.getByText(t('sftp.confirmClose'))).toBeTruthy();
  expect(onClose).not.toHaveBeenCalled();
});

it('fetches latest remote file and renders RichDiffViewer on save conflict', async () => {
  const mockedRead = vi.mocked(sftpReadText);
  mockedRead.mockReset();
  mockedRead
    .mockResolvedValueOnce({ content: 'keepalive_timeout 30;\n', originalSize: 22 } as never)
    .mockResolvedValueOnce({ content: 'keepalive_timeout 45;\n', originalSize: 22 } as never);

  const t = createTranslator('en');
  render(<SftpEditorModal sftpId="sftp-1" remotePath="/etc/nginx.conf" t={t} onClose={vi.fn()} />);

  const editor = await screen.findByRole('textbox', { name: 'nginx.conf' });
  fireEvent.change(editor, { target: { value: 'keepalive_timeout 65;\n' } });
  fireEvent.keyDown(editor, { key: 's', metaKey: true });

  const compareBtn = await screen.findByText(t('sftp.editorCompareDiff'));
  fireEvent.click(compareBtn);

  // RichDiffViewer renders diff against remote latest (45 -> 65)
  expect(await screen.findByText(/keepalive_timeout 45/)).toBeTruthy();
  expect(screen.getByText(/keepalive_timeout 65/)).toBeTruthy();
  expect(mockedRead).toHaveBeenCalledTimes(2);
});
