// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { installGlobalInputHygiene } from './inputHygiene';

describe('installGlobalInputHygiene', () => {
  let teardown: (() => void) | null = null;

  afterEach(() => {
    teardown?.();
    teardown = null;
    document.body.innerHTML = '';
    window.getSelection()?.removeAllRanges();
  });

  it('suppresses default WKWebView contextmenu on non-editable UI chrome', () => {
    teardown = installGlobalInputHygiene(document);
    const btn = document.createElement('button');
    btn.textContent = 'Settings';
    document.body.appendChild(btn);

    const ev = new MouseEvent('contextmenu', { bubbles: true, cancelable: true });
    btn.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(true);
  });

  it('preserves native contextmenu on editable inputs and textareas', () => {
    teardown = installGlobalInputHygiene(document);
    const input = document.createElement('input');
    input.type = 'text';
    const textarea = document.createElement('textarea');
    document.body.append(input, textarea);

    const evInput = new MouseEvent('contextmenu', { bubbles: true, cancelable: true });
    input.dispatchEvent(evInput);
    expect(evInput.defaultPrevented).toBe(false);

    const evArea = new MouseEvent('contextmenu', { bubbles: true, cancelable: true });
    textarea.dispatchEvent(evArea);
    expect(evArea.defaultPrevented).toBe(false);
  });

  it('preserves native contextmenu when the user has a non-empty text selection', () => {
    teardown = installGlobalInputHygiene(document);
    const code = document.createElement('code');
    code.textContent = 'SHA256:abcdef123456';
    document.body.appendChild(code);

    const range = document.createRange();
    range.selectNodeContents(code);
    const sel = window.getSelection();
    sel?.removeAllRanges();
    sel?.addRange(range);

    const ev = new MouseEvent('contextmenu', { bubbles: true, cancelable: true });
    code.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(false);
  });
});
