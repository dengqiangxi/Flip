// @vitest-environment jsdom
import { expect, it } from 'vitest';
import appCss from './app.css?raw';
import designCss from './design-2035.css?raw';

it('keeps cluster fields compact and native checkboxes free of text input padding', () => {
  const style = document.createElement('style');
  style.textContent = appCss + designCss;
  const controls = document.createElement('div');
  controls.innerHTML = `
    <select class="ui-select ui-select-sm" disabled></select>
    <input class="cluster-select">
    <div class="form-row"><select class="ui-select"></select><input type="checkbox"></div>`;
  document.head.append(style);
  document.body.append(controls);
  try {
    const [compact, path, regular, checkbox] = controls.querySelectorAll('select, input');
    expect(getComputedStyle(compact).cursor).toBe('not-allowed');
    expect(getComputedStyle(compact).paddingTop).toBe('4px');
    expect(getComputedStyle(path).paddingTop).toBe('4px');
    expect(getComputedStyle(regular).paddingTop).toBe('7px');
    expect(getComputedStyle(checkbox).paddingTop).not.toBe('7px');
  } finally {
    controls.remove();
    style.remove();
  }
});
