import { describe, expect, it } from 'vitest';
import layersCss from './layers.css?raw';
import appCss from './app.css?raw';
import designCss from './design-2035.css?raw';

function extractSelectors(css: string): Set<string> {
  const clean = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const selectors = new Set<string>();
  let i = 0;
  let buf = '';
  let inKeyframes = 0;
  const stack: string[] = [];
  while (i < clean.length) {
    const ch = clean[i];
    if (ch === '{') {
      const h = buf.trim();
      if (h.startsWith('@keyframes') || h.startsWith('@-webkit-keyframes')) {
        stack.push('kf');
        inKeyframes++;
      } else if (h.startsWith('@')) {
        stack.push('at');
      } else {
        if (inKeyframes === 0 && h) {
          for (const part of h.split(',')) {
            const norm = part.replace(/\s+/g, ' ').trim();
            if (norm) selectors.add(norm);
          }
        }
        stack.push('rule');
      }
      buf = '';
    } else if (ch === '}') {
      if (stack.pop() === 'kf') inKeyframes--;
      buf = '';
    } else if (ch === ';' && (stack.length === 0 || stack[stack.length - 1] !== 'rule')) {
      buf = '';
    } else {
      buf += ch;
    }
    i++;
  }
  return selectors;
}

describe('CSS layer architecture and unified form controls', () => {
  it('declares explicit cascade layer ordering in layers.css', () => {
    expect(layersCss).toContain('@layer base, components, theme;');
  });

  it('has zero duplicate selectors between app.css and design-2035.css', () => {
    const appSelectors = extractSelectors(appCss);
    const designSelectors = extractSelectors(designCss);
    const duplicates = [...appSelectors].filter((sel) => designSelectors.has(sel));
    expect(duplicates).toEqual([]);
  });

  it('styles native checkboxes, radios, and unified .ui-select controls globally', () => {
    expect(designCss).toContain("input[type='checkbox']");
    expect(designCss).toContain("input[type='radio']");
    expect(designCss).toContain('accent-color: var(--ui-accent)');
    expect(designCss).toContain('.ui-select');
    expect(designCss).toContain("[data-high-contrast='true'] input[type='checkbox']");
    expect(designCss).toContain("[data-high-contrast='true'] .ui-select");
  });
});
