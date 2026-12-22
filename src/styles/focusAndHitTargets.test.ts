import { describe, expect, it } from 'vitest';

async function readLocalText(relativePath: string): Promise<string> {
  const fsModule = 'node:fs/promises';
  const fs = (await import(/* @vite-ignore */ fsModule)) as {
    readFile: (path: URL, encoding: 'utf8') => Promise<string>;
  };
  return fs.readFile(new URL(relativePath, import.meta.url), 'utf8');
}

describe('focus visibility, hover reveals, and hit-target tokens', () => {
  it('defines shared focus-ring and hit-target tokens in design-2035.css', async () => {
    const css = await readLocalText('./design-2035.css');
    expect(css).toContain('--focus-ring-width:');
    expect(css).toContain('--focus-ring-offset:');
    expect(css).toContain('--focus-ring-color:');
    expect(css).toContain('--focus-ring-shadow:');
    expect(css).toContain('--hit-target-min: 24px;');
    expect(css).toContain('--divider-hit-inset: -5px;');
  });

  it('extends global :focus-visible rule to interactive links, tabindex, roles, and summary', async () => {
    const css = await readLocalText('./design-2035.css');
    expect(css).toMatch(
      /button:focus-visible,[\s\S]*a:focus-visible,[\s\S]*\[tabindex\]:focus-visible,[\s\S]*\[role='button'\]:focus-visible,[\s\S]*\[role='tab'\]:focus-visible,[\s\S]*summary:focus-visible\s*\{[\s\S]*outline:\s*var\(--focus-ring-width\)\s+solid\s+var\(--focus-ring-color\);/,
    );
  });

  it('adds :focus-within rings on embedded input containers without re-adding boxy input outlines', async () => {
    const css = await readLocalText('./design-2035.css');
    expect(css).toMatch(/\.palette-input-row:focus-within\s*\{[\s\S]*--focus-ring-color/);
    expect(css).toMatch(/\.pane-search-bar:focus-within\s*\{[\s\S]*--focus-ring-shadow/);
    expect(css).toMatch(/\.tab-item:has\(\.tab-rename-input\):focus-within[\s\S]*\{[\s\S]*--focus-ring-shadow/);
    expect(css).toMatch(/\.palette-input:focus-visible,[\s\S]*\.pane-search-input:focus-visible,[\s\S]*\.tab-rename-input:focus-visible[\s\S]*outline:\s*none\s*!important;/);
  });

  it('pairs hover-only reveal rules with :focus-within and :focus-visible', async () => {
    const css = await readLocalText('./design-2035.css');
    expect(css).toMatch(/\.sidebar:hover,\s*\.sidebar:focus-within\s*\{\s*opacity:\s*1;/);
    expect(css).toMatch(/\.tabbar:hover,\s*\.tabbar:focus-within\s*\{\s*opacity:\s*1;/);
    expect(css).toMatch(/\.terminal-statusbar:hover,\s*\.terminal-statusbar:focus-within\s*\{\s*opacity:\s*1;/);
    expect(css).toMatch(/\.tab-item:focus-within\s+\.tab-close-btn/);
    expect(css).toMatch(/\.tab-close-btn:hover,\s*\.tab-close-btn:focus-visible\s*\{\s*opacity:\s*1\s*!important;/);
    expect(css).toMatch(/\.host-row-item:focus-within\s+\.host-row-hover-actions/);
  });

  it('expands sub-24px controls, resize handle, split dividers, and shared compact button class', async () => {
    const designCss = await readLocalText('./design-2035.css');
    const appCss = await readLocalText('./app.css');

    expect(designCss).toMatch(/\.tab-close-btn::after\s*\{[\s\S]*var\(--hit-target-min\)/);
    expect(designCss).toMatch(/\.micro-action-btn::after\s*\{[\s\S]*var\(--hit-target-min\)/);
    expect(designCss).toMatch(/\.statusbar-btn\s*\{[\s\S]*height:\s*var\(--hit-target-min\);/);
    expect(designCss).toMatch(/\.ui-switch::before\s*\{[\s\S]*var\(--hit-target-min\)/);
    expect(designCss).toMatch(/\.tree-row-actions\s+\.icon-btn\s*\{[\s\S]*width:\s*var\(--hit-target-min\);[\s\S]*height:\s*var\(--hit-target-min\);/);
    expect(designCss).toMatch(/\.divider-horizontal::after\s*\{[\s\S]*inset:\s*0\s+var\(--divider-hit-inset\);/);
    expect(designCss).toMatch(/\.divider-vertical::after\s*\{[\s\S]*inset:\s*var\(--divider-hit-inset\)\s+0;/);
    expect(designCss).toMatch(/\.btn-compact\s*\{[\s\S]*min-width:\s*var\(--hit-target-min\);[\s\S]*min-height:\s*var\(--hit-target-min\);/);
    expect(appCss).toMatch(/\.pip-resize-handle\s*\{[\s\S]*width:\s*var\(--hit-target-min,\s*24px\);[\s\S]*height:\s*var\(--hit-target-min,\s*24px\);/);
  });
});
