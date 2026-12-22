/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';
import settingsRs from '../../crates/flip-core/src/store/settings.rs?raw';
import type { ThemeDefinition, UiStyle } from '../types';
import { deriveThemeTokens } from './theme';

type Rgb = [number, number, number];

function parseHex(hex: string): Rgb {
  const cleaned = hex.trim().replace(/^#/, '');
  const full =
    cleaned.length === 3
      ? cleaned
          .split('')
          .map((c) => c + c)
          .join('')
      : cleaned;
  if (!/^[0-9a-fA-F]{6}$/.test(full)) {
    throw new Error(`Invalid hex color: ${hex}`);
  }
  return [
    parseInt(full.slice(0, 2), 16),
    parseInt(full.slice(2, 4), 16),
    parseInt(full.slice(4, 6), 16),
  ];
}

function parseRgba(rgba: string): { rgb: Rgb; alpha: number } {
  const match = rgba
    .trim()
    .match(/^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([0-9.]+)\s*)?\)$/);
  if (!match) {
    throw new Error(`Invalid rgba color: ${rgba}`);
  }
  return {
    rgb: [Number(match[1]), Number(match[2]), Number(match[3])],
    alpha: match[4] !== undefined ? Number(match[4]) : 1,
  };
}

function blendOver(fg: Rgb, alpha: number, bg: Rgb): Rgb {
  return [
    fg[0] * alpha + bg[0] * (1 - alpha),
    fg[1] * alpha + bg[1] * (1 - alpha),
    fg[2] * alpha + bg[2] * (1 - alpha),
  ];
}

function relativeLuminance([r, g, b]: Rgb): number {
  const toLinear = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(c1: Rgb, c2: Rgb): number {
  const l1 = relativeLuminance(c1);
  const l2 = relativeLuminance(c2);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function parseBuiltinThemesFromRust(source: string): ThemeDefinition[] {
  const start = source.indexOf('pub fn builtin_themes()');
  const end = source.indexOf('fn sanitize_theme_id');
  if (start === -1 || end === -1 || end <= start) {
    throw new Error('Could not locate builtin_themes() in settings.rs');
  }
  const block = source.slice(start, end);
  const regex =
    /id:\s*"([^"]+)"\.into\(\)[\s\S]*?name:\s*"([^"]+)"\.into\(\)[\s\S]*?ui_bg:\s*"([^"]+)"[\s\S]*?ui_surface:\s*"([^"]+)"[\s\S]*?ui_surface_alt:\s*"([^"]+)"[\s\S]*?ui_border:\s*"([^"]+)"[\s\S]*?ui_text:\s*"([^"]+)"[\s\S]*?ui_text_muted:\s*"([^"]+)"[\s\S]*?ui_accent:\s*"([^"]+)"[\s\S]*?ui_danger:\s*"([^"]+)"[\s\S]*?term_background:\s*"([^"]+)"[\s\S]*?term_foreground:\s*"([^"]+)"/g;

  const themes: ThemeDefinition[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(block)) !== null) {
    themes.push({
      id: match[1],
      name: match[2],
      isBuiltin: true,
      colors: {
        uiBg: match[3],
        uiSurface: match[4],
        uiSurfaceAlt: match[5],
        uiBorder: match[6],
        uiText: match[7],
        uiTextMuted: match[8],
        uiAccent: match[9],
        uiDanger: match[10],
        termBackground: match[11],
        termForeground: match[12],
        termCursor: match[9],
        termSelection: 'rgba(0, 0, 0, 0.2)',
        ansi: [],
      },
    });
  }
  return themes;
}

describe('Built-in theme WCAG 2.2 AA contrast compliance', () => {
  const themes = parseBuiltinThemesFromRust(settingsRs);

  it('loads all 7 built-in themes from crates/flip-core/src/store/settings.rs', () => {
    expect(themes.map((t) => t.id)).toEqual([
      'flip-dark',
      'flip-light',
      'quartz-dark',
      'braun-dark',
      'braun-light',
      'tokyo-night',
      'solarized-dark',
    ]);
  });

  for (const theme of themes) {
    describe(`theme "${theme.id}" (${theme.name})`, () => {
      const surfaces: Array<[string, Rgb]> = [
        ['uiBg', parseHex(theme.colors.uiBg)],
        ['uiSurface', parseHex(theme.colors.uiSurface)],
      ];
      const allSurfaces: Array<[string, Rgb]> = [
        ...surfaces,
        ['uiSurfaceAlt', parseHex(theme.colors.uiSurfaceAlt)],
      ];

      it('passes WCAG 2.2 SC 1.4.3 (>= 4.5:1) for all core foreground tokens on uiBg and uiSurface', () => {
        const foregrounds: Array<[string, string]> = [
          ['uiText', theme.colors.uiText],
          ['uiTextMuted', theme.colors.uiTextMuted],
          ['uiAccent', theme.colors.uiAccent],
          ['uiDanger', theme.colors.uiDanger],
        ];
        for (const [fgName, fgHex] of foregrounds) {
          const fgRgb = parseHex(fgHex);
          for (const [bgName, bgRgb] of surfaces) {
            const ratio = contrastRatio(fgRgb, bgRgb);
            expect(
              ratio,
              `${theme.id}: ${fgName}(${fgHex}) on ${bgName} was ${ratio.toFixed(2)}:1`,
            ).toBeGreaterThanOrEqual(4.5);
          }
        }
      });

      it('passes WCAG 2.2 SC 1.4.3 (>= 4.5:1) for derived semantic tokens (--ui-ok, --ui-warn, --ui-mcp)', () => {
        const derived = deriveThemeTokens(theme, 'obsidian');
        const semanticTokens: Array<[string, string]> = [
          ['--ui-ok', derived.uiOk],
          ['--ui-warn', derived.uiWarn],
          ['--ui-mcp', derived.uiMcp],
        ];
        for (const [tokName, tokHex] of semanticTokens) {
          const fgRgb = parseHex(tokHex);
          for (const [bgName, bgRgb] of surfaces) {
            const ratio = contrastRatio(fgRgb, bgRgb);
            expect(
              ratio,
              `${theme.id}: ${tokName}(${tokHex}) on ${bgName} was ${ratio.toFixed(2)}:1`,
            ).toBeGreaterThanOrEqual(4.5);
          }
        }
      });

      it('passes WCAG 2.2 SC 1.4.3 (>= 4.5:1) for primary button foreground on background across UI styles', () => {
        const styles: UiStyle[] = ['obsidian', 'quartz', 'braun', 'zen'];
        for (const uiStyle of styles) {
          const derived = deriveThemeTokens(theme, uiStyle);
          const ratio = contrastRatio(
            parseHex(derived.uiPrimaryFg),
            parseHex(derived.uiPrimaryBg),
          );
          expect(
            ratio,
            `${theme.id} (${uiStyle}): primary fg(${derived.uiPrimaryFg}) on bg(${derived.uiPrimaryBg}) was ${ratio.toFixed(2)}:1`,
          ).toBeGreaterThanOrEqual(4.5);
        }
      });

      it('passes WCAG 2.2 SC 1.4.11 (>= 3.0:1) for interactive border (--ui-border-strong) on all surfaces', () => {
        const derived = deriveThemeTokens(theme, 'obsidian');
        const { rgb, alpha } = parseRgba(derived.uiBorderStrong);
        for (const [bgName, bgRgb] of allSurfaces) {
          const composited = blendOver(rgb, alpha, bgRgb);
          const ratio = contrastRatio(composited, bgRgb);
          expect(
            ratio,
            `${theme.id}: --ui-border-strong(${derived.uiBorderStrong}) on ${bgName} was ${ratio.toFixed(2)}:1`,
          ).toBeGreaterThanOrEqual(3.0);
        }
      });

      it('passes WCAG 2.2 SC 1.4.11 (>= 3.0:1) for focus ring (100% --ui-accent) on all surfaces', () => {
        const focusRgb = parseHex(theme.colors.uiAccent);
        for (const [bgName, bgRgb] of allSurfaces) {
          const ratio = contrastRatio(focusRgb, bgRgb);
          expect(
            ratio,
            `${theme.id}: focus ring(${theme.colors.uiAccent}) on ${bgName} was ${ratio.toFixed(2)}:1`,
          ).toBeGreaterThanOrEqual(3.0);
        }
      });
    });
  }

  it('enforces full-opacity Zen chrome, full-opacity sidebar headers, and 100% accent focus outlines in design-2035.css', async () => {
    const fsModuleName = 'node:fs';
    const fs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (path: URL, encoding: string) => string;
    };
    const designCss = fs.readFileSync(
      new URL('../styles/design-2035.css', import.meta.url),
      'utf8',
    );
    expect(designCss.length).toBeGreaterThan(1000);
    expect(designCss).not.toContain('--chrome-idle-opacity: 0.62');
    expect(designCss).not.toMatch(/\.sidebar-group-title\s*\{[^}]*opacity\s*:\s*0\./);
    expect(designCss).not.toContain('color-mix(in srgb, var(--ui-accent) 75%, transparent)');
    expect(designCss).toContain('outline: 2px solid var(--ui-accent);');
  });
});
