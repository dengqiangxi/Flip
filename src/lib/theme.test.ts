/// <reference types="vite/client" />
import settingsRs from '../../crates/flip-core/src/store/settings.rs?raw';
import designCss from '../styles/design-2035.css?raw';
import appCss from '../styles/app.css?raw';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AppearanceSettings, ThemeDefinition, UiStyle } from '../types';
import {
  applyThemeCssVars,
  buildXtermTheme,
  compositeOver,
  contrastRatio,
  DEFAULT_APPEARANCE,
  parseHexColor,
  pickContrastingInk,
  rgbToHsl,
  solveContrastColor,
  solveThemeTokens,
  ZEN_IDLE_OPACITY,
} from './theme';

vi.mock('./ipc', () => ({
  syncWindowTheme: vi.fn().mockResolvedValue(undefined),
}));

// Read the shipped palettes so Rust changes cannot leave these tests exercising stale fixtures.
const BUILTIN_THEMES = settingsRs
  .split('pub fn builtin_themes()')[1]
  .split('fn sanitize_theme_id')[0]
  .split('ThemeDefinition {')
  .slice(1)
  .map((block): ThemeDefinition => {
    const fields = Object.fromEntries(
      Array.from(block.matchAll(/(\w+):\s*"([^"]+)"/g), ([, key, value]) => [key, value]),
    );
    const ansi = Array.from(block.split('ansi:')[1].matchAll(/"(#[\da-f]{6})"/gi), (m) => m[1]);
    return {
      id: fields.id,
      name: fields.name,
      isBuiltin: true,
      colors: {
        uiBg: fields.ui_bg,
        uiSurface: fields.ui_surface,
        uiSurfaceAlt: fields.ui_surface_alt,
        uiBorder: fields.ui_border,
        uiText: fields.ui_text,
        uiTextMuted: fields.ui_text_muted,
        uiAccent: fields.ui_accent,
        uiDanger: fields.ui_danger,
        termBackground: fields.term_background,
        termForeground: fields.term_foreground,
        termCursor: fields.term_cursor,
        termSelection: fields.term_selection,
        ansi,
      },
    };
  });

const UI_STYLES: UiStyle[] = ['obsidian', 'quartz', 'braun', 'zen'];

const ADVERSARIAL_CUSTOM_THEMES: ThemeDefinition[] = [
  {
    id: 'custom-solar-light',
    name: 'Custom Solar Light',
    isBuiltin: false,
    colors: {
      uiBg: '#fdf6e3',
      uiSurface: '#fffdf7',
      uiSurfaceAlt: '#eee8d5',
      uiBorder: '#e9e3d0',
      uiText: '#93a1a1', // failing light-on-light text
      uiTextMuted: '#c5c9c2', // very low contrast muted text
      uiAccent: '#f5b041', // faint yellow-orange accent
      uiDanger: '#f1948a', // pale coral danger
      termBackground: '#fdf6e3',
      termForeground: '#657b83',
      termCursor: '#f5b041',
      termSelection: 'rgba(245, 176, 65, 0.2)',
      ansi: BUILTIN_THEMES[1].colors.ansi,
    },
  },
  {
    id: 'custom-dim-dark',
    name: 'Custom Dim Dark',
    isBuiltin: false,
    colors: {
      uiBg: '#12141a',
      uiSurface: '#181b24',
      uiSurfaceAlt: '#212533',
      uiBorder: '#242838',
      uiText: '#4a4e61', // failing dark-on-dark text
      uiTextMuted: '#323646', // near-invisible muted text
      uiAccent: '#264385', // dark blue accent
      uiDanger: '#7f1d1d', // dark crimson danger
      termBackground: '#101218',
      termForeground: '#d4d8e8',
      termCursor: '#264385',
      termSelection: 'rgba(38, 67, 133, 0.25)',
      ansi: BUILTIN_THEMES[0].colors.ansi,
    },
  },
  {
    id: 'custom-mid-slate',
    name: 'Custom Mid Slate',
    isBuiltin: false,
    colors: {
      uiBg: '#2e3440',
      uiSurface: '#3b4252',
      uiSurfaceAlt: '#434c5e',
      uiBorder: '#4c566a',
      uiText: '#81a1c1',
      uiTextMuted: '#5e6b82',
      uiAccent: '#5e81ac',
      uiDanger: '#bf616a',
      termBackground: '#2e3440',
      termForeground: '#d8dee9',
      termCursor: '#88c0d0',
      termSelection: 'rgba(136, 192, 208, 0.25)',
      ansi: BUILTIN_THEMES[0].colors.ansi,
    },
  },
];

function createMockDom(prefersContrastMore = false) {
  const props = new Map<string, string>();
  const style = {
    colorScheme: '',
    backgroundColor: '',
    setProperty(key: string, val: string) {
      props.set(key, val);
    },
    getPropertyValue(key: string) {
      return props.get(key) ?? '';
    },
  };
  const dataset: Record<string, string> = {};
  const storage = new Map<string, string>();

  const mockDocument = {
    documentElement: {
      style,
      dataset,
    },
  };
  const mockWindow = {
    localStorage: {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage.set(k, v);
      },
    },
    matchMedia: (query: string) => ({
      matches: query === '(prefers-contrast: more)' ? prefersContrastMore : false,
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    }),
  };

  vi.stubGlobal('document', mockDocument);
  vi.stubGlobal('window', mockWindow);
  return { props, style, dataset, storage };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('WCAG 2.2 runtime contrast solver', () => {
  it('keeps notification, session and confirmation labels legible on their actual backgrounds', () => {
    const { props } = createMockDom();
    const styles = appCss + '\n' + designCss;
    const rule = (selector: string) => styles.split(selector + ' {').slice(1).at(-1)?.split('}')[0] ?? '';
    expect(rule('.notif-drawer-filters')).not.toContain('opacity:');
    const pairs = [
      '.tab-close-confirm-btn.is-confirm',
      '.tab-close-confirm-btn.is-cancel',
      '.tab-close-confirm-btn.is-cancel:hover',
      '.status-notif-badge.tone-danger',
      '.status-notif-badge.tone-warn',
      '.status-notif-badge.tone-idle',
      '.notif-card-source',
      '.tag-pill',
      '.pane-kex-badge',
      '.pane-si-badge.si-active',
      '.pane-si-badge.si-injecting',
      '.exit-ok',
      '.pane-banner-warn',
    ].map((selector) => {
      const css = rule(selector);
      const fg = css.match(/\bcolor:\s*var\((--[\w-]+)\);/)?.[1];
      const bg = css.match(/\bbackground:\s*var\((--[\w-]+)\);/)?.[1];
      expect(fg && bg, selector + ' requires an opaque theme color pair').toBeTruthy();
      expect(css).not.toContain('opacity:');
      return { selector, fg: fg!, bg: bg! };
    });
    expect(rule('.tab-close-confirm-btn.is-confirm:hover')).not.toMatch(/background|color:|opacity:/);
    for (const theme of [...BUILTIN_THEMES, ...ADVERSARIAL_CUSTOM_THEMES]) {
      for (const uiStyle of UI_STYLES) {
        for (const highContrast of [false, true]) {
          applyThemeCssVars(theme, { ...DEFAULT_APPEARANCE, uiStyle, highContrast });
          for (const { selector, fg, bg } of pairs) {
            expect(contrastRatio(props.get(fg)!, props.get(bg)!), theme.id + ' ' + selector)
              .toBeGreaterThanOrEqual(4.5);
          }
        }
      }
    }
  });

  it('passes WCAG 1.4.3 (>= 4.5:1) and 1.4.11 (>= 3.0:1) across all 7 built-in themes and 4 UI styles', () => {
    expect(BUILTIN_THEMES).toHaveLength(7);
    for (const theme of BUILTIN_THEMES) {
      expect(theme.colors.ansi).toHaveLength(16);
      const surfaces = [theme.colors.uiBg, theme.colors.uiSurface, theme.colors.uiSurfaceAlt];

      for (const uiStyle of UI_STYLES) {
        for (const highContrast of [false, true]) {
          const appearance: AppearanceSettings = {
            ...DEFAULT_APPEARANCE,
            themeId: theme.id,
            uiStyle,
            highContrast,
          };
          const solved = solveThemeTokens(theme, appearance, { systemHighContrast: false });

          const textTokens: Array<[string, string]> = [
            ['--ui-text', solved.uiText],
            ['--ui-text-muted', solved.uiTextMuted],
            ['--ui-accent', solved.uiAccent],
            ['--ui-danger', solved.uiDanger],
            ['--ui-ok', solved.uiOk],
            ['--ui-warn', solved.uiWarn],
            ['--ui-mcp', solved.uiMcp],
          ];

          for (const [name, fg] of textTokens) {
            for (const bg of surfaces) {
              expect(
                contrastRatio(fg, bg),
                `${theme.id}/${uiStyle}/hc=${highContrast} ${name} (${fg}) on ${bg}`,
              ).toBeGreaterThanOrEqual(4.5);
            }
          }

          // Primary button, danger button, and switch thumb contrast
          expect(
            contrastRatio(solved.uiPrimaryFg, solved.uiPrimaryBg),
            `${theme.id}/${uiStyle} --ui-primary-fg on --ui-primary-bg`,
          ).toBeGreaterThanOrEqual(4.5);

          expect(
            contrastRatio(solved.uiDangerFg, solved.uiDanger),
            `${theme.id}/${uiStyle} --ui-danger-fg on --ui-danger`,
          ).toBeGreaterThanOrEqual(4.5);

          const switchTrack = uiStyle === 'braun' ? solved.uiAccent : solved.uiOk;
          expect(
            contrastRatio(solved.uiSwitchThumb, switchTrack),
            `${theme.id}/${uiStyle} --ui-switch-thumb on switch track`,
          ).toBeGreaterThanOrEqual(4.5);

          // Non-text control border contrast (>= 3.0:1 normal, >= 4.5:1 high contrast)
          const minBorderRatio = highContrast ? 4.5 : 3.0;
          for (const bg of surfaces) {
            expect(
              contrastRatio(solved.uiControlBorder, bg),
              `${theme.id}/${uiStyle}/hc=${highContrast} --ui-control-border (${solved.uiControlBorder}) on ${bg}`,
            ).toBeGreaterThanOrEqual(minBorderRatio);
          }

          // Zen idle sidebar opacity must keep muted sidebar text >= 4.5:1 even when High Contrast is off
          if (uiStyle === 'zen' && !highContrast) {
            const compositedMuted = compositeOver(
              solved.uiTextMuted,
              theme.colors.termBackground,
              ZEN_IDLE_OPACITY,
            );
            expect(
              contrastRatio(compositedMuted, theme.colors.termBackground),
              `${theme.id}/zen idle sidebar muted text composited at ${ZEN_IDLE_OPACITY}`,
            ).toBeGreaterThanOrEqual(4.5);
          }
        }
      }
    }
  });

  it('fixes adversarial low-contrast custom themes while preserving hue', () => {
    for (const theme of ADVERSARIAL_CUSTOM_THEMES) {
      const surfaces = [theme.colors.uiBg, theme.colors.uiSurface, theme.colors.uiSurfaceAlt];

      for (const uiStyle of UI_STYLES) {
        const solved = solveThemeTokens(
          theme,
          { ...DEFAULT_APPEARANCE, themeId: theme.id, uiStyle, highContrast: false },
          { systemHighContrast: false },
        );

        expect(solved.wasAdjusted).toBe(true);
        for (const bg of surfaces) {
          expect(contrastRatio(solved.uiText, bg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(solved.uiTextMuted, bg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(solved.uiAccent, bg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(solved.uiDanger, bg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(solved.uiOk, bg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(solved.uiWarn, bg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(solved.uiControlBorder, bg)).toBeGreaterThanOrEqual(3.0);
        }

        // Accent hue should be preserved within <= 6 degrees
        const origRgb = parseHexColor(theme.colors.uiAccent)!;
        const solvedRgb = parseHexColor(solved.uiAccent)!;
        const [origH] = rgbToHsl(origRgb[0], origRgb[1], origRgb[2]);
        const [solvedH] = rgbToHsl(solvedRgb[0], solvedRgb[1], solvedRgb[2]);
        const hueDiff = Math.min(Math.abs(origH - solvedH), 360 - Math.abs(origH - solvedH));
        expect(hueDiff, `${theme.id} accent hue shift`).toBeLessThanOrEqual(6);
      }
    }
  });

  it('pickContrastingInk replaces the 0.28 luminance cutoff and guarantees >= 4.5:1 on any hex', () => {
    const trickyBgs = ['#0284c7', '#e5430b', '#dc2626', '#059669', '#d97706', '#7aa2f7', '#ff5a1f'];
    for (const bg of trickyBgs) {
      const ink = pickContrastingInk(bg);
      expect(contrastRatio(ink, bg), `ink ${ink} on ${bg}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('sets CSS colorScheme, dataset.highContrast, and semantic CSS variables in applyThemeCssVars', () => {
    const lightTheme = BUILTIN_THEMES.find((t) => t.id === 'flip-light')!;
    const dom1 = createMockDom(false);
    applyThemeCssVars(lightTheme, { ...DEFAULT_APPEARANCE, highContrast: false });
    expect(dom1.dataset.colorScheme).toBe('light');
    expect(dom1.style.colorScheme).toBe('light');
    expect(dom1.dataset.highContrast).toBe('false');
    expect(dom1.props.get('--ui-control-border')).toMatch(/^#[0-9a-f]{6}$/i);
    expect(dom1.props.get('--ui-danger-fg')).toMatch(/^#[0-9a-f]{6}$/i);
    expect(dom1.props.get('--ui-switch-thumb')).toMatch(/^#[0-9a-f]{6}$/i);

    // Explicit High Contrast setting
    const dom2 = createMockDom(false);
    applyThemeCssVars(lightTheme, { ...DEFAULT_APPEARANCE, highContrast: true });
    expect(dom2.dataset.highContrast).toBe('true');

    // Inherited OS prefers-contrast: more
    const dom3 = createMockDom(true);
    applyThemeCssVars(BUILTIN_THEMES[0], { ...DEFAULT_APPEARANCE, highContrast: false });
    expect(dom3.dataset.colorScheme).toBe('dark');
    expect(dom3.style.colorScheme).toBe('dark');
    expect(dom3.dataset.highContrast).toBe('true');
  });

  it('executes under 1ms per theme switch', () => {
    const iterations = 100;
    const start = performance.now();
    for (let i = 0; i < iterations; i += 1) {
      const theme = BUILTIN_THEMES[i % BUILTIN_THEMES.length];
      solveThemeTokens(theme, DEFAULT_APPEARANCE, { systemHighContrast: false });
    }
    const elapsedMs = performance.now() - start;
    expect(elapsedMs / iterations).toBeLessThan(1.0);
  });

  it('leaves xterm.js ANSI colors untouched in buildXtermTheme and applies subtle ruler/selection polish', () => {
    for (const theme of BUILTIN_THEMES) {
      const xterm = buildXtermTheme(theme);
      expect(xterm.black).toBe(theme.colors.ansi[0]);
      expect(xterm.red).toBe(theme.colors.ansi[1]);
      expect(xterm.green).toBe(theme.colors.ansi[2]);
      expect(xterm.brightWhite).toBe(theme.colors.ansi[15]);
      expect(xterm.overviewRulerBorder).toBe('#00000000');
      expect(xterm.selectionInactiveBackground).toBeTruthy();
      expect(xterm.scrollbarSliderBackground).toBeTruthy();
    }
    const customHex = buildXtermTheme({
      ...BUILTIN_THEMES[0],
      colors: { ...BUILTIN_THEMES[0].colors, termSelection: '#38bdf8' },
    });
    expect(customHex.selectionBackground).toBe('rgba(56, 189, 248, 0.18)');
  });

  it('solveContrastColor returns already-passing colors unchanged', () => {
    expect(solveContrastColor('#ededf0', ['#0c0d10', '#14151a'], 4.5, true)).toBe('#ededf0');
  });
});
