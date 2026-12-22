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

const BUILTIN_THEMES: ThemeDefinition[] = [
  {
    id: 'flip-dark',
    name: 'Obsidian Dark',
    isBuiltin: true,
    colors: {
      uiBg: '#0c0d10',
      uiSurface: '#14151a',
      uiSurfaceAlt: '#1b1d24',
      uiBorder: '#262830',
      uiText: '#ededf0',
      uiTextMuted: '#989aa6',
      uiAccent: '#38bdf8',
      uiDanger: '#f43f5e',
      termBackground: '#09090b',
      termForeground: '#ededf0',
      termCursor: '#38bdf8',
      termSelection: 'rgba(56, 189, 248, 0.24)',
      ansi: [
        '#18181b', '#f43f5e', '#34d399', '#f59e0b',
        '#38bdf8', '#a78bfa', '#2dd4bf', '#d4d4d8',
        '#52525b', '#fb7185', '#6ee7b7', '#fbbf24',
        '#7dd3fc', '#c4b5fd', '#5eead4', '#fafafa',
      ],
    },
  },
  {
    id: 'flip-light',
    name: 'Alabaster Light',
    isBuiltin: true,
    colors: {
      uiBg: '#f6f6f4',
      uiSurface: '#ffffff',
      uiSurfaceAlt: '#ecece8',
      uiBorder: '#deded8',
      uiText: '#141413',
      uiTextMuted: '#5c5c58',
      uiAccent: '#0284c7',
      uiDanger: '#e11d48',
      termBackground: '#ffffff',
      termForeground: '#141413',
      termCursor: '#0284c7',
      termSelection: 'rgba(2, 132, 199, 0.18)',
      ansi: [
        '#18181b', '#e11d48', '#059669', '#d97706',
        '#0284c7', '#7c3aed', '#0d9488', '#52525b',
        '#71717a', '#f43f5e', '#10b981', '#f59e0b',
        '#0ea5e9', '#8b5cf6', '#14b8a6', '#27272a',
      ],
    },
  },
  {
    id: 'quartz-dark',
    name: 'Quartz Slate',
    isBuiltin: true,
    colors: {
      uiBg: '#0e121b',
      uiSurface: '#151b28',
      uiSurfaceAlt: '#1d2536',
      uiBorder: '#2a3449',
      uiText: '#f1f5f9',
      uiTextMuted: '#94a3b8',
      uiAccent: '#7dd3fc',
      uiDanger: '#fb7185',
      termBackground: '#0b0d13',
      termForeground: '#f1f5f9',
      termCursor: '#7dd3fc',
      termSelection: 'rgba(125, 211, 252, 0.24)',
      ansi: [
        '#1e293b', '#fb7185', '#34d399', '#fbbf24',
        '#7dd3fc', '#c4b5fd', '#5eead4', '#cbd5e1',
        '#64748b', '#fda4af', '#6ee7b7', '#fde68a',
        '#bae6fd', '#ddd6fe', '#99f6e4', '#f8fafc',
      ],
    },
  },
  {
    id: 'braun-dark',
    name: 'Braun Graphite',
    isBuiltin: true,
    colors: {
      uiBg: '#141412',
      uiSurface: '#1c1c19',
      uiSurfaceAlt: '#252521',
      uiBorder: '#32322d',
      uiText: '#ecebe4',
      uiTextMuted: '#9d9b90',
      uiAccent: '#ff5a1f',
      uiDanger: '#ef4444',
      termBackground: '#0f0f0d',
      termForeground: '#ecebe4',
      termCursor: '#ff5a1f',
      termSelection: 'rgba(255, 90, 31, 0.25)',
      ansi: [
        '#20201d', '#ef4444', '#4ade80', '#facc15',
        '#60a5fa', '#c084fc', '#2dd4bf', '#d6d4cb',
        '#636259', '#f87171', '#86efac', '#fde047',
        '#93c5fd', '#d8b4fe', '#5eead4', '#faf9f5',
      ],
    },
  },
  {
    id: 'braun-light',
    name: 'Braun Bone',
    isBuiltin: true,
    colors: {
      uiBg: '#eeece4',
      uiSurface: '#f5f3ec',
      uiSurfaceAlt: '#e3e0d5',
      uiBorder: '#cfcbc0',
      uiText: '#181714',
      uiTextMuted: '#5b5951',
      uiAccent: '#e5430b',
      uiDanger: '#dc2626',
      termBackground: '#faf9f5',
      termForeground: '#181714',
      termCursor: '#e5430b',
      termSelection: 'rgba(229, 67, 11, 0.18)',
      ansi: [
        '#181714', '#dc2626', '#15803d', '#b45309',
        '#1d4ed8', '#7e22ce', '#0f766e', '#5b5951',
        '#8c897f', '#ef4444', '#16a34a', '#d97706',
        '#2563eb', '#9333ea', '#0d9488', '#2c2b26',
      ],
    },
  },
  {
    id: 'tokyo-night',
    name: 'Tokyo Night',
    isBuiltin: true,
    colors: {
      uiBg: '#16161e',
      uiSurface: '#1a1b26',
      uiSurfaceAlt: '#24283b',
      uiBorder: '#2f354d',
      uiText: '#c0caf5',
      uiTextMuted: '#9aa5ce',
      uiAccent: '#7aa2f7',
      uiDanger: '#f7768e',
      termBackground: '#1a1b26',
      termForeground: '#c0caf5',
      termCursor: '#c0caf5',
      termSelection: 'rgba(122, 162, 247, 0.28)',
      ansi: [
        '#15161e', '#f7768e', '#9ece6a', '#e0af68',
        '#7aa2f7', '#bb9af7', '#7dcfff', '#a9b1d6',
        '#414868', '#f7768e', '#9ece6a', '#e0af68',
        '#7aa2f7', '#bb9af7', '#7dcfff', '#c0caf5',
      ],
    },
  },
  {
    id: 'solarized-dark',
    name: 'Solarized Dark',
    isBuiltin: true,
    colors: {
      uiBg: '#00212b',
      uiSurface: '#002b36',
      uiSurfaceAlt: '#073642',
      uiBorder: '#164652',
      uiText: '#eee8d5',
      uiTextMuted: '#839496',
      uiAccent: '#2aa198',
      uiDanger: '#dc322f',
      termBackground: '#002b36',
      termForeground: '#93a1a1',
      termCursor: '#2aa198',
      termSelection: 'rgba(42, 161, 152, 0.28)',
      ansi: [
        '#073642', '#dc322f', '#859900', '#b58900',
        '#268bd2', '#d33682', '#2aa198', '#eee8d5',
        '#586e75', '#cb4b16', '#586e75', '#657b83',
        '#839496', '#6c71c4', '#93a1a1', '#fdf6e3',
      ],
    },
  },
];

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
  it('passes WCAG 1.4.3 (>= 4.5:1) and 1.4.11 (>= 3.0:1) across all 7 built-in themes and 4 UI styles', () => {
    for (const theme of BUILTIN_THEMES) {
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

  it('leaves xterm.js ANSI colors untouched in buildXtermTheme', () => {
    for (const theme of BUILTIN_THEMES) {
      const xterm = buildXtermTheme(theme);
      expect(xterm.black).toBe(theme.colors.ansi[0]);
      expect(xterm.red).toBe(theme.colors.ansi[1]);
      expect(xterm.green).toBe(theme.colors.ansi[2]);
      expect(xterm.brightWhite).toBe(theme.colors.ansi[15]);
    }
  });

  it('solveContrastColor returns already-passing colors unchanged', () => {
    expect(solveContrastColor('#ededf0', ['#0c0d10', '#14151a'], 4.5, true)).toBe('#ededf0');
  });
});
