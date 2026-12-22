import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ThemeDefinition, UiStyle } from '../types';
import {
  DEFAULT_APPEARANCE,
  applyThemeCssVars,
  blendRgb,
  contrastRatio,
  contrastRatioRgb,
  isLightTheme,
  parseHexRgb,
  type RgbTuple,
} from './theme';

vi.mock('./ipc', () => ({
  syncWindowTheme: vi.fn().mockResolvedValue(undefined),
}));

const UI_STYLES: UiStyle[] = ['obsidian', 'quartz', 'braun', 'zen'];
const ZEN_IDLE_CHROME_OPACITY = 0.9;

const PLACEHOLDER_ANSI: string[] = Array(16).fill('#000000');

// Mirrors builtin_themes() in crates/flip-core/src/store/settings.rs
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
      ansi: PLACEHOLDER_ANSI,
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
      uiAccent: '#0369a1',
      uiDanger: '#be123c',
      termBackground: '#ffffff',
      termForeground: '#141413',
      termCursor: '#0369a1',
      termSelection: 'rgba(2, 132, 199, 0.18)',
      ansi: PLACEHOLDER_ANSI,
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
      ansi: PLACEHOLDER_ANSI,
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
      uiDanger: '#f87171',
      termBackground: '#0f0f0d',
      termForeground: '#ecebe4',
      termCursor: '#ff5a1f',
      termSelection: 'rgba(255, 90, 31, 0.25)',
      ansi: PLACEHOLDER_ANSI,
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
      uiAccent: '#ad2e05',
      uiDanger: '#b91c1c',
      termBackground: '#faf9f5',
      termForeground: '#181714',
      termCursor: '#ad2e05',
      termSelection: 'rgba(229, 67, 11, 0.18)',
      ansi: PLACEHOLDER_ANSI,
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
      ansi: PLACEHOLDER_ANSI,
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
      uiTextMuted: '#93a1a1',
      uiAccent: '#2fb8ad',
      uiDanger: '#f47774',
      termBackground: '#002b36',
      termForeground: '#93a1a1',
      termCursor: '#2fb8ad',
      termSelection: 'rgba(42, 161, 152, 0.28)',
      ansi: PLACEHOLDER_ANSI,
    },
  },
];

function parseRgba(cssColor: string): { rgb: RgbTuple; alpha: number } | null {
  const match = cssColor
    .trim()
    .match(
      /^rgba\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*\)$/i,
    );
  if (!match) return null;
  return {
    rgb: [Number(match[1]), Number(match[2]), Number(match[3])],
    alpha: Number(match[4]),
  };
}

function contrastCssColorOverHex(cssColor: string, bgHex: string): number {
  const bg = parseHexRgb(bgHex);
  if (!bg) throw new Error(`Invalid bg hex: ${bgHex}`);
  const hex = parseHexRgb(cssColor);
  if (hex) return contrastRatioRgb(hex, bg);
  const rgba = parseRgba(cssColor);
  if (rgba) {
    return contrastRatioRgb(blendRgb(rgba.rgb, bg, rgba.alpha), bg);
  }
  throw new Error(`Unsupported CSS color format: ${cssColor}`);
}

interface MockStyle {
  colorScheme: string;
  backgroundColor: string;
  props: Map<string, string>;
  setProperty(name: string, value: string): void;
  getPropertyValue(name: string): string;
}

function installDomMocks(): { dataset: Record<string, string>; style: MockStyle } {
  const dataset: Record<string, string> = {};
  const style: MockStyle = {
    colorScheme: '',
    backgroundColor: '',
    props: new Map<string, string>(),
    setProperty(name: string, value: string) {
      this.props.set(name, value);
    },
    getPropertyValue(name: string) {
      return this.props.get(name) ?? '';
    },
  };
  const storage = new Map<string, string>();
  vi.stubGlobal('document', {
    documentElement: {
      dataset,
      style,
    },
  });
  vi.stubGlobal('window', {
    localStorage: {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, v: string) => {
        storage.set(k, v);
      },
      removeItem: (k: string) => {
        storage.delete(k);
      },
    },
  });
  return { dataset, style };
}

describe('theme WCAG 2.2 AA contrast matrix', () => {
  let dom: { dataset: Record<string, string>; style: MockStyle };

  beforeEach(() => {
    dom = installDomMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('covers all 7 built-in themes and separates tokyo-night muted text from accent', () => {
    expect(BUILTIN_THEMES).toHaveLength(7);
    const tokyo = BUILTIN_THEMES.find((t) => t.id === 'tokyo-night');
    expect(tokyo).toBeDefined();
    expect(tokyo!.colors.uiTextMuted.toLowerCase()).not.toBe(tokyo!.colors.uiAccent.toLowerCase());
  });

  it('sets CSS color-scheme to light on light themes and dark on dark themes', () => {
    for (const theme of BUILTIN_THEMES) {
      applyThemeCssVars(theme, { ...DEFAULT_APPEARANCE, themeId: theme.id, uiStyle: 'obsidian' });
      const expected = theme.id === 'flip-light' || theme.id === 'braun-light' ? 'light' : 'dark';
      expect(isLightTheme(theme)).toBe(expected === 'light');
      expect(dom.dataset.colorScheme).toBe(expected);
      expect(dom.style.colorScheme).toBe(expected);
    }
  });

  it('passes WCAG 1.4.3 (>= 4.5:1) and 1.4.11 (>= 3.0:1) across all 28 theme x UI style pairs', () => {
    const failures: string[] = [];

    for (const theme of BUILTIN_THEMES) {
      for (const uiStyle of UI_STYLES) {
        applyThemeCssVars(theme, { ...DEFAULT_APPEARANCE, themeId: theme.id, uiStyle });
        const get = (name: string) => dom.style.getPropertyValue(name);

        const surfaces: Array<[string, string]> = [
          ['--ui-bg', get('--ui-bg')],
          ['--ui-surface', get('--ui-surface')],
          ['--ui-surface-alt', get('--ui-surface-alt')],
        ];
        const textTokens: Array<[string, string]> = [
          ['--ui-text', get('--ui-text')],
          ['--ui-text-muted', get('--ui-text-muted')],
          ['--ui-accent', get('--ui-accent')],
          ['--ui-danger', get('--ui-danger')],
          ['--ui-ok', get('--ui-ok')],
          ['--ui-warn', get('--ui-warn')],
        ];

        for (const [fgName, fgHex] of textTokens) {
          for (const [bgName, bgHex] of surfaces) {
            const ratio = contrastRatio(fgHex, bgHex);
            if (ratio < 4.5) {
              failures.push(
                `${theme.id}/${uiStyle}: ${fgName} (${fgHex}) on ${bgName} (${bgHex}) = ${ratio.toFixed(2)}:1`,
              );
            }
          }
        }

        const primaryRatio = contrastRatio(get('--ui-primary-fg'), get('--ui-primary-bg'));
        if (primaryRatio < 4.5) {
          failures.push(
            `${theme.id}/${uiStyle}: --ui-primary-fg (${get('--ui-primary-fg')}) on --ui-primary-bg (${get('--ui-primary-bg')}) = ${primaryRatio.toFixed(2)}:1`,
          );
        }

        const dangerRatio = contrastRatio(get('--ui-danger-fg'), get('--ui-danger'));
        if (dangerRatio < 4.5) {
          failures.push(
            `${theme.id}/${uiStyle}: --ui-danger-fg (${get('--ui-danger-fg')}) on --ui-danger (${get('--ui-danger')}) = ${dangerRatio.toFixed(2)}:1`,
          );
        }

        const controlBorder = get('--ui-control-border');
        for (const [bgName, bgHex] of surfaces) {
          const borderRatio = contrastCssColorOverHex(controlBorder, bgHex);
          if (borderRatio < 3.0) {
            failures.push(
              `${theme.id}/${uiStyle}: --ui-control-border (${controlBorder}) on ${bgName} (${bgHex}) = ${borderRatio.toFixed(2)}:1`,
            );
          }
        }

        const switchTrack = uiStyle === 'braun' ? get('--ui-accent') : get('--ui-ok');
        const thumbRatio = contrastRatio(get('--ui-switch-thumb'), switchTrack);
        if (thumbRatio < 3.0) {
          failures.push(
            `${theme.id}/${uiStyle}: --ui-switch-thumb (${get('--ui-switch-thumb')}) on switch track (${switchTrack}) = ${thumbRatio.toFixed(2)}:1`,
          );
        }
      }
    }

    expect(failures).toEqual([]);
  });

  it('keeps zen idle sidebar muted text at >= 4.5:1 across all 7 built-in themes', () => {
    for (const theme of BUILTIN_THEMES) {
      const muted = parseHexRgb(theme.colors.uiTextMuted)!;
      const termBg = parseHexRgb(theme.colors.termBackground)!;
      const uiBg = parseHexRgb(theme.colors.uiBg)!;

      const onTermBg = contrastRatioRgb(blendRgb(muted, termBg, ZEN_IDLE_CHROME_OPACITY), termBg);
      const onUiBg = contrastRatioRgb(blendRgb(muted, uiBg, ZEN_IDLE_CHROME_OPACITY), uiBg);

      expect(onTermBg, `${theme.id} zen idle muted on termBg`).toBeGreaterThanOrEqual(4.5);
      expect(onUiBg, `${theme.id} zen idle muted on uiBg`).toBeGreaterThanOrEqual(4.5);
    }
  });
});
