import type { ITheme } from '@xterm/xterm';
import type {
  AppearanceSettings,
  TabChromeStyle,
  TerminalSettings,
  ThemeDefinition,
  UiDensity,
  UiStyle,
} from '../types';
import { syncWindowTheme } from './ipc';

let lastSyncedWindowChrome = '';

export interface UiStyleMeta {
  id: UiStyle;
  nameZh: string;
  nameEn: string;
  taglineZh: string;
  taglineEn: string;
  recommendedDarkTheme: string;
  recommendedLightTheme: string;
  swatch: string;
}

export const UI_STYLE_PRESETS: UiStyleMeta[] = [
  {
    id: 'obsidian',
    nameZh: 'Obsidian 曜石仪器',
    nameEn: 'Obsidian Instrument',
    taglineZh: '纯中性碳黑 · 发丝边框 · 黑白高对比主按钮',
    taglineEn: 'Achromatic carbon · Hairline borders · High-contrast monochrome',
    recommendedDarkTheme: 'flip-dark',
    recommendedLightTheme: 'flip-light',
    swatch: '#09090b',
  },
  {
    id: 'quartz',
    nameZh: 'Quartz 石英通透',
    nameEn: 'Quartz Glass',
    taglineZh: 'macOS 空间外框 · 悬浮圆角内嵌终端画布',
    taglineEn: 'Spatial frame · Floating rounded terminal viewport',
    recommendedDarkTheme: 'quartz-dark',
    recommendedLightTheme: 'flip-light',
    swatch: '#38bdf8',
  },
  {
    id: 'braun',
    nameZh: 'Tactile Braun 工业机能',
    nameEn: 'Tactile Braun',
    taglineZh: '暖石墨铝黑 · 3px 精密倒角 · 信号橙单一强调',
    taglineEn: 'Anodized graphite · 3px machined radius · Signal orange accent',
    recommendedDarkTheme: 'braun-dark',
    recommendedLightTheme: 'braun-light',
    swatch: '#ff5a1f',
  },
  {
    id: 'zen',
    nameZh: 'Zen Void 禅意无界',
    nameEn: 'Zen Void',
    taglineZh: '全局无缝同色画布 · 下划线标签 · 闲置柔和淡化边栏',
    taglineEn: 'Borderless continuous ink · Underline tabs · Auto-quiet chrome',
    recommendedDarkTheme: 'flip-dark',
    recommendedLightTheme: 'flip-light',
    swatch: '#52525b',
  },
];

export const DEFAULT_APPEARANCE: Required<AppearanceSettings> = {
  themeId: 'flip-dark',
  language: 'zh-CN',
  sidebarCollapsed: true,
  uiStyle: 'obsidian',
  uiDensity: 'comfortable',
  uiFontFamily: 'system',
  uiFontSize: 13,
  tabStyle: 'auto',
  showStatusBar: true,
  reduceMotion: false,
  highContrast: false,
};

/** Default idle sidebar opacity for `zen` style; kept high enough so muted sidebar text passes 4.5:1. */
export const ZEN_IDLE_OPACITY = 0.92;

const TEXT_CONTRAST_TARGET = 4.55;
const HIGH_CONTRAST_MUTED_TARGET = 6.0;
const CONTROL_BORDER_TARGET = 3.05;
const HIGH_CONTRAST_BORDER_TARGET = 4.55;

export function parseHexColor(hex: string): [number, number, number] | null {
  const cleaned = hex.trim().replace(/^#/, '');
  const full =
    cleaned.length === 3
      ? cleaned
          .split('')
          .map((c) => c + c)
          .join('')
      : cleaned;
  if (!/^[0-9a-fA-F]{6}$/.test(full)) return null;
  return [
    parseInt(full.slice(0, 2), 16),
    parseInt(full.slice(2, 4), 16),
    parseInt(full.slice(4, 6), 16),
  ];
}

export function rgbToHex(r: number, g: number, b: number): string {
  const clamp = (v: number) => Math.max(0, Math.min(255, Math.round(v)));
  const toHex = (v: number) => clamp(v).toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

function rgbToLuminance(r: number, g: number, b: number): number {
  const toLinear = (channel: number) => {
    const v = channel / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

export function hexToLuminance(hex: string): number {
  const rgb = parseHexColor(hex);
  if (!rgb) return 0.1;
  return rgbToLuminance(rgb[0], rgb[1], rgb[2]);
}

function contrastRatioFromLuminance(l1: number, l2: number): number {
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

export function contrastRatio(fgHex: string, bgHex: string): number {
  return contrastRatioFromLuminance(hexToLuminance(fgHex), hexToLuminance(bgHex));
}

export function compositeOver(fgHex: string, bgHex: string, alpha: number): string {
  const fg = parseHexColor(fgHex);
  const bg = parseHexColor(bgHex);
  if (!fg || !bg) return fgHex;
  const a = Math.max(0, Math.min(1, alpha));
  return rgbToHex(
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
  );
}

export function rgbToHsl(r: number, g: number, b: number): [number, number, number] {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const l = (max + min) / 2;
  if (max === min) return [0, 0, l];
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h = 0;
  if (max === rn) {
    h = (gn - bn) / d + (gn < bn ? 6 : 0);
  } else if (max === gn) {
    h = (bn - rn) / d + 2;
  } else {
    h = (rn - gn) / d + 4;
  }
  return [h * 60, s, l];
}

export function hslToRgb(h: number, s: number, l: number): [number, number, number] {
  const hue = ((h % 360) + 360) % 360;
  const sat = Math.max(0, Math.min(1, s));
  const lig = Math.max(0, Math.min(1, l));
  if (sat === 0) {
    const v = lig * 255;
    return [v, v, v];
  }
  const q = lig < 0.5 ? lig * (1 + sat) : lig + sat - lig * sat;
  const p = 2 * lig - q;
  const hueToChannel = (t: number) => {
    let tt = t;
    if (tt < 0) tt += 1;
    if (tt > 1) tt -= 1;
    if (tt < 1 / 6) return p + (q - p) * 6 * tt;
    if (tt < 1 / 2) return q;
    if (tt < 2 / 3) return p + (q - p) * (2 / 3 - tt) * 6;
    return p;
  };
  const hn = hue / 360;
  return [
    hueToChannel(hn + 1 / 3) * 255,
    hueToChannel(hn) * 255,
    hueToChannel(hn - 1 / 3) * 255,
  ];
}

/**
 * Adjusts only HSL lightness (preserving hue and saturation) so `colorHex` achieves at least
 * `targetRatio` WCAG 2.2 contrast against every hex surface in `surfaces`.
 */
export function solveContrastColor(
  colorHex: string,
  surfaces: string[],
  targetRatio: number,
  preferLighten: boolean,
): string {
  const rgb = parseHexColor(colorHex);
  if (!rgb) return colorHex;

  const surfaceLums: number[] = [];
  for (const surface of surfaces) {
    const sRgb = parseHexColor(surface);
    if (sRgb) surfaceLums.push(rgbToLuminance(sRgb[0], sRgb[1], sRgb[2]));
  }
  if (surfaceLums.length === 0) return colorHex;

  const minContrastForRgb = (cand: [number, number, number]): number => {
    const lum = rgbToLuminance(cand[0], cand[1], cand[2]);
    let worst = Infinity;
    for (let i = 0; i < surfaceLums.length; i += 1) {
      const ratio = contrastRatioFromLuminance(lum, surfaceLums[i]);
      if (ratio < worst) worst = ratio;
    }
    return worst;
  };

  if (minContrastForRgb(rgb) >= targetRatio) {
    return colorHex;
  }

  const [h, s, currentL] = rgbToHsl(rgb[0], rgb[1], rgb[2]);

  const searchDirection = (lighten: boolean): string | null => {
    const endpointRgb: [number, number, number] = lighten ? [255, 255, 255] : [0, 0, 0];
    if (minContrastForRgb(endpointRgb) < targetRatio) {
      return null;
    }

    let lo = lighten ? currentL : 0;
    let hi = lighten ? 1 : currentL;
    for (let i = 0; i < 16; i += 1) {
      const mid = (lo + hi) * 0.5;
      const cand = hslToRgb(h, s, mid);
      if (minContrastForRgb(cand) >= targetRatio) {
        if (lighten) {
          hi = mid;
        } else {
          lo = mid;
        }
      } else if (lighten) {
        lo = mid;
      } else {
        hi = mid;
      }
    }

    let bestL = lighten ? hi : lo;
    let quantized = parseHexColor(rgbToHex(...hslToRgb(h, s, bestL))) ?? endpointRgb;
    for (let step = 0; step < 8 && minContrastForRgb(quantized) < targetRatio; step += 1) {
      bestL = lighten ? Math.min(1, bestL + 0.004) : Math.max(0, bestL - 0.004);
      quantized = parseHexColor(rgbToHex(...hslToRgb(h, s, bestL))) ?? endpointRgb;
    }

    if (minContrastForRgb(quantized) < targetRatio) {
      return rgbToHex(endpointRgb[0], endpointRgb[1], endpointRgb[2]);
    }
    return rgbToHex(quantized[0], quantized[1], quantized[2]);
  };

  const preferred = searchDirection(preferLighten);
  if (preferred) return preferred;

  const fallback = searchDirection(!preferLighten);
  if (fallback) return fallback;

  // Adversarial palette where neither pure black nor pure white meets target against all surfaces
  const whiteWorst = minContrastForRgb([255, 255, 255]);
  const blackWorst = minContrastForRgb([0, 0, 0]);
  return whiteWorst >= blackWorst ? '#ffffff' : '#000000';
}

function solveCompositedContrastColor(
  colorHex: string,
  bgHex: string,
  alpha: number,
  targetRatio: number,
  preferLighten: boolean,
): string {
  if (contrastRatio(compositeOver(colorHex, bgHex, alpha), bgHex) >= targetRatio) {
    return colorHex;
  }
  const rgb = parseHexColor(colorHex);
  const bgRgb = parseHexColor(bgHex);
  if (!rgb || !bgRgb) return colorHex;

  const [h, s, currentL] = rgbToHsl(rgb[0], rgb[1], rgb[2]);
  const testHex = (hex: string) => contrastRatio(compositeOver(hex, bgHex, alpha), bgHex);

  const searchDirection = (lighten: boolean): string | null => {
    const endpointHex = lighten ? '#ffffff' : '#000000';
    if (testHex(endpointHex) < targetRatio) return null;
    let lo = lighten ? currentL : 0;
    let hi = lighten ? 1 : currentL;
    for (let i = 0; i < 16; i += 1) {
      const mid = (lo + hi) * 0.5;
      const candHex = rgbToHex(...hslToRgb(h, s, mid));
      if (testHex(candHex) >= targetRatio) {
        if (lighten) hi = mid;
        else lo = mid;
      } else if (lighten) {
        lo = mid;
      } else {
        hi = mid;
      }
    }
    let bestL = lighten ? hi : lo;
    let bestHex = rgbToHex(...hslToRgb(h, s, bestL));
    for (let step = 0; step < 8 && testHex(bestHex) < targetRatio; step += 1) {
      bestL = lighten ? Math.min(1, bestL + 0.004) : Math.max(0, bestL - 0.004);
      bestHex = rgbToHex(...hslToRgb(h, s, bestL));
    }
    return testHex(bestHex) >= targetRatio ? bestHex : endpointHex;
  };

  return searchDirection(preferLighten) ?? searchDirection(!preferLighten) ?? colorHex;
}

/**
 * Selects high-contrast foreground ink (`darkInk` vs `lightInk`) by comparing WCAG contrast ratio
 * directly against `bgHex`, guaranteeing >= 4.5:1 for any valid background hex color.
 */
export function pickContrastingInk(
  bgHex: string,
  darkInk = '#09090b',
  lightInk = '#ffffff',
): string {
  const darkRatio = contrastRatio(darkInk, bgHex);
  const lightRatio = contrastRatio(lightInk, bgHex);
  const best = darkRatio >= lightRatio ? darkInk : lightInk;
  if (Math.max(darkRatio, lightRatio) < 4.5 && darkInk.toLowerCase() !== '#000000') {
    const pureBlackRatio = contrastRatio('#000000', bgHex);
    if (pureBlackRatio >= lightRatio) return '#000000';
  }
  return best;
}

export function isSystemHighContrast(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-contrast: more)').matches
  );
}

export interface SolvedThemeTokens {
  light: boolean;
  colorScheme: 'light' | 'dark';
  highContrast: boolean;
  uiStyle: UiStyle;
  uiText: string;
  uiTextMuted: string;
  uiAccent: string;
  uiDanger: string;
  uiOk: string;
  uiWarn: string;
  uiMcp: string;
  uiControlBorder: string;
  uiPrimaryBg: string;
  uiPrimaryFg: string;
  uiDangerFg: string;
  uiWarnFg: string;
  uiSwitchThumb: string;
  adjustedKeys: string[];
  wasAdjusted: boolean;
}

export function solveThemeTokens(
  theme: ThemeDefinition,
  appearance?: AppearanceSettings,
  options?: { systemHighContrast?: boolean },
): SolvedThemeTokens {
  const c = theme.colors;
  const light = isLightTheme(theme);
  const uiStyle: UiStyle = (appearance?.uiStyle as UiStyle) || 'obsidian';
  const highContrast =
    Boolean(appearance?.highContrast) ||
    (options?.systemHighContrast ?? isSystemHighContrast());

  const surfaces = [c.uiBg, c.uiSurface, c.uiSurfaceAlt];
  const preferLighten = !light;

  const uiText = solveContrastColor(c.uiText, surfaces, TEXT_CONTRAST_TARGET, preferLighten);
  const mutedTarget = highContrast ? HIGH_CONTRAST_MUTED_TARGET : TEXT_CONTRAST_TARGET;
  let uiTextMuted = solveContrastColor(c.uiTextMuted, surfaces, mutedTarget, preferLighten);
  if (uiStyle === 'zen' && !highContrast) {
    uiTextMuted = solveCompositedContrastColor(
      uiTextMuted,
      c.termBackground,
      ZEN_IDLE_OPACITY,
      TEXT_CONTRAST_TARGET,
      preferLighten,
    );
    uiTextMuted = solveContrastColor(uiTextMuted, surfaces, TEXT_CONTRAST_TARGET, preferLighten);
  }

  const uiAccent = solveContrastColor(c.uiAccent, surfaces, TEXT_CONTRAST_TARGET, preferLighten);
  const uiDanger = solveContrastColor(c.uiDanger, surfaces, TEXT_CONTRAST_TARGET, preferLighten);

  const rawOk = light ? '#059669' : '#34d399';
  const rawWarn = light ? '#d97706' : '#f59e0b';
  const uiOk = solveContrastColor(rawOk, surfaces, TEXT_CONTRAST_TARGET, preferLighten);
  const uiWarn = solveContrastColor(rawWarn, surfaces, TEXT_CONTRAST_TARGET, preferLighten);

  const rawMcp = uiStyle === 'braun' ? uiAccent : light ? '#7c3aed' : '#a78bfa';
  const uiMcp = solveContrastColor(rawMcp, surfaces, TEXT_CONTRAST_TARGET, preferLighten);

  const borderTarget = highContrast ? HIGH_CONTRAST_BORDER_TARGET : CONTROL_BORDER_TARGET;
  const uiControlBorder = solveContrastColor(c.uiBorder, surfaces, borderTarget, preferLighten);

  const uiPrimaryBg = uiStyle === 'braun' ? uiAccent : light ? '#141413' : '#f4f4f6';
  const uiPrimaryFg = pickContrastingInk(uiPrimaryBg);
  const uiDangerFg = pickContrastingInk(uiDanger);
  const switchTrackBg = uiStyle === 'braun' ? uiAccent : uiOk;
  const uiSwitchThumb = pickContrastingInk(switchTrackBg);

  const adjustedKeys: string[] = [];
  if (uiText.toLowerCase() !== c.uiText.toLowerCase()) adjustedKeys.push('uiText');
  if (uiTextMuted.toLowerCase() !== c.uiTextMuted.toLowerCase()) adjustedKeys.push('uiTextMuted');
  if (uiAccent.toLowerCase() !== c.uiAccent.toLowerCase()) adjustedKeys.push('uiAccent');
  if (uiDanger.toLowerCase() !== c.uiDanger.toLowerCase()) adjustedKeys.push('uiDanger');

  return {
    light,
    colorScheme: light ? 'light' : 'dark',
    highContrast,
    uiStyle,
    uiText,
    uiTextMuted,
    uiAccent,
    uiDanger,
    uiOk,
    uiWarn,
    uiMcp,
    uiControlBorder,
    uiPrimaryBg,
    uiPrimaryFg,
    uiDangerFg,
    uiWarnFg: pickContrastingInk(uiWarn),
    uiSwitchThumb,
    adjustedKeys,
    wasAdjusted: adjustedKeys.length > 0,
  };
}

export function isLightTheme(theme: ThemeDefinition): boolean {
  return hexToLuminance(theme.colors.uiBg) > 0.36;
}

function sanitizeFontList(raw: string): string {
  const generic = new Set([
    'serif',
    'sans-serif',
    'monospace',
    'system-ui',
    'ui-sans-serif',
    'ui-monospace',
    '-apple-system',
    'BlinkMacSystemFont',
  ]);
  return raw
    .replace(/[;{}<>]/g, '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      if (
        generic.has(part) ||
        (part.startsWith('"') && part.endsWith('"')) ||
        (part.startsWith("'") && part.endsWith("'"))
      ) {
        return part;
      }
      return /\s/.test(part) ? `"${part.replace(/"/g, '')}"` : part;
    })
    .join(', ');
}

function resolveUiFontStack(pref?: string): string {
  const val = (pref ?? 'system').trim();
  if (!val || val === 'system') {
    return `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "PingFang SC", "Hiragino Sans GB", sans-serif`;
  }
  if (val === 'mono') {
    return `"SF Mono", "JetBrains Mono", Menlo, ui-monospace, monospace`;
  }
  const safe = sanitizeFontList(val);
  if (!safe) {
    return `-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif`;
  }
  return `${safe}, -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif`;
}

export function applyThemeCssVars(
  theme: ThemeDefinition,
  appearance?: AppearanceSettings,
  terminal?: TerminalSettings,
): void {
  const doc = document.documentElement;
  const root = doc.style;
  const c = theme.colors;
  const solved = solveThemeTokens(theme, appearance);
  const { light, colorScheme, highContrast, uiStyle } = solved;

  const uiDensity: UiDensity = (appearance?.uiDensity as UiDensity) || 'comfortable';
  const tabStyle: TabChromeStyle = (appearance?.tabStyle as TabChromeStyle) || 'auto';
  const fontSize = Math.min(16, Math.max(12, appearance?.uiFontSize ?? 13));
  const termPadding = Math.min(28, Math.max(4, terminal?.paddingPx ?? 12));

  doc.dataset.colorScheme = colorScheme;
  root.colorScheme = colorScheme;
  doc.dataset.uiStyle = uiStyle;
  doc.dataset.uiDensity = uiDensity;
  doc.dataset.tabStyle = tabStyle;
  doc.dataset.reduceMotion = appearance?.reduceMotion ? 'true' : 'false';
  doc.dataset.highContrast = highContrast ? 'true' : 'false';

  // Core theme tokens (WCAG AA contrast-solved)
  root.setProperty('--ui-bg', c.uiBg);
  root.setProperty('--ui-surface', c.uiSurface);
  root.setProperty('--ui-surface-alt', c.uiSurfaceAlt);
  root.setProperty('--ui-border-solid', c.uiBorder);
  root.setProperty('--ui-text', solved.uiText);
  root.setProperty('--ui-text-muted', solved.uiTextMuted);
  root.setProperty('--ui-accent', solved.uiAccent);
  root.setProperty('--ui-danger', solved.uiDanger);
  root.setProperty('--term-bg', c.termBackground);
  root.setProperty('--term-fg', c.termForeground);

  // Derived semantic & control border tokens that automatically adapt to any built-in or custom theme
  root.setProperty(
    '--ui-border',
    highContrast
      ? solved.uiControlBorder
      : light
        ? 'rgba(0, 0, 0, 0.08)'
        : 'rgba(255, 255, 255, 0.072)',
  );
  root.setProperty(
    '--ui-border-strong',
    highContrast
      ? solved.uiTextMuted
      : light
        ? 'rgba(0, 0, 0, 0.16)'
        : 'rgba(255, 255, 255, 0.14)',
  );
  root.setProperty('--ui-control-border', solved.uiControlBorder);
  root.setProperty(
    '--ui-specular',
    light
      ? 'inset 0 1px 0 rgba(255, 255, 255, 0.85)'
      : 'inset 0 1px 0 rgba(255, 255, 255, 0.055)',
  );
  root.setProperty(
    '--ui-hover',
    light ? 'rgba(0, 0, 0, 0.048)' : 'rgba(255, 255, 255, 0.062)',
  );
  root.setProperty(
    '--ui-active',
    light ? 'rgba(0, 0, 0, 0.082)' : 'rgba(255, 255, 255, 0.10)',
  );
  root.setProperty('--ui-ok', solved.uiOk);
  root.setProperty('--ui-warn', solved.uiWarn);
  root.setProperty('--ui-mcp', solved.uiMcp);

  // Dynamic contrast-checked foreground ink for primary buttons, danger buttons, and active switch thumbs
  root.setProperty('--ui-primary-bg', solved.uiPrimaryBg);
  root.setProperty('--ui-primary-fg', solved.uiPrimaryFg);
  root.setProperty('--ui-danger-fg', solved.uiDangerFg);
  root.setProperty('--ui-warn-fg', solved.uiWarnFg);
  root.setProperty('--ui-switch-thumb', solved.uiSwitchThumb);

  // Typography & spacing preferences
  root.setProperty('--ui-font-sans', resolveUiFontStack(appearance?.uiFontFamily));
  const safeMono = terminal?.fontFamily ? sanitizeFontList(terminal.fontFamily) : '';
  root.setProperty(
    '--font-mono',
    safeMono || `'SF Mono', 'JetBrains Mono', 'Cascadia Code', Menlo, ui-monospace, monospace`,
  );
  root.setProperty('--ui-font-size', `${fontSize}px`);
  root.setProperty('--term-padding', `${termPadding}px`);
  doc.style.backgroundColor = c.uiBg;

  // Cache boot theme snapshot synchronously for zero-flash next launch / WebView reload
  try {
    window.localStorage.setItem(
      'flip:boot-theme',
      JSON.stringify({
        uiBg: c.uiBg,
        uiSurface: c.uiSurface,
        termBg: c.termBackground,
        isLight: light,
        uiStyle,
        highContrast,
      }),
    );
  } catch {
    // ignore storage quota / privacy errors
  }

  // Keep native NSWindow background & macOS titlebar light/dark appearance synced
  const chromeKey = `${c.uiBg}|${light ? '1' : '0'}`;
  if (chromeKey !== lastSyncedWindowChrome) {
    lastSyncedWindowChrome = chromeKey;
    void syncWindowTheme(c.uiBg, light).catch(() => {});
  }
}

function softenSelectionColor(color: string, maxAlpha: number): string {
  const trimmed = color.trim();
  const m = trimmed.match(/^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\d.]+)\s*\)$/i);
  if (m) {
    const alpha = Math.min(maxAlpha, Math.max(0.05, Number(m[4])));
    return `rgba(${m[1]}, ${m[2]}, ${m[3]}, ${Number(alpha.toFixed(2))})`;
  }
  const rgb = parseHexColor(trimmed);
  if (rgb) {
    const hexAlpha =
      trimmed.length === 9 ? parseInt(trimmed.slice(7, 9), 16) / 255 : 1;
    const alpha = Math.min(maxAlpha, Math.max(0.05, hexAlpha));
    return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${Number(alpha.toFixed(2))})`;
  }
  return color;
}

export function buildXtermTheme(theme: ThemeDefinition): ITheme {
  const c = theme.colors;
  const a = c.ansi;
  const light = isLightTheme(theme);
  return {
    background: c.termBackground,
    foreground: c.termForeground,
    cursor: c.termCursor,
    cursorAccent: c.termBackground,
    selectionBackground: softenSelectionColor(c.termSelection, light ? 0.16 : 0.18),
    selectionInactiveBackground: light
      ? 'rgba(100, 116, 139, 0.10)'
      : 'rgba(148, 163, 184, 0.10)',
    // NOTE: xterm.js css.toColor() rejects the CSS keyword 'transparent' (falls back to #ffffff!).
    // 8-digit hex '#00000000' parses directly to { css: '#00000000', rgba: 0 }.
    overviewRulerBorder: '#00000000',
    scrollbarSliderBackground: light
      ? 'rgba(15, 23, 42, 0.16)'
      : 'rgba(255, 255, 255, 0.13)',
    scrollbarSliderHoverBackground: light
      ? 'rgba(15, 23, 42, 0.28)'
      : 'rgba(255, 255, 255, 0.24)',
    scrollbarSliderActiveBackground: light
      ? 'rgba(15, 23, 42, 0.38)'
      : 'rgba(255, 255, 255, 0.34)',
    black: a[0],
    red: a[1],
    green: a[2],
    yellow: a[3],
    blue: a[4],
    magenta: a[5],
    cyan: a[6],
    white: a[7],
    brightBlack: a[8],
    brightRed: a[9],
    brightGreen: a[10],
    brightYellow: a[11],
    brightBlue: a[12],
    brightMagenta: a[13],
    brightCyan: a[14],
    brightWhite: a[15],
  };
}
