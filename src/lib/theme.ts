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
};

export type RgbTuple = [number, number, number];

export function parseHexRgb(hex: string): RgbTuple | null {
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

export function rgbLuminance([r, g, b]: RgbTuple): number {
  const toLinear = (channel: number) => {
    const v = channel / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function hexToLuminance(hex: string): number {
  const rgb = parseHexRgb(hex);
  return rgb ? rgbLuminance(rgb) : 0.1;
}

export function contrastRatioRgb(a: RgbTuple, b: RgbTuple): number {
  const l1 = rgbLuminance(a);
  const l2 = rgbLuminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

export function contrastRatio(fgHex: string, bgHex: string): number {
  const fg = parseHexRgb(fgHex);
  const bg = parseHexRgb(bgHex);
  if (!fg || !bg) return 1;
  return contrastRatioRgb(fg, bg);
}

export function blendRgb(fg: RgbTuple, bg: RgbTuple, alpha: number): RgbTuple {
  const a = Math.min(1, Math.max(0, alpha));
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
  ];
}

export function pickContrastingForeground(
  bgHex: string,
  darkFg = '#09090b',
  lightFg = '#ffffff',
): string {
  return contrastRatio(darkFg, bgHex) >= contrastRatio(lightFg, bgHex) ? darkFg : lightFg;
}

export function deriveControlBorder(
  surfaceHexes: string[],
  light: boolean,
  minContrast = 3.1,
): string {
  const ink: RgbTuple = light ? [0, 0, 0] : [255, 255, 255];
  const parsed = surfaceHexes
    .map((hex) => parseHexRgb(hex))
    .filter((rgb): rgb is RgbTuple => rgb !== null);
  if (parsed.length === 0) {
    return light ? 'rgba(0, 0, 0, 0.46)' : 'rgba(255, 255, 255, 0.42)';
  }
  let chosenAlpha = light ? 0.46 : 0.42;
  for (let step = 30; step <= 85; step += 1) {
    const alpha = step / 100;
    const passesAll = parsed.every(
      (bg) => contrastRatioRgb(blendRgb(ink, bg, alpha), bg) >= minContrast,
    );
    if (passesAll) {
      chosenAlpha = alpha;
      break;
    }
  }
  return light
    ? `rgba(0, 0, 0, ${chosenAlpha.toFixed(2)})`
    : `rgba(255, 255, 255, ${chosenAlpha.toFixed(2)})`;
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
  const light = isLightTheme(theme);

  const uiStyle: UiStyle = (appearance?.uiStyle as UiStyle) || 'obsidian';
  const uiDensity: UiDensity = (appearance?.uiDensity as UiDensity) || 'comfortable';
  const tabStyle: TabChromeStyle = (appearance?.tabStyle as TabChromeStyle) || 'auto';
  const fontSize = Math.min(16, Math.max(12, appearance?.uiFontSize ?? 13));
  const termPadding = Math.min(28, Math.max(4, terminal?.paddingPx ?? 12));

  const colorScheme = light ? 'light' : 'dark';
  doc.dataset.colorScheme = colorScheme;
  doc.style.colorScheme = colorScheme;
  doc.dataset.uiStyle = uiStyle;
  doc.dataset.uiDensity = uiDensity;
  doc.dataset.tabStyle = tabStyle;
  doc.dataset.reduceMotion = appearance?.reduceMotion ? 'true' : 'false';

  // Core theme tokens
  root.setProperty('--ui-bg', c.uiBg);
  root.setProperty('--ui-surface', c.uiSurface);
  root.setProperty('--ui-surface-alt', c.uiSurfaceAlt);
  root.setProperty('--ui-border-solid', c.uiBorder);
  root.setProperty('--ui-text', c.uiText);
  root.setProperty('--ui-text-muted', c.uiTextMuted);
  root.setProperty('--ui-accent', c.uiAccent);
  root.setProperty('--ui-danger', c.uiDanger);
  root.setProperty('--term-bg', c.termBackground);
  root.setProperty('--term-fg', c.termForeground);

  // Derived semantic & hairline tokens that automatically adapt to any built-in or custom theme
  root.setProperty('--ui-border', light ? 'rgba(0, 0, 0, 0.08)' : 'rgba(255, 255, 255, 0.072)');
  root.setProperty(
    '--ui-border-strong',
    light ? 'rgba(0, 0, 0, 0.16)' : 'rgba(255, 255, 255, 0.14)',
  );
  root.setProperty(
    '--ui-control-border',
    deriveControlBorder([c.uiBg, c.uiSurface, c.uiSurfaceAlt], light),
  );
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
  const uiOk = light ? '#00694b' : '#34d399';
  const uiWarn = light ? '#9a4a00' : '#f59e0b';
  root.setProperty('--ui-ok', uiOk);
  root.setProperty('--ui-warn', uiWarn);
  root.setProperty('--ui-mcp', uiStyle === 'braun' ? c.uiAccent : light ? '#7c3aed' : '#a78bfa');

  // High-contrast monochrome primary button for Obsidian/Quartz/Zen; exact WCAG contrast selection for Braun
  if (uiStyle === 'braun') {
    root.setProperty('--ui-primary-bg', c.uiAccent);
    root.setProperty('--ui-primary-fg', pickContrastingForeground(c.uiAccent, '#0f0f0d', '#ffffff'));
  } else {
    root.setProperty('--ui-primary-bg', light ? '#141413' : '#f4f4f6');
    root.setProperty('--ui-primary-fg', light ? '#ffffff' : '#09090b');
  }
  root.setProperty('--ui-danger-fg', pickContrastingForeground(c.uiDanger, '#09090b', '#ffffff'));
  const switchTrackBg = uiStyle === 'braun' ? c.uiAccent : uiOk;
  root.setProperty(
    '--ui-switch-thumb',
    pickContrastingForeground(switchTrackBg, '#09090b', '#ffffff'),
  );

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

export function buildXtermTheme(theme: ThemeDefinition): ITheme {
  const c = theme.colors;
  const a = c.ansi;
  return {
    background: c.termBackground,
    foreground: c.termForeground,
    cursor: c.termCursor,
    cursorAccent: c.termBackground,
    selectionBackground: c.termSelection,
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
