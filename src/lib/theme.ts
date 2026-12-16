import type { ITheme } from '@xterm/xterm';
import type { ThemeDefinition } from '../types';

export function applyThemeCssVars(theme: ThemeDefinition): void {
  const root = document.documentElement.style;
  const c = theme.colors;
  root.setProperty('--ui-bg', c.uiBg);
  root.setProperty('--ui-surface', c.uiSurface);
  root.setProperty('--ui-surface-alt', c.uiSurfaceAlt);
  root.setProperty('--ui-border', c.uiBorder);
  root.setProperty('--ui-text', c.uiText);
  root.setProperty('--ui-text-muted', c.uiTextMuted);
  root.setProperty('--ui-accent', c.uiAccent);
  root.setProperty('--ui-danger', c.uiDanger);
  root.setProperty('--term-bg', c.termBackground);
  root.setProperty('--term-fg', c.termForeground);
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
