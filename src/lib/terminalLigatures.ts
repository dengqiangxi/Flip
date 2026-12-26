import type { ITerminalAddon, Terminal } from '@xterm/xterm';

/**
 * Standard programming ligature tokens (JetBrains Mono / Fira Code / Iosevka calt set),
 * grouped by first character and sorted longest-first for fast linear-time row scanning.
 */
const DEFAULT_LIGATURES: readonly string[] = [
  '<--->',
  '<====>',
  '<---',
  '--->',
  '<===',
  '===>',
  '<-->',
  '<==>',
  '<!---',
  '!===',
  '<--',
  '-->',
  '<<-',
  '->>',
  '<==',
  '==>',
  '<<=',
  '=>>',
  '>>=',
  '<->',
  '<=>',
  ':::',
  '<~~',
  '~~>',
  '</>',
  '===',
  '!==',
  '<*>',
  '<|>',
  '+++',
  '<!--',
  '<-',
  '->',
  '<=',
  '=>',
  '>=',
  '::',
  '</',
  '/>',
  '==',
  '!=',
  '/=',
  '~=',
  '<>',
  '<:',
  ':=',
  '*=',
  '*+',
  '<*',
  '*>',
  '<|',
  '|>',
  '+*',
  '=*',
  '=:',
  ':>',
  '/*',
  '*/',
  '&&',
  '||',
];

const BY_FIRST_CHAR: ReadonlyMap<string, readonly string[]> = (() => {
  const map = new Map<string, string[]>();
  for (const lig of DEFAULT_LIGATURES) {
    const ch = lig[0];
    const list = map.get(ch) ?? [];
    list.push(lig);
    map.set(ch, list);
  }
  for (const list of map.values()) {
    list.sort((a, b) => b.length - a.length);
  }
  return map;
})();

/**
 * Finds non-overlapping `[start, end)` character spans matching programming ligatures
 * in a terminal line. Designed for xterm.js `registerCharacterJoiner`.
 */
export function findLigatureRanges(text: string): [number, number][] {
  const ranges: [number, number][] = [];
  const len = text.length;
  for (let i = 0; i < len; i += 1) {
    const candidates = BY_FIRST_CHAR.get(text[i]);
    if (!candidates) continue;
    for (let j = 0; j < candidates.length; j += 1) {
      const lig = candidates[j];
      if (text.startsWith(lig, i)) {
        ranges.push([i, i + lig.length]);
        i += lig.length - 1;
        break;
      }
    }
  }
  return ranges;
}

/**
 * Lightweight browser/WKWebView-native xterm.js ligature addon.
 * Avoids Node-only `font-finder` dependencies while enabling OpenType `calt`/`liga`
 * shaping via xterm's official character joiner API.
 */
export class FlipLigaturesAddon implements ITerminalAddon {
  private terminal: Terminal | undefined;
  private joinerId: number | undefined;

  public activate(terminal: Terminal): void {
    this.terminal = terminal;
    this.joinerId = terminal.registerCharacterJoiner(findLigatureRanges);
    if (terminal.element) {
      terminal.element.style.fontFeatureSettings = '"calt" on, "liga" on';
      terminal.element.style.fontVariantLigatures = 'contextual common-ligatures';
    }
    if (terminal.rows > 0) {
      terminal.refresh(0, terminal.rows - 1);
    }
  }

  public dispose(): void {
    if (this.joinerId !== undefined && this.terminal) {
      this.terminal.deregisterCharacterJoiner(this.joinerId);
      this.joinerId = undefined;
    }
    if (this.terminal?.element) {
      this.terminal.element.style.fontFeatureSettings = '';
      this.terminal.element.style.fontVariantLigatures = '';
    }
    if (this.terminal && this.terminal.rows > 0) {
      this.terminal.refresh(0, this.terminal.rows - 1);
    }
    this.terminal = undefined;
  }
}
