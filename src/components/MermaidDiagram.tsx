import React, { useEffect, useId, useState } from 'react';
import { AlertTriangle, Code2, Copy, GitFork } from 'lucide-react';
import type { I18nKey } from '../lib/i18n';
import { MAX_MERMAID_CHARS, sanitizeMermaidSvg } from '../lib/richOutput';
import { clipboardWriteText } from '../lib/ipc';

interface MermaidDiagramProps {
  code: string;
  t: (key: I18nKey) => string;
  onNotify?: (msg: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

let mermaidLoader: Promise<typeof import('mermaid')['default']> | null = null;

async function loadMermaidOffline() {
  if (!mermaidLoader) {
    mermaidLoader = import('mermaid').then((mod) => mod.default);
  }
  return mermaidLoader;
}

function isDarkThemeActive(): boolean {
  if (typeof document === 'undefined') return false;
  const themeAttr = document.documentElement.getAttribute('data-theme');
  if (themeAttr === 'dark') return true;
  if (themeAttr === 'light') return false;
  const bg = getComputedStyle(document.documentElement).getPropertyValue('--ui-bg').trim();
  if (bg.startsWith('#') && (bg.length === 7 || bg.length === 4)) {
    const hex =
      bg.length === 4
        ? `${bg[1]}${bg[1]}${bg[2]}${bg[2]}${bg[3]}${bg[3]}`
        : bg.slice(1);
    const r = Number.parseInt(hex.slice(0, 2), 16);
    const g = Number.parseInt(hex.slice(2, 4), 16);
    const b = Number.parseInt(hex.slice(4, 6), 16);
    return 0.299 * r + 0.587 * g + 0.114 * b < 128;
  }
  return false;
}

export const MermaidDiagram: React.FC<MermaidDiagramProps> = ({ code, t, onNotify }) => {
  const reactId = useId().replace(/[^a-zA-Z0-9]/g, '');
  const [svgMarkup, setSvgMarkup] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [showSource, setShowSource] = useState<boolean>(false);

  useEffect(() => {
    let cancelled = false;
    const trimmed = code.trim();
    if (!trimmed) {
      setSvgMarkup('');
      setError('Empty Mermaid diagram');
      setLoading(false);
      return;
    }
    if (trimmed.length > MAX_MERMAID_CHARS) {
      setSvgMarkup('');
      setError(`Mermaid diagram exceeds ${MAX_MERMAID_CHARS} char safety cap`);
      setLoading(false);
      return;
    }

    setLoading(true);
    setError(null);

    void (async () => {
      try {
        const mermaid = await loadMermaidOffline();
        const dark = isDarkThemeActive();
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: 'strict',
          theme: dark ? 'dark' : 'default',
          flowchart: { useMaxWidth: true },
          sequence: { useMaxWidth: true },
          suppressErrorRendering: true,
          maxTextSize: MAX_MERMAID_CHARS,
        });
        const renderId = `flip-mmd-${reactId}-${Date.now().toString(36)}`;
        const { svg } = await mermaid.render(renderId, trimmed);
        const safeSvg = sanitizeMermaidSvg(svg);
        if (!cancelled) {
          if (!safeSvg) {
            setError('Sanitized Mermaid SVG was empty or invalid');
            setSvgMarkup('');
          } else {
            setSvgMarkup(safeSvg);
          }
          setLoading(false);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
          setSvgMarkup('');
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [code, reactId]);

  const handleCopySvg = async () => {
    if (!svgMarkup) return;
    await clipboardWriteText(svgMarkup);
    onNotify?.(t('rich.copiedSvg'), 'ok');
  };

  const handleCopySource = async () => {
    await clipboardWriteText(code);
    onNotify?.(t('rich.copiedCode'), 'ok');
  };

  return (
    <div className="rich-mermaid-card">
      <div className="rich-mermaid-bar">
        <span className="rich-mermaid-title">
          <GitFork size={12} />
          <span>Mermaid</span>
        </span>
        <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
          {svgMarkup && (
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => setShowSource((v) => !v)}
            >
              <Code2 size={11} />
              {showSource ? t('rich.showDiagram') : t('rich.showSource')}
            </button>
          )}
          {svgMarkup && !showSource && (
            <button
              type="button"
              className="btn-ghost btn-xs"
              onClick={() => void handleCopySvg()}
            >
              <Copy size={11} />
              {t('rich.copySvg')}
            </button>
          )}
          <button
            type="button"
            className="btn-ghost btn-xs"
            onClick={() => void handleCopySource()}
          >
            <Copy size={11} />
            {t('rich.copySource')}
          </button>
        </div>
      </div>

      {loading ? (
        <div className="muted-text" style={{ padding: '12px 10px', fontSize: 12 }}>
          {t('rich.renderingMermaid')}
        </div>
      ) : error || showSource || !svgMarkup ? (
        <div style={{ padding: '8px 10px', display: 'flex', flexDirection: 'column', gap: 6 }}>
          {error && (
            <div className="rich-mermaid-err">
              <AlertTriangle size={12} style={{ flexShrink: 0 }} />
              <span>
                {t('rich.mermaidFallback')}: {error}
              </span>
            </div>
          )}
          <pre className="rich-code-pre">{code}</pre>
        </div>
      ) : (
        <div
          className="rich-mermaid-canvas"
          // SVG has been rendered with `securityLevel: 'strict'`, `htmlLabels: false`,
          // AND scrubbed by `sanitizeMermaidSvg` (no scripts, foreignObject, on* handlers, or external URIs).
          dangerouslySetInnerHTML={{ __html: svgMarkup }}
        />
      )}
    </div>
  );
};
