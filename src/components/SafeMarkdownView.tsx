import React, { useMemo } from 'react';
import { Copy, ExternalLink, ImageOff } from 'lucide-react';
import type { I18nKey } from '../lib/i18n';
import { parseSafeMarkdown, type MdBlockNode, type MdInlineNode } from '../lib/richOutput';
import { clipboardWriteText } from '../lib/ipc';
import { MermaidDiagram } from './MermaidDiagram';

interface SafeMarkdownViewProps {
  markdown: string;
  t: (key: I18nKey) => string;
  onNotify?: (msg: string, tone?: 'info' | 'ok' | 'warn' | 'danger') => void;
}

function renderInlineNodes(
  nodes: MdInlineNode[],
  onCopyUrl?: (url: string) => void,
  t?: (key: I18nKey) => string,
): React.ReactNode {
  return nodes.map((node, idx) => {
    switch (node.type) {
      case 'text':
        return <React.Fragment key={idx}>{node.value}</React.Fragment>;
      case 'strong':
        return <strong key={idx}>{renderInlineNodes(node.children, onCopyUrl, t)}</strong>;
      case 'em':
        return <em key={idx}>{renderInlineNodes(node.children, onCopyUrl, t)}</em>;
      case 'code':
        return (
          <code key={idx} className="rich-md-inline-code">
            {node.value}
          </code>
        );
      case 'link':
        return (
          <a
            key={idx}
            href={node.href}
            target="_blank"
            rel="noopener noreferrer"
            className="rich-md-link"
            title={node.href}
            onClick={(e) => {
              // Copy URL safely instead of silently opening untrusted remote links inside WebView
              e.preventDefault();
              onCopyUrl?.(node.href);
            }}
          >
            <span>{node.label}</span>
            <ExternalLink size={10} style={{ display: 'inline', marginLeft: 2, opacity: 0.75 }} />
          </a>
        );
      case 'image_blocked':
        return (
          <span
            key={idx}
            className="rich-md-blocked-img"
            title={t ? `${t('rich.blockedImageHint')}: ${node.url}` : node.url}
          >
            <ImageOff size={11} />
            <span>{node.alt}</span>
          </span>
        );
    }
  });
}

export const SafeMarkdownView: React.FC<SafeMarkdownViewProps> = ({
  markdown,
  t,
  onNotify,
}) => {
  const blocks = useMemo(() => parseSafeMarkdown(markdown), [markdown]);

  const handleCopyCode = async (code: string) => {
    await clipboardWriteText(code);
    onNotify?.(t('rich.copiedCode'), 'ok');
  };

  const handleCopyLink = (url: string) => {
    void clipboardWriteText(url);
    onNotify?.(`${t('rich.copiedLink')}: ${url}`, 'info');
  };

  const renderBlock = (block: MdBlockNode, idx: number): React.ReactNode => {
    switch (block.type) {
      case 'heading': {
        const Tag = `h${block.level}` as 'h1' | 'h2' | 'h3' | 'h4' | 'h5' | 'h6';
        return (
          <Tag key={idx} className={`rich-md-h rich-md-h${block.level}`}>
            {renderInlineNodes(block.children, handleCopyLink, t)}
          </Tag>
        );
      }
      case 'paragraph':
        return (
          <p key={idx} className="rich-md-p">
            {renderInlineNodes(block.children, handleCopyLink, t)}
          </p>
        );
      case 'blockquote':
        return (
          <blockquote key={idx} className="rich-md-quote">
            {renderInlineNodes(block.children, handleCopyLink, t)}
          </blockquote>
        );
      case 'hr':
        return <hr key={idx} className="rich-md-hr" />;
      case 'list':
        return block.ordered ? (
          <ol key={idx} className="rich-md-list">
            {block.items.map((item, i) => (
              <li key={i}>{renderInlineNodes(item, handleCopyLink, t)}</li>
            ))}
          </ol>
        ) : (
          <ul key={idx} className="rich-md-list">
            {block.items.map((item, i) => (
              <li key={i}>{renderInlineNodes(item, handleCopyLink, t)}</li>
            ))}
          </ul>
        );
      case 'table':
        return (
          <div key={idx} className="cluster-table-wrap" style={{ margin: '6px 0' }}>
            <table className="cluster-table">
              <thead>
                <tr>
                  {block.headers.map((h, i) => (
                    <th key={i}>{renderInlineNodes(h, handleCopyLink, t)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {block.rows.map((row, rIdx) => (
                  <tr key={rIdx}>
                    {row.map((cell, cIdx) => (
                      <td key={cIdx}>{renderInlineNodes(cell, handleCopyLink, t)}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      case 'mermaid':
        return <MermaidDiagram key={idx} code={block.code} t={t} onNotify={onNotify} />;
      case 'code':
        return (
          <div key={idx} className="rich-md-codeblock">
            <div className="rich-md-codebar">
              <span className="mono-xs muted-text">{block.lang || 'text'}</span>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => void handleCopyCode(block.code)}
              >
                <Copy size={11} />
                <span>{t('pane.copy')}</span>
              </button>
            </div>
            <pre className="rich-code-pre">{block.code}</pre>
          </div>
        );
    }
  };

  return <div className="rich-md-root">{blocks.map((b, i) => renderBlock(b, i))}</div>;
};
