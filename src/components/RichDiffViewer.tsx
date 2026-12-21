import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Columns2, Rows3, FileDiff } from 'lucide-react';
import type { I18nKey } from '../lib/i18n';
import { buildSplitDiffRows, parseUnifiedDiff } from '../lib/richOutput';

interface RichDiffViewerProps {
  diffText: string;
  t: (key: I18nKey) => string;
  defaultMode?: 'unified' | 'split';
  maxHeight?: number | string;
}

export const RichDiffViewer: React.FC<RichDiffViewerProps> = ({
  diffText,
  t,
  defaultMode = 'unified',
  maxHeight,
}) => {
  const parsed = useMemo(() => parseUnifiedDiff(diffText), [diffText]);
  const [mode, setMode] = useState<'unified' | 'split'>(defaultMode);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [fileFilter, setFileFilter] = useState<string>('');

  const visibleFiles = useMemo(() => {
    const q = fileFilter.trim().toLowerCase();
    if (!q) return parsed.files;
    return parsed.files.filter(
      (f) =>
        f.path.toLowerCase().includes(q) ||
        (f.oldPath ? f.oldPath.toLowerCase().includes(q) : false),
    );
  }, [parsed.files, fileFilter]);

  if (parsed.files.length === 0) {
    return (
      <div className="rich-diff-fallback">
        <pre className="rich-code-pre">{diffText}</pre>
      </div>
    );
  }

  return (
    <div className="rich-diff-root" style={maxHeight ? { maxHeight, overflowY: 'auto' } : undefined}>
      <div className="rich-diff-summary-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          <FileDiff size={13} style={{ color: 'var(--ui-accent)', flexShrink: 0 }} />
          <span className="mini-tag">
            {parsed.files.length} {t('rich.diffFiles')}
          </span>
          <span className="rich-diff-stat-add">+{parsed.totalAdded}</span>
          <span className="rich-diff-stat-del">-{parsed.totalRemoved}</span>
          {parsed.truncated && (
            <span className="cluster-badge tone-warn" style={{ fontSize: 10.5 }}>
              {t('rich.diffTruncated')}
            </span>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto' }}>
          {parsed.files.length > 2 && (
            <input
              type="text"
              className="rich-diff-filter"
              value={fileFilter}
              onChange={(e) => setFileFilter(e.target.value)}
              placeholder={t('rich.diffFilterPlaceholder')}
            />
          )}
          <div className="rich-diff-mode-toggle">
            <button
              type="button"
              className={mode === 'unified' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
              onClick={() => setMode('unified')}
              title={t('rich.diffUnified')}
            >
              <Rows3 size={11} />
              <span>{t('rich.diffUnified')}</span>
            </button>
            <button
              type="button"
              className={mode === 'split' ? 'btn-primary btn-xs' : 'btn-ghost btn-xs'}
              onClick={() => setMode('split')}
              title={t('rich.diffSplit')}
            >
              <Columns2 size={11} />
              <span>{t('rich.diffSplit')}</span>
            </button>
          </div>
        </div>
      </div>

      <div className="rich-diff-files">
        {visibleFiles.map((file, idx) => {
          const key = `${idx}:${file.path}`;
          const isCollapsed = Boolean(collapsed[key]);
          return (
            <div key={key} className="rich-diff-file">
              <button
                type="button"
                className="rich-diff-file-header"
                onClick={() => setCollapsed((prev) => ({ ...prev, [key]: !prev[key] }))}
              >
                {isCollapsed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                <span className={`rich-diff-badge tone-${file.status}`}>{file.status}</span>
                <code className="mono-xs truncate" title={file.path}>
                  {file.oldPath ? `${file.oldPath} → ${file.path}` : file.path}
                </code>
                <span style={{ marginLeft: 'auto', display: 'inline-flex', gap: 6, flexShrink: 0 }}>
                  {file.added > 0 && <span className="rich-diff-stat-add">+{file.added}</span>}
                  {file.removed > 0 && <span className="rich-diff-stat-del">-{file.removed}</span>}
                </span>
              </button>

              {!isCollapsed && (
                <div className="rich-diff-body">
                  {file.status === 'binary' ? (
                    <div className="muted-text" style={{ padding: '8px 12px', fontSize: 11.5 }}>
                      Binary file changed
                    </div>
                  ) : file.hunks.length === 0 ? (
                    <div className="muted-text" style={{ padding: '8px 12px', fontSize: 11.5 }}>
                      No textual line changes
                    </div>
                  ) : mode === 'unified' ? (
                    file.hunks.map((hunk, hIdx) => (
                      <div key={hIdx} className="rich-diff-hunk">
                        <div className="rich-diff-hunk-hdr">{hunk.header}</div>
                        <table className="rich-diff-table">
                          <tbody>
                            {hunk.lines.map((line, lIdx) => (
                              <tr key={lIdx} className={`rich-diff-row is-${line.kind}`}>
                                <td className="rich-diff-ln">{line.oldLine ?? ''}</td>
                                <td className="rich-diff-ln">{line.newLine ?? ''}</td>
                                <td className="rich-diff-sig">
                                  {line.kind === 'add'
                                    ? '+'
                                    : line.kind === 'del'
                                      ? '-'
                                      : line.kind === 'meta'
                                        ? '\\'
                                        : ' '}
                                </td>
                                <td className="rich-diff-code">{line.text || ' '}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ))
                  ) : (
                    file.hunks.map((hunk, hIdx) => {
                      const splitRows = buildSplitDiffRows(hunk);
                      return (
                        <div key={hIdx} className="rich-diff-hunk">
                          <div className="rich-diff-hunk-hdr">{hunk.header}</div>
                          <table className="rich-diff-table is-split">
                            <tbody>
                              {splitRows.map((row, rIdx) => (
                                <tr key={rIdx}>
                                  <td
                                    className={`rich-diff-ln ${row.left ? `is-${row.left.kind}` : 'is-empty'}`}
                                  >
                                    {row.left?.oldLine ?? ''}
                                  </td>
                                  <td
                                    className={`rich-diff-code ${row.left ? `is-${row.left.kind}` : 'is-empty'}`}
                                  >
                                    {row.left ? row.left.text || ' ' : ''}
                                  </td>
                                  <td
                                    className={`rich-diff-ln ${row.right ? `is-${row.right.kind}` : 'is-empty'}`}
                                  >
                                    {row.right?.newLine ?? ''}
                                  </td>
                                  <td
                                    className={`rich-diff-code ${row.right ? `is-${row.right.kind}` : 'is-empty'}`}
                                  >
                                    {row.right ? row.right.text || ' ' : ''}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      );
                    })
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
