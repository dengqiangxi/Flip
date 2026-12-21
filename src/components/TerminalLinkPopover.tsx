import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FilePenLine,
  FileText,
  FolderOpen,
  FolderSearch,
  Globe,
  Image as ImageIcon,
  Terminal,
  X,
} from 'lucide-react';
import type { HostProtectionMode, MediaPreviewKind, SessionPathStat } from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  classifyPreviewableMediaKind,
  formatMediaByteSize,
  isSvgMediaPath,
  MAX_MEDIA_PREVIEW_BYTES,
  type ParsedTerminalLink,
} from '../lib/terminalLinks';
import type { AnimationPhase } from '../lib/useAnimatedPresence';

export interface TerminalLinkHoverState {
  link: Omit<ParsedTerminalLink, 'startIndex' | 'endIndex'>;
  left: number;
  top: number;
  isSsh: boolean;
}

export const TerminalLinkHoverCapsule: React.FC<{
  hover: TerminalLinkHoverState;
  phase: AnimationPhase;
  t: (key: I18nKey) => string;
}> = ({ hover, phase, t }) => {
  const { link, left, top, isSsh } = hover;
  const mediaKind = link.kind === 'path' ? classifyPreviewableMediaKind(link.target) : null;
  const hint =
    link.kind === 'loopback_url' && isSsh
      ? t('link.hoverLoopback')
      : mediaKind === 'image'
        ? t('link.hoverImage')
        : mediaKind === 'pdf'
          ? t('link.hoverPdf')
          : link.kind === 'path'
            ? t('link.hoverPath')
            : t('link.hoverUrl');

  return (
    <div
      className={`term-link-hover-pill anim-popover is-${phase}`}
      style={{ left, top, pointerEvents: 'none' }}
      aria-hidden="true"
    >
      {link.kind === 'loopback_url' && isSsh ? (
        <ArrowRightLeft size={11} className="term-link-pill-icon is-accent" />
      ) : mediaKind === 'image' ? (
        <ImageIcon size={11} className="term-link-pill-icon is-accent" />
      ) : mediaKind === 'pdf' ? (
        <FileText size={11} className="term-link-pill-icon is-accent" />
      ) : link.kind === 'path' ? (
        <FolderSearch size={11} className="term-link-pill-icon is-accent" />
      ) : (
        <Globe size={11} className="term-link-pill-icon is-accent" />
      )}
      <code className="term-link-pill-target truncate">{link.rawText}</code>
      <span className="term-link-pill-hint">{hint}</span>
    </div>
  );
};

export interface TerminalLinkPopoverData {
  link: Omit<ParsedTerminalLink, 'startIndex' | 'endIndex'>;
  resolvedPath: string;
  isRelative: boolean;
  cwd: string | null;
  left: number;
  top: number;
  placeAbove: boolean;
  statLoading: boolean;
  stat: SessionPathStat | null;
  statError: string | null;
}

interface TerminalLinkPopoverProps {
  open: boolean;
  phase: AnimationPhase;
  data: TerminalLinkPopoverData;
  isSsh: boolean;
  privateMode: boolean;
  protectionMode?: HostProtectionMode;
  canCd: boolean;
  t: (key: I18nKey) => string;
  onClose: () => void;
  onOpenBrowser: (url: string) => void;
  onForwardAndOpen: (originalUrl: string, remoteHost: string, remotePort: number) => void;
  onCopyText: (text: string) => void;
  onPreviewReadOnly: (resolvedPath: string, line?: number, col?: number) => void;
  onPreviewMedia: (resolvedPath: string, kind: MediaPreviewKind, sizeBytes?: number | null) => void;
  onPreviewAndEdit: (resolvedPath: string, line?: number, col?: number) => void;
  onLocateInSftp: (targetDir: string, highlightFileName?: string | null) => void;
  onDownloadRemote: (resolvedPath: string) => void;
  onCdDirectory: (resolvedPath: string) => void;
  onRevealLocal: (resolvedPath: string) => void;
  onOpenLocalSafe: (resolvedPath: string) => void;
}

function parentDirOf(path: string): { dir: string; fileName: string } {
  const clean = path.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  if (idx <= 0) {
    return { dir: '/', fileName: clean.replace(/^\//, '') };
  }
  return { dir: clean.slice(0, idx), fileName: clean.slice(idx + 1) };
}

function shellQuoteSingle(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

export const TerminalLinkPopover: React.FC<TerminalLinkPopoverProps> = ({
  open,
  phase,
  data,
  isSsh,
  privateMode,
  protectionMode,
  canCd,
  t,
  onClose,
  onOpenBrowser,
  onForwardAndOpen,
  onCopyText,
  onPreviewReadOnly,
  onPreviewMedia,
  onPreviewAndEdit,
  onLocateInSftp,
  onDownloadRemote,
  onCdDirectory,
  onRevealLocal,
  onOpenLocalSafe,
}) => {
  const [confirmPrivateDownload, setConfirmPrivateDownload] = useState(false);
  const isExiting = phase === 'exiting';

  useEffect(() => {
    setConfirmPrivateDownload(false);
  }, [data.resolvedPath, data.link.rawText]);

  // Global Escape / outside-click listener bound strictly to logical `open` (NEVER `mounted`, per M3)
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    const onMouseDown = () => {
      onClose();
    };
    window.addEventListener('keydown', onKey, true);
    window.addEventListener('mousedown', onMouseDown);
    return () => {
      window.removeEventListener('keydown', onKey, true);
      window.removeEventListener('mousedown', onMouseDown);
    };
  }, [open, onClose]);

  const { link, resolvedPath, isRelative, cwd, statLoading, stat, statError } = data;
  const isStrictReadonly = protectionMode === 'strict_readonly';
  const effectivePath = stat?.exists ? stat.resolvedPath || resolvedPath : resolvedPath;
  const pathWithLine =
    link.line !== undefined
      ? `${effectivePath}:${link.line}${link.col ? `:${link.col}` : ''}`
      : effectivePath;

  const isUrl = link.kind === 'url' || (link.kind === 'loopback_url' && !isSsh);
  const isSshLoopback = link.kind === 'loopback_url' && isSsh;
  const isPath = link.kind === 'path';
  const mediaKind = isPath
    ? classifyPreviewableMediaKind(effectivePath) ?? classifyPreviewableMediaKind(link.target)
    : null;
  const previewTargetPath =
    mediaKind && !classifyPreviewableMediaKind(effectivePath) ? resolvedPath : effectivePath;
  const isSvg =
    mediaKind === 'image' && (isSvgMediaPath(effectivePath) || isSvgMediaPath(link.target));
  const mediaTooLarge = Boolean(
    mediaKind && stat?.exists && !stat.isDir && stat.size > MAX_MEDIA_PREVIEW_BYTES,
  );

  return (
    <div
      className={`term-link-popover ${data.placeAbove ? 'is-above' : ''} anim-popover is-${phase}`}
      style={{
        left: data.left,
        top: data.top,
        pointerEvents: isExiting ? 'none' : undefined,
      }}
      aria-hidden={isExiting ? 'true' : undefined}
      onMouseDown={(e) => {
        e.stopPropagation();
      }}
    >
      <div className="term-link-popover-hdr">
        <code className="term-link-popover-title truncate" title={isPath ? pathWithLine : link.target}>
          {isPath ? link.rawText : link.target}
        </code>
        <button
          type="button"
          className="icon-btn"
          disabled={isExiting}
          onClick={onClose}
          style={{ width: 20, height: 20 }}
        >
          <X size={12} />
        </button>
      </div>

      {isPath && (effectivePath !== link.rawText || (stat?.exists && !stat.isDir)) && (
        <div className="term-link-popover-sub mono-xs muted-text truncate" title={effectivePath}>
          {effectivePath !== link.rawText ? effectivePath : ''}
          {stat?.exists && !stat.isDir
            ? `${effectivePath !== link.rawText ? ' · ' : ''}${formatMediaByteSize(stat.size)}`
            : ''}
        </div>
      )}

      {isUrl && (
        <div className="term-link-actions">
          <button
            type="button"
            className="term-link-action-btn is-primary"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onOpenBrowser(link.target);
            }}
          >
            <ExternalLink size={13} />
            <span>{t('link.openBrowser')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onCopyText(link.target);
            }}
          >
            <Copy size={13} />
            <span>{t('link.copyUrl')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onCopyText(`curl -sSI ${shellQuoteSingle(link.target)}`);
            }}
          >
            <Terminal size={13} />
            <span>{t('link.copyCurl')}</span>
          </button>
        </div>
      )}

      {isSshLoopback && link.remoteHost && link.remotePort && (
        <div className="term-link-actions">
          <button
            type="button"
            className="term-link-action-btn is-primary"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onForwardAndOpen(link.target, link.remoteHost!, link.remotePort!);
            }}
          >
            <ArrowRightLeft size={13} />
            <span>{t('link.forwardAndOpen')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onCopyText(link.target);
            }}
          >
            <Copy size={13} />
            <span>{t('link.copyUrl')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onOpenBrowser(link.target);
            }}
          >
            <ExternalLink size={13} />
            <span>{t('link.openOriginal')}</span>
          </button>
        </div>
      )}

      {isPath && statLoading && (
        <div className="term-link-status muted-text">{t('link.checking')}</div>
      )}

      {isPath && !statLoading && statError && (
        <div className="term-link-status text-danger">{statError}</div>
      )}

      {isPath && !statLoading && stat && !stat.exists && (
        <div className="term-link-status warn">
          <AlertTriangle size={12} style={{ flexShrink: 0 }} />
          <span>
            {isRelative
              ? `${t('link.relativeNotFound')}${cwd ? ` (${cwd})` : ''}`
              : t('link.pathNotFound')}
          </span>
        </div>
      )}

      {isPath && !statLoading && mediaTooLarge && stat && (
        <div className="term-link-status warn">
          <AlertTriangle size={12} style={{ flexShrink: 0 }} />
          <span>
            {t('link.mediaTooLarge')} ({formatMediaByteSize(stat.size)})
          </span>
        </div>
      )}

      {isPath && !statLoading && stat?.exists && isSsh && !stat.isDir && (
        <div className="term-link-actions">
          {mediaKind ? (
            <button
              type="button"
              className="term-link-action-btn is-primary"
              disabled={isExiting || mediaTooLarge}
              title={mediaTooLarge ? t('link.mediaTooLarge') : undefined}
              onClick={() => {
                onClose();
                onPreviewMedia(previewTargetPath, mediaKind, stat.size);
              }}
            >
              {mediaKind === 'pdf' ? <FileText size={13} /> : <ImageIcon size={13} />}
              <span>{mediaKind === 'pdf' ? t('link.previewPdf') : t('link.previewImage')}</span>
            </button>
          ) : (
            <button
              type="button"
              className="term-link-action-btn is-primary"
              disabled={isExiting}
              onClick={() => {
                onClose();
                onPreviewReadOnly(effectivePath, link.line, link.col);
              }}
            >
              <Eye size={13} />
              <span>{t('link.previewReadOnly')}</span>
            </button>
          )}
          {!isStrictReadonly && (!mediaKind || isSvg) && (
            <button
              type="button"
              className="term-link-action-btn"
              disabled={isExiting}
              onClick={() => {
                onClose();
                onPreviewAndEdit(effectivePath, link.line, link.col);
              }}
            >
              <FilePenLine size={13} />
              <span>{t('link.previewAndEdit')}</span>
            </button>
          )}
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              const { dir, fileName } = parentDirOf(effectivePath);
              onClose();
              onLocateInSftp(dir, fileName);
            }}
          >
            <FolderSearch size={13} />
            <span>{t('link.locateInSftp')}</span>
          </button>
          {confirmPrivateDownload ? (
            <div className="term-link-private-confirm">
              <div className="term-link-private-msg">
                <AlertTriangle size={12} />
                <span>{t('link.privateDownloadWarn')}</span>
              </div>
              <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  disabled={isExiting}
                  onClick={() => setConfirmPrivateDownload(false)}
                >
                  {t('auth.cancel')}
                </button>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  disabled={isExiting}
                  onClick={() => {
                    onClose();
                    onDownloadRemote(effectivePath);
                  }}
                >
                  {t('link.privateDownloadConfirm')}
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              className="term-link-action-btn"
              disabled={isExiting}
              onClick={() => {
                if (privateMode) {
                  setConfirmPrivateDownload(true);
                } else {
                  onClose();
                  onDownloadRemote(effectivePath);
                }
              }}
            >
              <Download size={13} />
              <span>{t('link.downloadLocal')}</span>
            </button>
          )}
        </div>
      )}

      {isPath && !statLoading && stat?.exists && isSsh && stat.isDir && (
        <div className="term-link-actions">
          <button
            type="button"
            className="term-link-action-btn is-primary"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onLocateInSftp(effectivePath, null);
            }}
          >
            <FolderOpen size={13} />
            <span>{t('link.openInSftp')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting || !canCd}
            title={!canCd ? t('link.cdDisabledReason') : undefined}
            onClick={() => {
              onClose();
              onCdDirectory(effectivePath);
            }}
          >
            <Terminal size={13} />
            <span>{t('link.cdHere')}</span>
          </button>
        </div>
      )}

      {isPath && !statLoading && stat?.exists && !isSsh && !stat.isDir && (
        <div className="term-link-actions">
          {mediaKind ? (
            <button
              type="button"
              className="term-link-action-btn is-primary"
              disabled={isExiting || mediaTooLarge}
              title={mediaTooLarge ? t('link.mediaTooLarge') : undefined}
              onClick={() => {
                onClose();
                onPreviewMedia(previewTargetPath, mediaKind, stat.size);
              }}
            >
              {mediaKind === 'pdf' ? <FileText size={13} /> : <ImageIcon size={13} />}
              <span>{mediaKind === 'pdf' ? t('link.previewPdf') : t('link.previewImage')}</span>
            </button>
          ) : (
            <button
              type="button"
              className="term-link-action-btn is-primary"
              disabled={isExiting}
              onClick={() => {
                onClose();
                onPreviewReadOnly(effectivePath, link.line, link.col);
              }}
            >
              <Eye size={13} />
              <span>{t('link.previewReadOnly')}</span>
            </button>
          )}
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onRevealLocal(effectivePath);
            }}
          >
            <FolderSearch size={13} />
            <span>{t('link.revealFinder')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onOpenLocalSafe(effectivePath);
            }}
          >
            <ExternalLink size={13} />
            <span>{t('link.openDefaultApp')}</span>
          </button>
        </div>
      )}

      {isPath && !statLoading && stat?.exists && !isSsh && stat.isDir && (
        <div className="term-link-actions">
          <button
            type="button"
            className="term-link-action-btn is-primary"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onRevealLocal(effectivePath);
            }}
          >
            <FolderOpen size={13} />
            <span>{t('link.openFinderDir')}</span>
          </button>
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting || !canCd}
            title={!canCd ? t('link.cdDisabledReason') : undefined}
            onClick={() => {
              onClose();
              onCdDirectory(effectivePath);
            }}
          >
            <Terminal size={13} />
            <span>{t('link.cdHere')}</span>
          </button>
        </div>
      )}

      {isPath && (
        <div className="term-link-actions term-link-actions-footer">
          <button
            type="button"
            className="term-link-action-btn"
            disabled={isExiting}
            onClick={() => {
              onClose();
              onCopyText(effectivePath);
            }}
          >
            <Copy size={13} />
            <span>{t('link.copyPath')}</span>
          </button>
          {link.line !== undefined && (
            <button
              type="button"
              className="term-link-action-btn"
              disabled={isExiting}
              onClick={() => {
                onClose();
                onCopyText(pathWithLine);
              }}
            >
              <Copy size={13} />
              <span>{t('link.copyPathLine')}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
