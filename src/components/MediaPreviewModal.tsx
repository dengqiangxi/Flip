import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Code2,
  Copy,
  Download,
  ExternalLink,
  FileText,
  FolderSearch,
  Image as ImageIcon,
  Maximize2,
  RefreshCw,
  RotateCw,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  FlipErrorPayload,
  MediaPreviewKind,
  SessionMediaPreviewMeta,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import {
  prepareSessionMediaPreview,
  releaseMediaPreview,
} from '../lib/ipc';
import {
  formatMediaByteSize,
  isSvgMediaPath,
  MAX_MEDIA_PREVIEW_BYTES,
} from '../lib/terminalLinks';

interface MediaPreviewModalProps {
  sessionId: string;
  path: string;
  initialMediaKind: MediaPreviewKind;
  isSsh: boolean;
  privateMode: boolean;
  expectedSizeBytes?: number | null;
  t: (key: I18nKey) => string;
  onClose: () => void;
  onCopyPath: (resolvedPath: string) => void;
  onRevealLocal?: (resolvedPath: string) => void;
  onOpenLocalSafe?: (resolvedPath: string) => void;
  onLocateInSftp?: (targetDir: string, highlightFileName?: string | null) => void;
  onDownloadRemote?: (resolvedPath: string) => void;
  onViewSvgSource?: (resolvedPath: string) => void;
}

function parentDirOf(path: string): { dir: string; fileName: string } {
  const clean = path.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  if (idx <= 0) {
    return { dir: '/', fileName: clean.replace(/^\//, '') };
  }
  return { dir: clean.slice(0, idx), fileName: clean.slice(idx + 1) };
}

function formatMimeBadge(mimeType: string | undefined, path: string, kind: MediaPreviewKind): string {
  if (kind === 'pdf' || mimeType === 'application/pdf') return 'PDF';
  switch (mimeType) {
    case 'image/png':
      return 'PNG';
    case 'image/jpeg':
      return 'JPEG';
    case 'image/gif':
      return 'GIF';
    case 'image/webp':
      return 'WEBP';
    case 'image/svg+xml':
      return 'SVG';
    case 'image/bmp':
      return 'BMP';
    case 'image/x-icon':
      return 'ICO';
    case 'image/tiff':
      return 'TIFF';
    case 'image/avif':
      return 'AVIF';
    case 'image/heic':
      return 'HEIC';
    default: {
      const ext = path.split('.').pop()?.toUpperCase();
      return ext && ext.length <= 6 ? ext : 'IMG';
    }
  }
}

export const MediaPreviewModal: React.FC<MediaPreviewModalProps> = ({
  sessionId,
  path,
  initialMediaKind,
  isSsh,
  privateMode,
  expectedSizeBytes,
  t,
  onClose,
  onCopyPath,
  onRevealLocal,
  onOpenLocalSafe,
  onLocateInSftp,
  onDownloadRemote,
  onViewSvgSource,
}) => {
  const [meta, setMeta] = useState<SessionMediaPreviewMeta | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [imageDecodeFailed, setImageDecodeFailed] = useState(false);
  const [naturalSize, setNaturalSize] = useState<{ width: number; height: number } | null>(null);
  const [stageSize, setStageSize] = useState<{ width: number; height: number } | null>(null);
  const [zoomMode, setZoomMode] = useState<'fit' | 'custom'>('fit');
  const [scale, setScale] = useState(1);
  const [rotation, setRotation] = useState(0);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [confirmPrivateDownload, setConfirmPrivateDownload] = useState(false);

  const stageRef = useRef<HTMLDivElement | null>(null);
  const activeTokenRef = useRef<string | null>(null);
  const loadSeqRef = useRef(0);
  const mountedRef = useRef(true);
  const dragStartRef = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);

  const releaseActiveToken = useCallback(() => {
    const tok = activeTokenRef.current;
    if (tok) {
      activeTokenRef.current = null;
      void releaseMediaPreview(tok).catch(() => {});
    }
  }, []);

  const loadMedia = useCallback(async () => {
    const reqSeq = ++loadSeqRef.current;
    setLoading(true);
    setError(null);
    setImageDecodeFailed(false);
    setNaturalSize(null);
    setZoomMode('fit');
    setScale(1);
    setRotation(0);
    setPan({ x: 0, y: 0 });
    setConfirmPrivateDownload(false);
    releaseActiveToken();
    setMeta(null);

    try {
      const res = await prepareSessionMediaPreview(sessionId, path, MAX_MEDIA_PREVIEW_BYTES);
      if (!mountedRef.current || loadSeqRef.current !== reqSeq) {
        void releaseMediaPreview(res.token).catch(() => {});
        return;
      }
      activeTokenRef.current = res.token;
      setMeta(res);
    } catch (err) {
      if (!mountedRef.current || loadSeqRef.current !== reqSeq) return;
      setError((err as FlipErrorPayload)?.detail || String(err));
    } finally {
      if (mountedRef.current && loadSeqRef.current === reqSeq) {
        setLoading(false);
      }
    }
  }, [sessionId, path, releaseActiveToken]);

  useEffect(() => {
    mountedRef.current = true;
    void loadMedia();
    return () => {
      mountedRef.current = false;
      releaseActiveToken();
    };
  }, [loadMedia, releaseActiveToken]);

  // Measure the preview stage so Fit-mode zoom stepping and 90°/270° rotated fitting are exact.
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const update = () => {
      setStageSize({ width: el.clientWidth, height: el.clientHeight });
    };
    update();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const effectiveKind: MediaPreviewKind = meta?.mediaKind ?? initialMediaKind;
  const effectivePath = meta?.resolvedPath || path;
  const fileName = meta?.fileName || path.split(/[\\/]/).pop() || path;
  const badge = formatMimeBadge(meta?.mimeType, effectivePath, effectiveKind);
  const isSvg =
    meta?.mimeType === 'image/svg+xml' || isSvgMediaPath(effectivePath) || isSvgMediaPath(path);

  const isQuarterRotated = rotation % 180 !== 0;
  const fitScale = (() => {
    if (!naturalSize || !stageSize) return 1;
    const availW = Math.max(1, stageSize.width - 36);
    const availH = Math.max(1, stageSize.height - 36);
    const effW = isQuarterRotated ? naturalSize.height : naturalSize.width;
    const effH = isQuarterRotated ? naturalSize.width : naturalSize.height;
    if (effW <= 0 || effH <= 0) return 1;
    return Math.min(1, availW / effW, availH / effH);
  })();
  const minZoomScale = Math.max(0.05, Math.min(0.15, fitScale * 0.5));
  const currentZoomBase = zoomMode === 'fit' ? fitScale : scale;

  const applyZoom = useCallback(
    (nextScale: number) => {
      const clamped = Math.max(minZoomScale, Math.min(8, Number(nextScale.toFixed(3))));
      setZoomMode('custom');
      setScale(clamped);
    },
    [minZoomScale],
  );

  const handleResetFit = useCallback(() => {
    setZoomMode('fit');
    setScale(1);
    setPan({ x: 0, y: 0 });
  }, []);

  const handleActualSize = useCallback(() => {
    setZoomMode('custom');
    setScale(1);
    setPan({ x: 0, y: 0 });
  }, []);

  const handleRotate = useCallback(() => {
    setRotation((r) => (r + 90) % 360);
  }, []);

  const triggerRemoteDownload = useCallback(() => {
    if (!onDownloadRemote) return;
    if (privateMode) {
      setConfirmPrivateDownload(true);
    } else {
      onDownloadRemote(effectivePath);
    }
  }, [onDownloadRemote, privateMode, effectivePath]);

  // Keyboard shortcuts (Esc to close; +/-/0/1/R for image controls)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
        return;
      }
      if (effectiveKind !== 'image' || loading || error || imageDecodeFailed) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === '+' || e.key === '=') {
        e.preventDefault();
        applyZoom(currentZoomBase * 1.25);
      } else if (e.key === '-') {
        e.preventDefault();
        applyZoom(currentZoomBase / 1.25);
      } else if (e.key === '0') {
        e.preventDefault();
        handleResetFit();
      } else if (e.key === '1') {
        e.preventDefault();
        handleActualSize();
      } else if (e.key === 'r' || e.key === 'R') {
        e.preventDefault();
        handleRotate();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [
    effectiveKind,
    loading,
    error,
    imageDecodeFailed,
    currentZoomBase,
    applyZoom,
    handleResetFit,
    handleActualSize,
    handleRotate,
    onClose,
  ]);

  // Non-passive native wheel listener avoids passive-listener preventDefault warnings in WebKit/Chrome.
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (effectiveKind !== 'image' || loading || error || imageDecodeFailed) return;
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
      applyZoom(currentZoomBase * factor);
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [effectiveKind, loading, error, imageDecodeFailed, currentZoomBase, applyZoom]);

  const handleCanvasMouseDown = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      if (effectiveKind !== 'image' || zoomMode !== 'custom' || e.button !== 0) return;
      e.preventDefault();
      setDragging(true);
      dragStartRef.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
    },
    [effectiveKind, zoomMode, pan],
  );

  useEffect(() => {
    if (!dragging) return;
    const onMove = (e: MouseEvent) => {
      const start = dragStartRef.current;
      if (!start) return;
      setPan({
        x: start.panX + (e.clientX - start.x),
        y: start.panY + (e.clientY - start.y),
      });
    };
    const onUp = () => {
      setDragging(false);
      dragStartRef.current = null;
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, [dragging]);

  const sizeDisplay =
    meta?.sizeBytes != null
      ? formatMediaByteSize(meta.sizeBytes)
      : expectedSizeBytes != null && expectedSizeBytes > 0
        ? formatMediaByteSize(expectedSizeBytes)
        : null;

  const useRotatedFitTransform = zoomMode === 'fit' && isQuarterRotated && Boolean(naturalSize && stageSize);

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className={`modal-card media-preview-modal ${effectiveKind === 'pdf' ? 'is-pdf' : 'is-image'}`}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-header media-preview-hdr">
          <div className="media-preview-title-group">
            {effectiveKind === 'pdf' ? (
              <FileText size={15} className="media-preview-kind-icon" />
            ) : (
              <ImageIcon size={15} className="media-preview-kind-icon" />
            )}
            <span className="modal-title truncate" title={effectivePath}>
              {fileName}
            </span>
            <span className="badge badge-muted">{badge}</span>
            <span className="badge badge-muted">
              {isSsh ? t('sftp.editorReadOnlyBadge') : t('sftp.editorLocalBadge')}
            </span>
            {sizeDisplay && <span className="mono-xs muted-text">{sizeDisplay}</span>}
            {naturalSize && (
              <span className="mono-xs muted-text">
                {naturalSize.width} × {naturalSize.height}
              </span>
            )}
          </div>

          <div className="media-preview-toolbar">
            {effectiveKind === 'image' && meta && !imageDecodeFailed && (
              <div className="media-preview-zoom-group">
                <button
                  type="button"
                  className="icon-btn"
                  title={t('media.zoomOut')}
                  onClick={() => applyZoom(currentZoomBase / 1.25)}
                >
                  <ZoomOut size={14} />
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs media-preview-zoom-label"
                  title={t('media.zoomActual')}
                  onClick={zoomMode === 'fit' ? handleActualSize : handleResetFit}
                >
                  {zoomMode === 'fit' ? 'Fit' : `${Math.round(scale * 100)}%`}
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  title={t('media.zoomIn')}
                  onClick={() => applyZoom(currentZoomBase * 1.25)}
                >
                  <ZoomIn size={14} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  title={t('media.zoomFit')}
                  onClick={handleResetFit}
                >
                  <Maximize2 size={13} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  title={t('media.rotate')}
                  onClick={handleRotate}
                >
                  <RotateCw size={13} />
                </button>
              </div>
            )}

            {isSvg && onViewSvgSource && (
              <button
                type="button"
                className="btn-ghost btn-xs"
                title={t('link.viewSource')}
                onClick={() => {
                  onClose();
                  onViewSvgSource(effectivePath);
                }}
              >
                <Code2 size={13} />
                <span>{t('link.viewSource')}</span>
              </button>
            )}

            <button
              type="button"
              className="icon-btn"
              title={t('media.retry')}
              onClick={() => void loadMedia()}
            >
              <RefreshCw size={13} />
            </button>

            <button
              type="button"
              className="icon-btn"
              title={t('link.copyPath')}
              onClick={() => onCopyPath(effectivePath)}
            >
              <Copy size={13} />
            </button>

            {!isSsh && onRevealLocal && (
              <button
                type="button"
                className="icon-btn"
                title={t('link.revealFinder')}
                onClick={() => onRevealLocal(effectivePath)}
              >
                <FolderSearch size={13} />
              </button>
            )}

            {!isSsh && onOpenLocalSafe && (
              <button
                type="button"
                className="icon-btn"
                title={t('link.openDefaultApp')}
                onClick={() => onOpenLocalSafe(effectivePath)}
              >
                <ExternalLink size={13} />
              </button>
            )}

            {isSsh && onLocateInSftp && (
              <button
                type="button"
                className="icon-btn"
                title={t('link.locateInSftp')}
                onClick={() => {
                  const { dir, fileName: fn } = parentDirOf(effectivePath);
                  onClose();
                  onLocateInSftp(dir, fn);
                }}
              >
                <FolderSearch size={13} />
              </button>
            )}

            {isSsh && onDownloadRemote && (
              <button
                type="button"
                className="icon-btn"
                title={t('link.downloadLocal')}
                onClick={() => {
                  if (privateMode) {
                    setConfirmPrivateDownload((v) => !v);
                  } else {
                    onDownloadRemote(effectivePath);
                  }
                }}
              >
                <Download size={13} />
              </button>
            )}

            <button
              type="button"
              className="icon-btn"
              title="Esc"
              aria-label="Close"
              onClick={onClose}
            >
              <X size={15} />
            </button>
          </div>
        </div>

        <div className="media-preview-subbar">
          <code className="mono-xs muted-text truncate" title={effectivePath}>
            {effectivePath}
          </code>
          <span className="mono-xs muted-text">{t('media.limitHint')}</span>
        </div>

        {confirmPrivateDownload && isSsh && onDownloadRemote && (
          <div className="media-preview-private-bar">
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <AlertTriangle size={13} />
              <span>{t('link.privateDownloadWarn')}</span>
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setConfirmPrivateDownload(false)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-primary btn-xs"
                onClick={() => {
                  setConfirmPrivateDownload(false);
                  onDownloadRemote(effectivePath);
                }}
              >
                {t('link.privateDownloadConfirm')}
              </button>
            </div>
          </div>
        )}

        <div
          ref={stageRef}
          className={`media-preview-body ${effectiveKind === 'image' ? 'is-image-stage' : 'is-pdf-stage'} ${zoomMode === 'custom' ? (dragging ? 'is-grabbing' : 'is-grabbable') : ''}`}
          onMouseDown={handleCanvasMouseDown}
        >
          {loading && (
            <div className="media-preview-state">
              <div className="media-preview-spinner" />
              <span>
                {isSsh ? t('media.loadingRemote') : t('media.loading')}
                {sizeDisplay ? ` (${sizeDisplay})` : ''}
              </span>
            </div>
          )}

          {!loading && error && (
            <div className="media-preview-state is-error">
              <AlertTriangle size={22} />
              <div className="media-preview-error-msg">{error}</div>
              <div className="media-preview-error-actions">
                <button
                  type="button"
                  className="btn-secondary btn-xs"
                  onClick={() => void loadMedia()}
                >
                  <RefreshCw size={12} />
                  <span>{t('media.retry')}</span>
                </button>
                {!isSsh && onOpenLocalSafe && (
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    onClick={() => onOpenLocalSafe(effectivePath)}
                  >
                    <ExternalLink size={12} />
                    <span>{t('link.openDefaultApp')}</span>
                  </button>
                )}
                {isSsh && onDownloadRemote && (
                  <button
                    type="button"
                    className="btn-primary btn-xs"
                    onClick={triggerRemoteDownload}
                  >
                    <Download size={12} />
                    <span>{t('link.downloadLocal')}</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {!loading && !error && meta && effectiveKind === 'image' && (
            imageDecodeFailed ? (
              <div className="media-preview-state is-error">
                <AlertTriangle size={22} />
                <div className="media-preview-error-msg">{t('media.imageDecodeError')}</div>
                <div className="media-preview-error-actions">
                  {!isSsh && onOpenLocalSafe && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      onClick={() => onOpenLocalSafe(effectivePath)}
                    >
                      <ExternalLink size={12} />
                      <span>{t('link.openDefaultApp')}</span>
                    </button>
                  )}
                  {isSsh && onDownloadRemote && (
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      onClick={triggerRemoteDownload}
                    >
                      <Download size={12} />
                      <span>{t('link.downloadLocal')}</span>
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="media-preview-image-wrap">
                <img
                  src={meta.url}
                  alt={fileName}
                  draggable={false}
                  className={`media-preview-img ${zoomMode === 'fit' && !useRotatedFitTransform ? 'is-fit' : 'is-custom'}`}
                  style={
                    zoomMode === 'fit'
                      ? useRotatedFitTransform
                        ? { transform: `scale(${fitScale}) rotate(${rotation}deg)` }
                        : rotation !== 0
                          ? { transform: `rotate(${rotation}deg)` }
                          : undefined
                      : {
                          transform: `translate(${pan.x}px, ${pan.y}px) scale(${scale}) rotate(${rotation}deg)`,
                        }
                  }
                  onLoad={(e) => {
                    const el = e.currentTarget;
                    if (el.naturalWidth > 0 && el.naturalHeight > 0) {
                      setNaturalSize({ width: el.naturalWidth, height: el.naturalHeight });
                    }
                  }}
                  onDoubleClick={() => {
                    if (zoomMode === 'fit') {
                      handleActualSize();
                    } else {
                      handleResetFit();
                    }
                  }}
                  onError={() => setImageDecodeFailed(true)}
                />
              </div>
            )
          )}

          {!loading && !error && meta && effectiveKind === 'pdf' && (
            <iframe
              src={meta.url}
              title={fileName}
              className="media-preview-pdf-frame"
            />
          )}
        </div>
      </div>
    </div>
  );
};
