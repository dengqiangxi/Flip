import React, { useCallback, useEffect, useImperativeHandle, useRef, useState } from 'react';

export interface VirtualizedFileListHandle {
  scrollToIndex: (index: number) => void;
}

interface VirtualizedFileListProps<T> {
  items: T[];
  rowHeight?: number;
  overscan?: number;
  virtualizeThreshold?: number;
  /** Optional override for headless/test environments without ResizeObserver geometry. */
  fallbackViewportHeight?: number;
  className?: string;
  role?: string;
  ariaBusy?: boolean;
  header?: React.ReactNode;
  empty?: React.ReactNode;
  getKey: (item: T, index: number) => string;
  renderRow: (item: T, index: number) => React.ReactNode;
}

function VirtualizedFileListInner<T>(
  {
    items,
    rowHeight = 30,
    overscan = 12,
    virtualizeThreshold = 80,
    fallbackViewportHeight = 0,
    className,
    role = 'list',
    ariaBusy,
    header,
    empty,
    getKey,
    renderRow,
  }: VirtualizedFileListProps<T>,
  ref: React.ForwardedRef<VirtualizedFileListHandle>,
) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(fallbackViewportHeight);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = () => {
      const h = el.clientHeight;
      setViewportHeight(h > 0 ? h : fallbackViewportHeight);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [fallbackViewportHeight]);

  // Reset scroll position when directory changes dramatically and scrollTop exceeds new height.
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const maxScroll = Math.max(0, items.length * rowHeight - viewportHeight);
    if (el.scrollTop > maxScroll) {
      el.scrollTop = 0;
      setScrollTop(0);
    }
  }, [items.length, rowHeight, viewportHeight]);

  const scrollToIndex = useCallback(
    (index: number) => {
      const el = containerRef.current;
      if (!el || items.length === 0) return;
      const clamped = Math.max(0, Math.min(items.length - 1, index));
      const rowTop = clamped * rowHeight;
      const rowBottom = rowTop + rowHeight;
      const viewTop = el.scrollTop;
      const viewBottom = viewTop + (el.clientHeight || viewportHeight);
      if (rowTop < viewTop) {
        el.scrollTop = rowTop;
        setScrollTop(rowTop);
      } else if (rowBottom > viewBottom && viewBottom > viewTop) {
        const nextTop = Math.max(0, rowBottom - (el.clientHeight || viewportHeight));
        el.scrollTop = nextTop;
        setScrollTop(nextTop);
      }
    },
    [items.length, rowHeight, viewportHeight],
  );

  useImperativeHandle(ref, () => ({ scrollToIndex }), [scrollToIndex]);

  const shouldVirtualize = items.length > virtualizeThreshold && viewportHeight > 0;
  let startIndex = 0;
  let endIndex = items.length;
  let topSpacer = 0;
  let bottomSpacer = 0;

  if (shouldVirtualize) {
    const visibleCount = Math.ceil(viewportHeight / rowHeight);
    startIndex = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
    endIndex = Math.min(items.length, startIndex + visibleCount + overscan * 2);
    topSpacer = startIndex * rowHeight;
    bottomSpacer = Math.max(0, (items.length - endIndex) * rowHeight);
  }

  return (
    <div
      ref={containerRef}
      className={className}
      role={role}
      aria-busy={ariaBusy}
      data-virtualized={shouldVirtualize ? 'true' : 'false'}
      data-total-count={items.length}
      onScroll={(e) => {
        if (!shouldVirtualize) return;
        const next = e.currentTarget.scrollTop;
        if (Math.abs(next - scrollTop) >= Math.max(4, Math.floor(rowHeight / 2))) {
          setScrollTop(next);
        }
      }}
    >
      {items.length === 0 ? (
        empty
      ) : (
        <>
          {header}
          {topSpacer > 0 && <div aria-hidden="true" style={{ height: topSpacer, flexShrink: 0 }} />}
          {items.slice(startIndex, endIndex).map((item, offset) => {
            const index = startIndex + offset;
            return <React.Fragment key={getKey(item, index)}>{renderRow(item, index)}</React.Fragment>;
          })}
          {bottomSpacer > 0 && (
            <div aria-hidden="true" style={{ height: bottomSpacer, flexShrink: 0 }} />
          )}
        </>
      )}
    </div>
  );
}

export const VirtualizedFileList = React.forwardRef(VirtualizedFileListInner) as <T>(
  props: VirtualizedFileListProps<T> & { ref?: React.ForwardedRef<VirtualizedFileListHandle> },
) => React.ReactElement;
