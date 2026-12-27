// @vitest-environment jsdom
import React from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/react';
import { VirtualizedFileList, type VirtualizedFileListHandle } from './VirtualizedFileList';

afterEach(cleanup);

describe('VirtualizedFileList', () => {
  it('renders only the visible window plus overscan for 10,000 entries and updates on scroll', () => {
    const items = Array.from({ length: 10_000 }, (_, i) => ({
      path: `/var/log/file-${i}.log`,
      name: `file-${i}.log`,
    }));
    const listRef = React.createRef<VirtualizedFileListHandle>();

    const { container } = render(
      <VirtualizedFileList
        ref={listRef}
        items={items}
        rowHeight={30}
        overscan={5}
        virtualizeThreshold={80}
        fallbackViewportHeight={300}
        className="sftp-file-list"
        getKey={(item) => item.path}
        renderRow={(item) => (
          <div role="listitem" className="sftp-row">
            {item.name}
          </div>
        )}
      />,
    );

    const listEl = container.querySelector('[role="list"]') as HTMLDivElement;
    expect(listEl.dataset.virtualized).toBe('true');
    expect(listEl.dataset.totalCount).toBe('10000');

    // 300px / 30px = 10 visible rows + 2*5 overscan = 20 rows (way less than 10,000)
    const initialRows = container.querySelectorAll('[role="listitem"]');
    expect(initialRows.length).toBeGreaterThanOrEqual(15);
    expect(initialRows.length).toBeLessThanOrEqual(30);
    expect(initialRows[0].textContent).toBe('file-0.log');

    // Scroll down to ~item 5000 (5000 * 30 = 150,000px)
    listEl.scrollTop = 150_000;
    fireEvent.scroll(listEl);

    const scrolledRows = Array.from(container.querySelectorAll('[role="listitem"]')).map(
      (el) => el.textContent,
    );
    expect(scrolledRows).toContain('file-5000.log');
    expect(scrolledRows).not.toContain('file-0.log');
    expect(scrolledRows.length).toBeLessThanOrEqual(30);

    // Imperative scrollToIndex jumps smoothly near item 9999
    listRef.current?.scrollToIndex(9999);
    fireEvent.scroll(listEl);
    const tailRows = Array.from(container.querySelectorAll('[role="listitem"]')).map(
      (el) => el.textContent,
    );
    expect(tailRows).toContain('file-9999.log');
  });

  it('resyncs when the browser clamps the scroll position after filtering', () => {
    const list = (count: number) => (
      <VirtualizedFileList
        items={Array.from({ length: count }, (_, index) => index)}
        fallbackViewportHeight={300}
        getKey={String}
        renderRow={(index) => <div>row-{index}</div>}
      />
    );
    const ui = render(list(500));
    const el = ui.getByRole('list');
    el.scrollTop = 14500;
    fireEvent.scroll(el);
    el.scrollTop = 0;
    ui.rerender(list(100));
    expect(ui.getByText('row-0')).toBeTruthy();
  });

  it('renders small directories directly without virtualization spacers', () => {
    const items = Array.from({ length: 12 }, (_, i) => ({
      path: `/tmp/f-${i}`,
      name: `f-${i}`,
    }));
    const { container } = render(
      <VirtualizedFileList
        items={items}
        fallbackViewportHeight={300}
        getKey={(item) => item.path}
        renderRow={(item) => <div role="listitem">{item.name}</div>}
      />,
    );
    const listEl = container.querySelector('[role="list"]') as HTMLDivElement;
    expect(listEl.dataset.virtualized).toBe('false');
    expect(container.querySelectorAll('[role="listitem"]')).toHaveLength(12);
  });
});
