// @vitest-environment jsdom
import { afterEach, describe, expect, expectTypeOf, it, vi } from 'vitest';
import { cleanup, fireEvent, render } from '@testing-library/react';
import axe from 'axe-core';
import type { IconButtonProps, SwitchProps } from './Controls';
import { FormField, IconButton, InlineBanner, Segmented, SettingRow, Switch } from './Controls';

afterEach(() => {
  cleanup();
});

async function runA11yRules(container: HTMLElement) {
  return axe.run(container, {
    runOnly: {
      type: 'rule',
      values: ['button-name', 'select-name', 'label'],
    },
  });
}

describe('Shared UI primitives accessibility', () => {
  it('Switch supports ariaLabel and toggles on click with zero axe violations', async () => {
    const onChange = vi.fn();
    const { container, getByRole } = render(
      <Switch checked={false} onChange={onChange} ariaLabel="Enable notifications" />,
    );

    const toggle = getByRole('switch', { name: 'Enable notifications' });
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    fireEvent.click(toggle);
    expect(onChange).toHaveBeenCalledWith(true);

    const results = await runA11yRules(container);
    expect(results.violations).toEqual([]);
  });

  it('SettingRow links visible label to Switch and Segmented via aria-labelledby', async () => {
    const onToggle = vi.fn();
    const onSelect = vi.fn();
    const { container, getByRole } = render(
      <div>
        <SettingRow label="Cursor Blink">
          {(labelId) => (
            <Switch checked={true} onChange={onToggle} ariaLabelledBy={labelId} />
          )}
        </SettingRow>
        <SettingRow label="Cursor Style" description={<span>Terminal cursor shape</span>}>
          {(labelId) => (
            <Segmented
              ariaLabelledBy={labelId}
              value="bar"
              onChange={onSelect}
              options={[
                { value: 'bar', label: 'Bar' },
                { value: 'block', label: 'Block' },
              ]}
            />
          )}
        </SettingRow>
      </div>,
    );

    const toggle = getByRole('switch', { name: 'Cursor Blink' });
    expect(toggle.getAttribute('aria-labelledby')).toBeTruthy();
    const radioGroup = getByRole('radiogroup', { name: 'Cursor Style' });
    expect(radioGroup.getAttribute('aria-labelledby')).toBeTruthy();

    const results = await runA11yRules(container);
    expect(results.violations).toEqual([]);
  });

  it('IconButton requires label, sets aria-label, and marks decorative icons aria-hidden', async () => {
    const onClick = vi.fn();
    const { container, getByRole } = render(
      <IconButton label="Close modal" title="Close modal" onClick={onClick}>
        <svg data-testid="close-icon" viewBox="0 0 16 16" />
      </IconButton>,
    );

    const btn = getByRole('button', { name: 'Close modal' });
    expect(btn.getAttribute('aria-label')).toBe('Close modal');
    expect(btn.getAttribute('title')).toBe('Close modal');
    const svg = btn.querySelector('svg');
    expect(svg?.getAttribute('aria-hidden')).toBe('true');

    fireEvent.click(btn);
    expect(onClick).toHaveBeenCalledTimes(1);

    const results = await runA11yRules(container);
    expect(results.violations).toEqual([]);
  });

  it('FormField associates visible label with input, select, and textarea controls', async () => {
    const { container, getByLabelText } = render(
      <form>
        <FormField label="Font Family">
          {(id) => <input id={id} defaultValue="JetBrains Mono" />}
        </FormField>
        <FormField label="Theme">
          {(id) => (
            <select id={id} defaultValue="obsidian">
              <option value="obsidian">Obsidian</option>
              <option value="quartz">Quartz</option>
            </select>
          )}
        </FormField>
        <FormField label="Notes" footer={<span>Optional</span>}>
          {(id) => <textarea id={id} defaultValue="" />}
        </FormField>
      </form>,
    );

    expect(getByLabelText('Font Family').tagName).toBe('INPUT');
    expect(getByLabelText('Theme').tagName).toBe('SELECT');
    expect(getByLabelText('Notes').tagName).toBe('TEXTAREA');

    const results = await runA11yRules(container);
    expect(results.violations).toEqual([]);
  });

  it('InlineBanner sets alert/status roles, aria-live, hides decorative icons, and supports silent mode', async () => {
    const { container, getByRole, queryByRole, rerender } = render(
      <InlineBanner
        tone="error"
        className="error-banner"
        icon={<svg data-testid="banner-icon" viewBox="0 0 16 16" />}
      >
        <span>Connection failed</span>
      </InlineBanner>,
    );

    const alertEl = getByRole('alert');
    expect(alertEl.getAttribute('aria-live')).toBe('assertive');
    expect(alertEl.getAttribute('aria-atomic')).toBe('true');
    expect(alertEl.className).toBe('error-banner');
    expect(alertEl.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
    expect((await runA11yRules(container)).violations).toEqual([]);

    rerender(
      <InlineBanner tone="warn" className="warn-box">
        <span>Careful on PROD</span>
      </InlineBanner>,
    );
    const statusEl = getByRole('status');
    expect(statusEl.getAttribute('aria-live')).toBe('polite');
    expect(statusEl.className).toBe('warn-box');

    rerender(
      <InlineBanner tone="error" silent={true} className="error-banner">
        <span>Already announced via toast</span>
      </InlineBanner>,
    );
    expect(queryByRole('alert')).toBeNull();
    expect(queryByRole('status')).toBeNull();
  });

  it('enforces accessible name props at compile time', () => {
    expectTypeOf({ checked: false, onChange: () => {} }).not.toMatchTypeOf<SwitchProps>();
    expectTypeOf({ children: <span /> }).not.toMatchTypeOf<IconButtonProps>();
  });
});
