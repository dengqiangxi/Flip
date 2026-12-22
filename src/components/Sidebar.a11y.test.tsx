// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render } from '@testing-library/react';
import axe from 'axe-core';
import { Sidebar } from './Sidebar';
import { createTranslator } from '../lib/i18n';
import type { HostRecord, VaultStatus } from '../types';

afterEach(() => {
  cleanup();
});

const VAULT: VaultStatus = {
  unlocked: true,
  mode: 'keychain',
  keyVersion: 1,
  keychainAvailable: true,
  warning: null,
};

const SAMPLE_HOSTS: HostRecord[] = [
  {
    id: 'host-1',
    label: 'prod-web-01',
    address: '10.0.0.10',
    port: 22,
    groupId: null,
    ipVersion: null,
    osName: 'Linux',
    isFavorite: true,
    notes: '',
    sshConfig: { username: 'deploy' },
    environment: 'prod',
    effectiveEnvironment: 'prod',
    hasProxyPassword: false,
    tags: ['prod'],
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastUsedAt: null,
  },
];

describe('Collapsed Sidebar accessibility', () => {
  for (const locale of ['en', 'zh-CN'] as const) {
    it(`provides distinct localized accessible names for every collapsed rail button (${locale})`, async () => {
      const t = createTranslator(locale);
      const { container } = render(
        <Sidebar
          collapsed={true}
          activeSection="terminals"
          vault={VAULT}
          mcpEnabled={true}
          tabsCount={3}
          hosts={SAMPLE_HOSTS}
          activeTunnelsCount={2}
          pendingApprovalsCount={1}
          t={t}
          onSelectSection={vi.fn()}
          onToggleCollapsed={vi.fn()}
          onNewLocalTerminal={vi.fn()}
          onOpenPalette={vi.fn()}
          onQuickConnectHost={vi.fn()}
          onOpenSettings={vi.fn()}
        />,
      );

      const buttons = Array.from(container.querySelectorAll('button'));
      expect(buttons.length).toBeGreaterThanOrEqual(10);

      const names: string[] = [];
      for (const btn of buttons) {
        const ariaLabel = btn.getAttribute('aria-label')?.trim() ?? '';
        expect(ariaLabel.length, `Button missing aria-label: ${btn.outerHTML}`).toBeGreaterThan(0);
        names.push(ariaLabel);

        // Ensure .hide-when-minimal spans inside aria-labeled buttons are aria-hidden when collapsed
        const hiddenSpans = Array.from(btn.querySelectorAll('.hide-when-minimal'));
        for (const span of hiddenSpans) {
          expect(span.getAttribute('aria-hidden')).toBe('true');
        }
      }

      // Every collapsed rail button must have a distinct accessible name
      expect(new Set(names).size).toBe(names.length);

      // axe-core must report zero button-name violations
      const results = await axe.run(container, {
        runOnly: {
          type: 'rule',
          values: ['button-name', 'select-name', 'label'],
        },
      });
      expect(results.violations).toEqual([]);
    });
  }
});
