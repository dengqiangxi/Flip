import { describe, expect, it } from 'vitest';
import { ALL_MCP_SCOPES } from '../types';
import {
  MCP_POLICY_PRESETS,
  buildPolicyPatchFromPreset,
  detectMatchingMcpPreset,
} from './mcpPresets';

describe('mcpPresets', () => {
  it('defines 3 valid presets whose scopes are all valid ALL_MCP_SCOPES members', () => {
    expect(MCP_POLICY_PRESETS).toHaveLength(3);
    const validScopes = new Set<string>(ALL_MCP_SCOPES);
    for (const preset of MCP_POLICY_PRESETS) {
      expect(preset.scopes.length).toBeGreaterThan(0);
      for (const sc of preset.scopes) {
        expect(validScopes.has(sc)).toBe(true);
      }
    }
  });

  it('readonly_auditor grants zero write/exec scopes and locks PROD to readonly', () => {
    const ro = MCP_POLICY_PRESETS.find((p) => p.id === 'readonly_auditor');
    expect(ro).toBeDefined();
    expect(ro!.prodAccess).toBe('readonly');
    expect(ro!.scopes.some((s) => s.endsWith(':write') || s.endsWith(':exec'))).toBe(false);
  });

  it('dev_autopilot denies PROD completely', () => {
    const dev = MCP_POLICY_PRESETS.find((p) => p.id === 'dev_autopilot');
    expect(dev).toBeDefined();
    expect(dev!.prodAccess).toBe('deny');
  });

  it('strict_prod_operator requires approval on PROD and clears auto-approve lists', () => {
    const prod = MCP_POLICY_PRESETS.find((p) => p.id === 'strict_prod_operator');
    expect(prod).toBeDefined();
    expect(prod!.prodAccess).toBe('approve');
    expect(prod!.allowLocalSessions).toBe(false);
    const patch = buildPolicyPatchFromPreset(prod!, true);
    expect(patch.autoApproveGroupIds).toEqual([]);
    expect(patch.autoApproveHostIds).toEqual([]);
    expect(patch.resetCorrupted).toBe(true);
  });

  it('detectMatchingMcpPreset identifies exact matches and rejects custom overrides', () => {
    for (const preset of MCP_POLICY_PRESETS) {
      expect(
        detectMatchingMcpPreset({
          scopes: [...preset.scopes],
          prodAccess: preset.prodAccess,
          targetScopeMode: preset.targetScopeMode,
          allowLocalSessions: preset.allowLocalSessions,
        }),
      ).toBe(preset.id);

      expect(
        detectMatchingMcpPreset({
          scopes: [...preset.scopes],
          prodAccess: preset.prodAccess,
          targetScopeMode: preset.targetScopeMode,
          allowLocalSessions: preset.allowLocalSessions,
          hasAutoApprove: true,
        }),
      ).toBeNull();
    }
  });
});
