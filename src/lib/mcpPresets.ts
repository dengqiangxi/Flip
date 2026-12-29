import type { McpClientPolicyPatch, McpTargetScopeMode, ProdAccessPolicy } from '../types';
import type { I18nKey } from './i18n';

export type McpPolicyPresetId =
  | 'readonly_auditor'
  | 'dev_autopilot'
  | 'strict_prod_operator';

export interface McpPolicyPreset {
  id: McpPolicyPresetId;
  nameKey: I18nKey;
  descKey: I18nKey;
  tone: 'ok' | 'info' | 'warn';
  scopes: readonly string[];
  prodAccess: ProdAccessPolicy;
  targetScopeMode: McpTargetScopeMode;
  allowLocalSessions: boolean;
}

export const MCP_POLICY_PRESETS: readonly McpPolicyPreset[] = [
  {
    id: 'readonly_auditor',
    nameKey: 'mcp.presetReadonlyTitle',
    descKey: 'mcp.presetReadonlyDesc',
    tone: 'ok',
    scopes: [
      'hosts:read',
      'knowledge:read',
      'sessions:read',
      'history:read',
      'logs:read',
      'sftp:read',
    ],
    prodAccess: 'readonly',
    targetScopeMode: 'all',
    allowLocalSessions: true,
  },
  {
    id: 'dev_autopilot',
    nameKey: 'mcp.presetDevTitle',
    descKey: 'mcp.presetDevDesc',
    tone: 'info',
    scopes: [
      'hosts:read',
      'knowledge:read',
      'sessions:read',
      'history:read',
      'logs:read',
      'sessions:exec',
      'sftp:read',
      'sftp:write',
      'pf:write',
    ],
    prodAccess: 'deny',
    targetScopeMode: 'all',
    allowLocalSessions: true,
  },
  {
    id: 'strict_prod_operator',
    nameKey: 'mcp.presetStrictProdTitle',
    descKey: 'mcp.presetStrictProdDesc',
    tone: 'warn',
    scopes: [
      'hosts:read',
      'knowledge:read',
      'sessions:read',
      'history:read',
      'logs:read',
      'sessions:exec',
      'sftp:read',
      'sftp:write',
    ],
    prodAccess: 'approve',
    targetScopeMode: 'all',
    allowLocalSessions: false,
  },
];

export function buildPolicyPatchFromPreset(
  preset: McpPolicyPreset,
  resetCorrupted = false,
): McpClientPolicyPatch {
  return {
    prodAccess: preset.prodAccess,
    targetScopeMode: preset.targetScopeMode,
    allowedGroupIds: [],
    allowedHostIds: [],
    deniedGroupIds: [],
    deniedHostIds: [],
    groupOverrides: {},
    hostOverrides: {},
    autoApproveGroupIds: [],
    autoApproveHostIds: [],
    allowLocalSessions: preset.allowLocalSessions,
    ...(resetCorrupted ? { resetCorrupted: true } : {}),
  };
}

export function detectMatchingMcpPreset(params: {
  scopes: readonly string[];
  prodAccess?: ProdAccessPolicy;
  targetScopeMode?: McpTargetScopeMode;
  allowLocalSessions?: boolean;
  hasAutoApprove?: boolean;
  hasOverridesOrDenies?: boolean;
}): McpPolicyPresetId | null {
  if (params.hasAutoApprove || params.hasOverridesOrDenies) {
    return null;
  }
  const prod = params.prodAccess ?? 'approve';
  const mode = params.targetScopeMode ?? 'all';
  const allowLocal = params.allowLocalSessions !== false;
  const scopeSet = new Set(params.scopes);

  for (const preset of MCP_POLICY_PRESETS) {
    if (
      preset.prodAccess === prod &&
      preset.targetScopeMode === mode &&
      preset.allowLocalSessions === allowLocal &&
      scopeSet.size === preset.scopes.length &&
      preset.scopes.every((s) => scopeSet.has(s))
    ) {
      return preset.id;
    }
  }
  return null;
}
