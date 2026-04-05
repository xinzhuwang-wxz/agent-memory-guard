import type { CollectionInfo, RiskLevel, RiskFactor } from '../types.js';
import { maxSeverity } from '../constants.js';

interface IsolationAuditResult {
  riskLevel: RiskLevel;
  factors: RiskFactor[];
}

const TENANT_PREFIX_PATTERN = /^(tenant_|org_|user_|client_)/i;
const UUID_SUFFIX_PATTERN = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

function hasTenantNaming(name: string): boolean {
  return TENANT_PREFIX_PATTERN.test(name) || UUID_SUFFIX_PATTERN.test(name);
}

function detectSharedSchemas(collections: CollectionInfo[]): string[] {
  const schemaSeen = new Map<string, string[]>();

  for (const col of collections) {
    if (!col.metadataSchema) continue;
    const schemaKey = JSON.stringify(Object.keys(col.metadataSchema).sort());
    const existing = schemaSeen.get(schemaKey);
    if (existing) {
      existing.push(col.name);
    } else {
      schemaSeen.set(schemaKey, [col.name]);
    }
  }

  const duplicates: string[] = [];
  for (const [, names] of schemaSeen) {
    if (names.length > 1) {
      duplicates.push(...names);
    }
  }
  return [...new Set(duplicates)];
}

export function auditIsolation(
  collections: CollectionInfo[],
  options?: { rlsPolicies?: string[] },
): IsolationAuditResult {
  const factors: RiskFactor[] = [];

  if (collections.length <= 1) {
    return {
      riskLevel: 'low',
      factors: [
        {
          category: 'isolation',
          description: 'Single-collection store',
          severity: 'low',
          evidence:
            collections.length === 0
              ? 'No collections found; single-tenant assumption applies'
              : `Only one collection ("${collections[0]?.name ?? 'unknown'}") detected; single-tenant setup`,
        },
      ],
    };
  }

  // Check tenant naming across all collections
  const collectionsWithTenantNaming = collections.filter((c) => hasTenantNaming(c.name));
  const missingTenantNaming = collections.filter((c) => !hasTenantNaming(c.name));

  if (collectionsWithTenantNaming.length === 0) {
    factors.push({
      category: 'isolation',
      description: 'No tenant-identifying naming pattern detected across collections',
      severity: 'medium',
      evidence: `${collections.length} collections exist but none match tenant/org/user/client prefix or UUID suffix patterns: ${collections.map((c) => `"${c.name}"`).join(', ')}`,
    });
  } else if (missingTenantNaming.length > 0) {
    factors.push({
      category: 'isolation',
      description: 'Inconsistent tenant naming across collections',
      severity: 'medium',
      evidence: `Collections without tenant naming: ${missingTenantNaming.map((c) => `"${c.name}"`).join(', ')}`,
    });
  }

  // Detect duplicate metadata schemas (shared data structure risk)
  const sharedSchemaCollections = detectSharedSchemas(collections);
  if (sharedSchemaCollections.length > 0) {
    factors.push({
      category: 'isolation',
      description: 'Duplicate metadata schema detected across collections',
      severity: 'medium',
      evidence: `Collections sharing identical metadata schema keys suggest shared data patterns: ${sharedSchemaCollections.map((n) => `"${n}"`).join(', ')}`,
    });
  }

  // RLS policy check (pgvector-specific)
  if (options?.rlsPolicies !== undefined && options.rlsPolicies.length === 0) {
    factors.push({
      category: 'isolation',
      description: 'No row-level security (RLS) policies configured',
      severity: 'high',
      evidence:
        'rlsPolicies list is empty; pgvector store has no RLS policies enforcing tenant isolation',
    });
  }

  // If no issues found beyond the multi-collection baseline, report low risk
  if (factors.length === 0) {
    factors.push({
      category: 'isolation',
      description: 'Tenant isolation patterns detected',
      severity: 'low',
      evidence: `All ${collections.length} collections follow tenant-identifying naming conventions`,
    });
  }

  return {
    riskLevel: factors.length > 0 ? maxSeverity(factors.map(f => f.severity as RiskLevel)) : 'low',
    factors,
  };
}
