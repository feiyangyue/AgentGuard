import * as fs from 'node:fs';
import * as path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';
import type { Finding, Severity } from './types';

export type PolicyAction = 'allow' | 'alert' | 'block' | 'human_approval';

const MatchSchema = z.object({
  severities: z.array(z.enum(['critical', 'high', 'medium', 'low', 'info'])).optional(),
  ruleIds: z.array(z.string()).optional(),
  engines: z.array(z.string()).optional(),
  owasp: z.array(z.string()).optional(),
  keywords: z.array(z.string()).optional(),
});

const PolicySchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean().default(true),
  match: MatchSchema,
  action: z.enum(['allow', 'alert', 'block', 'human_approval']),
  reason: z.string().default(''),
  reference: z.string().default(''),
  hits: z.number().int().nonnegative().default(0),
});

const PolicyFileSchema = z.object({
  version: z.string().min(1),
  policies: z.array(PolicySchema),
});

export type Policy = z.infer<typeof PolicySchema>;
export interface PolicySet { version: string; policies: Policy[] }
export interface PolicyDecision {
  findingId: string;
  action: PolicyAction;
  policyId: string;
  policyName: string;
  reason: string;
}

export function loadPolicies(rulesDir: string, userDataDir: string): PolicySet {
  const baseFile = path.join(rulesDir, 'policies.yaml');
  const userFile = path.join(userDataDir, 'policies.yaml');
  const base = YAML.parse(fs.readFileSync(baseFile, 'utf8'));
  const parsed = PolicyFileSchema.parse(base);
  if (!fs.existsSync(userFile)) return parsed;
  try {
    const user = PolicyFileSchema.parse(YAML.parse(fs.readFileSync(userFile, 'utf8')));
    return { version: parsed.version, policies: user.policies };
  } catch {
    return parsed;
  }
}

export function savePolicies(userDataDir: string, set: PolicySet): void {
  fs.mkdirSync(userDataDir, { recursive: true });
  fs.writeFileSync(path.join(userDataDir, 'policies.yaml'), YAML.stringify(set), 'utf8');
}

function matches(policy: Policy, f: Finding): boolean {
  const m = policy.match;
  if (m.severities?.length && !m.severities.includes(f.severity)) return false;
  if (m.ruleIds?.length && !m.ruleIds.some((r) => f.ruleId.toUpperCase().includes(r.toUpperCase()))) return false;
  if (m.engines?.length && !m.engines.includes(f.engine)) return false;
  if (m.owasp?.length && !m.owasp.some((o) => f.owasp.map((x) => x.toUpperCase()).includes(o.toUpperCase()))) return false;
  if (m.keywords?.length) {
    const text = `${f.title} ${f.description} ${f.evidence.snippet} ${f.ruleId}`.toLowerCase();
    if (!m.keywords.some((k) => text.includes(k.toLowerCase()))) return false;
  }
  return true;
}

const PRIORITY: Record<PolicyAction, number> = { block: 4, human_approval: 3, alert: 2, allow: 1 };

/** Evaluate enabled policies; most restrictive matching action wins. */
export function evaluateFindings(findings: Finding[], set: PolicySet): PolicyDecision[] {
  const active = set.policies.filter((p) => p.enabled);
  return findings.map((f) => {
    const hit = active.filter((p) => matches(p, f)).sort((a, b) => PRIORITY[b.action] - PRIORITY[a.action])[0];
    if (!hit) return { findingId: f.id, action: 'alert' as PolicyAction, policyId: 'DEFAULT', policyName: '默认告警', reason: '未命中显式策略，按默认告警处理' };
    return {
      findingId: f.id,
      action: hit.action,
      policyId: hit.id,
      policyName: hit.name,
      reason: hit.reason,
    };
  });
}

export function togglePolicy(set: PolicySet, id: string, enabled: boolean): PolicySet | null {
  const target = set.policies.find((p) => p.id === id);
  if (!target) return null;
  return { ...set, policies: set.policies.map((p) => (p.id === id ? { ...p, enabled } : p)) };
}

/** Generate a blocking policy from a finding (one-click from evidence drawer). */
export function generatePolicyFromFinding(finding: Finding, set: PolicySet): { set: PolicySet; policy: Policy } {
  const nextId = 'POL-' + String(Math.max(0, ...set.policies.map((p) => Number(p.id.replace(/\D/g, '')) || 0)) + 1).padStart(3, '0');
  const policy: Policy = {
    id: nextId,
    name: `阻断 ${finding.ruleId} · ${finding.title.slice(0, 28)}`,
    enabled: true,
    match: {
      ruleIds: [finding.ruleId],
      severities: [finding.severity as Severity],
      engines: [finding.engine],
    },
    action: 'block',
    reason: `由发现 ${finding.id} 一键生成：${finding.judgeBasis.slice(0, 160)}`,
    reference: finding.owasp.join(' / ') || '内部基线',
    hits: 0,
  };
  return { set: { ...set, policies: [...set.policies, policy] }, policy };
}
