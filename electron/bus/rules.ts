import * as fs from 'node:fs';
import * as path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';
import type { RuleDefinition, Ruleset } from './types';

const SeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);

const RuleSchema = z.object({
  id: z.string().min(3),
  name: z.string().min(1),
  category: z.enum(['mcp', 'skill']),
  severity: SeveritySchema,
  owasp: z.array(z.string().min(1)).min(1),
  description: z.string().min(1),
  suggestion: z.string().min(1),
  confidence: z.number().min(0).max(1),
  pattern: z.string().min(1),
  flags: z.string().optional(),
  skipIfMatch: z.string().optional(),
  negate: z.boolean().optional(),
  requireAny: z.array(z.string()).optional(),
});

const RulesetSchema = z.object({
  version: z.string().min(1),
  rules: z.array(RuleSchema).min(1),
});

export interface RuleValidationResult {
  ok: boolean;
  ruleset?: Ruleset;
  errors: string[];
}

/** Startup validation: schema + regex compilability + duplicate rule ids. */
export function validateRuleset(raw: unknown): RuleValidationResult {
  const parsed = RulesetSchema.safeParse(raw);
  if (!parsed.success) {
    return {
      ok: false,
      errors: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`),
    };
  }
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const rule of parsed.data.rules) {
    if (seen.has(rule.id)) errors.push(`重复规则 ID: ${rule.id}`);
    seen.add(rule.id);
    try {
      const flags = rule.flags?.replace(/[^gimsuy]/g, '') ?? '';
      new RegExp(rule.pattern, flags);
      if (rule.skipIfMatch) new RegExp(rule.skipIfMatch, flags);
    } catch (e) {
      errors.push(`规则 ${rule.id} 正则无效: ${(e as Error).message}`);
    }
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, ruleset: parsed.data, errors: [] };
}

export function loadRuleset(rulesDir: string): RuleValidationResult {
  const errors: string[] = [];
  const rules: RuleDefinition[] = [];
  let version = 'unknown';
  let files: string[] = [];
  try {
    files = fs.readdirSync(rulesDir)
      .filter((f) => (f.endsWith('.yaml') || f.endsWith('.yml')) && !/^policies.*\.ya?ml$/.test(f))
      .sort();
  } catch (e) {
    return { ok: false, errors: [`无法读取规则目录 ${rulesDir}: ${(e as Error).message}`] };
  }
  if (files.length === 0) return { ok: false, errors: ['规则目录中未找到 YAML 规则包'] };

  for (const file of files) {
    try {
      const content = fs.readFileSync(path.join(rulesDir, file), 'utf8');
      const result = validateRuleset(YAML.parse(content));
      if (!result.ok || !result.ruleset) {
        errors.push(...result.errors.map((e) => `${file}: ${e}`));
        continue;
      }
      version = result.ruleset.version;
      rules.push(...result.ruleset.rules);
    } catch (e) {
      errors.push(`${file}: YAML 解析失败 - ${(e as Error).message}`);
    }
  }
  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, ruleset: { version, rules }, errors: [] };
}
