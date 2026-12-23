import * as crypto from 'node:crypto';
import type { EngineKind, Finding, Severity } from './types';

interface SarifResult {
  ruleId?: string;
  level?: string;
  message?: { text?: string };
  locations?: Array<{ physicalLocation?: { artifactLocation?: { uri?: string }; region?: { startLine?: number; endLine?: number } } }>;
  partialFingerprints?: Record<string, string>;
  properties?: Record<string, unknown>;
}

interface SarifDoc {
  version?: string;
  runs?: Array<{
    tool?: { driver?: { name?: string; version?: string; rules?: Array<{ id?: string; name?: string; shortDescription?: { text?: string } }> } };
    results?: SarifResult[];
    properties?: Record<string, unknown>;
  }>;
}

const SEVERITY_TEXT: Array<[RegExp, Severity]> = [
  [/(critical|严重)/i, 'critical'],
  [/(high|高危)/i, 'high'],
  [/(medium|中危)/i, 'medium'],
  [/(low|低危)/i, 'low'],
  [/(info|提示)/i, 'info'],
];

const SCORE: Record<Severity, number> = { critical: 9.5, high: 7.5, medium: 5, low: 2.5, info: 0.5 };

export function normalizeSeverity(level: string | undefined, rawSeverity: string | undefined): Severity {
  if (rawSeverity) {
    for (const [re, sev] of SEVERITY_TEXT) if (re.test(rawSeverity)) return sev;
  }
  if (level === 'error') return 'high';
  if (level === 'warning') return 'medium';
  return 'low';
}

export function mapOwasp(ruleId: string, name: string): string[] {
  const text = `${ruleId} ${name}`.toLowerCase();
  const out: string[] = [];
  if (/mcp0[1-9]|mcp10|secret|token|credential|密钥|凭据/.test(text)) out.push('MCP01');
  if (/mcp06|prompt|inject|注入/.test(text)) out.push('LLM01');
  if (/mcp02|privilege|越权/.test(text)) out.push('LLM06');
  if (/mcp05|command|rce|执行/.test(text)) out.push('LLM05');
  if (/mcp08|audit|日志/.test(text)) out.push('LLM08');
  if (/t0[1-9]|skill/.test(text)) out.push('OWASP-ASI');
  return out.length ? out : ['OWASP-ASI'];
}

export function sha256(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function parseSarifToFindings(doc: SarifDoc, engineKind: EngineKind, asset: string): Finding[] {
  const run = doc.runs?.[0];
  if (!run) return [];
  const driverName = run.tool?.driver?.name ?? 'aig-engine';
  const ruleNames = new Map<string, string>();
  for (const r of run.tool?.driver?.rules ?? []) {
    if (r.id) ruleNames.set(r.id, r.name ?? r.shortDescription?.text ?? r.id);
  }
  const seen = new Set<string>();
  const findings: Finding[] = [];

  for (const r of run.results ?? []) {
    const ruleId = r.ruleId ?? 'UNKNOWN';
    const ruleName = ruleNames.get(ruleId) ?? ruleId;
    const message = r.message?.text ?? '';
    const [title, ...rest] = message.split('\n\n');
    const suggestion = typeof r.properties?.suggestion === 'string' ? r.properties.suggestion : '';
    const description = typeof r.properties?.description === 'string' ? r.properties.description : rest.join('\n\n');
    const rawSeverity = typeof r.properties?.severity === 'string' ? r.properties.severity : undefined;
    const severity = normalizeSeverity(r.level, rawSeverity);
    const loc = r.locations?.[0]?.physicalLocation;
    const uri = loc?.artifactLocation?.uri ?? '.';
    const startLine = loc?.region?.startLine;
    const endLine = loc?.region?.endLine;
    const snippet = [title, description].filter(Boolean).join('\n').slice(0, 2000);
    const hash = sha256(`${driverName}:${ruleId}:${uri}:${startLine ?? ''}:${snippet}`);
    if (seen.has(hash)) continue;
    seen.add(hash);

    findings.push({
      id: 'FND-' + hash.slice(0, 12).toUpperCase(),
      engine: driverName,
      engineKind,
      ruleId,
      ruleName,
      title: title || ruleName,
      description,
      severity,
      score: SCORE[severity],
      asset,
      location: { uri, startLine, endLine },
      owasp: mapOwasp(ruleId, ruleName),
      evidence: { snippet, hash },
      suggestion,
      confidence: 0.85,
      review: 'confirmed',
      judgeBasis: `来自 ${driverName} 的 SARIF 2.1.0 判定结果；ruleId=${ruleId}，level=${r.level ?? 'n/a'}，fingerprint=${r.partialFingerprints?.primaryLocationLineHash ?? 'n/a'}`,
      timestamp: new Date().toISOString(),
      raw: r,
    });
  }
  return findings;
}

export function findingsToSarif(findings: Finding[], toolVersion: string): string {
  const usedRules = new Map<string, Finding>();
  for (const f of findings) if (!usedRules.has(f.ruleId)) usedRules.set(f.ruleId, f);
  const levelOf = (s: Severity) => (s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'note');
  const doc = {
    version: '2.1.0',
    $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentGuard Studio',
            version: toolVersion,
            informationUri: 'https://github.com/Tencent/AI-Infra-Guard',
            rules: [...usedRules.values()].map((f) => ({
              id: f.ruleId,
              name: f.ruleName,
              shortDescription: { text: f.description },
            })),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelOf(f.severity),
          message: { text: `${f.title}\n\n${f.suggestion}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location.uri },
                ...(f.location.startLine
                  ? { region: { startLine: f.location.startLine, endLine: f.location.endLine ?? f.location.startLine } }
                  : {}),
              },
            },
          ],
          partialFingerprints: { primaryLocationLineHash: f.evidence.hash.slice(0, 16) },
          properties: {
            description: f.description,
            severity: f.severity,
            suggestion: f.suggestion,
            engine: f.engine,
            owasp: f.owasp,
            confidence: f.confidence,
            evidenceHash: f.evidence.hash,
          },
        })),
        properties: {
          attribution: 'This project integrates AI-Infra-Guard, open-sourced by Tencent Zhuque Lab.',
          generatedAt: new Date().toISOString(),
        },
      },
    ],
  };
  return JSON.stringify(doc, null, 2);
}
