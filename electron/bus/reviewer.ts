import type { Finding, ReviewState } from './types';

/**
 * Second-stage local reviewer (A.I.G's "Recon -> Workers -> Reviewer" model).
 * A.I.G agent-scan already runs an LLM Reviewer internally; for local rules and
 * SARIF-based scanners this performs evidence-quality validation, confidence
 * calibration and false-positive suppression, and always records Judge Basis.
 */
export interface ReviewSummary {
  initial: number;
  confirmed: number;
  needsReview: number;
  falsePositive: number;
  deduped: number;
}

export interface ReviewOptions {
  engine: string;
  /** True when the upstream engine already performed semantic review. */
  reviewedUpstream?: boolean;
}

const ASI_MAP: Record<string, string> = {
  'data-leakage': 'ASI02',
  'tool-abuse': 'ASI03',
  'indirect-injection': 'ASI04',
  'authorization-bypass': 'ASI03',
  'web-exfiltration': 'ASI08',
  'supply-chain': 'ASI05',
  'code-execution': 'ASI05',
  'inter-agent-comm': 'ASI07',
  'cascading-failure': 'ASI10',
  'human-agent-trust': 'ASI09',
  'memory-rag-poisoning': 'ASI04',
};

export function mapAsi(ruleId: string, title: string): string | null {
  const text = `${ruleId} ${title}`.toLowerCase();
  for (const [key, asi] of Object.entries(ASI_MAP)) {
    if (text.includes(key)) return asi;
  }
  return null;
}

export function reviewFindings(
  input: Finding[],
  options: ReviewOptions,
): { findings: Finding[]; summary: ReviewSummary } {
  const seen = new Set<string>();
  const summary: ReviewSummary = { initial: input.length, confirmed: 0, needsReview: 0, falsePositive: 0, deduped: 0 };
  const out: Finding[] = [];

  for (const raw of input) {
    const f: Finding = { ...raw, owasp: [...raw.owasp], evidence: { ...raw.evidence }, location: { ...raw.location } };
    const key = `${f.ruleId}|${f.location.uri}|${f.location.startLine ?? 0}|${f.evidence.hash.slice(0, 12)}`;
    if (seen.has(key)) { summary.deduped += 1; continue; }
    seen.add(key);

    const snippet = (f.evidence.snippet || '').trim();
    const hasLocation = Boolean(f.location.uri && f.location.uri !== '.');
    const reasons: string[] = [];
    let review: ReviewState = 'confirmed';
    let confidence = f.confidence;

    if (!snippet) {
      review = 'false_positive';
      confidence = 0;
      reasons.push('缺少可核验的证据片段，按误报剔除');
    } else if (!hasLocation) {
      review = 'needs_review';
      confidence = Math.min(confidence, 0.55);
      reasons.push('未提供具体文件位置，需人工复核');
    } else if (snippet.length < 4) {
      review = 'needs_review';
      confidence = Math.min(confidence, 0.45);
      reasons.push('证据片段过短，语义不足');
    } else if (options.reviewedUpstream) {
      reasons.push('上游 A.I.G Reviewer 已完成语义复核，本地仅做证据完整性校验');
    } else {
      reasons.push(`命中规则 ${f.ruleId}，证据片段 ${snippet.length} 字符，位置 ${f.location.uri}${f.location.startLine ? ':' + f.location.startLine : ''}`);
      if (f.severity === 'info' || f.severity === 'low') {
        review = 'needs_review';
        confidence = Math.min(confidence, 0.6);
        reasons.push('低等级规则置信度保守封顶，建议人工确认');
      }
    }

    const asi = mapAsi(f.ruleId, f.title);
    if (asi && !f.owasp.includes(asi)) f.owasp.push(asi);

    const basis = [f.judgeBasis, `[Reviewer/${options.engine}] ${reasons.join('；')}（置信度 ${Math.round(confidence * 100)}%）`]
      .filter(Boolean).join(' | ');
    f.judgeBasis = basis;
    f.confidence = confidence;
    f.review = review;

    if (review === 'false_positive') { summary.falsePositive += 1; continue; }
    if (review === 'needs_review') summary.needsReview += 1;
    else summary.confirmed += 1;
    out.push(f);
  }

  return { findings: out, summary };
}
