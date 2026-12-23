import type { Finding, Severity, Task } from './types';
import { findingsToSarif } from './sarif';
import { ATTRIBUTION } from './engines';

function esc(s: string): string {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
}

const SEV_LABEL: Record<Severity, string> = {
  critical: '严重', high: '高危', medium: '中危', low: '低危', info: '提示',
};

export const SCORE_FORMULA = '100 - Σ(严重12 / 高危6 / 中危2.5 / 低危0.8 / 提示0.2)，下限 0';

export function scoreOf(findings: Finding[]): number {
  const weights: Record<Severity, number> = { critical: 12, high: 6, medium: 2.5, low: 0.8, info: 0.2 };
  const penalty = findings.reduce((sum, f) => sum + weights[f.severity], 0);
  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

export function buildReport(task: Task, format: 'json' | 'sarif' | 'html', version: string): string {
  const findings = task.findings;
  if (format === 'json') {
    return JSON.stringify({
      tool: 'AgentGuard Studio',
      version,
      attribution: ATTRIBUTION,
      generatedAt: new Date().toISOString(),
      task: { id: task.id, target: task.target, engine: task.engine, status: task.status, createdAt: task.createdAt, finishedAt: task.finishedAt },
      score: scoreOf(findings),
      scoreFormula: SCORE_FORMULA,
      summary: {
        total: findings.length,
        bySeverity: Object.fromEntries((['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => [s, findings.filter((f) => f.severity === s).length])),
      },
      plan: task.plan,
      logs: task.logs,
      findings,
    }, null, 2);
  }
  if (format === 'sarif') return findingsToSarif(findings, version);

  const counts = (['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => [s, findings.filter((f) => f.severity === s).length] as const);
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>AgentGuard 安全报告 · ${esc(task.id)}</title>
<style>body{font-family:system-ui,-apple-system,"Microsoft YaHei",sans-serif;background:#f7f8fa;color:#1f2937;margin:0;padding:32px}main{max-width:980px;margin:auto;background:#fff;padding:32px;border:1px solid #e5e7eb;border-radius:10px}h1{font-size:22px;margin:0 0 8px}h2{font-size:16px;margin:28px 0 12px}.meta{color:#6b7280;font-size:12px}.kpis{display:flex;gap:12px;margin:20px 0}.kpi{flex:1;border:1px solid #e5e7eb;border-radius:8px;padding:14px}.kpi b{display:block;font-size:24px}.kpi span{font-size:12px;color:#6b7280}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:9px 8px;border-bottom:1px solid #e5e7eb;vertical-align:top}th{background:#f9fafb;font-weight:600}.tag{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;background:#eef2ff;color:#3730a3}.critical{background:#fee2e2;color:#991b1b}.high{background:#ffedd5;color:#9a3412}.medium{background:#fef3c7;color:#92400e}.low{background:#e0f2fe;color:#075985}.info{background:#f3f4f6;color:#374151}.card{border:1px solid #e5e7eb;border-radius:8px;padding:14px;margin:10px 0}.card h3{margin:0 0 6px;font-size:14px}.code{font-family:ui-monospace,Consolas,monospace;background:#f3f4f6;padding:8px;border-radius:4px;font-size:12px;white-space:pre-wrap;word-break:break-all}.foot{margin-top:28px;padding-top:14px;border-top:1px solid #e5e7eb;color:#6b7280;font-size:11px}</style></head>
<body><main>
<h1>AgentGuard Studio · 安全检测报告</h1>
<div class="meta">任务 ${esc(task.id)} · 目标 ${esc(task.target)} · 引擎 ${esc(task.engine)} · 生成时间 ${esc(new Date().toISOString())}</div>
<div class="kpis"><div class="kpi"><b>${scoreOf(findings)}</b><span>安全评分</span></div>${counts.map(([s, n]) => `<div class="kpi"><b>${n}</b><span>${SEV_LABEL[s]}</span></div>`).join('')}</div>
<div class="meta">评分公式：${esc(SCORE_FORMULA)}</div>
<h2>风险清单</h2>
<table><thead><tr><th>规则</th><th>风险</th><th>等级</th><th>位置</th><th>OWASP</th></tr></thead><tbody>
${findings.length ? findings.map((f) => `<tr><td class="code">${esc(f.ruleId)}</td><td>${esc(f.title)}</td><td><span class="tag ${f.severity}">${SEV_LABEL[f.severity]}</span></td><td class="code">${esc(f.location.uri)}${f.location.startLine ? ':' + f.location.startLine : ''}</td><td>${f.owasp.map(esc).join(', ')}</td></tr>`).join('') : '<tr><td colspan="5">未发现风险</td></tr>'}
</tbody></table>
<h2>证据链与修复建议</h2>
${findings.map((f) => `<div class="card"><h3>${esc(f.title)} <span class="tag ${f.severity}">${SEV_LABEL[f.severity]}</span></h3><div class="meta">${esc(f.ruleId)} · 引擎 ${esc(f.engine)} · 置信度 ${f.confidence} · SHA-256 ${esc(f.evidence.hash)}</div><div class="code">${esc(f.evidence.snippet)}</div><p><b>判定依据：</b>${esc(f.judgeBasis)}</p><p><b>修复建议：</b>${esc(f.suggestion)}</p></div>`).join('') || '<p>无证据条目</p>'}
<div class="foot">${esc(ATTRIBUTION)} · 报告内容已做 HTML 转义，防止检测结果反打查看器。</div>
</main></body></html>`;
}
