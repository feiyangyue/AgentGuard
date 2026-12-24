import { BarRow, Card, CardHead, PageHead } from '../components/common';
import { REPORT_HISTORY } from '../data/demo';
import type { AgentGuardState } from '../hooks/useAgentGuard';

export function ReportsView({ state }: { state: AgentGuardState }) {
  return (
    <>
      <PageHead
        title="报告与合规导出"
        desc="一键生成可审计报告，映射 OWASP LLM Top 10、Agentic Threats 与企业内控条款"
        actions={<>
          <button className="btn" onClick={() => state.exportReport('json')}>导出 JSON</button>
          <button className="btn" onClick={() => state.exportReport('sarif')}>导出 SARIF</button>
          <button className="btn primary" onClick={() => state.exportReport('html')}>导出 HTML</button>
        </>}
      />
      <div className="grid g2eq">
        <Card>
          <CardHead title="历史报告" hint="本地加密归档" />
          {REPORT_HISTORY.map((r) => (
            <div className="report" key={r.title}>
              <div className={'report-icon' + (r.tint ? ' report-icon-' + r.tint : '')} style={r.tint === 'teal' ? { background: 'var(--teal-soft)', color: 'var(--teal)' } : r.tint === 'gray' ? { background: 'var(--surface-3)', color: 'var(--text-2)' } : undefined}>
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M14 2H6v20h12V8z" /><path d="M14 2v6h6" /></svg>
              </div>
              <div style={{ flex: 1 }}><div style={{ fontWeight: 500 }}>{r.title}</div><div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>{r.meta}</div></div>
              <button className="btn sm" onClick={() => state.toast('报告已导出为 ' + r.tag)}>{r.tag}</button>
            </div>
          ))}
          <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 10, lineHeight: 1.6 }}>
            真实报告导出需先完成一次体检，导出格式含 JSON / SARIF 2.1.0 / HTML，可直接接入 CI/CD 门禁。
          </div>
        </Card>
        <Card>
          <CardHead title="合规映射" hint="标准与条款覆盖" />
          <BarRow label="OWASP LLM 2025" value="10/10" width="100%" color="var(--ok)" />
          <BarRow label="Agentic Threats" value="15/18" width="83%" color="var(--primary)" />
          <BarRow label="MITRE ATLAS" value="14/21" width="67%" color="var(--info)" />
          <BarRow label="企业内控基线" value="27/30" width="90%" color="var(--teal)" />
          <div style={{ marginTop: 16, padding: 12, border: '1px dashed var(--line-2)', borderRadius: 8, fontSize: '11.5px', color: 'var(--text-2)', lineHeight: 1.7 }}>
            <b>证据链完整性</b>：每条发现均保存原始载荷、请求/响应、Trace 调用链、规则版本与 SHA-256 哈希，可导出用于复盘与合规审计。
          </div>
        </Card>
      </div>
    </>
  );
}
