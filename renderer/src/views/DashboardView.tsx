import { BarRow, Card, CardHead, FindingRow, PageHead, Ring } from '../components/common';
import type { AgentGuardState } from '../hooks/useAgentGuard';

export function DashboardView({ state }: { state: AgentGuardState }) {
  const { findings, score } = state;
  const count = (cls: string) => findings.filter((f) => f.sevCls === cls).length;
  const crit = count('sev-crit'), high = count('sev-high'), mid = count('sev-mid'), low = count('sev-low');
  const ringColor = score >= 80 ? '#059669' : score >= 60 ? '#d97706' : '#e11d48';
  const total = Math.max(1, findings.length);

  return (
    <>
      <PageHead
        title="安全态势总览"
        desc={state.isElectron ? `当前目标：本地引擎总线 · 最近体检 ${findings[0]?.time || '尚未执行'} · 引擎 v${state.status.version}` : '当前目标：客服工单助手 v2.4 · 最近体检 2026-12-23 14:36 · 演示数据'}
        actions={<>
          <button className="btn" onClick={() => state.toast('已切换为近 30 天视图')}>近 30 天</button>
          <button className="btn primary" onClick={() => state.go('scan')}>重新体检</button>
        </>}
      />
      <div className="grid g4">
        <div className="kpi">
          <Ring value={score} color={ringColor} />
          <div>
            <div className="kpi-label">综合安全评分</div>
            <div className="kpi-val">{score} <small>/ 100</small></div>
            <div className="kpi-meta">公式：100 − Σ(严重12/高危6/中危2.5/低危0.8) × 1.6</div>
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" /></svg>
          </div>
          <div>
            <div className="kpi-label">未修复风险</div>
            <div className="kpi-val">{findings.length}</div>
            <div className="kpi-meta"><span className="tag sev-crit">严重 {crit}</span> <span className="tag sev-high">高危 {high}</span> <span className="tag sev-mid">中危 {mid}</span></div>
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--teal-soft)', color: 'var(--teal)' }}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M9 11l3 3L22 4" /><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" /></svg>
          </div>
          <div>
            <div className="kpi-label">检测规则覆盖</div>
            <div className="kpi-val">{state.status.ruleCount} <small>条本地规则</small></div>
            <div className="kpi-meta">规则库 {state.status.rulesVersion} · 启动校验通过</div>
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--primary-soft)', color: 'var(--primary)' }}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg>
          </div>
          <div>
            <div className="kpi-label">红队攻击拦截率</div>
            <div className="kpi-val">73<small>%</small></div>
            <div className="kpi-meta">42 次演练 / 11 次绕过</div>
          </div>
        </div>
      </div>

      <div className="grid g2 mt14">
        <Card>
          <CardHead title="风险等级分布" hint="按严重度统计" />
          <BarRow label="严重" value={crit} max={total} color="var(--danger)" />
          <BarRow label="高危" value={high} max={total} color="var(--warn)" />
          <BarRow label="中危" value={mid} max={total} color="var(--info)" />
          <BarRow label="低危" value={low} max={total} color="#94a3b8" />
          <div style={{ borderTop: '1px solid var(--line)', margin: '16px 0 12px' }} />
          <CardHead title="近期风险趋势" hint="近 7 次体检" />
          <svg className="trend" viewBox="0 0 520 110" preserveAspectRatio="none">
            <line x1="0" y1="30" x2="520" y2="30" stroke="#eef2f8" /><line x1="0" y1="65" x2="520" y2="65" stroke="#eef2f8" /><line x1="0" y1="100" x2="520" y2="100" stroke="#e4e9f2" />
            <polyline points="20,80 100,72 180,60 260,64 340,42 420,38 500,20" fill="none" stroke="#e11d48" strokeWidth="2" />
            <polyline points="20,92 100,84 180,88 260,74 340,68 420,60 500,52" fill="none" stroke="#2563eb" strokeWidth="2" strokeDasharray="4 3" />
            <circle cx="500" cy="20" r="4" fill="#e11d48" /><circle cx="500" cy="52" r="4" fill="#2563eb" />
          </svg>
          <div style={{ display: 'flex', gap: 16, fontSize: 11, color: 'var(--text-3)' }}>
            <span><span className="sw" style={{ background: 'var(--danger)' }} /> 高危及以上</span>
            <span><span className="sw" style={{ background: 'var(--primary)' }} /> 中危及以下</span>
          </div>
        </Card>
        <div>
          <div className="quick-hero">
            <h3>30 秒完成一次全维度体检</h3>
            <p>自动扫描 Prompt、工具权限、MCP 供应链与 RAG 来源，并运行对抗载荷，生成可追溯证据链。</p>
            <button className="btn" onClick={() => state.go('scan')}>开始一键体检 &#8594;</button>
          </div>
          <Card className="mt14">
            <CardHead title="优先处理的发现" hint="点击查看详情" />
            {findings.slice(0, 4).map((f) => <FindingRow key={f.id} f={f} compact onClick={() => state.openFinding(f)} />)}
          </Card>
        </div>
      </div>
    </>
  );
}
