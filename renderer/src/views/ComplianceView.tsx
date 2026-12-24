import { useState } from 'react';
import { BarRow, Card, CardHead, PageHead } from '../components/common';
import { COMPLIANCE_ITEMS } from '../data/demo';
import type { AgentGuardState } from '../hooks/useAgentGuard';

const ORDER = ['通过', '部分通过', '未通过'];

export function ComplianceView({ state }: { state: AgentGuardState }) {
  const [items, setItems] = useState(COMPLIANCE_ITEMS.map((x) => [...x]));
  const toggle = (i: number) => {
    setItems((prev) => prev.map((row, idx) => idx === i
      ? [...row.slice(0, 2), ORDER[(ORDER.indexOf(row[2]) + 1) % 3], row[3]] : row));
    state.toast('自评结论已更新：' + items[i][1].slice(0, 18) + ' → ' + ORDER[(ORDER.indexOf(items[i][2]) + 1) % 3]);
  };
  const passed = items.filter((x) => x[2] === '通过').length;
  const rate = Math.round((passed / items.length) * 100);

  return (
    <>
      <PageHead
        title="合规自评"
        desc="问卷 / 访谈 / 评分 Rubric 三位一体，对标国家标准、行业规范与 OWASP 框架"
        actions={<>
          <button className="btn" onClick={() => state.toast('已打开自评问卷与访谈记录')}>自评问卷</button>
          <button className="btn primary" onClick={() => state.toast('合规自评表已导出（HTML + JSON）')}>导出评估表</button>
        </>}
      />
      <div className="grid g4">
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--ok-soft)', color: 'var(--ok)' }}><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M9 11l3 3L22 4" /><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" /></svg></div>
          <div><div className="kpi-label">总体合规率</div><div className="kpi-val">{rate}<small>%</small></div><div className="kpi-meta">4 项标准基线</div></div>
        </div>
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--primary-soft)', color: 'var(--primary)' }}><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" /><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z" /></svg></div>
          <div><div className="kpi-label">通过条款</div><div className="kpi-val">{passed} <small>/ {items.length}</small></div><div className="kpi-meta">点击条目可切换自评结论</div></div>
        </div>
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--warn-soft)', color: 'var(--warn)' }}><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" /></svg></div>
          <div><div className="kpi-label">待整改条款</div><div className="kpi-val">{items.length - passed}</div><div className="kpi-meta">其中 3 项关联高危发现</div></div>
        </div>
        <div className="kpi">
          <div className="kpi-icon" style={{ background: 'var(--teal-soft)', color: 'var(--teal)' }}><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></svg></div>
          <div><div className="kpi-label">最近自评</div><div className="kpi-val" style={{ fontSize: 16, marginTop: 8 }}>12-23 14:40</div><div className="kpi-meta">较上次 <span style={{ color: 'var(--ok)' }}>↑ 6%</span></div></div>
        </div>
      </div>
      <div className="grid g2 mt14">
        <Card>
          <CardHead title="标准条款自评清单" hint="点击结论标签可切换" />
          {items.map((c, i) => (
            <div className="comp-item" key={i}>
              <div className="cid">{String(i + 1).padStart(2, '0')}</div>
              <div className="cmain">
                <div className="ct">{c[1]}<span className="tag tag-blue" style={{ fontSize: 10 }}>{c[0]}</span></div>
                <div className="cs">{c[3]}</div>
              </div>
              <button className={'btn sm' + (c[2] === '通过' ? '' : c[2] === '未通过' ? ' danger' : '')} onClick={() => toggle(i)}>{c[2]}</button>
            </div>
          ))}
        </Card>
        <div>
          <Card>
            <CardHead title="各基线达标情况" hint="Rubric 加权评分" />
            <BarRow label="GB/T 45654—2025" value="84%" width="84%" color="var(--ok)" />
            <BarRow label="TC260 安全规范" value="76%" width="76%" color="var(--primary)" />
            <BarRow label="OWASP LLM / ASI" value="72%" width="72%" color="var(--info)" />
            <BarRow label="金融行业基线" value="80%" width="80%" color="var(--teal)" />
          </Card>
          <Card className="mt14">
            <CardHead title="自评历史与证据" hint="本地归档" />
            <div className="report" style={{ marginBottom: 0 }}>
              <div className="report-icon" style={{ background: 'var(--teal-soft)', color: 'var(--teal)' }}><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" /><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z" /></svg></div>
              <div style={{ flex: 1 }}><div style={{ fontWeight: 500 }}>2026-12-23 · 上线前合规自评</div><div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>78% · 关联 12 条检测发现与 8 条整改项</div></div>
              <button className="btn sm" onClick={() => state.toast('已打开历史自评快照')}>查看</button>
            </div>
            <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 10, lineHeight: 1.65 }}>自评结论可一键关联检测证据链与策略配置，满足备案自测与安全检查留痕要求。</div>
          </Card>
        </div>
      </div>
    </>
  );
}
