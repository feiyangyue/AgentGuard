import { BarRow, Card, CardHead, PageHead, Ring } from '../components/common';
import { INFRA_ASSETS } from '../data/demo';
import type { AgentGuardState } from '../hooks/useAgentGuard';

const FLOW = ['扫描目标', '指纹识别', 'CVE 匹配', '框架风险分析', '动态渲染 / 视觉多模态', '评分 / 资产清单 / 业务影响'];

export function InfraView({ state }: { state: AgentGuardState }) {
  const runInfraScan = () => {
    state.toast('L0 暴露面扫描已启动：并发 4 / RPS 上限 5 / 超时 60s');
    window.setTimeout(() => state.toast('扫描完成：识别 4 个 AI 组件，新增 1 项未授权访问风险'), 1200);
  };

  return (
    <>
      <PageHead
        title="基础设施暴露面"
        desc="L0 资产发现 · 指纹识别 + CVE 匹配 + 动态渲染与多模态风险判定 · 规则库 165 指纹 / 2699 CVE"
        actions={<>
          <button className="btn" onClick={() => state.toast('已打开新增目标面板（支持 IP / CIDR / 域名 / URL）')}>+ 新增目标</button>
          <button className="btn primary" onClick={runInfraScan}>开始暴露面扫描</button>
        </>}
      />
      <Card>
        <CardHead title="扫描流水线" hint="Go 规则引擎 + Infra Scan Agent 动态验证" />
        <div className="infra-flow">
          {FLOW.map((n, i) => (
            <span key={n} style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <div className="infra-node"><span className="n">{i + 1}</span>{n}</div>
              {i < FLOW.length - 1 && <span className="infra-arrow">&#8594;</span>}
            </span>
          ))}
        </div>
        <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 11, color: 'var(--text-2)', borderTop: '1px solid var(--line)', paddingTop: 10 }}>
          <span>并发预算 <b>4</b> · 单目标 RPS 上限 <b>5</b></span>
          <span>超时熔断 <b>60s</b></span>
          <span>目标响应只解析不执行</span>
          <span>规则热更新版本 <b className="mono">2026-12-20</b></span>
        </div>
      </Card>
      <div className="grid g2 mt14">
        <Card>
          <CardHead title="已发现 AI 基础设施资产" hint="点击资产查看 CVE 与业务影响" />
          {INFRA_ASSETS.map((a, i) => (
            <div className="comp-item" style={{ cursor: 'pointer' }} key={a.name} onClick={() => state.openInfra(a)}>
              <div className="cid">{i + 1}</div>
              <div className="cmain">
                <div className="ct">{a.name}<span className={'tag ' + (a.score >= 85 ? 'sev-crit' : a.score >= 70 ? 'sev-high' : 'sev-mid')}>{a.score} 分</span></div>
                <div className="cs"><span className="mono">{a.url}</span> · {a.comp} · {a.cve}</div>
              </div>
              <span className={'tag ' + (a.access === '未授权访问' ? 'sev-crit' : 'tag-gray')}>{a.access}</span>
              <span className="f-arrow">&#8250;</span>
            </div>
          ))}
        </Card>
        <div>
          <Card>
            <CardHead title="暴露面风险概览" hint="动态评分" />
            <div style={{ display: 'flex', alignItems: 'center', gap: 18 }}>
              <Ring value={41} color="#e11d48" size={70} />
              <div>
                <div style={{ fontSize: 13, fontWeight: 600 }}>暴露面评分 41 / 100</div>
                <div style={{ fontSize: 11, color: 'var(--text-2)', marginTop: 4 }}>2 项未授权访问 · 3 个高危 CVE · 1 个公网敏感端点</div>
                <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 6 }}>建议优先收敛 Dify 与 ComfyUI 的网络暴露</div>
              </div>
            </div>
            <div style={{ borderTop: '1px solid var(--line)', marginTop: 14, paddingTop: 12 }}>
              <BarRow label="未授权访问" value={2} max={3} color="var(--danger)" />
              <BarRow label="高危 CVE" value={3} max={3} color="var(--warn)" />
              <BarRow label="版本滞后" value={5} max={6} color="var(--info)" />
            </div>
          </Card>
          <Card className="mt14">
            <CardHead title="业务影响评估" />
            <div style={{ fontSize: '11.5px', color: 'var(--text-2)', lineHeight: 1.75 }}>
              动态页面渲染 + 视觉截图多模态分析识别到 <b>Dify 控制台</b>未启用登录即可访问工作流编排，结合 <b>CVE-2025-55182</b> 可导致远程代码执行；业务影响覆盖工单数据与模型 API 凭据，建议立即限制为内网访问并升级补丁。
            </div>
            <div className="chip-row"><span className="tag sev-crit">RCE 可达</span><span className="tag sev-high">凭据暴露</span><span className="tag tag-blue">业务连续性风险</span></div>
          </Card>
        </div>
      </div>
    </>
  );
}
