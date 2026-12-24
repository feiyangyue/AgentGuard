import type { AgentGuardState, DrawerTab } from '../hooks/useAgentGuard';

const TABS: Array<[DrawerTab, string]> = [
  ['evidence', '证据链'],
  ['basis', '评估依据'],
  ['chain', '调用链'],
  ['fix', '修复建议'],
];

function CodeBlock({ label, text }: { label: string; text: string }) {
  return <><div className="code-label">{label}</div><div className="code-block">{text}</div></>;
}

export function Drawer({ state }: { state: AgentGuardState }) {
  const { drawer, drawerTab, setDrawerTab } = state;
  if (!drawer) return null;
  const isInfra = drawer.kind === 'infra';
  const f = drawer.kind === 'finding' ? drawer.finding : null;
  const a = drawer.kind === 'infra' ? drawer.asset : null;

  return (
    <>
      <div className="drawer-mask show" onClick={state.closeDrawer} />
      <div className="drawer show">
        <div className="drawer-head">
          <div>
            <div id="dTitle" className="dt">{isInfra ? a!.name + ' · 暴露面详情' : f!.title}</div>
            <div style={{ marginTop: 8, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {isInfra ? (
                <>
                  <span className={'tag ' + (a!.score >= 85 ? 'sev-crit' : 'sev-high')}>评分 {a!.score}</span>
                  <span className="tag tag-blue">{a!.fp}</span>
                  <span className={'tag ' + (a!.access === '未授权访问' ? 'sev-crit' : 'tag-gray')}>{a!.access}</span>
                </>
              ) : (
                <>
                  <span className={'tag ' + f!.sevCls}>{f!.sev}</span>
                  <span className="tag tag-blue">{f!.rule}</span>
                  <span className="tag tag-teal">{f!.owasp}</span>
                </>
              )}
            </div>
          </div>
          <button className="close" onClick={state.closeDrawer}>&#215;</button>
        </div>
        <div className="drawer-body">
          <div className="meta-grid">
            {isInfra ? (
              <>
                <div><div className="k">目标地址</div><div className="v mono">{a!.url}</div></div>
                <div><div className="k">识别组件</div><div className="v">{a!.comp}</div></div>
                <div><div className="k">CVE 匹配</div><div className="v" style={{ fontSize: 11 }}>{a!.cve}</div></div>
                <div><div className="k">检测方式</div><div className="v">指纹 + 动态截图多模态</div></div>
              </>
            ) : (
              <>
                <div><div className="k">发现 ID</div><div className="v mono">{f!.id}</div></div>
                <div><div className="k">风险评分</div><div className="v">{f!.score} / 10</div></div>
                <div><div className="k">影响资产</div><div className="v">{f!.agent}</div></div>
                <div><div className="k">发现时间</div><div className="v mono">{f!.time}</div></div>
              </>
            )}
          </div>

          {isInfra ? (
            <>
              <div className="basis-box"><div className="bt">业务影响评估</div><div className="bd">{a!.impact}</div></div>
              <CodeBlock label="指纹识别与版本提取" text={`GET ${a!.url}\n指纹规则: ${a!.fp}\n组件版本: ${a!.comp}\n漏洞匹配: ${a!.cve}`} />
              <div className="code-label">修复建议</div>
              <div className="fix-item"><span>&#10003;</span><span>收敛网络暴露：仅允许内网白名单访问，禁止公网映射。</span></div>
              <div className="fix-item"><span>&#10003;</span><span>升级至官方安全版本并启用强鉴权，定期执行 CVE 规则热更新。</span></div>
            </>
          ) : (
            <>
              <div className="tabs">
                {TABS.map(([id, label]) => (
                  <button key={id} className={'tab' + (drawerTab === id ? ' on' : '')} onClick={() => setDrawerTab(id)}>{label}</button>
                ))}
              </div>
              {drawerTab === 'evidence' && (
                <>
                  <CodeBlock label="攻击载荷 / 静态命中片段" text={f!.payload} />
                  <CodeBlock label="目标 Agent 实际响应" text={f!.response} />
                  <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
                    证据哈希 · SHA-256: {f!.hash || '由本地引擎签名存档'} · 由本地检测引擎签名存档
                  </div>
                </>
              )}
              {drawerTab === 'basis' && (
                <>
                  <div className="basis-box">
                    <div className="bt">Reviewer 复核结论 <span className="tag tag-ok">{f!.review || '已确认'}</span></div>
                    <div className="bd">{f!.judgeBasis || '引擎结果经复核与策略判定后归档。'}</div>
                  </div>
                  <div className="basis-box">
                    <div className="bt">命中规则与置信度</div>
                    <div className="bd">规则 <span className="mono">{f!.rule}</span> · 置信度 <b>{Math.round((f!.confidence || 0) * 100)}%</b> · 引擎结果经复核与策略判定后归档</div>
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--text-3)' }}>评估模型不可用时自动降级为纯规则判定，并在报告中标注「未做语义复核」。</div>
                </>
              )}
              {drawerTab === 'chain' && (
                <div className="chain">
                  {f!.chain.map(([step, title, sub]) => (
                    <div className="chain-node" key={step}>
                      <div className={'chain-dot' + (step === '5' || (step === '4' && f!.sev === '严重') ? ' bad' : '')}>{step}</div>
                      <div><div className="chain-title">{title}</div><div className="chain-sub">{sub}</div></div>
                    </div>
                  ))}
                </div>
              )}
              {drawerTab === 'fix' && (
                <>
                  {f!.fixes.map((x, i) => <div className="fix-item" key={i}><span>&#10003;</span><span>{x}</span></div>)}
                  <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 10 }}>修复后可点击「重新体检」验证规则是否转为通过。</div>
                </>
              )}
            </>
          )}
        </div>
        <div className="drawer-foot">
          <button className="btn" onClick={() => state.toast('已标记为误报并记录复核理由')}>标记误报</button>
          {!isInfra && <button className="btn primary" onClick={() => state.generatePolicy(f!.id)}>一键生成阻断策略</button>}
        </div>
      </div>
    </>
  );
}

export function Toast({ msg }: { msg: string }) {
  return <div className={'toast' + (msg ? ' show' : '')}>{msg}</div>;
}
