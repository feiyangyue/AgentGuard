import type { AgentGuardState } from '../hooks/useAgentGuard';

export function TitleBar({ state }: { state: AgentGuardState }) {
  const available = state.status.engines.filter((e) => e.available).length;
  return (
    <div className="titlebar">
      <div className="dots"><span className="dot r" /><span className="dot y" /><span className="dot g" /></div>
      <div className="brand">
        <span className="brand-logo">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="M9 12l2 2 4-4" />
          </svg>
        </span>
        AgentGuard Studio <small>Agent 安全检测专家</small>
      </div>
      <div className="titlebar-center">
        <select className="target-select" aria-label="目标切换">
          <option>客服工单助手 · v2.4 (生产)</option>
          <option>财务报表 Agent · v1.8 (预发)</option>
          <option>MCP 工具集 · 6 个服务</option>
        </select>
        <div className="status-pill">
          <span className="pulse" />
          {state.isElectron ? `本地引擎就绪 · ${available}/${state.status.engines.length} 可用` : '离线演示模式'}
        </div>
        <button className="btn-top" onClick={() => state.go('scan')}>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
            <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4" />
          </svg>
          一键体检
        </button>
        <div className="win-ctrls"><span>&#8722;</span><span>&#9633;</span><span>&#215;</span></div>
      </div>
    </div>
  );
}
