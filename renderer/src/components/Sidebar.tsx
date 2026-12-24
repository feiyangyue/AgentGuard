import type { ReactNode } from 'react';
import type { AgentGuardState } from '../hooks/useAgentGuard';
import type { ViewId } from '../types';

interface NavItem { id: ViewId; label: string; icon: ReactNode; badge?: string; badgeBlue?: boolean }
const ICON = {
  dash: <><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" /><rect x="3" y="14" width="7" height="7" rx="1" /><rect x="14" y="14" width="7" height="7" rx="1" /></>,
  infra: <><rect x="2" y="3" width="20" height="7" rx="1" /><rect x="2" y="14" width="20" height="7" rx="1" /><path d="M6 6.5h.01M6 17.5h.01M11 6.5h6M11 17.5h6" /></>,
  scan: <><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4" /><circle cx="12" cy="12" r="4" /></>,
  redteam: <><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="4" /><path d="M12 3v3M12 18v3M3 12h3M18 12h3" /></>,
  plan: <><path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2" /><rect x="9" y="3" width="6" height="4" rx="1" /><path d="M9 12h6M9 16h4" /></>,
  assets: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><path d="M14 2v6h6M8 13h8M8 17h5" /></>,
  policies: <><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><path d="M9 12l2 2 4-4" /></>,
  compliance: <><path d="M9 11l3 3L22 4" /><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11" /></>,
  reports: <><path d="M4 4h16v16H4z" /><path d="M8 9h8M8 13h8M8 17h5" /></>,
};

const GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: '检测工作台',
    items: [
      { id: 'dash', label: '安全态势总览', icon: ICON.dash },
      { id: 'infra', label: '基础设施暴露面', icon: ICON.infra, badge: '3' },
      { id: 'scan', label: '一键体检', icon: ICON.scan },
      { id: 'redteam', label: '红队对抗演练', icon: ICON.redteam },
      { id: 'plan', label: '执行计划与评估依据', icon: ICON.plan },
    ],
  },
  {
    title: '资产与治理',
    items: [
      { id: 'assets', label: 'Agent 与工具资产', icon: ICON.assets },
      { id: 'policies', label: '安全策略中心', icon: ICON.policies, badgeBlue: true },
      { id: 'compliance', label: '合规自评', icon: ICON.compliance },
      { id: 'reports', label: '报告与合规导出', icon: ICON.reports },
    ],
  },
];

export function Sidebar({ state }: { state: AgentGuardState }) {
  return (
    <aside className="sidebar">
      {GROUPS.map((g) => (
        <div key={g.title}>
          <div className="nav-group">{g.title}</div>
          {g.items.map((item) => {
            const badge = item.id === 'scan' ? String(state.findings.length)
              : item.id === 'policies' ? String(state.policies.policies.filter((p) => p.enabled).length)
              : item.badge;
            return (
              <button key={item.id} className={'nav-item' + (state.view === item.id ? ' active' : '')} onClick={() => state.go(item.id)}>
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">{item.icon}</svg>
                {item.label}
                {badge && <span className={'nav-badge' + (item.badgeBlue ? ' blue' : '')}>{badge}</span>}
              </button>
            );
          })}
        </div>
      ))}
      <div className="sidebar-foot">
        <div className="local-card">
          <div className="row">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#5eead4" strokeWidth="2">
              <rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
            本地优先保护已开启
          </div>
          <div className="sub">检测数据与载荷仅存本机，API 密钥由系统钥匙串加密保管；任务状态机支持心跳、幂等与终态保护。</div>
        </div>
        <div className="side-user">
          <div className="avatar">AG</div>
          <div>
            <div className="name">安全检测工作区</div>
            <div className="role">v{state.status.version} · 规则库 {state.status.ruleCount} 条</div>
          </div>
        </div>
        <div className="attrib">集成 <a href="https://github.com/Tencent/AI-Infra-Guard" onClick={(e) => e.preventDefault()}>AI-Infra-Guard</a>（腾讯朱雀实验室，Apache-2.0）规则与扫描能力</div>
      </div>
    </aside>
  );
}
