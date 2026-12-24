import { ACTION_LABEL } from '../api';
import { Card, CardHead, PageHead } from '../components/common';
import type { AgentGuardState } from '../hooks/useAgentGuard';

const ACTION_CLS: Record<string, string> = {
  block: 'sev-crit',
  human_approval: 'sev-high',
  alert: 'sev-mid',
  allow: 'tag-ok',
};

export function PoliciesView({ state }: { state: AgentGuardState }) {
  const list = state.policies.policies;
  const enabled = list.filter((p) => p.enabled).length;
  return (
    <>
      <PageHead
        title="安全策略中心"
        desc="以声明式 YAML 规则定义放行、告警、阻断与人工确认边界，可直接导出为网关配置"
        actions={<button className="btn primary" onClick={() => state.toast('已打开策略编辑器（YAML / 可视化双模式）')}>+ 新建策略</button>}
      />
      <Card>
        <CardHead title="生效策略" hint={`${enabled} 条启用 / ${list.length - enabled} 条停用 · 版本 ${state.policies.version}`} />
        <div id="policyList">
          {list.map((p) => (
            <div className="policy" key={p.id}>
              <button className={'switch' + (p.enabled ? ' on' : '')} onClick={() => state.togglePolicy(p.id, !p.enabled)} aria-label={'切换策略 ' + p.id} />
              <div className="policy-info">
                <div className="policy-name">
                  <span className="mono" style={{ color: 'var(--text-3)' }}>{p.id}</span>
                  {p.name}
                  <span className={'tag ' + (ACTION_CLS[p.action] || 'tag-blue')}>{ACTION_LABEL[p.action] || p.action}</span>
                </div>
                <div className="policy-desc">{p.reason || state.matchText(p)}{p.reference ? ' · ' + p.reference : ''}</div>
              </div>
              <span className="tag tag-gray">24h 命中 {p.hits}</span>
            </div>
          ))}
        </div>
      </Card>
    </>
  );
}
