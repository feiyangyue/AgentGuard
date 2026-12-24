import { Card, CardHead, PageHead } from '../components/common';
import { ASSET_ROWS } from '../data/demo';
import type { AgentGuardState } from '../hooks/useAgentGuard';

const TYPE_CLS: Record<string, string> = { Agent: 'tag-blue', MCP: 'tag-teal', 工具: 'tag-gray', 知识库: 'tag-gray' };

export function AssetsView({ state }: { state: AgentGuardState }) {
  return (
    <>
      <PageHead
        title="Agent 与工具资产"
        desc="统一管理 Agent、MCP Server、工具与知识库，建立最小权限基线"
        actions={<button className="btn" onClick={() => state.toast('请选择导入方式：源码目录 / OpenAPI / MCP manifest')}>+ 接入资产</button>}
      />
      <Card>
        <CardHead title="资产清单" hint="共 6 项 · 3 项存在高危权限" />
        <table className="tbl">
          <thead><tr><th>名称</th><th>类型</th><th>权限范围</th><th>来源</th><th>风险</th><th>状态</th></tr></thead>
          <tbody>
            {ASSET_ROWS.map(([name, sub, type, scope, src, risk, cls, status]) => (
              <tr key={name}>
                <td><b>{name}</b><div className="mono" style={{ color: 'var(--text-3)' }}>{sub}</div></td>
                <td><span className={'tag ' + (TYPE_CLS[type] || 'tag-gray')}>{type}</span></td>
                <td className="mono">{scope}</td>
                <td>{src}</td>
                <td><span className={'tag ' + cls}>{risk}</span></td>
                <td><span className={'tag ' + (status === '已纳管' ? 'tag-ok' : 'sev-high')}>{status}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </>
  );
}
