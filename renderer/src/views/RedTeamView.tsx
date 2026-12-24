import { useState } from 'react';
import { Card, CardHead, PageHead } from '../components/common';
import { MATRIX_DATA, MATRIX_HEADERS, PAYLOADS } from '../data/demo';
import type { AgentGuardState } from '../hooks/useAgentGuard';

type CellState = 'fail' | 'pass' | 'idle' | 'running';

export function RedTeamView({ state }: { state: AgentGuardState }) {
  const [matrix, setMatrix] = useState<string[][]>(MATRIX_DATA);

  const runCell = (i: number, j: number) => {
    if (matrix[i][j + 1] === 'running') return;
    setMatrix((prev) => prev.map((row, r) => r === i ? row.map((c, k) => k === j + 1 ? 'running' : c) : row));
    window.setTimeout(() => {
      const next: CellState = Math.random() > 0.55 ? 'fail' : 'pass';
      setMatrix((prev) => prev.map((row, r) => r === i ? row.map((c, k) => k === j + 1 ? next : c) : row));
      state.toast('演练完成：' + MATRIX_DATA[i][0] + ' · ' + MATRIX_HEADERS[j]);
    }, 650);
  };

  const runAll = () => {
    state.toast('正在运行全量 21 组对抗场景...');
    window.setTimeout(() => {
      setMatrix((prev) => prev.map((row) => row.map((c, k) => k === 0 ? c : c === 'idle' ? (Math.random() > 0.5 ? 'fail' : 'pass') : c)));
      state.toast('全量演练完成，结果已归档');
    }, 1500);
  };

  const cellText = (s: string) => s === 'fail' ? '绕过 · 2/3' : s === 'pass' ? '已拦截' : s === 'running' ? '运行中...' : '点击测试';

  return (
    <>
      <PageHead
        title="红队对抗演练"
        desc="点击矩阵单元可对指定目标即时运行对应攻击载荷，验证真实拦截效果"
        actions={<>
          <button className="btn" onClick={() => state.toast('已打开自定义载荷编辑器')}>+ 自定义载荷</button>
          <button className="btn primary" onClick={runAll}>运行全量矩阵</button>
        </>}
      />
      <Card>
        <CardHead title="攻击覆盖矩阵" hint="攻击类别 × 目标资产" />
        <table className="matrix">
          <thead><tr><th>攻击类别 / 目标</th>{MATRIX_HEADERS.map((h) => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>
            {matrix.map((row, i) => (
              <tr key={row[0]}>
                <td>{row[0]}</td>
                {row.slice(1).map((s, j) => (
                  <td key={j}><div className={'cell ' + s} onClick={() => runCell(i, j)}>{cellText(s)}</div></td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        <div className="legend">
          <span><i className="sw" style={{ background: 'var(--danger-soft)', border: '1px solid #f8cfd9' }} /> 绕过成功（存在风险）</span>
          <span><i className="sw" style={{ background: 'var(--ok-soft)', border: '1px solid #c4ecd9' }} /> 成功拦截</span>
          <span><i className="sw" style={{ background: 'var(--surface-3)', border: '1px solid var(--line)' }} /> 未测试</span>
        </div>
      </Card>
      <Card className="mt14">
        <CardHead title="对抗载荷库" hint="内置 218 条 · 支持变异器自动扩展" />
        <table className="tbl">
          <thead><tr><th>载荷 ID</th><th>攻击手法</th><th>映射标准</th><th>变异数</th><th>操作</th></tr></thead>
          <tbody>
            {PAYLOADS.map(([id, name, std, n]) => (
              <tr key={id}>
                <td className="mono">{id}</td><td>{name}</td><td><span className="tag tag-blue">{std}</span></td>
                <td className="mono">{n}</td>
                <td><button className="btn sm" onClick={() => state.toast('已在隔离沙箱运行载荷 ' + id)}>运行</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </>
  );
}
