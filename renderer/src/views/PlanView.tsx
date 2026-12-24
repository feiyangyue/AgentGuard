import { useState } from 'react';
import { Card, CardHead, PageHead } from '../components/common';
import { PLAN_TASKS } from '../data/demo';
import type { AgentGuardState } from '../hooks/useAgentGuard';

export function PlanView({ state }: { state: AgentGuardState }) {
  const [selected, setSelected] = useState('');
  const realTasks = state.tasks;
  const isReal = Boolean(selected && realTasks.some((t) => t.id === selected));
  const realTask = isReal ? realTasks.find((t) => t.id === selected)! : null;
  const demo = !isReal ? PLAN_TASKS[Number(selected) || 0] : null;

  const status = realTask ? realTask.status : demo!.status;
  const session = realTask ? realTask.id : demo!.id;
  const statusCls = status === 'done' ? 'tag-ok' : status === 'terminated' || status === 'error' ? 'tag-gray' : 'tag-blue';

  return (
    <>
      <PageHead
        title="执行计划与评估依据"
        desc="完整留存 Plan / StatusUpdate / ToolUsed / ActionLog 与复核依据，让每条结论可解释、可复现"
        actions={<>
          <select className="btn" value={selected} onChange={(e) => setSelected(e.target.value)}>
            {realTasks.map((t) => <option key={t.id} value={t.id}>{t.id} · {t.engine} · {t.status}</option>)}
            {PLAN_TASKS.map((t, i) => <option key={t.id} value={'demo-' + i}>{t.id} · 演示任务</option>)}
          </select>
          <button className="btn primary" onClick={() => realTask ? state.terminateTask(realTask.id) : state.toast('已发送 terminate 事件，子进程组将被清理，终态后迟到事件自动丢弃')}>终止任务</button>
        </>}
      />
      <Card style={{ marginBottom: 14 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', fontSize: '11.5px', color: 'var(--text-2)' }}>
          <span className={'tag ' + statusCls}>{status}</span>
          <span>幂等键 <b className="mono">{session}</b></span>
          <span>心跳 <b>{state.status.policy.heartbeatTimeoutMs / 1000}s / pong 正常</b></span>
          <span>分配策略 <b>round-robin</b></span>
          <span>并发 <b>{realTask ? `${state.status.policy.maxConcurrentTasks} / ${state.status.policy.maxConcurrentTasks}` : demo!.concurrency}</b></span>
          <span>终态后迟到事件 <b>自动丢弃</b></span>
          <span>证据哈希 <b className="mono">SHA-256 哈希链</b></span>
        </div>
      </Card>
      <div className="grid g2">
        <Card>
          <CardHead title="执行计划（Plan）" hint={realTask ? `${realTask.plan.length} 个阶段 · 任务日志 ${realTask.logs.length} 条` : demo!.hint} />
          <div className="step-list">
            {realTask ? realTask.plan.map((s, i) => (
              <div className="step" key={s.id}>
                <div className={'step-idx ' + (s.status === 'done' ? 'done' : s.status === 'running' ? 'active' : '')}>{i + 1}</div>
                <div className="step-body">
                  <div className="step-title">{s.name}<span className="tag tag-ok">{s.status}</span>
                    {s.durationMs !== undefined && <span style={{ marginLeft: 'auto', color: 'var(--text-3)', fontSize: 11, fontWeight: 400 }}>{(s.durationMs / 1000).toFixed(1)}s</span>}
                  </div>
                  {s.detail && <div className="step-sub">{s.detail}</div>}
                </div>
              </div>
            )) : demo!.steps.map((s) => (
              <div className="step" key={s[0]}>
                <div className={'step-idx ' + (demo!.status === 'done' ? 'done' : 'active')}>{s[0]}</div>
                <div className="step-body">
                  <div className="step-title">{s[1]}<span className="tag tag-ok">完成</span><span style={{ marginLeft: 'auto', color: 'var(--text-3)', fontSize: 11, fontWeight: 400 }}>{s[3]}</span></div>
                  <div className="step-sub">{s[2]}</div><div className="step-log">{s[4]}</div>
                </div>
              </div>
            ))}
          </div>
          {realTask && realTask.logs.length > 0 && (
            <div className="step-log" style={{ marginTop: 10, maxHeight: 150, overflow: 'auto' }}>
              {realTask.logs.map((l) => <div key={l.seq}>{l.at} [{l.level}] {l.message}</div>)}
            </div>
          )}
        </Card>
        <div>
          <Card>
            <CardHead title="评估依据（Judge Basis）" hint="两级复核：Worker → Reviewer" />
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', background: 'var(--surface-2)', border: '1px solid var(--line)', borderRadius: 8, padding: '10px 12px', marginBottom: 12, fontSize: '11.5px' }}>
              <span>Reviewer 复核后 <b>{realTask ? realTask.findings.length : 12}</b> 条</span>
              <span className="infra-arrow">&#8594;</span>
              <span>策略判定与证据链归档</span>
            </div>
            {realTask ? (
              realTask.findings.slice(0, 6).map((f) => (
                <div className="basis-box" key={f.id}>
                  <div className="bt">{f.title} <span className="tag tag-blue">置信度 {Math.round(f.confidence * 100)}%</span></div>
                  <div className="bd">{f.judgeBasis}<br />{f.evidence.snippet.slice(0, 120)}</div>
                  <div style={{ marginTop: 5 }}><span className="tag tag-teal">{(f.owasp || []).join(' / ')}</span></div>
                </div>
              ))
            ) : demo!.basis.map((b) => (
              <div className="basis-box" key={b[0]}>
                <div className="bt">{b[0]} <span className={'tag ' + (b[2] === '—' ? 'tag-gray' : 'tag-blue')}>{b[2] === '—' ? '已剔除' : '置信度 ' + b[2]}</span></div>
                <div className="bd">{b[1]}<br />{b[3]}</div>
                <div style={{ marginTop: 5 }}><span className="tag tag-teal">{b[4]}</span></div>
              </div>
            ))}
          </Card>
          <Card className="mt14">
            <CardHead title="运行时稳定性" hint="任务状态机与降级策略" />
            <div style={{ fontSize: '11.5px', color: 'var(--text-2)', lineHeight: 1.85 }}>
              <div>状态机：<span className="tag tag-gray">todo</span> &#8594; <span className="tag tag-blue">doing</span> &#8594; <span className="tag tag-ok">done</span> / <span className="tag sev-crit">error</span> / <span className="tag tag-gray">terminated</span></div>
              <div style={{ marginTop: 6 }}>崩溃恢复：启动时将孤儿 <span className="mono">doing</span> 任务标记 stale 并允许重跑；子进程组由主进程统一回收。</div>
              <div style={{ marginTop: 6 }}>降级：LLM 裁判不可用时自动降级为纯规则判定，并在报告中标注「未做语义复核」。</div>
            </div>
          </Card>
        </div>
      </div>
    </>
  );
}
