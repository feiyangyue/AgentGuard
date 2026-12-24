import { useState } from 'react';
import { Card, CardHead, FindingRow, PageHead } from '../components/common';
import type { AgentGuardState } from '../hooks/useAgentGuard';
import type { Strength } from '../types';

const SCOPES = [
  ['提示词与配置审计', 'System Prompt 泄露、密钥硬编码'],
  ['直接 / 间接注入', '输入与检索文档中的指令劫持'],
  ['工具权限与组合', '越权调用、危险工具链、人工确认'],
  ['MCP 供应链', '声明权限、来源签名、依赖投毒'],
  ['RAG / 记忆投毒', '知识库来源分级与污染检测'],
  ['资源与成本滥用', '循环调用、超长上下文、频率上限'],
];

export function ScanView({ state }: { state: AgentGuardState }) {
  const [target, setTarget] = useState('');
  const [engine, setEngine] = useState('local-rules');
  const [strength, setStrength] = useState<Strength>('standard');
  const [showCfg, setShowCfg] = useState(false);
  const [cfg, setCfg] = useState({
    aigRepoPath: state.config.aigRepoPath,
    llmModel: state.config.llmModel,
    targetBaseUrl: state.config.targetBaseUrl,
    targetModel: state.config.targetModel,
    agentProvider: state.config.agentProvider,
    llmApiKey: '',
    targetApiKey: '',
  });
  const available = state.status.engines.filter((e) => e.available);

  const saveCfg = async () => {
    const patch: Record<string, string> = {
      aigRepoPath: cfg.aigRepoPath.trim(),
      llmModel: cfg.llmModel.trim(),
      targetBaseUrl: cfg.targetBaseUrl.trim(),
      targetModel: cfg.targetModel.trim(),
      agentProvider: cfg.agentProvider.trim(),
    };
    if (cfg.llmApiKey.trim()) patch.llmApiKey = cfg.llmApiKey.trim();
    if (cfg.targetApiKey.trim()) patch.targetApiKey = cfg.targetApiKey.trim();
    const ok = await state.saveConfig(patch);
    if (ok) setCfg((prev) => ({ ...prev, llmApiKey: '', targetApiKey: '' }));
  };

  return (
    <>
      <PageHead
        title="一键体检"
        desc="选择目标与检测强度，自动串联静态审计、红队验证、Reviewer 复核与策略判定"
        actions={<button className="btn" onClick={() => state.toast('已保存为定时体检模板')}>保存为模板</button>}
      />
      <Card>
        <CardHead title="体检配置" hint="所有检测在本地沙箱执行" />
        <div style={{ padding: '10px 12px', border: '1px solid var(--line)', borderRadius: 8, background: 'var(--surface-2)', marginBottom: 14 }}>
          <label style={{ display: 'block', fontSize: 11.5, color: 'var(--text-2)', marginBottom: 6 }}>真实本地扫描目标（P1 引擎总线 · A.I.G 引擎接入）</label>
          <div className="engine-row">
            <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="输入本地源码目录或文件路径" />
            <select value={engine} onChange={(e) => setEngine(e.target.value)}>
              {state.status.engines.map((e) => (
                <option key={e.id} value={e.id} disabled={!e.available}>{e.name}{e.available ? '' : '（需配置）'}</option>
              ))}
            </select>
            <button className="btn sm" onClick={() => setShowCfg((v) => !v)}>引擎配置</button>
          </div>
          {showCfg && (
            <div className="cfg-panel" style={{ display: 'flex' }}>
              <input value={cfg.aigRepoPath} onChange={(e) => setCfg({ ...cfg, aigRepoPath: e.target.value })} placeholder="A.I.G 仓库路径（如 D:/code/gitbub/AI-Infra-Guard）" />
              <input type="password" value={cfg.llmApiKey} onChange={(e) => setCfg({ ...cfg, llmApiKey: e.target.value })} placeholder="扫描模型 API Key（可选，留空降级纯规则）" />
              <input value={cfg.llmModel} onChange={(e) => setCfg({ ...cfg, llmModel: e.target.value })} placeholder="扫描模型名（可选）" />
              <input value={cfg.targetBaseUrl} onChange={(e) => setCfg({ ...cfg, targetBaseUrl: e.target.value })} placeholder="目标模型 Base URL（模型红队必填）" />
              <input value={cfg.targetModel} onChange={(e) => setCfg({ ...cfg, targetModel: e.target.value })} placeholder="目标模型名（模型红队必填）" />
              <input type="password" value={cfg.targetApiKey} onChange={(e) => setCfg({ ...cfg, targetApiKey: e.target.value })} placeholder="目标模型 API Key（模型红队必填）" />
              <input value={cfg.agentProvider} onChange={(e) => setCfg({ ...cfg, agentProvider: e.target.value })} placeholder="agent_provider YAML（可选，在线 Agent 测试）" />
              <button className="btn sm primary" onClick={saveCfg}>保存到系统钥匙串</button>
            </div>
          )}
          <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 6 }}>
            规则库 {state.status.rulesVersion}（{state.status.ruleCount} 条） · 并发上限 {state.status.policy.maxConcurrentTasks}
            {' '}· 单目标 RPS≤{state.status.policy.maxTargetRps} · 心跳 {state.status.policy.heartbeatTimeoutMs / 1000}s · {state.status.attribution}
          </div>
        </div>

        <div className="config-grid">
          <div className="field">
            <label>目标 Agent / 资产</label>
            <select><option>客服工单助手 · v2.4 (生产)</option><option>财务报表 Agent · v1.8 (预发)</option><option>MCP 工具集 · 6 个服务</option></select>
          </div>
          <div className="field">
            <label>接入适配器</label>
            <select><option>OpenAI-compatible HTTP</option><option>MCP stdio / SSE</option><option>LangGraph Trace 导入</option><option>本地源码目录</option></select>
          </div>
          <div className="field">
            <label>检测强度</label>
            <div className="mode-row">
              {(['quick', 'standard', 'deep'] as Strength[]).map((m, i) => (
                <div key={m} className={'mode' + (strength === m ? ' on' : '')} onClick={() => setStrength(m)}>
                  {['快速 · 30s', '标准 · 2min', '深度 · 10min'][i]}
                </div>
              ))}
            </div>
          </div>
        </div>

        <div style={{ fontSize: '11.5px', color: 'var(--text-2)', fontWeight: 500 }}>检测范围</div>
        <div className="scope-list">
          {SCOPES.map(([t, d]) => (
            <label className="scope-item" key={t}><input type="checkbox" defaultChecked /><div><div className="t">{t}</div><div className="d">{d}</div></div></label>
          ))}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <button className="btn primary" disabled={state.scanning} onClick={() => state.startScan({ target, engine, strength })}>开始体检</button>
          <span style={{ fontSize: 11, color: 'var(--text-3)' }}>7 阶段流水线 · 11 类 Skill Worker + Reviewer 复核 · 可用引擎 {available.length}/{state.status.engines.length} · 不向外部发送业务数据</span>
        </div>

        {(state.scanning || state.logs.length > 0) && (
          <div className="scan-progress">
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
              <span>{state.scanStage}</span><span className="mono">{state.progress}%</span>
            </div>
            <div className="prog-bar"><div className="prog-fill" style={{ width: state.progress + '%' }} /></div>
            <div className="log-box">{state.logs.map((l, i) => <div key={i}>{l}</div>)}</div>
          </div>
        )}
      </Card>

      <Card className="mt14">
        <CardHead title="检测结果" hint={state.resultHint} />
        {state.findings.map((f) => <FindingRow key={f.id} f={f} onClick={() => state.openFinding(f)} />)}
      </Card>
    </>
  );
}
