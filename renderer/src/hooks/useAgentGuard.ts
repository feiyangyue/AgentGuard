import { useCallback, useEffect, useRef, useState } from 'react';
import { bridge, hasBridge, scoreOf, SEVERITY_LABEL } from '../api';
import { DEMO_CONFIG, DEMO_FINDINGS, DEMO_POLICIES, DEMO_STATUS } from '../data/demo';
import type {
  EngineConfig, Finding, InfraAsset, Policy, PolicySet, ProtoFinding,
  ScanOptions, StatusPayload, Task, TaskEvent, ViewId,
} from '../types';

export type DrawerState =
  | { kind: 'finding'; finding: ProtoFinding }
  | { kind: 'infra'; asset: InfraAsset }
  | null;
export type DrawerTab = 'evidence' | 'basis' | 'chain' | 'fix';

export function toProto(f: Finding): ProtoFinding {
  const pair = SEVERITY_LABEL[f.severity] ?? SEVERITY_LABEL.info;
  const uri = f.location?.uri || '.';
  const line = f.location?.startLine ? ':' + f.location.startLine : '';
  const reviewLabel = f.review === 'confirmed' ? '已确认' : f.review === 'needs_review' ? '待复核' : '误报';
  return {
    id: f.id,
    sev: pair[0],
    sevCls: pair[1],
    rule: f.ruleId,
    title: f.title,
    agent: uri + line,
    owasp: (f.owasp || []).join(' / '),
    score: Math.round(f.score),
    time: f.timestamp,
    payload: f.evidence.snippet,
    response: f.evidence.response || f.judgeBasis,
    confidence: f.confidence,
    review: reviewLabel,
    judgeBasis: f.judgeBasis,
    hash: f.evidence.hash,
    fixes: [f.suggestion],
    chain: [
      ['1', '目标与规则匹配', f.engine + ' · ' + f.ruleId],
      ['2', '定位证据', uri + line],
      ['3', '证据哈希', f.evidence.hash],
      ['4', 'Reviewer 判定', reviewLabel + ' · 置信度 ' + Math.round((f.confidence || 0) * 100) + '%'],
      ['5', '判定依据', f.judgeBasis],
    ],
  };
}

function matchText(p: Policy): string {
  return [
    p.match.severities && '等级 ' + p.match.severities.join('/'),
    p.match.ruleIds && '规则 ' + p.match.ruleIds.join(','),
    p.match.owasp && 'OWASP ' + p.match.owasp.join(','),
    p.match.keywords && '关键字 ' + p.match.keywords.join(','),
  ].filter(Boolean).join(' · ');
}

export function useAgentGuard() {
  const [view, setView] = useState<ViewId>('dash');
  const [status, setStatus] = useState<StatusPayload>(DEMO_STATUS);
  const [config, setConfig] = useState<EngineConfig>(DEMO_CONFIG);
  const [policies, setPolicies] = useState<PolicySet>(DEMO_POLICIES);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [currentTask, setCurrentTask] = useState<Task | null>(null);
  const [findings, setFindings] = useState<ProtoFinding[]>(DEMO_FINDINGS);
  const [logs, setLogs] = useState<string[]>([]);
  const [progress, setProgress] = useState(0);
  const [scanStage, setScanStage] = useState('');
  const [scanning, setScanning] = useState(false);
  const [resultHint, setResultHint] = useState('基于 2026-12-23 14:36 最近一次体检 · 演示数据');
  const [drawer, setDrawer] = useState<DrawerState>(null);
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('evidence');
  const [toastMsg, setToastMsg] = useState('');
  const toastTimer = useRef<number | null>(null);
  const currentTaskId = useRef<string | null>(null);
  const demoScanTimer = useRef<number | null>(null);

  const toast = useCallback((msg: string) => {
    setToastMsg(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastMsg(''), 2600);
  }, []);

  const go = useCallback((v: ViewId) => setView(v), []);

  const applyFindings = useCallback((list: Finding[]) => {
    const proto = list.map(toProto);
    setFindings(proto.length ? proto : DEMO_FINDINGS);
  }, []);

  const appendLog = useCallback((text: string, level: string) => {
    setLogs((prev) => [...prev, `[${String(prev.length + 1).padStart(2, '0')}] ${text} ${level === 'error' ? 'ERR' : 'OK'}`]);
  }, []);

  const handleEvent = useCallback((ev: TaskEvent) => {
    if (!ev || !('taskId' in ev) || !ev.taskId) return;
    if (ev.type === 'progress') {
      setProgress(ev.progress);
      const active = (ev.plan || []).filter((s) => s.status === 'running').map((s) => s.name).join(' / ');
      setScanStage(active || '执行中...');
      setTasks((prev) => prev.map((t) => t.id === ev.taskId ? { ...t, plan: ev.plan || t.plan, progress: ev.progress } : t));
    } else if (ev.type === 'log') {
      appendLog(ev.entry.message, ev.entry.level);
    } else if (ev.type === 'done') {
      setCurrentTask(ev.task);
      currentTaskId.current = ev.task.id;
      setTasks((prev) => [ev.task, ...prev.filter((t) => t.id !== ev.task.id)]);
      applyFindings(ev.task.findings || []);
      setProgress(100);
      setScanStage(`体检完成：发现 ${(ev.task.findings || []).length} 项风险，证据链已归档`);
      setScanning(false);
      setResultHint('真实引擎结果 · 任务 ' + ev.task.id);
      toast(`体检完成，发现 ${(ev.task.findings || []).length} 项风险，点击条目查看证据链`);
    } else if (ev.type === 'error' || ev.type === 'terminated') {
      setCurrentTask(ev.task);
      setTasks((prev) => [ev.task, ...prev.filter((t) => t.id !== ev.task.id)]);
      const err = ev.type === 'error' ? ev.error : '';
      appendLog(err || '任务已终止', 'error');
      setScanning(false);
      toast(ev.type === 'terminated' ? '任务已终止，终态后迟到事件已丢弃' : '体检失败：' + (err || '未知错误'));
    }
  }, [appendLog, applyFindings, toast]);

  useEffect(() => {
    const api = bridge();
    if (!api) return;
    let alive = true;
    (async () => {
      try {
        const [st, cfg, ps, list] = await Promise.all([api.status(), api.configGet(), api.policyList(), api.taskList()]);
        if (!alive) return;
        setStatus(st);
        setConfig(cfg);
        setPolicies(ps);
        setTasks(list);
        if (list.length) {
          const last = list.find((t) => t.status === 'done') || list[0];
          setCurrentTask(last);
          currentTaskId.current = last.id;
          applyFindings(last.findings || []);
          if (last.findings?.length) setResultHint('真实引擎结果 · 任务 ' + last.id);
        }
      } catch (e) {
        console.error('AgentGuard bridge init failed', e);
      }
    })();
    const off = api.onTaskEvent(handleEvent);
    return () => { alive = false; off(); };
  }, [applyFindings, handleEvent]);

  useEffect(() => () => {
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    if (demoScanTimer.current) window.clearTimeout(demoScanTimer.current);
  }, []);

  const saveConfig = useCallback(async (patch: Record<string, string>): Promise<boolean> => {
    const api = bridge();
    if (!api) {
      setConfig((prev) => ({ ...prev, ...patch }));
      toast('演示模式：配置已暂存于当前会话');
      return true;
    }
    const res = await api.configSet(patch);
    if (!res.ok) { toast('配置保存失败：' + res.error); return false; }
    const [st, cfg] = await Promise.all([api.status(), api.configGet()]);
    setStatus(st);
    setConfig(cfg);
    toast('引擎配置已保存');
    return true;
  }, [toast]);

  const startScan = useCallback(async (options?: Partial<ScanOptions>) => {
    const api = bridge();
    setView('scan');
    const target = options?.target ?? '';
    if (!target.trim()) {
      toast('请先填写本地扫描目标路径');
      return;
    }
    setScanning(true);
    setLogs([]);
    setProgress(0);
    setScanStage('提交任务至本地引擎总线...');

    if (!api) {
      const stages = [
        [12, '初始化隔离沙箱与本地规则库（165 指纹 / 2699 CVE）...'],
        [28, 'L0 暴露面：指纹识别 + CVE 匹配 + 动态视觉判定'],
        [46, 'L1 静态基线：解析 Prompt / 工具 Schema / MCP / Skill'],
        [68, 'L2 并行 Skill Worker（11 类）+ 红队载荷，Semaphore(4) 限流'],
        [86, 'L3 Reviewer 复核：18 初步发现 → 12 确认 / 6 误报剔除'],
        [100, '体检完成：发现 12 项风险（严重 2 / 高危 4），证据链已归档'],
      ] as const;
      stages.forEach(([pct, text], k) => {
        demoScanTimer.current = window.setTimeout(() => {
          setProgress(pct);
          setScanStage(text);
          setLogs((prev) => [...prev, `[${String(k + 1).padStart(2, '0')}] ${text} ${k === stages.length - 1 ? 'DONE' : 'OK'}`]);
          if (k === stages.length - 1) {
            setScanning(false);
            setResultHint('基于刚刚完成的体检 · 6 阶段流水线 · 演示模式');
            toast('体检完成，发现 12 项风险，点击条目查看证据链与评估依据');
          }
        }, k * 360);
      });
      return;
    }

    try {
      const res = await api.taskStart({
        target: target.trim(),
        engine: options?.engine || 'local-rules',
        strength: options?.strength || 'standard',
        includeMcp: options?.includeMcp ?? true,
        includeSkill: options?.includeSkill ?? true,
      });
      if (!res.ok || !res.task) {
        toast('启动失败：' + (res.error || '未知错误'));
        setScanning(false);
        return;
      }
      currentTaskId.current = res.task.id;
      setCurrentTask(res.task);
      setTasks((prev) => [res.task!, ...prev]);
      toast('任务已提交：' + res.task.id);
    } catch (e) {
      toast('IPC 调用失败：' + (e instanceof Error ? e.message : String(e)));
      setScanning(false);
    }
  }, [toast]);

  const terminateTask = useCallback(async (id: string) => {
    const api = bridge();
    if (!api) { toast('已发送 terminate 事件，子进程组将被清理，终态后迟到事件自动丢弃'); return; }
    const res = await api.taskTerminate(id);
    toast(res.ok ? '任务已终止，终态后迟到事件已丢弃' : '终止任务失败');
  }, [toast]);

  const togglePolicy = useCallback(async (id: string, enabled: boolean) => {
    const api = bridge();
    if (!api) {
      setPolicies((prev) => ({ ...prev, policies: prev.policies.map((p) => p.id === id ? { ...p, enabled } : p) }));
      toast('策略 ' + id + ' 已' + (enabled ? '启用' : '停用'));
      return;
    }
    const res = await api.policyToggle({ id, enabled });
    if (!res.ok) { toast('策略切换失败：' + res.error); return; }
    setPolicies((prev) => ({ ...prev, policies: res.policies || prev.policies }));
    toast('策略 ' + id + ' 已' + (enabled ? '启用' : '停用'));
  }, [toast]);

  const generatePolicy = useCallback(async (findingId: string) => {
    const api = bridge();
    if (!api) { toast('演示模式：请在 Electron 桌面端生成真实阻断策略'); return; }
    const taskId = currentTaskId.current;
    if (!taskId) { toast('请先完成一次真实体检'); return; }
    const res = await api.policyGenerate({ taskId, findingId });
    if (!res.ok) { toast('生成失败：' + res.error); return; }
    setPolicies((prev) => ({ ...prev, policies: res.policies || prev.policies }));
    toast('已生成阻断策略 ' + res.policy?.id + ' 并写入策略中心');
  }, [toast]);

  const exportReport = useCallback(async (format: 'json' | 'sarif' | 'html') => {
    const api = bridge();
    if (!api) { toast('演示模式：请在 Electron 桌面端导出 ' + format.toUpperCase() + ' 报告'); return; }
    const taskId = currentTaskId.current;
    if (!taskId) { toast('请先完成一次真实体检'); return; }
    const res = await api.reportExport({ taskId, format });
    toast(res.ok ? '已导出：' + res.filePath : '导出失败：' + res.error);
  }, [toast]);

  const openFinding = useCallback((f: ProtoFinding) => {
    setDrawer({ kind: 'finding', finding: f });
    setDrawerTab('evidence');
  }, []);

  const openInfra = useCallback((asset: InfraAsset) => {
    setDrawer({ kind: 'infra', asset });
  }, []);

  const closeDrawer = useCallback(() => setDrawer(null), []);

  return {
    view, go, status, config, policies, tasks, currentTask, findings,
    score: scoreOf(findings), logs, progress, scanStage, scanning, resultHint,
    drawer, drawerTab, setDrawerTab, toastMsg, toast,
    saveConfig, startScan, terminateTask, togglePolicy, generatePolicy, exportReport,
    openFinding, openInfra, closeDrawer,
    isElectron: hasBridge,
    matchText,
  };
}

export type AgentGuardState = ReturnType<typeof useAgentGuard>;
