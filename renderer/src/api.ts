import type { EngineConfig, PolicySet, ScanOptions, StatusPayload, Task, TaskEvent } from './types';

export interface AgentGuardBridge {
  status: () => Promise<StatusPayload>;
  configGet: () => Promise<EngineConfig>;
  configSet: (patch: Record<string, string>) => Promise<{ ok: boolean; error?: string }>;
  taskList: () => Promise<Task[]>;
  taskGet: (id: string) => Promise<Task | null>;
  taskStart: (options: ScanOptions) => Promise<{ ok: boolean; error?: string; task?: Task }>;
  taskTerminate: (id: string) => Promise<{ ok: boolean }>;
  findingsAll: () => Promise<unknown[]>;
  rulesValidate: () => Promise<unknown>;
  evidenceVerify: () => Promise<unknown>;
  reportExport: (payload: { taskId: string; format: 'json' | 'sarif' | 'html' }) => Promise<{ ok: boolean; filePath?: string; error?: string }>;
  policyList: () => Promise<PolicySet>;
  policyToggle: (payload: { id: string; enabled: boolean }) => Promise<{ ok: boolean; error?: string; policies?: PolicySet['policies'] }>;
  policyGenerate: (payload: { taskId: string; findingId: string }) => Promise<{ ok: boolean; error?: string; policy?: { id: string }; policies?: PolicySet['policies'] }>;
  policyEvaluate: (taskId: string) => Promise<unknown[]>;
  onTaskEvent: (callback: (event: TaskEvent) => void) => () => void;
}

declare global {
  interface Window {
    agentGuard?: AgentGuardBridge;
  }
}

export const hasBridge = typeof window !== 'undefined' && Boolean(window.agentGuard);

export function bridge(): AgentGuardBridge | null {
  return typeof window !== 'undefined' ? window.agentGuard ?? null : null;
}

export const ACTION_LABEL: Record<string, string> = {
  allow: '放行',
  alert: '告警',
  block: '阻断',
  human_approval: '人工确认',
};

export const SEVERITY_LABEL: Record<string, [string, string]> = {
  critical: ['严重', 'sev-crit'],
  high: ['高危', 'sev-high'],
  medium: ['中危', 'sev-mid'],
  low: ['低危', 'sev-low'],
  info: ['提示', 'tag-gray'],
};

export function scoreOf(list: Array<{ severity?: string; sevCls?: string }>): number {
  if (!list.length) return 100;
  const weight: Record<string, number> = {
    critical: 12, high: 6, medium: 2.5, low: 0.8, info: 0.2,
    'sev-crit': 12, 'sev-high': 6, 'sev-mid': 2.5, 'sev-low': 0.8, 'tag-gray': 0.2,
  };
  const penalty = list.reduce((sum, f) => sum + (weight[f.severity ?? f.sevCls ?? ''] ?? 0.2), 0);
  return Math.max(0, Math.min(100, Math.round(100 - penalty * 1.6)));
}
