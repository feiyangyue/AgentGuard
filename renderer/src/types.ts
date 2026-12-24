export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type TaskStatus = 'todo' | 'doing' | 'done' | 'error' | 'terminated';
export type ReviewState = 'confirmed' | 'needs_review' | 'false_positive';
export type PolicyAction = 'allow' | 'alert' | 'block' | 'human_approval';
export type ViewId = 'dash' | 'infra' | 'scan' | 'redteam' | 'plan' | 'assets' | 'policies' | 'compliance' | 'reports';
export type Strength = 'quick' | 'standard' | 'deep';

export interface Finding {
  id: string;
  engine: string;
  engineKind: string;
  ruleId: string;
  ruleName: string;
  title: string;
  description: string;
  severity: Severity;
  score: number;
  asset: string;
  location: { uri: string; startLine?: number; endLine?: number };
  owasp: string[];
  evidence: { snippet: string; hash: string; payload?: string; response?: string };
  suggestion: string;
  confidence: number;
  review: ReviewState;
  judgeBasis: string;
  timestamp: string;
}

export interface LogEntry {
  seq: number;
  at: string;
  level: 'info' | 'warn' | 'error' | 'ok';
  message: string;
}

export interface PlanStep {
  id: string;
  name: string;
  status: 'pending' | 'running' | 'done' | 'error' | 'skipped';
  durationMs?: number;
  detail?: string;
}

export interface ScanOptions {
  target: string;
  engine: string;
  strength: Strength;
  includeMcp: boolean;
  includeSkill: boolean;
}

export interface Task {
  id: string;
  status: TaskStatus;
  engine: string;
  engineKind: string;
  target: string;
  options: ScanOptions;
  progress: number;
  seq: number;
  heartbeatAt: number;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  findings: Finding[];
  logs: LogEntry[];
  plan: PlanStep[];
  error?: string;
  stale?: boolean;
}

export interface EngineInfo {
  id: string;
  name: string;
  kind: string;
  available: boolean;
  detail: string;
  version?: string;
}

export interface StatusPayload {
  version: string;
  rulesVersion: string;
  ruleCount: number;
  engines: EngineInfo[];
  attribution: string;
  securityModel: string;
  policy: {
    maxConcurrentTasks: number;
    heartbeatTimeoutMs: number;
    defaultTaskTimeoutMs: number;
    maxTargetRps: number;
  };
}

export interface EngineConfig {
  aigRepoPath: string;
  llmBaseUrl: string;
  llmModel: string;
  targetBaseUrl: string;
  targetModel: string;
  agentProvider: string;
  hasApiKey?: boolean;
  hasTargetApiKey?: boolean;
}

export interface Policy {
  id: string;
  name: string;
  enabled: boolean;
  match: {
    severities?: Severity[];
    ruleIds?: string[];
    engines?: string[];
    owasp?: string[];
    keywords?: string[];
  };
  action: PolicyAction;
  reason: string;
  reference: string;
  hits: number;
}

export interface PolicySet {
  version: string;
  policies: Policy[];
}

export type TaskEvent =
  | { type: 'created'; task: Task }
  | { type: 'progress'; taskId: string; seq: number; progress: number; status: TaskStatus; plan?: PlanStep[] }
  | { type: 'log'; taskId: string; seq: number; entry: LogEntry }
  | { type: 'heartbeat'; taskId: string; seq: number; at: number }
  | { type: 'findings'; taskId: string; seq: number; findings: Finding[] }
  | { type: 'done'; taskId: string; seq: number; task: Task }
  | { type: 'error'; taskId: string; seq: number; error: string; task: Task }
  | { type: 'terminated'; taskId: string; seq: number; task: Task };

export interface ProtoFinding {
  id: string;
  sev: string;
  sevCls: string;
  rule: string;
  title: string;
  agent: string;
  owasp: string;
  score: number;
  time: string;
  payload: string;
  response: string;
  confidence?: number;
  review?: string;
  judgeBasis?: string;
  hash?: string;
  fixes: string[];
  chain: Array<[string, string, string]>;
}

export interface InfraAsset {
  name: string;
  url: string;
  comp: string;
  fp: string;
  cve: string;
  access: string;
  score: number;
  impact: string;
}

export interface DemoPlanTask {
  id: string;
  status: string;
  concurrency: string;
  hint: string;
  steps: Array<[string, string, string, string, string]>;
  basis: Array<[string, string, string, string, string]>;
}
