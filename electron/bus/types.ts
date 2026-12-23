export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SarifLevel = 'error' | 'warning' | 'note';
export type TaskStatus = 'todo' | 'doing' | 'done' | 'error' | 'terminated';
export type ReviewState = 'confirmed' | 'needs_review' | 'false_positive';
export type EngineKind = 'aig-cli' | 'local-rules';

export interface FindingLocation {
  uri: string;
  startLine?: number;
  endLine?: number;
}

export interface FindingEvidence {
  snippet: string;
  hash: string;
  payload?: string;
  response?: string;
}

/** Cross-engine normalized finding; every engine adapter must produce this shape. */
export interface Finding {
  id: string;
  engine: string;
  engineKind: EngineKind;
  ruleId: string;
  ruleName: string;
  title: string;
  description: string;
  severity: Severity;
  score: number;
  asset: string;
  location: FindingLocation;
  owasp: string[];
  evidence: FindingEvidence;
  suggestion: string;
  confidence: number;
  review: ReviewState;
  judgeBasis: string;
  timestamp: string;
  raw?: unknown;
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
  strength: 'quick' | 'standard' | 'deep';
  includeMcp: boolean;
  includeSkill: boolean;
}

export interface Task {
  id: string;
  status: TaskStatus;
  engine: string;
  engineKind: EngineKind;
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
  kind: EngineKind;
  available: boolean;
  detail: string;
  version?: string;
  attribution?: string;
}

export interface RuleDefinition {
  id: string;
  name: string;
  category: 'mcp' | 'skill';
  severity: Severity;
  owasp: string[];
  description: string;
  suggestion: string;
  confidence: number;
  pattern: string;
  flags?: string;
  skipIfMatch?: string;
  negate?: boolean;
  requireAny?: string[];
}

export interface Ruleset {
  version: string;
  rules: RuleDefinition[];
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

export type TaskEvent =
  | { type: 'created'; task: Task }
  | { type: 'progress'; taskId: string; seq: number; progress: number; status: TaskStatus; plan?: PlanStep[] }
  | { type: 'log'; taskId: string; seq: number; entry: LogEntry }
  | { type: 'heartbeat'; taskId: string; seq: number; at: number }
  | { type: 'findings'; taskId: string; seq: number; findings: Finding[] }
  | { type: 'done'; taskId: string; seq: number; task: Task }
  | { type: 'error'; taskId: string; seq: number; error: string; task: Task }
  | { type: 'terminated'; taskId: string; seq: number; task: Task };
