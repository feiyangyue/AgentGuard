import * as crypto from 'node:crypto';
import type { EngineKind, Finding, LogEntry, PlanStep, ScanOptions, Task, TaskEvent, TaskStatus } from './types';

const ALLOWED: Record<TaskStatus, TaskStatus[]> = {
  todo: ['doing', 'terminated'],
  doing: ['done', 'error', 'terminated'],
  done: [],
  error: [],
  terminated: [],
};

const TERMINAL: TaskStatus[] = ['done', 'error', 'terminated'];

export interface TaskMachineConfig {
  maxConcurrentTasks: number;
  heartbeatTimeoutMs: number;
  onEvent: (event: TaskEvent) => void;
}

export function computeIdempotencyKey(options: ScanOptions): string {
  const bucket = Math.floor(Date.now() / (5 * 60 * 1000));
  const raw = JSON.stringify([
    options.target,
    options.engine,
    options.strength,
    options.includeMcp,
    options.includeSkill,
    bucket,
  ]);
  return 'tsk_' + crypto.createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

export class TaskMachine {
  private tasks = new Map<string, Task>();
  private config: TaskMachineConfig;
  private timer: NodeJS.Timeout;

  constructor(config: TaskMachineConfig) {
    this.config = config;
    this.timer = setInterval(() => this.checkHeartbeats(), 5000);
    this.timer.unref();
  }

  dispose(): void {
    clearInterval(this.timer);
  }

  setEventSink(sink: (event: TaskEvent) => void): void {
    this.config.onEvent = sink;
  }

  /** Returns existing task on idempotency hit; null when concurrency limit is reached. */
  create(options: ScanOptions, engineKind: EngineKind): Task | null {
    const id = computeIdempotencyKey(options);
    const existing = this.tasks.get(id);
    if (existing) return existing;

    const active = [...this.tasks.values()].filter((t) => !TERMINAL.includes(t.status)).length;
    if (active >= this.config.maxConcurrentTasks) return null;

    const task: Task = {
      id,
      status: 'todo',
      engine: options.engine,
      engineKind,
      target: options.target,
      options,
      progress: 0,
      seq: 0,
      heartbeatAt: Date.now(),
      createdAt: new Date().toISOString(),
      findings: [],
      logs: [],
      plan: [],
    };
    this.tasks.set(id, task);
    this.emit({ type: 'created', task: this.clone(task) });
    return task;
  }

  get(id: string): Task | undefined {
    const t = this.tasks.get(id);
    return t ? this.clone(t) : undefined;
  }

  list(): Task[] {
    return [...this.tasks.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map((t) => this.clone(t));
  }

  /** Mirrors A.I.G's shouldIgnoreAgentEvent: drop late events after terminal state. */
  shouldIgnore(id: string, seq?: number): boolean {
    const task = this.tasks.get(id);
    if (!task) return true;
    if (TERMINAL.includes(task.status)) return true;
    if (seq !== undefined && seq <= task.seq) return true;
    return false;
  }

  private nextSeq(id: string): number | null {
    const task = this.tasks.get(id);
    if (!task || TERMINAL.includes(task.status)) return null;
    task.seq += 1;
    task.heartbeatAt = Date.now();
    return task.seq;
  }

  transition(id: string, next: TaskStatus): boolean {
    const task = this.tasks.get(id);
    if (!task || !ALLOWED[task.status].includes(next)) return false;
    const seq = this.nextSeq(id);
    if (seq === null) return false;
    task.status = next;
    if (next === 'doing') task.startedAt = new Date().toISOString();
    if (TERMINAL.includes(next)) task.finishedAt = new Date().toISOString();
    if (next === 'done') task.progress = 100;
    return true;
  }

  progress(id: string, value: number, plan?: PlanStep[]): void {
    if (this.shouldIgnore(id)) return;
    const task = this.tasks.get(id)!;
    const seq = this.nextSeq(id);
    if (seq === null) return;
    task.progress = Math.max(task.progress, Math.min(100, Math.round(value)));
    if (plan) task.plan = plan.map((p) => ({ ...p }));
    this.emit({ type: 'progress', taskId: id, seq, progress: task.progress, status: task.status, plan: task.plan });
  }

  log(id: string, level: LogEntry['level'], message: string): void {
    if (this.shouldIgnore(id)) return;
    const task = this.tasks.get(id)!;
    const seq = this.nextSeq(id);
    if (seq === null) return;
    const entry: LogEntry = { seq, at: new Date().toISOString(), level, message };
    task.logs.push(entry);
    this.emit({ type: 'log', taskId: id, seq, entry });
  }

  heartbeat(id: string): void {
    if (this.shouldIgnore(id)) return;
    const seq = this.nextSeq(id);
    if (seq === null) return;
    this.emit({ type: 'heartbeat', taskId: id, seq, at: Date.now() });
  }

  setFindings(id: string, findings: Finding[]): void {
    if (this.shouldIgnore(id)) return;
    const seq = this.nextSeq(id);
    if (seq === null) return;
    const task = this.tasks.get(id)!;
    task.findings = findings;
    this.emit({ type: 'findings', taskId: id, seq, findings });
  }

  finish(id: string, findings?: Finding[]): void {
    if (this.shouldIgnore(id)) return;
    if (findings) this.setFindings(id, findings);
    if (!this.transition(id, 'done')) return;
    const task = this.tasks.get(id)!;
    this.emit({ type: 'done', taskId: id, seq: task.seq, task: this.clone(task) });
  }

  fail(id: string, error: string): void {
    if (this.shouldIgnore(id)) return;
    if (!this.transition(id, 'error')) return;
    const task = this.tasks.get(id)!;
    task.error = error;
    task.plan.forEach((p) => { if (p.status === 'running') p.status = 'error'; });
    this.emit({ type: 'error', taskId: id, seq: task.seq, error, task: this.clone(task) });
  }

  terminate(id: string): boolean {
    if (this.shouldIgnore(id)) return false;
    if (!this.transition(id, 'terminated')) return false;
    const task = this.tasks.get(id)!;
    task.error = '用户主动终止，终态后的迟到事件已丢弃';
    task.plan.forEach((p) => { if (p.status === 'running') p.status = 'skipped'; });
    this.emit({ type: 'terminated', taskId: id, seq: task.seq, task: this.clone(task) });
    return true;
  }

  isTerminated(id: string): boolean {
    const t = this.tasks.get(id);
    return !t || TERMINAL.includes(t.status);
  }

  private checkHeartbeats(): void {
    const now = Date.now();
    for (const task of this.tasks.values()) {
      if (task.status === 'doing' && now - task.heartbeatAt > this.config.heartbeatTimeoutMs) {
        task.error = `心跳超时（>${this.config.heartbeatTimeoutMs}ms），引擎无响应`;
        task.stale = true;
        this.fail(task.id, task.error);
      }
    }
  }

  private emit(event: TaskEvent): void {
    this.config.onEvent(event);
  }

  private clone(task: Task): Task {
    return {
      ...task,
      options: { ...task.options },
      findings: task.findings.map((f) => ({ ...f, evidence: { ...f.evidence }, location: { ...f.location } })),
      logs: task.logs.map((l) => ({ ...l })),
      plan: task.plan.map((p) => ({ ...p })),
    };
  }
}
