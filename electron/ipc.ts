import * as fs from 'node:fs';
import * as path from 'node:path';
import { ipcMain, dialog, safeStorage, type BrowserWindow } from 'electron';
import { z } from 'zod';
import type { TaskMachine } from './bus/task-machine';
import type { ProcessRunner } from './bus/process-runner';
import type { Finding, Ruleset, StatusPayload, TaskEvent } from './bus/types';
import { discoverEngines, executeTask, ATTRIBUTION } from './bus/engines';
import { ConfigStore, EvidenceStore } from './bus/store';
import { buildReport } from './bus/report';
import { loadRuleset } from './bus/rules';
import { evaluateFindings, generatePolicyFromFinding, loadPolicies, savePolicies, togglePolicy } from './bus/policies';

export const IPC_CHANNELS = [
  'app:status', 'app:config:get', 'app:config:set',
  'task:list', 'task:get', 'task:start', 'task:terminate',
  'findings:all', 'rules:validate', 'report:export', 'evidence:verify',
  'policy:list', 'policy:toggle', 'policy:generate', 'policy:evaluate',
] as const;

const EngineId = z.enum(['local-rules', 'aig-mcp-scan', 'aig-skill-scan', 'aig-agent-scan', 'aig-model-scan']);

const StartSchema = z.object({
  target: z.string().min(1).max(1024),
  engine: EngineId,
  strength: z.enum(['quick', 'standard', 'deep']).default('standard'),
  includeMcp: z.boolean().default(true),
  includeSkill: z.boolean().default(true),
});

const ConfigSchema = z.object({
  aigRepoPath: z.string().max(1024).optional(),
  llmBaseUrl: z.string().max(512).optional(),
  llmModel: z.string().max(256).optional(),
  targetBaseUrl: z.string().max(512).optional(),
  targetModel: z.string().max(256).optional(),
  agentProvider: z.string().max(1024).optional(),
  llmApiKey: z.string().max(512).optional(),
  targetApiKey: z.string().max(512).optional(),
});

const ExportSchema = z.object({
  taskId: z.string().min(1).max(64),
  format: z.enum(['json', 'sarif', 'html']),
});

const PolicyToggleSchema = z.object({ id: z.string().min(1).max(64), enabled: z.boolean() });
const PolicyGenerateSchema = z.object({
  taskId: z.string().min(1).max(64),
  findingId: z.string().min(1).max(64),
});

export interface IpcContext {
  getWindow: () => BrowserWindow | null;
  userDataDir: string;
  version: string;
  machine: TaskMachine;
  runner: ProcessRunner;
  ruleset: Ruleset;
  rulesDir: string;
  evidence: EvidenceStore;
}

export function registerIpc(ctx: IpcContext): void {
  const configStore = new ConfigStore(ctx.userDataDir, safeStorage);
  const loadPolicySet = () => loadPolicies(ctx.rulesDir, ctx.userDataDir);

  const sendEvent = (event: TaskEvent) => {
    const win = ctx.getWindow();
    if (win && !win.isDestroyed()) win.webContents.send('task:event', event);
  };
  ctx.machine.setEventSink(sendEvent);

  const status = (): StatusPayload => ({
    version: ctx.version,
    rulesVersion: ctx.ruleset.version,
    ruleCount: ctx.ruleset.rules.length,
    engines: discoverEngines(configStore.load()),
    attribution: ATTRIBUTION,
    securityModel: '本地优先：目标响应与 LLM 输出均视为不可信输入，不自动执行；API Key 由系统钥匙串加密；A.I.G 引擎为 Apache-2.0 并强制署名。',
    policy: { maxConcurrentTasks: 2, heartbeatTimeoutMs: 60_000, defaultTaskTimeoutMs: 600_000, maxTargetRps: 5 },
  });

  ipcMain.handle('app:status', () => status());
  ipcMain.handle('app:config:get', () => {
    const cfg = configStore.load();
    return {
      aigRepoPath: cfg.aigRepoPath ?? '',
      llmBaseUrl: cfg.llmBaseUrl ?? '',
      llmModel: cfg.llmModel ?? '',
      targetBaseUrl: cfg.targetBaseUrl ?? '',
      targetModel: cfg.targetModel ?? '',
      agentProvider: cfg.agentProvider ?? '',
      hasApiKey: Boolean(cfg.llmApiKey),
      hasTargetApiKey: Boolean(cfg.targetApiKey),
    };
  });
  ipcMain.handle('app:config:set', (_e, raw: unknown) => {
    const parsed = ConfigSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: parsed.error.issues.map((i) => i.message).join('; ') };
    return configStore.save(parsed.data);
  });

  ipcMain.handle('task:list', () => ctx.machine.list());
  ipcMain.handle('task:get', (_e, id: unknown) => {
    if (typeof id !== 'string' || id.length > 64) return null;
    return ctx.machine.get(id) ?? null;
  });
  ipcMain.handle('task:start', async (_e, raw: unknown) => {
    const parsed = StartSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: parsed.error.issues.map((i) => i.message).join('; ') };
    const options = parsed.data;
    const config = configStore.load();
    const engineInfo = discoverEngines(config).find((i) => i.id === options.engine);
    if (!engineInfo || !engineInfo.available) return { ok: false, error: `引擎不可用: ${options.engine}` };
    const task = ctx.machine.create(options, engineInfo.kind);
    if (!task) return { ok: false, error: '已达并发上限（2），或相同目标与参数在 5 分钟内已提交（幂等去重）' };
    void executeTask(task, ctx.machine, ctx.runner, ctx.ruleset, config, ctx.userDataDir, ctx.rulesDir)
      .then(() => {
        const final = ctx.machine.get(task.id);
        if (final && final.status !== 'terminated') ctx.evidence.append(final, final.findings);
      });
    return { ok: true, task };
  });
  ipcMain.handle('task:terminate', (_e, id: unknown) => {
    if (typeof id !== 'string' || id.length > 64) return { ok: false };
    return { ok: ctx.machine.terminate(id) };
  });

  ipcMain.handle('findings:all', () => ctx.machine.list().flatMap((t) => t.findings));
  ipcMain.handle('rules:validate', () => loadRuleset(ctx.rulesDir));
  ipcMain.handle('evidence:verify', () => ctx.evidence.verify());

  ipcMain.handle('policy:list', () => loadPolicySet());
  ipcMain.handle('policy:toggle', (_e, raw: unknown) => {
    const parsed = PolicyToggleSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: '参数校验失败' };
    const next = togglePolicy(loadPolicySet(), parsed.data.id, parsed.data.enabled);
    if (!next) return { ok: false, error: '策略不存在' };
    savePolicies(ctx.userDataDir, next);
    return { ok: true, policies: next.policies };
  });
  ipcMain.handle('policy:generate', (_e, raw: unknown) => {
    const parsed = PolicyGenerateSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: '参数校验失败' };
    const task = ctx.machine.get(parsed.data.taskId);
    const finding: Finding | undefined = task?.findings.find((f) => f.id === parsed.data.findingId);
    if (!finding) return { ok: false, error: '未找到对应发现，请先完成一次真实体检' };
    const res = generatePolicyFromFinding(finding, loadPolicySet());
    savePolicies(ctx.userDataDir, res.set);
    return { ok: true, policy: res.policy, policies: res.set.policies };
  });
  ipcMain.handle('policy:evaluate', (_e, raw: unknown) => {
    const taskId = typeof raw === 'string' ? raw : '';
    const task = ctx.machine.get(taskId);
    if (!task) return [];
    return evaluateFindings(task.findings, loadPolicySet());
  });

  ipcMain.handle('report:export', async (_e, raw: unknown) => {
    const parsed = ExportSchema.safeParse(raw);
    if (!parsed.success) return { ok: false, error: '参数校验失败' };
    const task = ctx.machine.get(parsed.data.taskId);
    if (!task) return { ok: false, error: '任务不存在' };
    const win = ctx.getWindow();
    const ext = parsed.data.format === 'sarif' ? 'sarif' : parsed.data.format;
    const res = win
      ? await dialog.showSaveDialog(win, { defaultPath: `agentguard-${task.id}.${ext}`, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] })
      : null;
    if (!res || res.canceled || !res.filePath) return { ok: false, error: '用户取消导出' };
    const content = buildReport(task, parsed.data.format, ctx.version);
    const safeDir = path.dirname(path.resolve(res.filePath));
    if (!fs.existsSync(safeDir)) return { ok: false, error: '目标目录不存在' };
    fs.writeFileSync(res.filePath, content, 'utf8');
    return { ok: true, filePath: res.filePath };
  });
}
