import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Finding, PlanStep, Ruleset, ScanOptions, Task } from './types';
import type { TaskMachine } from './task-machine';
import type { ProcessRunner } from './process-runner';
import { runLocalRules } from './local-rules';
import { buildAigInvocation, discoverEngines, ATTRIBUTION } from './adapters';
import type { EngineConfig } from './adapters';
import { RateLimiter } from './rate-limiter';
import { reviewFindings } from './reviewer';
import { evaluateFindings, loadPolicies } from './policies';
import { maskSecrets } from './process-runner';

export { discoverEngines, ATTRIBUTION };
export type { EngineConfig } from './adapters';

export const LOCAL_LIMITER = new RateLimiter({ maxConcurrent: 2, maxTargetRps: 5 });

function makePlan(engineLabel: string): PlanStep[] {
  return [
    { id: 'init', name: '初始化隔离沙箱与目标校验', status: 'pending' },
    { id: 'rules', name: '加载并校验外置规则库与策略', status: 'pending' },
    { id: 'probe', name: '探测检测引擎与降级策略', status: 'pending' },
    { id: 'scan', name: `执行 ${engineLabel}（并发/RPS 限流）`, status: 'pending' },
    { id: 'review', name: 'Reviewer 复核与置信度校准', status: 'pending' },
    { id: 'policy', name: '策略引擎判定（放行/告警/阻断/人审）', status: 'pending' },
    { id: 'archive', name: '统一 Finding Schema 与存证归档', status: 'pending' },
  ];
}

function setStep(plan: PlanStep[], id: string, status: PlanStep['status'], detail?: string): void {
  const s = plan.find((p) => p.id === id);
  if (s) { s.status = status; if (detail) s.detail = detail; }
}

export async function executeTask(
  task: Task,
  machine: TaskMachine,
  runner: ProcessRunner,
  ruleset: Ruleset,
  config: EngineConfig,
  userDataDir: string,
  rulesDir: string,
): Promise<void> {
  const options: ScanOptions = task.options;
  const plan = makePlan(options.engine);
  const log = (level: 'info' | 'warn' | 'error' | 'ok', message: string) => machine.log(task.id, level, maskSecrets(message));
  const step = (id: string, status: PlanStep['status'], progress: number, detail?: string) => {
    setStep(plan, id, status, detail);
    machine.progress(task.id, progress, plan);
  };

  try {
    step('init', 'running', 6, '规范化目标路径');
    const target = path.resolve(options.target);
    if (!fs.existsSync(target)) throw new Error(`目标不存在或不可访问: ${target}`);
    const stat = fs.statSync(target);
    if (!stat.isFile() && !stat.isDirectory()) throw new Error(`目标类型不支持: ${target}`);
    log('ok', `目标校验通过：${target}`);
    step('init', 'done', 12);

    step('rules', 'running', 18, `规则包 ${ruleset.version}`);
    const policySet = loadPolicies(rulesDir, userDataDir);
    log('ok', `规则库启动校验通过：${ruleset.version}，${ruleset.rules.length} 条规则；策略 ${policySet.policies.length} 条`);
    step('rules', 'done', 24);

    step('probe', 'running', 30);
    const engineInfo = discoverEngines(config).find((i) => i.id === options.engine);
    const hasKey = Boolean(config.llmApiKey || process.env.LLM_API_KEY || process.env.OPENAI_API_KEY);
    const invocation = engineInfo?.kind === 'aig-cli'
      ? buildAigInvocation(options.engine, options, config, path.join(userDataDir, 'tmp'))
      : null;
    if (options.engine === 'aig-model-scan' && !invocation) {
      throw new Error('模型红队需要配置目标模型：请在「引擎配置」中填写 targetBaseUrl、targetModel 与 API Key');
    }
    const useAig = Boolean(invocation && (options.engine !== 'aig-model-scan' || hasKey));
    if (engineInfo?.kind === 'aig-cli' && !useAig) {
      log('warn', 'A.I.G 引擎已就绪但未配置 LLM API Key，按降级策略切换到本地规则基线');
    }
    log('info', useAig && invocation ? `使用引擎 ${invocation.logHint}` : '使用离线本地规则基线（纯规则模式）');
    step('probe', 'done', 36, useAig ? options.engine : 'local-rules');

    const hb = setInterval(() => { if (!machine.isTerminated(task.id)) machine.heartbeat(task.id); }, 4000);
    hb.unref();
    const release = await LOCAL_LIMITER.acquire(target, () => machine.isTerminated(task.id));
    if (!release) { clearInterval(hb); return; }

    let findings: Finding[] = [];
    let reviewedUpstream = false;
    try {
      step('scan', 'running', 42, `并发 ${LOCAL_LIMITER.stats.active}/${LOCAL_LIMITER.stats.maxConcurrent} · RPS≤${LOCAL_LIMITER.stats.maxTargetRps}`);
      if (useAig && invocation) {
        try {
          findings = await LOCAL_LIMITER.withRetry(
            () => runner.run({
              command: invocation.command,
              args: invocation.args,
              cwd: invocation.cwd,
              env: invocation.env,
              timeoutMs: invocation.timeoutMs,
              onOutput: (chunk) => {
                for (const line of chunk.split(/\r?\n/).filter(Boolean).slice(0, 3)) log('info', line.slice(0, 220));
              },
              isCancelled: () => machine.isTerminated(task.id),
            }).then((result) => {
              if (result.timedOut) throw new Error('引擎执行超时，已强制终止子进程');
              if (result.cancelled || machine.isTerminated(task.id)) return null;
              if (result.code !== 0) throw new Error(`A.I.G 引擎返回 ${result.code}：${result.stderr.slice(0, 220)}`);
              return invocation.parse();
            }),
            { retries: 1, baseDelayMs: 600 },
          ) ?? [];
          reviewedUpstream = options.engine === 'aig-agent-scan';
          log('ok', `A.I.G 引擎解析完成，得到 ${findings.length} 项原始发现`);
        } catch (e) {
          if (machine.isTerminated(task.id)) return;
          log('warn', `A.I.G 引擎异常，自动降级为本地规则基线：${(e as Error).message}`);
          findings = runLocalRules(ruleset, options, log);
        }
      } else {
        findings = runLocalRules(ruleset, options, log);
      }
    } finally {
      release();
      clearInterval(hb);
    }

    if (machine.isTerminated(task.id)) return;
    step('scan', 'done', 68);

    step('review', 'running', 74, '证据完整性与置信度校准');
    const reviewed = reviewFindings(findings, { engine: useAig ? options.engine : 'local-rules', reviewedUpstream });
    findings = reviewed.findings;
    log('ok', `Reviewer 复核：初步 ${reviewed.summary.initial} → 确认 ${reviewed.summary.confirmed} / 待复核 ${reviewed.summary.needsReview} / 误报剔除 ${reviewed.summary.falsePositive} / 去重 ${reviewed.summary.deduped}`);
    step('review', 'done', 82, `确认 ${reviewed.summary.confirmed} · 待复核 ${reviewed.summary.needsReview}`);

    step('policy', 'running', 88, `${policySet.policies.length} 条策略`);
    const decisions = evaluateFindings(findings, policySet);
    const byAction = decisions.reduce<Record<string, number>>((acc, d) => { acc[d.action] = (acc[d.action] || 0) + 1; return acc; }, {});
    log('ok', `策略判定：${Object.entries(byAction).map(([k, v]) => `${k} ${v}`).join(' · ') || '无命中'}`);
    step('policy', 'done', 93, JSON.stringify(byAction));

    step('archive', 'running', 97, '写入本地 JSONL 存证');
    machine.setFindings(task.id, findings);
    log('ok', `归档完成：${findings.length} 项发现，证据哈希已签名`);
    step('archive', 'done', 100);
    machine.finish(task.id, findings);
  } catch (e) {
    log('error', (e as Error).message);
    machine.fail(task.id, (e as Error).message);
  }
}
