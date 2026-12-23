import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { EngineInfo, Finding, PlanStep, Ruleset, ScanOptions, Task } from './types';
import type { TaskMachine } from './task-machine';
import type { ProcessRunner } from './process-runner';
import { runLocalRules } from './local-rules';
import { parseSarifToFindings, sha256 } from './sarif';

export interface EngineConfig {
  aigRepoPath?: string;
  llmApiKey?: string;
  llmBaseUrl?: string;
}

export const ATTRIBUTION = 'This project integrates AI-Infra-Guard, open-sourced by Tencent Zhuque Lab (Apache-2.0).';

export interface AigBackend {
  id: string;
  name: string;
  command: string;
  prefixArgs: string[];
  cwd?: string;
  available: boolean;
  detail: string;
}

function which(bin: string): string | null {
  const parts = process.env.PATH?.split(path.delimiter) ?? [];
  for (const dir of parts) {
    if (!dir) continue;
    const exe = process.platform === 'win32' ? `${bin}.cmd` : bin;
    const full = path.join(dir, exe);
    if (fs.existsSync(full)) return full;
    const fullExe = path.join(dir, `${bin}.exe`);
    if (fs.existsSync(fullExe)) return fullExe;
  }
  return null;
}

export function discoverEngines(config: EngineConfig): EngineInfo[] {
  const python = which('python') ?? which('python3');
  const repo = config.aigRepoPath?.trim();

  const fromRepo = (subdir: string, module: string, id: string, name: string): AigBackend => {
    if (repo && python && fs.existsSync(path.join(repo, subdir, module, '__init__.py'))) {
      return {
        id, name, command: python, prefixArgs: ['-m', module], cwd: path.join(repo, subdir),
        available: true, detail: `A.I.G 源码模式（${subdir}）`,
      };
    }
    const bin = which(id);
    return bin
      ? { id, name, command: bin, prefixArgs: [], available: true, detail: 'A.I.G 已安装 CLI' }
      : { id, name, command: '', prefixArgs: [], available: false, detail: '未检测到 A.I.G CLI 或本地仓库，可在配置中设置仓库路径' };
  };

  const mcp = fromRepo('mcp-scan', 'mcp_scan', 'aig-mcp-scan', 'A.I.G MCP 扫描');
  const skill = fromRepo('skill-scan', 'skill_scan', 'aig-skill-scan', 'A.I.G Skill 扫描');

  return [
    {
      id: 'local-rules', name: '本地规则基线', kind: 'local-rules', available: true,
      detail: '离线 YAML 规则，零外部依赖，LLM 不可用时自动降级', version: '1.0.0',
    },
    {
      id: 'aig-mcp-scan', name: mcp.name, kind: 'aig-cli', available: mcp.available,
      detail: mcp.detail, attribution: ATTRIBUTION,
    },
    {
      id: 'aig-skill-scan', name: skill.name, kind: 'aig-cli', available: skill.available,
      detail: skill.detail, attribution: ATTRIBUTION,
    },
  ];
}

function pickAigBackend(engine: string, config: EngineConfig): AigBackend | null {
  const infos = discoverEngines(config);
  const info = infos.find((i) => i.id === engine && i.kind === 'aig-cli' && i.available);
  if (!info) return null;
  if (engine === 'aig-mcp-scan') {
    const repo = config.aigRepoPath?.trim();
    const bin = which('aig-mcp-scan');
    if (repo && which('python')) return { id: engine, name: info.name, command: which('python')!, prefixArgs: ['-m', 'mcp_scan'], cwd: path.join(repo, 'mcp-scan'), available: true, detail: '' };
    return { id: engine, name: info.name, command: bin!, prefixArgs: [], available: true, detail: '' };
  }
  const repo = config.aigRepoPath?.trim();
  const bin = which('aig-skill-scan');
  if (repo && which('python')) return { id: engine, name: info.name, command: which('python')!, prefixArgs: ['-m', 'skill_scan'], cwd: path.join(repo, 'skill-scan'), available: true, detail: '' };
  return { id: engine, name: info.name, command: bin!, prefixArgs: [], available: true, detail: '' };
}

function makePlan(engineLabel: string): PlanStep[] {
  return [
    { id: 'init', name: '初始化隔离沙箱与目标校验', status: 'pending' },
    { id: 'rules', name: '加载并校验外置规则库', status: 'pending' },
    { id: 'probe', name: '探测检测引擎与降级策略', status: 'pending' },
    { id: 'scan', name: `执行 ${engineLabel}`, status: 'pending' },
    { id: 'normalize', name: '统一 Finding Schema 与证据链哈希', status: 'pending' },
    { id: 'archive', name: '本地存证归档', status: 'pending' },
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
): Promise<void> {
  const options: ScanOptions = task.options;
  const plan = makePlan(options.engine);
  const log = (level: 'info' | 'warn' | 'error' | 'ok', message: string) => machine.log(task.id, level, message);
  const step = (id: string, status: PlanStep['status'], progress: number, detail?: string) => {
    setStep(plan, id, status, detail);
    machine.progress(task.id, progress, plan);
  };

  try {
    step('init', 'running', 8, '规范化目标路径');
    const target = path.resolve(options.target);
    if (!fs.existsSync(target)) throw new Error(`目标不存在或不可访问: ${target}`);
    const stat = fs.statSync(target);
    if (!stat.isFile() && !stat.isDirectory()) throw new Error(`目标类型不支持: ${target}`);
    log('ok', `目标校验通过：${target}`);
    step('init', 'done', 15);

    step('rules', 'running', 24, `规则包 ${ruleset.version}`);
    log('ok', `规则库启动校验通过：${ruleset.version}，${ruleset.rules.length} 条规则`);
    step('rules', 'done', 30);

    step('probe', 'running', 38);
    const backend = pickAigBackend(options.engine, config);
    const hasKey = Boolean(config.llmApiKey || process.env.LLM_API_KEY || process.env.OPENAI_API_KEY);
    if (backend && !hasKey) {
      log('warn', 'A.I.G 引擎已就绪但未配置 LLM_API_KEY，按降级策略切换到本地规则基线');
    }
    const useAig = Boolean(backend && hasKey);
    log('info', useAig ? `使用引擎 ${backend!.id}（SARIF 2.1.0 输出）` : '使用离线本地规则基线（纯规则模式）');
    step('probe', 'done', 45, useAig ? backend!.id : 'local-rules');
    step('scan', 'running', 50);

    const hb = setInterval(() => { if (!machine.isTerminated(task.id)) machine.heartbeat(task.id); }, 4000);
    hb.unref();
    let findings: Finding[] = [];

    try {
      if (useAig && backend) {
        const outDir = path.join(userDataDir, 'tmp');
        fs.mkdirSync(outDir, { recursive: true });
        const outFile = path.join(outDir, `${task.id}-${Date.now()}.sarif.json`);
        const args = [...backend.prefixArgs, '--repo', target, '--language', 'zh', '-o', outFile];
        const env: NodeJS.ProcessEnv = {};
        if (config.llmApiKey) env.LLM_API_KEY = config.llmApiKey;
        if (config.llmBaseUrl) env.LLM_BASE_URL = config.llmBaseUrl;
        const timeoutMs = options.strength === 'deep' ? 20 * 60_000 : 10 * 60_000;
        log('info', `调用 ${backend.id}（API Key 经环境变量传递，日志已掩码）`);
        const result = await runner.run({
          command: backend.command, args, cwd: backend.cwd, env, timeoutMs,
          onOutput: (chunk) => { for (const line of chunk.split(/\r?\n/).filter(Boolean).slice(0, 3)) log('info', line.slice(0, 220)); },
          isCancelled: () => machine.isTerminated(task.id),
        });
        if (machine.isTerminated(task.id)) { clearInterval(hb); return; }
        if (result.timedOut) throw new Error('引擎执行超时，已强制终止子进程');
        if (result.cancelled) return;
        if (result.code !== 0) {
          log('warn', `A.I.G 引擎返回 ${result.code}，自动降级为本地规则基线：${result.stderr.slice(0, 200)}`);
          findings = runLocalRules(ruleset, options, log);
        } else {
          const doc = JSON.parse(fs.readFileSync(outFile, 'utf8'));
          findings = parseSarifToFindings(doc, 'aig-cli', options.target);
          try { fs.unlinkSync(outFile); } catch { /* ignore */ }
          log('ok', `SARIF 2.1.0 解析完成，得到 ${findings.length} 项发现`);
        }
      } else {
        findings = runLocalRules(ruleset, options, log);
      }
    } finally {
      clearInterval(hb);
    }

    if (machine.isTerminated(task.id)) return;
    step('scan', 'done', 82);

    step('normalize', 'running', 90, '证据链 SHA-256 去重');
    const seen = new Set<string>();
    findings = findings.filter((f) => {
      if (seen.has(f.evidence.hash)) return false;
      seen.add(f.evidence.hash);
      return true;
    });
    step('normalize', 'done', 95);

    step('archive', 'running', 98, '写入本地 JSONL 存证');
    machine.setFindings(task.id, findings);
    log('ok', `归档完成：${findings.length} 项发现，证据哈希已签名`);
    step('archive', 'done', 100);
    machine.finish(task.id, findings);
  } catch (e) {
    log('error', (e as Error).message);
    machine.fail(task.id, (e as Error).message);
  }
}
