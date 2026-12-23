import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Finding, RuleDefinition, Ruleset, ScanOptions } from './types';
import { maskSecrets } from './process-runner';
import { sha256 } from './sarif';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.venv', '__pycache__', '.workbuddy']);
const SCANNABLE_EXT = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.json', '.yaml', '.yml', '.md', '.toml', '.sh', '.ps1', '.env', '.txt', '.cfg', '.ini']);
const LIMITS = { quick: { files: 120, bytes: 400_000 }, standard: { files: 500, bytes: 800_000 }, deep: { files: 2000, bytes: 1_500_000 } };

function readFiles(target: string, maxFiles: number, maxBytes: number): Array<{ abs: string; rel: string; text: string }> {
  const out: Array<{ abs: string; rel: string; text: string }> = [];
  const stat = fs.statSync(target);
  const candidates: string[] = [];

  if (stat.isFile()) {
    candidates.push(target);
  } else {
    const stack = [target];
    while (stack.length && candidates.length < maxFiles * 2) {
      const dir = stack.pop()!;
      let entries: fs.Dirent[];
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
      for (const e of entries) {
        if (e.isDirectory() && !SKIP_DIRS.has(e.name)) stack.push(path.join(dir, e.name));
        else if (e.isFile() && (SCANNABLE_EXT.has(path.extname(e.name).toLowerCase()) || e.name.startsWith('.env'))) {
          candidates.push(path.join(dir, e.name));
        }
      }
    }
  }

  for (const abs of candidates.slice(0, maxFiles)) {
    try {
      const st = fs.statSync(abs);
      if (st.size > maxBytes) continue;
      const text = fs.readFileSync(abs, 'utf8');
      out.push({ abs, rel: path.relative(path.dirname(target), abs) || path.basename(abs), text });
    } catch { /* unreadable file skipped */ }
  }
  return out;
}

function makeFinding(rule: RuleDefinition, asset: string, rel: string, line: number, snippet: string, detail?: string): Finding {
  const clean = maskSecrets(snippet.trim().slice(0, 300));
  const basis = `${rule.id} 命中${detail ? `（${detail}）` : ''}；规则版本由本地外置 YAML 提供，置信度 ${rule.confidence}`;
  const hash = sha256(`${rule.id}:${rel}:${line}:${clean}:${asset}`);
  return {
    id: 'FND-' + hash.slice(0, 12).toUpperCase(),
    engine: 'local-rules',
    engineKind: 'local-rules',
    ruleId: rule.id,
    ruleName: rule.name,
    title: rule.name,
    description: rule.description,
    severity: rule.severity,
    score: { critical: 9.5, high: 7.5, medium: 5, low: 2.5, info: 0.5 }[rule.severity],
    asset,
    location: { uri: rel.replace(/\\/g, '/'), startLine: line, endLine: line },
    owasp: rule.owasp,
    evidence: { snippet: clean, hash },
    suggestion: rule.suggestion,
    confidence: rule.confidence,
    review: 'confirmed',
    judgeBasis: basis,
    timestamp: new Date().toISOString(),
  };
}

export function runLocalRules(
  ruleset: Ruleset,
  options: ScanOptions,
  onLog: (level: 'info' | 'warn' | 'error' | 'ok', message: string) => void,
): Finding[] {
  const target = path.resolve(options.target);
  if (!fs.existsSync(target)) throw new Error(`目标路径不存在: ${target}`);
  const limit = LIMITS[options.strength];
  const files = readFiles(target, limit.files, limit.bytes);
  onLog('info', `本地规则基线启动：规则包 ${ruleset.version}，共 ${ruleset.rules.length} 条，扫描 ${files.length} 个文件`);

  const rules = ruleset.rules.filter((r) =>
    (r.category === 'mcp' ? options.includeMcp : options.includeSkill),
  );
  const findings: Finding[] = [];
  const seen = new Set<string>();

  for (const rule of rules) {
    const flags = rule.flags?.replace(/[^gimsuy]/g, '') ?? '';
    let re: RegExp;
    let skipRe: RegExp | null = null;
    try {
      re = new RegExp(rule.pattern, flags);
      if (rule.skipIfMatch) skipRe = new RegExp(rule.skipIfMatch, flags);
    } catch { continue; }

    for (const file of files) {
      if (rule.negate) {
        if (!['.py', '.ts', '.js', '.jsx', '.tsx', '.go', '.java', '.cs'].includes(path.extname(file.abs).toLowerCase())) continue;
        const lower = file.text.toLowerCase();
        if (rule.requireAny && !rule.requireAny.some((k) => lower.includes(k.toLowerCase()))) continue;
        if (!re.test(file.text)) {
          const f = makeFinding(rule, options.target, file.rel, 1, '[缺少审计/日志埋点]', '未发现安全实践关键字');
          if (!seen.has(f.id)) { seen.add(f.id); findings.push(f); }
        }
        continue;
      }

      const lines = file.text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        re.lastIndex = 0;
        const m = re.exec(lines[i]);
        if (m && !(skipRe && skipRe.test(lines[i]))) {
          const f = makeFinding(rule, options.target, file.rel, i + 1, lines[i]);
          if (!seen.has(f.id)) { seen.add(f.id); findings.push(f); }
        }
      }
    }
  }

  findings.sort((a, b) => b.score - a.score);
  onLog('ok', `本地规则扫描完成，命中 ${findings.length} 项风险（已按规则与行号去重）`);
  return findings;
}
