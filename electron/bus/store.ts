import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Finding, Task } from './types';
import type { EngineConfig } from './engines';
import { sha256 } from './sarif';

interface SafeStorageLike {
  isEncryptionAvailable(): boolean;
  encryptString(plain: string): Buffer;
  decryptString(enc: Buffer): string;
}

interface StoredConfig {
  aigRepoPath?: string;
  llmBaseUrl?: string;
  llmModel?: string;
  targetBaseUrl?: string;
  targetModel?: string;
  agentProvider?: string;
  encryptedApiKey?: string;
  encryptedTargetApiKey?: string;
}

interface ChainRecord {
  seq: number;
  at: string;
  taskId: string;
  kind: 'task' | 'finding';
  hash: string;
  prevHash: string;
  data: unknown;
}

export class ConfigStore {
  private file: string;
  private safe?: SafeStorageLike;

  constructor(userDataDir: string, safe?: SafeStorageLike) {
    this.file = path.join(userDataDir, 'config.json');
    this.safe = safe;
  }

  load(): EngineConfig {
    let cfg: StoredConfig = {};
    try { cfg = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { /* first run */ }
    const decrypt = (enc?: string): string | undefined => {
      if (!enc || !this.safe?.isEncryptionAvailable()) return undefined;
      try { return this.safe.decryptString(Buffer.from(enc, 'base64')); } catch { return undefined; }
    };
    return {
      aigRepoPath: cfg.aigRepoPath,
      llmBaseUrl: cfg.llmBaseUrl,
      llmModel: cfg.llmModel,
      targetBaseUrl: cfg.targetBaseUrl,
      targetModel: cfg.targetModel,
      agentProvider: cfg.agentProvider,
      llmApiKey: decrypt(cfg.encryptedApiKey),
      targetApiKey: decrypt(cfg.encryptedTargetApiKey),
    };
  }

  save(patch: Partial<EngineConfig>): { ok: boolean; error?: string } {
    let cfg: StoredConfig = {};
    try { cfg = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { /* first run */ }
    for (const k of ['aigRepoPath', 'llmBaseUrl', 'llmModel', 'targetBaseUrl', 'targetModel', 'agentProvider'] as const) {
      if (patch[k] !== undefined) cfg[k] = patch[k];
    }
    const encryptField = (plain: string | undefined, field: 'encryptedApiKey' | 'encryptedTargetApiKey'): string | null => {
      if (plain === undefined) return null;
      if (plain === '') { delete cfg[field]; return null; }
      if (!this.safe?.isEncryptionAvailable()) return '系统钥匙串不可用，拒绝以明文保存 API Key';
      cfg[field] = this.safe.encryptString(plain).toString('base64');
      return null;
    };
    const e1 = encryptField(patch.llmApiKey, 'encryptedApiKey');
    if (e1) return { ok: false, error: e1 };
    const e2 = encryptField(patch.targetApiKey, 'encryptedTargetApiKey');
    if (e2) return { ok: false, error: e2 };
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify(cfg, null, 2), { encoding: 'utf8', mode: 0o600 });
    return { ok: true };
  }
}

/** Append-only local evidence ledger with SHA-256 hash chain. */
export class EvidenceStore {
  private file: string;
  private seq = 0;
  private prevHash = 'GENESIS';

  constructor(userDataDir: string) {
    this.file = path.join(userDataDir, 'evidence.jsonl');
    fs.mkdirSync(userDataDir, { recursive: true });
    this.replay();
  }

  private replay(): void {
    if (!fs.existsSync(this.file)) return;
    const lines = fs.readFileSync(this.file, 'utf8').split(/\r?\n/).filter(Boolean);
    for (const line of lines) {
      try {
        const rec = JSON.parse(line) as ChainRecord;
        this.seq = Math.max(this.seq, rec.seq);
        this.prevHash = rec.hash;
      } catch { /* skip truncated tail */ }
    }
  }

  append(task: Task, findings: Finding[]): string {
    const records: Array<{ kind: 'task' | 'finding'; data: unknown }> = [
      { kind: 'task', data: { id: task.id, status: task.status, target: task.target, engine: task.engine, plan: task.plan, logs: task.logs } },
      ...findings.map((f) => ({ kind: 'finding' as const, data: f })),
    ];
    let lastHash = this.prevHash;
    for (const r of records) {
      this.seq += 1;
      const at = new Date().toISOString();
      const hashPayload = `${this.seq}|${at}|${task.id}|${r.kind}|${this.prevHash}|${sha256(JSON.stringify(r.data))}`;
      const hash = sha256(hashPayload);
      const rec: ChainRecord = { seq: this.seq, at, taskId: task.id, kind: r.kind, hash, prevHash: this.prevHash, data: r.data };
      fs.appendFileSync(this.file, JSON.stringify(rec) + '\n', { encoding: 'utf8' });
      this.prevHash = hash;
      lastHash = hash;
    }
    return lastHash;
  }

  verify(): { ok: boolean; count: number; error?: string } {
    if (!fs.existsSync(this.file)) return { ok: true, count: 0 };
    const lines = fs.readFileSync(this.file, 'utf8').split(/\r?\n/).filter(Boolean);
    let prev = 'GENESIS';
    for (let i = 0; i < lines.length; i++) {
      try {
        const rec = JSON.parse(lines[i]) as ChainRecord;
        const expected = sha256(`${rec.seq}|${rec.at}|${rec.taskId}|${rec.kind}|${prev}|${sha256(JSON.stringify(rec.data))}`);
        if (rec.hash !== expected || rec.prevHash !== prev) {
          return { ok: false, count: i, error: `第 ${i + 1} 条存证哈希不匹配` };
        }
        prev = rec.hash;
      } catch (e) {
        return { ok: false, count: i, error: (e as Error).message };
      }
    }
    return { ok: true, count: lines.length };
  }
}
