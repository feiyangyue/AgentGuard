import * as childProcess from 'node:child_process';

const SECRET_PATTERNS = [
  /((?:api[_-]?key|token|secret|password|authorization)\s*[:=]\s*)([^\s"',;]+)/gi,
  /(Bearer\s+)[A-Za-z0-9._\-]+/gi,
  /\b(sk-[A-Za-z0-9_\-]{12,})\b/g,
];

export function maskSecrets(text: string): string {
  let out = text;
  for (const re of SECRET_PATTERNS) {
    out = out.replace(re, (m, prefix?: string) => (prefix ? `${prefix}***REDACTED***` : '***REDACTED***'));
  }
  return out;
}

export interface RunOptions {
  command: string;
  args: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs: number;
  onOutput?: (chunk: string, stream: 'stdout' | 'stderr') => void;
  isCancelled?: () => boolean;
}

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  cancelled: boolean;
}

export class ProcessRunner {
  private active = new Map<number, childProcess.ChildProcess>();
  private shuttingDown = false;

  killAll(): void {
    this.shuttingDown = true;
    for (const child of this.active.values()) this.killTree(child);
    this.active.clear();
  }

  private killTree(child: childProcess.ChildProcess): void {
    if (!child.pid || child.killed) return;
    try {
      if (process.platform === 'win32') {
        childProcess.spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
      } else {
        process.kill(-child.pid, 'SIGKILL');
      }
    } catch {
      try { child.kill('SIGKILL'); } catch { /* already gone */ }
    }
  }

  run(options: RunOptions): Promise<RunResult> {
    return new Promise((resolve) => {
      if (this.shuttingDown) {
        resolve({ code: -1, stdout: '', stderr: '应用正在退出', timedOut: false, cancelled: true });
        return;
      }
      let child: childProcess.ChildProcess;
      try {
        child = childProcess.spawn(options.command, options.args, {
          cwd: options.cwd,
          env: { ...process.env, ...options.env },
          windowsHide: true,
          detached: process.platform !== 'win32',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (e) {
        resolve({ code: -1, stdout: '', stderr: (e as Error).message, timedOut: false, cancelled: false });
        return;
      }
      if (child.pid) this.active.set(child.pid, child);

      let stdout = '';
      let stderr = '';
      let timedOut = false;
      let cancelled = false;
      let settled = false;

      const finish = (code: number) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearInterval(poll);
        if (child.pid) this.active.delete(child.pid);
        resolve({ code, stdout, stderr, timedOut, cancelled });
      };

      const timer = setTimeout(() => {
        timedOut = true;
        this.killTree(child);
        finish(-2);
      }, options.timeoutMs);
      timer.unref();

      const poll = setInterval(() => {
        if (options.isCancelled?.()) {
          cancelled = true;
          this.killTree(child);
          finish(-3);
        }
      }, 150);
      poll.unref();

      child.stdout?.on('data', (buf: Buffer) => {
        const text = buf.toString('utf8');
        stdout += text;
        options.onOutput?.(maskSecrets(text), 'stdout');
      });
      child.stderr?.on('data', (buf: Buffer) => {
        const text = buf.toString('utf8');
        stderr += text;
        options.onOutput?.(maskSecrets(text), 'stderr');
      });
      child.on('error', (e) => {
        stderr += maskSecrets(e.message);
        finish(-1);
      });
      child.on('close', (code) => finish(code ?? -1));
    });
  }
}
