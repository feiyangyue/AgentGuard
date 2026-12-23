import * as path from 'node:path';
import { app, BrowserWindow, dialog, session } from 'electron';
import { TaskMachine } from './bus/task-machine';
import { ProcessRunner } from './bus/process-runner';
import { EvidenceStore } from './bus/store';
import { loadRuleset } from './bus/rules';
import { loadPolicies } from './bus/policies';
import { registerIpc } from './ipc';

const APP_ROOT = path.join(__dirname, '..', '..');
const RULES_DIR = path.join(APP_ROOT, 'rules');
const RENDERER_FILE = path.join(APP_ROOT, 'renderer', 'agentguard.html');

let mainWindow: BrowserWindow | null = null;
let machine: TaskMachine | null = null;
let runner: ProcessRunner | null = null;

function applyCsp(): void {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [
          "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ],
      },
    });
  });
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 680,
    title: 'AgentGuard Studio · Agent 安全检测专家',
    backgroundColor: '#f6f8fb',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (e, url) => {
    if (!url.startsWith('file://')) e.preventDefault();
  });

  void mainWindow.loadFile(RENDERER_FILE);
}

app.whenReady().then(() => {
  const validation = loadRuleset(RULES_DIR);
  if (!validation.ok || !validation.ruleset) {
    dialog.showErrorBox('规则库校验失败，已阻止启动', validation.errors.join('\n'));
    app.quit();
    return;
  }

  applyCsp();
  const userDataDir = app.getPath('userData');
  try {
    loadPolicies(RULES_DIR, userDataDir);
  } catch (e) {
    dialog.showErrorBox('策略库校验失败，已阻止启动', (e as Error).message);
    app.quit();
    return;
  }
  runner = new ProcessRunner();
  machine = new TaskMachine({
    maxConcurrentTasks: 2,
    heartbeatTimeoutMs: 60_000,
    onEvent: () => undefined,
  });

  registerIpc({
    getWindow: () => mainWindow,
    userDataDir,
    version: app.getVersion(),
    machine,
    runner,
    ruleset: validation.ruleset,
    rulesDir: RULES_DIR,
    evidence: new EvidenceStore(userDataDir),
  });

  createWindow();
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

app.on('before-quit', () => {
  runner?.killAll();
  machine?.dispose();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
