import { contextBridge, ipcRenderer } from 'electron';

/** Only whitelisted channels are reachable from the renderer. */
contextBridge.exposeInMainWorld('agentGuard', {
  status: () => ipcRenderer.invoke('app:status'),
  configGet: () => ipcRenderer.invoke('app:config:get'),
  configSet: (patch: unknown) => ipcRenderer.invoke('app:config:set', patch),
  taskList: () => ipcRenderer.invoke('task:list'),
  taskGet: (id: string) => ipcRenderer.invoke('task:get', id),
  taskStart: (options: unknown) => ipcRenderer.invoke('task:start', options),
  taskTerminate: (id: string) => ipcRenderer.invoke('task:terminate', id),
  findingsAll: () => ipcRenderer.invoke('findings:all'),
  rulesValidate: () => ipcRenderer.invoke('rules:validate'),
  evidenceVerify: () => ipcRenderer.invoke('evidence:verify'),
  reportExport: (payload: unknown) => ipcRenderer.invoke('report:export', payload),
  policyList: () => ipcRenderer.invoke('policy:list'),
  policyToggle: (payload: unknown) => ipcRenderer.invoke('policy:toggle', payload),
  policyGenerate: (payload: unknown) => ipcRenderer.invoke('policy:generate', payload),
  policyEvaluate: (taskId: string) => ipcRenderer.invoke('policy:evaluate', taskId),
  onTaskEvent: (callback: (event: unknown) => void) => {
    if (typeof callback !== 'function') return () => undefined;
    const listener = (_event: Electron.IpcRendererEvent, payload: unknown) => callback(payload);
    ipcRenderer.on('task:event', listener);
    return () => ipcRenderer.removeListener('task:event', listener);
  },
});
