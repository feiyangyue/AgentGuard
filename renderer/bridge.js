(function () {
  const api = window.agentGuard;
  if (!api) return;

  const SEV = {
    critical: ['严重', 'sev-crit'],
    high: ['高危', 'sev-high'],
    medium: ['中危', 'sev-mid'],
    low: ['低危', 'sev-low'],
    info: ['提示', 'tag-gray'],
  };
  let currentTaskId = null;
  let currentTask = null;

  function toProto(f) {
    const pair = SEV[f.severity] || SEV.info;
    const uri = (f.location && f.location.uri) || '.';
    const line = f.location && f.location.startLine ? ':' + f.location.startLine : '';
    return {
      id: f.id,
      sev: pair[0],
      sevCls: pair[1],
      rule: f.ruleId,
      title: f.title,
      agent: uri + line,
      owasp: (f.owasp || []).join(' / '),
      score: Math.round(f.score),
      time: f.timestamp,
      payload: f.evidence.snippet,
      response: f.judgeBasis,
      fixes: [f.suggestion],
      chain: [
        ['1', '目标与规则匹配', f.engine + ' · ' + f.ruleId],
        ['2', '定位证据', uri + line],
        ['3', '证据哈希', f.evidence.hash],
        ['4', '判定结论', f.judgeBasis],
      ],
    };
  }

  function applyFindings(list) {
    findings.length = 0;
    list.forEach((f) => findings.push(toProto(f)));
    renderFindings();
    const badge = document.getElementById('navRiskCount');
    if (badge) badge.textContent = String(findings.length);
  }

  function appendLog(text, level) {
    const log = document.getElementById('scanLog');
    if (!log) return;
    const cls = level === 'error' ? 'warn' : 'ok';
    const div = document.createElement('div');
    div.textContent = '[' + String(log.children.length + 1).padStart(2, '0') + '] ' + text + ' ';
    const tag = document.createElement('span');
    tag.className = cls;
    tag.textContent = level === 'error' ? 'ERR' : 'OK';
    div.appendChild(tag);
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }

  function setProgress(pct, stage) {
    const fill = document.getElementById('progFill');
    const p = document.getElementById('scanPct');
    const s = document.getElementById('scanStage');
    if (fill) fill.style.width = pct + '%';
    if (p) p.textContent = pct + '%';
    if (s) s.textContent = stage;
  }

  function renderLivePlan(task) {
    const steps = task.plan || [];
    const box = document.getElementById('planSteps');
    if (box && steps.length) {
      box.innerHTML = steps.map((s, i) => {
        const cls = s.status === 'done' ? 'done' : s.status === 'running' ? 'active' : 'done';
        const tag = s.status === 'done' ? '完成' : s.status === 'running' ? '运行中' : s.status === 'error' ? '失败' : '等待';
        return '<div class="step"><div class="step-idx ' + cls + '">' + (i + 1) + '</div>' +
          '<div class="step-body"><div class="step-title">' + esc(s.name) +
          '<span class="tag tag-ok">' + tag + '</span></div>' +
          '<div class="step-sub">' + esc(s.detail || '') + '</div></div></div>';
      }).join('');
    }
    const basis = document.getElementById('planBasis');
    if (basis && task.findings && task.findings.length) {
      basis.innerHTML = task.findings.slice(0, 6).map((f) =>
        '<div class="basis-box"><div class="bt">' + esc(f.title) +
        ' <span class="tag tag-blue">置信度 ' + Math.round(f.confidence * 100) + '%</span></div>' +
        '<div class="bd">' + esc(f.judgeBasis) + '<br>' + esc(f.evidence.snippet.slice(0, 120)) + '</div>' +
        '<div style="margin-top:5px"><span class="tag tag-teal">' + esc((f.owasp || []).join(' / ')) + '</span></div></div>'
      ).join('');
    }
    const sess = document.getElementById('planSession');
    if (sess) sess.textContent = task.id;
    const status = document.getElementById('planStatus');
    if (status) status.textContent = task.status;
  }

  async function handleEvent(ev) {
    if (!ev || !ev.taskId) return;
    if (ev.type === 'progress') {
      setProgress(ev.progress, (ev.plan || []).filter((s) => s.status === 'running').map((s) => s.name).join(' / ') || '执行中...');
      if (ev.plan && currentTask) currentTask.plan = ev.plan;
    } else if (ev.type === 'log') {
      appendLog(ev.entry.message, ev.entry.level);
    } else if (ev.type === 'done') {
      currentTask = ev.task;
      currentTaskId = ev.task.id;
      applyFindings(ev.task.findings || []);
      renderLivePlan(ev.task);
      setProgress(100, '体检完成：发现 ' + (ev.task.findings || []).length + ' 项风险，证据链已归档');
      const btn = document.getElementById('runScanBtn');
      if (btn) btn.disabled = false;
      const hint = document.getElementById('scanResultHint');
      if (hint) hint.textContent = '真实引擎结果 · 任务 ' + ev.task.id;
      toast('体检完成，发现 ' + (ev.task.findings || []).length + ' 项风险，点击条目查看证据链');
    } else if (ev.type === 'error' || ev.type === 'terminated') {
      currentTask = ev.task;
      appendLog(ev.error || '任务已终止', 'error');
      const btn = document.getElementById('runScanBtn');
      if (btn) btn.disabled = false;
      toast(ev.type === 'terminated' ? '任务已终止，终态后迟到事件已丢弃' : '体检失败：' + (ev.error || '未知错误'));
    }
  }

  function injectScanControls(status) {
    const grid = document.querySelector('#view-scan .config-grid');
    if (!grid || document.getElementById('agTarget')) return;
    const row = document.createElement('div');
    row.className = 'field';
    row.style.gridColumn = '1 / -1';
    row.style.padding = '10px 12px';
    row.style.border = '1px solid var(--line)';
    row.style.borderRadius = '8px';
    row.style.background = 'var(--surface-2)';
    row.innerHTML =
      '<label>真实本地扫描目标（P0 引擎总线）</label>' +
      '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
      '<input id="agTarget" type="text" placeholder="输入本地源码目录或文件路径" style="flex:1;min-width:260px;padding:7px 9px;border:1px solid var(--line-2);border-radius:6px;background:var(--surface);color:var(--text);font-size:12px">' +
      '<select id="agEngine" style="padding:7px 9px;border:1px solid var(--line-2);border-radius:6px;background:var(--surface);color:var(--text);font-size:12px"></select>' +
      '<button class="btn sm" id="agCfgBtn" type="button">引擎配置</button>' +
      '</div>' +
      '<div id="agCfgPanel" style="display:none;margin-top:8px;gap:8px;flex-wrap:wrap;align-items:center">' +
      '<input id="agRepo" type="text" placeholder="A.I.G 仓库路径（可选，开启真实 A.I.G 扫描）" style="flex:1;min-width:240px;padding:7px 9px;border:1px solid var(--line-2);border-radius:6px;background:var(--surface);color:var(--text);font-size:12px">' +
      '<input id="agKey" type="password" placeholder="LLM API Key（可选，留空自动降级纯规则）" style="flex:1;min-width:220px;padding:7px 9px;border:1px solid var(--line-2);border-radius:6px;background:var(--surface);color:var(--text);font-size:12px">' +
      '<button class="btn sm primary" id="agCfgSave" type="button">保存到系统钥匙串</button>' +
      '</div>' +
      '<div id="agStatusLine" style="font-size:11px;color:var(--text-3);margin-top:6px"></div>';
    grid.insertBefore(row, grid.firstChild);

    const sel = document.getElementById('agEngine');
    (status.engines || []).filter((e) => e.available).forEach((e) => {
      const opt = document.createElement('option');
      opt.value = e.id;
      opt.textContent = e.name + ' · ' + e.detail;
      sel.appendChild(opt);
    });
    const line = document.getElementById('agStatusLine');
    line.textContent = '规则库 ' + status.rulesVersion + '（' + status.ruleCount + ' 条） · 并发上限 ' +
      status.policy.maxConcurrentTasks + ' · 心跳 ' + (status.policy.heartbeatTimeoutMs / 1000) + 's · ' + status.attribution;

    document.getElementById('agCfgBtn').onclick = () => {
      const panel = document.getElementById('agCfgPanel');
      panel.style.display = panel.style.display === 'none' ? 'flex' : 'none';
    };
    document.getElementById('agCfgSave').onclick = async () => {
      const patch = { aigRepoPath: document.getElementById('agRepo').value.trim() };
      const key = document.getElementById('agKey').value.trim();
      if (key) patch.llmApiKey = key;
      const res = await api.configSet(patch);
      if (!res.ok) { toast('配置保存失败：' + res.error); return; }
      document.getElementById('agKey').value = '';
      toast('引擎配置已保存');
      const fresh = await api.status();
      sel.innerHTML = '';
      fresh.engines.filter((e) => e.available).forEach((e) => {
        const opt = document.createElement('option');
        opt.value = e.id; opt.textContent = e.name;
        sel.appendChild(opt);
      });
    };
  }

  window.startScan = async function () {
    go('scan');
    const target = (document.getElementById('agTarget')?.value || '').trim();
    if (!target) { toast('请先填写本地扫描目标路径'); document.getElementById('agTarget')?.focus(); return; }
    const engine = document.getElementById('agEngine')?.value || 'local-rules';
    const modes = [...document.querySelectorAll('#view-scan .mode')];
    const strength = modes.findIndex((m) => m.classList.contains('on')) === 0 ? 'quick'
      : modes.findIndex((m) => m.classList.contains('on')) === 2 ? 'deep' : 'standard';
    const btn = document.getElementById('runScanBtn');
    btn.disabled = true;
    document.getElementById('scanProgress').classList.add('show');
    document.getElementById('scanLog').innerHTML = '';
    setProgress(0, '提交任务至本地引擎总线...');
    try {
      const res = await api.taskStart({ target, engine, strength, includeMcp: true, includeSkill: true });
      if (!res.ok) { toast('启动失败：' + res.error); btn.disabled = false; return; }
      currentTaskId = res.task.id;
      currentTask = res.task;
      renderLivePlan(res.task);
      toast('任务已提交：' + res.task.id);
    } catch (e) {
      toast('IPC 调用失败：' + (e && e.message ? e.message : String(e)));
      btn.disabled = false;
    }
  };

  function injectExportButtons() {
    const actions = document.querySelector('#view-reports .actions');
    if (!actions || document.getElementById('agExportJson')) return;
    actions.innerHTML = '';
    [['json', '导出 JSON'], ['sarif', '导出 SARIF'], ['html', '导出 HTML']].forEach(([fmt, label]) => {
      const b = document.createElement('button');
      b.className = 'btn' + (fmt === 'html' ? ' primary' : '');
      b.id = 'agExport' + fmt.charAt(0).toUpperCase() + fmt.slice(1);
      b.textContent = label;
      b.onclick = async () => {
        if (!currentTaskId) { toast('请先完成一次真实体检'); return; }
        const res = await api.reportExport({ taskId: currentTaskId, format: fmt });
        toast(res.ok ? '已导出：' + res.filePath : '导出失败：' + res.error);
      };
      actions.appendChild(b);
    });
  }

  (async function init() {
    try {
      const status = await api.status();
      injectScanControls(status);
      injectExportButtons();
      const foot = document.querySelector('.sidebar-foot .sub');
      if (foot) foot.textContent = '本地规则库 ' + status.rulesVersion + '（' + status.ruleCount + ' 条） · 存证仅写本机 · API Key 由系统钥匙串加密';
      const cfg = await api.configGet();
      const repo = document.getElementById('agRepo');
      if (repo && cfg.aigRepoPath) repo.value = cfg.aigRepoPath;

      const tasks = await api.taskList();
      if (tasks.length) {
        const last = tasks.find((t) => t.status === 'done') || tasks[0];
        currentTaskId = last.id;
        currentTask = last;
        applyFindings(last.findings || []);
        renderLivePlan(last);
      }
      api.onTaskEvent(handleEvent);
    } catch (e) {
      console.error('AgentGuard bridge init failed', e);
    }
  })();

  window.agentGuardP0 = { handleEvent, applyFindings, renderLivePlan };
})();
