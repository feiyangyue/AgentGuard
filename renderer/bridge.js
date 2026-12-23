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
  const findingMap = new Map();
  const ACTION = { allow: '放行', alert: '告警', block: '阻断', human_approval: '人工确认' };

  function toProto(f) {
    const pair = SEV[f.severity] || SEV.info;
    const uri = (f.location && f.location.uri) || '.';
    const line = f.location && f.location.startLine ? ':' + f.location.startLine : '';
    const reviewLabel = f.review === 'confirmed' ? '已确认' : f.review === 'needs_review' ? '待复核' : '误报';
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
      response: f.evidence.response || f.judgeBasis,
      confidence: f.confidence,
      review: reviewLabel,
      judgeBasis: f.judgeBasis,
      fixes: [f.suggestion],
      chain: [
        ['1', '目标与规则匹配', f.engine + ' · ' + f.ruleId],
        ['2', '定位证据', uri + line],
        ['3', '证据哈希', f.evidence.hash],
        ['4', 'Reviewer 判定', reviewLabel + ' · 置信度 ' + Math.round((f.confidence || 0) * 100) + '%'],
        ['5', '判定依据', f.judgeBasis],
      ],
    };
  }

  function applyFindings(list) {
    findings.length = 0;
    findingMap.clear();
    list.forEach((f) => {
      const p = toProto(f);
      findings.push(p);
      findingMap.set(p.id, p);
    });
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
        ' <span class="tag tag-blue">置信度 ' + Math.round(f.confidence * 100) + '%</span>' +
        ' <span class="tag ' + (f.review === 'confirmed' ? 'tag-ok' : 'tag-blue') + '">' +
        (f.review === 'confirmed' ? 'Reviewer 已确认' : f.review === 'needs_review' ? '待人工复核' : '误报') + '</span></div>' +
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

  const INPUT_STYLE = 'padding:7px 9px;border:1px solid var(--line-2);border-radius:6px;background:var(--surface);color:var(--text);font-size:12px';

  function refreshEngineOptions(fresh) {
    const sel = document.getElementById('agEngine');
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = '';
    (fresh.engines || []).forEach((e) => {
      const opt = document.createElement('option');
      opt.value = e.id;
      opt.disabled = !e.available;
      opt.textContent = e.name + (e.available ? '' : '（需配置）');
      sel.appendChild(opt);
    });
    if (prev && (fresh.engines || []).some((e) => e.id === prev && e.available)) sel.value = prev;
    const line = document.getElementById('agStatusLine');
    if (line) line.textContent = '规则库 ' + fresh.rulesVersion + '（' + fresh.ruleCount + ' 条） · 并发上限 ' +
      fresh.policy.maxConcurrentTasks + ' · 单目标 RPS≤' + fresh.policy.maxTargetRps + ' · 心跳 ' +
      (fresh.policy.heartbeatTimeoutMs / 1000) + 's · ' + fresh.attribution;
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
      '<label>真实本地扫描目标（P1 引擎总线 · A.I.G 引擎接入）</label>' +
      '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
      '<input id="agTarget" type="text" placeholder="输入本地源码目录或文件路径" style="flex:1;min-width:260px;' + INPUT_STYLE + '">' +
      '<select id="agEngine" style="' + INPUT_STYLE + '"></select>' +
      '<button class="btn sm" id="agCfgBtn" type="button">引擎配置</button>' +
      '</div>' +
      '<div id="agCfgPanel" style="display:none;margin-top:8px;gap:8px;flex-wrap:wrap;align-items:center">' +
      '<input id="agRepo" type="text" placeholder="A.I.G 仓库路径（如 D:/code/gitbub/AI-Infra-Guard）" style="flex:1;min-width:260px;' + INPUT_STYLE + '">' +
      '<input id="agKey" type="password" placeholder="扫描模型 API Key（可选，留空降级纯规则）" style="flex:1;min-width:210px;' + INPUT_STYLE + '">' +
      '<input id="agModel" type="text" placeholder="扫描模型名（可选）" style="flex:1;min-width:180px;' + INPUT_STYLE + '">' +
      '<input id="agTargetUrl" type="text" placeholder="目标模型 Base URL（模型红队必填）" style="flex:1;min-width:220px;' + INPUT_STYLE + '">' +
      '<input id="agTargetModel" type="text" placeholder="目标模型名（模型红队必填）" style="flex:1;min-width:170px;' + INPUT_STYLE + '">' +
      '<input id="agTargetKey" type="password" placeholder="目标模型 API Key（模型红队必填）" style="flex:1;min-width:210px;' + INPUT_STYLE + '">' +
      '<input id="agProvider" type="text" placeholder="agent_provider YAML（可选，在线 Agent 测试）" style="flex:1;min-width:240px;' + INPUT_STYLE + '">' +
      '<button class="btn sm primary" id="agCfgSave" type="button">保存到系统钥匙串</button>' +
      '</div>' +
      '<div id="agStatusLine" style="font-size:11px;color:var(--text-3);margin-top:6px"></div>';
    grid.insertBefore(row, grid.firstChild);
    refreshEngineOptions(status);

    document.getElementById('agCfgBtn').onclick = () => {
      const panel = document.getElementById('agCfgPanel');
      panel.style.display = panel.style.display === 'none' ? 'flex' : 'none';
    };
    document.getElementById('agCfgSave').onclick = async () => {
      const patch = {
        aigRepoPath: document.getElementById('agRepo').value.trim(),
        llmModel: document.getElementById('agModel').value.trim(),
        targetBaseUrl: document.getElementById('agTargetUrl').value.trim(),
        targetModel: document.getElementById('agTargetModel').value.trim(),
        agentProvider: document.getElementById('agProvider').value.trim(),
      };
      const key = document.getElementById('agKey').value.trim();
      const targetKey = document.getElementById('agTargetKey').value.trim();
      if (key) patch.llmApiKey = key;
      if (targetKey) patch.targetApiKey = targetKey;
      const res = await api.configSet(patch);
      if (!res.ok) { toast('配置保存失败：' + res.error); return; }
      document.getElementById('agKey').value = '';
      document.getElementById('agTargetKey').value = '';
      toast('引擎配置已保存');
      refreshEngineOptions(await api.status());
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

  async function renderLivePolicies() {
    const box = document.getElementById('policyList');
    if (!box) return;
    const set = await api.policyList();
    const list = (set && set.policies) || [];
    const enabled = list.filter((p) => p.enabled).length;
    const hint = document.querySelector('#view-policies .card-head .hint');
    if (hint) hint.textContent = enabled + ' 条启用 / ' + (list.length - enabled) + ' 条停用 · 版本 ' + (set.version || '1.0.0');
    box.innerHTML = list.map((p) => {
      const cls = p.action === 'block' ? 'sev-crit' : p.action === 'human_approval' ? 'sev-high' : p.action === 'alert' ? 'sev-mid' : 'tag-ok';
      const matchText = [
        p.match.severities && '等级 ' + p.match.severities.join('/'),
        p.match.ruleIds && '规则 ' + p.match.ruleIds.join(','),
        p.match.owasp && 'OWASP ' + p.match.owasp.join(','),
        p.match.keywords && '关键字 ' + p.match.keywords.join(','),
      ].filter(Boolean).join(' · ');
      return '<div class="policy-row" style="display:flex;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--line)">' +
        '<span class="mono" style="color:var(--text-3);font-size:11px">' + esc(p.id) + '</span>' +
        '<div class="policy-info"><div class="policy-name">' + esc(p.name) +
        '<span class="tag ' + cls + '">' + (ACTION[p.action] || esc(p.action)) + '</span></div>' +
        '<div class="policy-desc">' + esc(p.reason || matchText) + (p.reference ? ' · ' + esc(p.reference) : '') + '</div></div>' +
        '<label style="display:flex;align-items:center;gap:5px;font-size:11px;color:var(--text-3);cursor:pointer">' +
        '<input type="checkbox" data-policy="' + esc(p.id) + '" ' + (p.enabled ? 'checked' : '') + '>启用</label></div>';
    }).join('');
    box.querySelectorAll('input[data-policy]').forEach((cb) => {
      cb.onchange = async () => {
        const res = await api.policyToggle({ id: cb.dataset.policy, enabled: cb.checked });
        if (!res.ok) { cb.checked = !cb.checked; toast('策略切换失败：' + res.error); return; }
        toast('策略 ' + cb.dataset.policy + ' 已' + (cb.checked ? '启用' : '停用'));
      };
    });
  }

  function bindDrawerEnhancements() {
    const foot = document.querySelector('.drawer-foot');
    if (foot) {
      const btns = foot.querySelectorAll('button');
      const genBtn = btns[btns.length - 1];
      if (genBtn) genBtn.onclick = async () => {
        const f = typeof currentFinding !== 'undefined' ? currentFinding : null;
        if (!f || !findingMap.has(f.id)) { toast('请先打开一次真实体检的风险详情'); return; }
        if (!currentTaskId) { toast('请先完成一次真实体检'); return; }
        const res = await api.policyGenerate({ taskId: currentTaskId, findingId: f.id });
        toast(res.ok ? '已生成阻断策略 ' + res.policy.id + ' 并写入策略中心' : '生成失败：' + res.error);
        if (res.ok) renderLivePolicies();
      };
    }
    document.getElementById('drawerTabs')?.addEventListener('click', () => {
      const f = typeof currentFinding !== 'undefined' ? currentFinding : null;
      if (!f || !findingMap.has(f.id)) return;
      const box = document.getElementById('dContent');
      if (!box) return;
      const active = document.querySelector('.tab.on');
      if (active && active.dataset.tab === 'basis') {
        box.innerHTML = '<div class="basis-box"><div class="bt">Reviewer 复核结论 <span class="tag tag-ok">' +
          esc(f.review || '已确认') + '</span></div><div class="bd">' + esc(f.judgeBasis || '') + '</div></div>' +
          '<div class="basis-box"><div class="bt">命中规则与置信度</div><div class="bd">规则 <span class="mono">' +
          esc(f.rule) + '</span> · 置信度 <b>' + Math.round((f.confidence || 0) * 100) +
          '%</b> · 引擎结果经复核与策略判定后归档</div></div>';
      }
    });
  }

  (async function init() {
    try {
      const status = await api.status();
      injectScanControls(status);
      injectExportButtons();
      window.renderPolicies = renderLivePolicies;
      await renderLivePolicies();
      bindDrawerEnhancements();
      const foot = document.querySelector('.sidebar-foot .sub');
      if (foot) foot.textContent = '本地规则库 ' + status.rulesVersion + '（' + status.ruleCount + ' 条） · 存证仅写本机 · API Key 由系统钥匙串加密';
      const cfg = await api.configGet();
      const fill = { agRepo: cfg.aigRepoPath, agModel: cfg.llmModel, agTargetUrl: cfg.targetBaseUrl, agTargetModel: cfg.targetModel, agProvider: cfg.agentProvider };
      Object.entries(fill).forEach(([id, v]) => { const el = document.getElementById(id); if (el && v) el.value = v; });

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

  window.agentGuardP1 = { handleEvent, applyFindings, renderLivePlan, renderLivePolicies };
})();
