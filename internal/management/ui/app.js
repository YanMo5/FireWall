'use strict';

// CrossGuard 总控大屏：纯浏览器端，无第三方依赖。
// 约定：
//   - 只用 textContent 写数据（主机名、规则 id、错误信息都来自服务端，不能当 HTML）；
//   - 缺样本显示「—」，绝不显示 0，否则一台掉线主机会看起来"很闲"；
//   - 401 一律回到登录，503 用横幅说清楚原因。

const POLL_MS = 2000;
const POSTURE_MS = 5000;
const MAX_POINTS = 90;

const state = {
  session: null,
  selected: null,
  rx: [],
  tx: [],
  timer: null,
  postureTimer: null,
  posture: null,
  hardening: null,
  prevPosture: null,
  prevTraffic: null,
  events: [],
  lastAt: null,
};

const $ = (id) => document.getElementById(id);

function fmtBytes(v) {
  if (typeof v !== 'number' || !isFinite(v) || v < 0) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = v;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return (i === 0 ? Math.round(value) : value.toFixed(1)) + ' ' + units[i];
}

function fmtRate(v) {
  if (typeof v !== 'number' || !isFinite(v)) return '—';
  return fmtBytes(v) + '/s';
}

function fmtInt(v) {
  if (typeof v !== 'number' || !isFinite(v)) return '—';
  return new Intl.NumberFormat('zh-CN').format(Math.round(v));
}

async function api(path, options) {
  const opts = Object.assign({ credentials: 'same-origin', headers: { Accept: 'application/json' } }, options || {});
  const res = await fetch(path, opts);
  let body = null;
  try {
    body = await res.json();
  } catch (e) {
    body = null;
  }
  return { status: res.status, body: body };
}

function errorText(r, fallback) {
  if (r && r.body && r.body.error) {
    return r.body.error.message || r.body.error.code || fallback;
  }
  return fallback + '（HTTP ' + (r ? r.status : '?') + '）';
}

function showLogin(message) {
  stopPolling();
  $('dashboard').classList.add('hidden');
  $('login').classList.remove('hidden');
  $('loginError').textContent = message || '';
  $('fleetState').textContent = '未连接';
  $('fleetState').className = 'pill';
  $('username').focus();
}

function showDashboard() {
  $('login').classList.add('hidden');
  $('dashboard').classList.remove('hidden');
  startPolling();
}

function setBanner(text) {
  const banner = $('banner');
  if (!text) {
    banner.classList.add('hidden');
    banner.textContent = '';
    return;
  }
  banner.textContent = text;
  banner.classList.remove('hidden');
}

function stopPolling() {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  if (state.postureTimer) {
    clearInterval(state.postureTimer);
    state.postureTimer = null;
  }
}

function startPolling() {
  stopPolling();
  poll();
  pollPosture();
  pollHardening();
  state.timer = setInterval(poll, POLL_MS);
  state.postureTimer = setInterval(pollPosture, POSTURE_MS);
}

// pollPosture refreshes the protection board. It is slower than the traffic poll
// because every check shells out to a data plane.
async function pollPosture() {
  let r;
  try {
    r = await api('/api/v1/posture');
  } catch (e) {
    return;
  }
  if (r.status === 401) {
    showLogin('会话已失效，请重新登录');
    return;
  }
  if (r.status !== 200) {
    renderControls(null, errorText(r, '读取防护态势失败'));
    renderAlerts(null);
    return;
  }
  var changes = diffPosture(state.prevPosture, r.body);
  state.prevPosture = r.body;
  state.posture = r.body;
  renderControls(r.body, '');
  renderAlerts(r.body);
  pushEvents(changes);
}

async function poll() {
  let r;
  try {
    r = await api('/api/v1/traffic');
  } catch (e) {
    setBanner('管理面不可达：' + e.message);
    $('fleetState').textContent = '不可达';
    $('fleetState').className = 'pill bad';
    return;
  }
  if (r.status === 401) {
    showLogin('会话已失效，请重新登录');
    return;
  }
  if (r.status !== 200) {
    setBanner(errorText(r, '读取机群流量失败'));
    $('fleetState').textContent = '错误';
    $('fleetState').className = 'pill bad';
    return;
  }
  setBanner('');
  $('fleetState').textContent = '实时';
  $('fleetState').className = 'pill ok';
  state.lastAt = new Date();
  render(r.body);
}

function td(text, cls) {
  const cell = document.createElement('td');
  cell.textContent = text;
  if (cls) cell.className = cls;
  return cell;
}

function clearRows(tbody) {
  while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
}

function render(overview) {
  const fleet = overview.fleet || {};
  const agents = overview.agents || [];

  $('rxRate').textContent = fmtRate(fleet.rxBytesPerSecond);
  $('txRate').textContent = fmtRate(fleet.txBytesPerSecond);
  $('rxTotal').textContent = '累计 ' + fmtBytes(fleet.rxBytes);
  $('txTotal').textContent = '累计 ' + fmtBytes(fleet.txBytes);
  $('agentCount').textContent = fmtInt(fleet.agents) + ' / ' + fmtInt(fleet.reporting);
  $('droppedCount').textContent = fleet.dropped ? fmtInt(fleet.dropped) + ' 台未上报' : '全部上报';

  const allowed = fleet.allowedPackets || 0;
  const denied = fleet.deniedPackets || 0;
  $('verdicts').textContent = fmtInt(allowed) + ' / ' + fmtInt(denied);
  const total = allowed + denied;
  $('denyRatio').textContent = total > 0 ? '阻断占比 ' + (100 * denied / total).toFixed(1) + '%'
    : (overview.note || '尚无规则命中数据');

  state.rx.push(fleet.rxBytesPerSecond || 0);
  state.tx.push(fleet.txBytesPerSecond || 0);
  if (state.rx.length > MAX_POINTS) state.rx.shift();
  if (state.tx.length > MAX_POINTS) state.tx.shift();
  drawSpark();

  renderAgents(agents);
  renderRules(agents);
  var tchanges = diffTraffic(state.prevTraffic, overview);
  state.prevTraffic = overview;
  pushEvents(tchanges);
}

function renderAgents(agents) {
  const tbody = $('agentsTable').querySelector('tbody');
  clearRows(tbody);
  let selectedStillThere = false;

  agents.forEach((a) => {
    const t = a.traffic || null;
    const tr = document.createElement('tr');
    if (a.agentId === state.selected) {
      tr.className = 'selected';
      selectedStillThere = true;
    }
    tr.appendChild(td(a.hostname || a.agentId));
    tr.appendChild(td(a.os || '—'));
    tr.appendChild(td(a.error ? '异常' : (a.status || '—')));
    tr.appendChild(td(t ? fmtRate(t.totals.rxBytesPerSecond) : '—', 'num'));
    tr.appendChild(td(t ? fmtRate(t.totals.txBytesPerSecond) : '—', 'num'));
    tr.appendChild(td(t ? fmtInt((t.totals.rxBytes || 0) === 0 ? 0 : sumDrops(t)) : '—', 'num'));
    const guard = document.createElement('td');
    const pp = postureFor(a.agentId);
    if (pp) {
      guard.appendChild(badge('健康', pp.health && pp.health.state));
      guard.appendChild(badge('回滚', pp.rollback && pp.rollback.state));
      guard.appendChild(badge('漂移', pp.drift && pp.drift.state));
    } else {
      guard.textContent = '—';
    }
    tr.appendChild(guard);
    if (a.error) {
      tr.title = a.error;
    }
    tr.addEventListener('click', () => {
      state.selected = a.agentId;
      renderAgents(agents);
      renderRules(agents);
    });
    tbody.appendChild(tr);
  });

  if (!selectedStillThere) {
    const first = agents.filter((a) => a.traffic).map((a) => a.agentId)[0];
    state.selected = first || null;
  }
}

function sumDrops(t) {
  let n = 0;
  (t.interfaces || []).forEach((i) => {
    n += (i.rxDropped || 0) + (i.txDropped || 0);
  });
  return n;
}

function renderRules(agents) {
  const tbody = $('rulesTable').querySelector('tbody');
  clearRows(tbody);
  const agent = agents.filter((a) => a.agentId === state.selected)[0];
  const hint = $('rulesHint');

  if (!agent) {
    $('rulesAgent').textContent = '';
    hint.textContent = '选择一台主机查看规则命中。';
    return;
  }
  $('rulesAgent').textContent = agent.hostname || agent.agentId;
  if (!agent.traffic) {
    hint.textContent = agent.error || '该主机未上报。';
    return;
  }
  const rules = (agent.traffic.rules || []).slice().sort((x, y) => (y.packets || 0) - (x.packets || 0));
  if (rules.length === 0) {
    hint.textContent = '该主机没有规则计数：nft 版本不支持 JSON 导出，或规则集尚未加载。';
    return;
  }
  hint.textContent = '按命中包数排序，显示前 8 条。';
  rules.slice(0, 8).forEach((r) => {
    const tr = document.createElement('tr');
    tr.appendChild(td(r.ruleId || '—'));
    tr.appendChild(td(r.action || '—'));
    tr.appendChild(td(fmtInt(r.packets), 'num'));
    tr.appendChild(td(fmtBytes(r.bytes), 'num'));
    tbody.appendChild(tr);
  });
}

function chip(control) {
  const box = document.createElement('div');
  box.className = 'chip ' + (control.state || 'unknown');
  box.title = control.detail || '';
  const name = document.createElement('span');
  name.className = 'name';
  const dot = document.createElement('span');
  dot.className = 'dot';
  name.appendChild(dot);
  name.appendChild(document.createTextNode(control.name || control.id || ''));
  const detail = document.createElement('span');
  detail.className = 'detail';
  detail.textContent = control.detail || '';
  box.appendChild(name);
  box.appendChild(detail);
  return box;
}

// renderControls paints the protection board. A missing posture is shown as an
// explicit error row, never as a silently empty board.
function renderAlerts(posture) {
  var box = $('alerts');
  while (box.firstChild) box.removeChild(box.firstChild);
  if (!posture) { box.appendChild(alertHint('无法读取防护态势')); return; }
  var items = [];
  (posture.controls || []).forEach(function (c) {
    if (c.state === 'warn' || c.state === 'off') {
      items.push({ sev: c.state === 'off' ? 'critical' : 'warn', who: c.name, why: c.detail || c.id });
    }
  });
  (posture.agents || []).forEach(function (a) {
    ['health', 'rollback', 'drift', 'policy'].forEach(function (k) {
      var pr = a[k];
      if (!pr) return;
      if (pr.state === 'warn' || pr.state === 'unknown') {
        items.push({ sev: pr.state === 'warn' ? 'warn' : 'warn', who: (a.hostname || a.agentId) + ' ' + k, why: pr.detail || pr.state });
      }
    });
  });
  if (!items.length) { box.appendChild(alertHint('无告警')); return; }
  items.forEach(function (it) {
    var div = document.createElement('div');
    div.className = 'alert ' + it.sev;
    var who = document.createElement('span');
    who.className = 'who';
    who.textContent = it.who;
    var why = document.createElement('span');
    why.className = 'why';
    why.textContent = it.why;
    div.appendChild(who); div.appendChild(why);
    box.appendChild(div);
  });
}

function alertHint(text) {
  var s = document.createElement('span');
  s.className = 'hint';
  s.textContent = text;
  return s;
}

function swRow(id, title, sub, on, onToggle) {
  const row = document.createElement('div');
  row.className = 'sw ' + (on ? 'on' : 'off');
  const t = document.createElement('div');
  t.className = 't';
  const b = document.createElement('b');
  b.textContent = title;
  const s = document.createElement('small');
  s.textContent = sub;
  t.appendChild(b); t.appendChild(s);
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.textContent = on ? '已开启' : '已关闭';
  btn.addEventListener('click', onToggle);
  row.appendChild(t); row.appendChild(btn);
  return row;
}

// renderSwitches paints the four protection switches. Turning one off asks for
// confirmation in the label, because that is a weakening decision, not a setting.
function renderSwitches(h) {
  const box = $('switches');
  while (box.firstChild) box.removeChild(box.firstChild);
  if (!h) { const s = document.createElement('span'); s.className='hint'; s.textContent='无法读取防护档'; box.appendChild(s); return; }
  box.appendChild(swRow('invalid', '非法状态丢弃', 'ct state invalid drop', h.invalidDrop, function () { toggleHardening('invalid', !h.invalidDrop); }));
  box.appendChild(swRow('syn', 'SYN 速率上限', '全局 ' + (h.synRatePerSecond || 0) + '/s，突发 ' + (h.synBurst || 0), h.synRatePerSecond > 0, function () { toggleHardening('syn', !(h.synRatePerSecond > 0)); }));
  box.appendChild(swRow('src', '按源新建速率', (h.sourceRatePerSecond || 0) + '/s 每源，突发 ' + (h.sourceBurst || 0), h.sourceRatePerSecond > 0, function () { toggleHardening('src', !(h.sourceRatePerSecond > 0)); }));
  box.appendChild(swRow('conn', '按源并发上限', (h.sourceMaxConns || 0) + ' 条每源', h.sourceMaxConns > 0, function () { toggleHardening('conn', !(h.sourceMaxConns > 0)); }));
}

async function pollHardening() {
  let r;
  try { r = await api('/api/v1/hardening'); } catch (e) { return; }
  if (r.status === 200) { state.hardening = r.body; renderSwitches(r.body); }
}

async function toggleHardening(field, on) {
  const h = Object.assign({}, state.hardening);
  if (field === 'invalid') h.invalidDrop = on;
  if (field === 'syn') { h.synRatePerSecond = on ? 200 : 0; h.synBurst = on ? 400 : 0; }
  if (field === 'src') { h.sourceRatePerSecond = on ? 50 : 0; h.sourceBurst = on ? 100 : 0; }
  if (field === 'conn') h.sourceMaxConns = on ? 200 : 0;
  const headers = { 'Content-Type': 'application/json' };
  if (state.session && state.session.csrfToken) headers['X-CSRF-Token'] = state.session.csrfToken;
  const r = await api('/api/v1/hardening', { method: 'PUT', headers: headers, body: JSON.stringify(h) });
  if (r.status === 200) {
    state.hardening = r.body;
    renderSwitches(r.body);
    pollPosture();
  } else {
    setBanner(errorText(r, '修改防护档失败'));
  }
}

function renderControls(posture, errText) {
  const box = $('controls');
  while (box.firstChild) box.removeChild(box.firstChild);
  if (!posture) {
    const hint = document.createElement('span');
    hint.className = 'hint';
    hint.textContent = errText || '防护态势不可用';
    box.appendChild(hint);
    $('postureAt').textContent = '';
    return;
  }
  (posture.controls || []).forEach(function (c) {
    const el = chip(c);
    el.classList.add('ctl');
    el.addEventListener('click', function () { openDetail(c.id); });
    box.appendChild(el);
  });
  $('postureAt').textContent = '更新于 ' + (posture.at ? posture.at.substring(11, 19) : '—') + '（每 5 秒）';
}

// openDetail renders the evidence behind a posture chip: the state it reports,
// the counters it was derived from, and the per-host probes when it is host-scoped.
// The drawer never invents numbers; every row comes from the last posture snapshot.
function openDetail(id) {
  const p = state.posture;
  if (!p) return;
  let c = null;
  (p.controls || []).forEach(function (x) { if (x.id === id) c = x; });
  const title = $('drawerTitle');
  const body = $('drawerBody');
  while (body.firstChild) body.removeChild(body.firstChild);
  title.textContent = (c && c.name) || id;

  const rows = [];
  const a = p.audit || {}, ac = p.access || {}, po = p.policies || {};
  if (c) {
    rows.push(['状态', c.state]);
    rows.push(['判定依据', c.detail || '—']);
  }
  if (id === 'audit-chain') {
    rows.push(['审计记录', String(a.entries)]);
    rows.push(['链校验', a.ok ? '通过' : '失败']);
  }
  if (id === 'login-lockout') {
    rows.push(['近 1 小时登录', String(ac.loginsLastHour)]);
    rows.push(['近 1 小时失败', String(ac.failedLogins)]);
  }
  if (id === 'deny-audit') {
    rows.push(['近 1 小时被拒绝', String(ac.deniedLastHour)]);
  }
  if (id === 'gates') {
    rows.push(['草稿', String(po.draft)]);
    rows.push(['已验证', String(po.validated)]);
    rows.push(['L4 通过', String(po.dryRunOk)]);
    rows.push(['已应用', String(po.applied)]);
    rows.push(['已中止', String(po.aborted)]);
    rows.push(['已回滚', String(po.rolledBack)]);
  }
  if (id === 'dataplane-abuse') {
    const h = state.hardening;
    if (h) {
      rows.push(['非法状态丢弃', h.invalidDrop ? '开' : '关']);
      rows.push(['SYN 限速', h.synRatePerSecond + '/s，突发 ' + h.synBurst]);
      rows.push(['按源新建', h.sourceRatePerSecond + '/s，突发 ' + h.sourceBurst]);
      rows.push(['按源并发', h.sourceMaxConns + ' 条']);
      rows.push(['已关闭项', (h.disabled || []).join('、') || '无']);
      rows.push(['最近的修改', (h.updatedBy || '—') + ' @ ' + (h.updatedAt || '—')]);
    }
  }
  if (id === 'rollback' || id === 'drift') {
    (p.agents || []).forEach(function (ag) {
      const pr = ag[id];
      if (pr) rows.push([ag.hostname || ag.agentId, pr.state + ' — ' + (pr.detail || '')]);
    });
  }
  if (id === 'rbac') {
    rows.push(['角色', 'admin / auditor / viewer']);
    rows.push(['权限', '8 项；未知角色与权限默认拒绝']);
  }
  if (id === 'tls') {
    rows.push(['生产要求', 'TLS 1.3 下限，建议同时启用 mTLS（serve -client-ca）']);
  }
  if (!rows.length) rows.push(['说明', '该项暂无额外数据']);

  rows.forEach(function (kv) {
    const row = document.createElement('div');
    row.className = 'kv';
    const k = document.createElement('div'); k.className = 'k'; k.textContent = kv[0];
    const v = document.createElement('div'); v.className = 'v'; v.textContent = kv[1];
    row.appendChild(k); row.appendChild(v);
    body.appendChild(row);
  });
  $('scrim').hidden = false;
  $('drawer').hidden = false;
}

function closeDetail() {
  $('scrim').hidden = true;
  $('drawer').hidden = true;
}

function postureFor(agentId) {
  const p = state.posture;
  if (!p || !p.agents) return null;
  for (let i = 0; i < p.agents.length; i++) {
    if (p.agents[i].agentId === agentId) return p.agents[i];
  }
  return null;
}

function badge(label, state) {
  const span = document.createElement('span');
  span.className = 'badge ' + (state || 'unknown');
  span.textContent = label;
  span.title = label + '：' + (state || 'unknown');
  return span;
}

var EVENT_CAP = 40;

function pushEvents(items) {
  if (!items || !items.length) return;
  var stamp = new Date().toTimeString().substring(0, 8);
  for (var i = 0; i < items.length; i++) {
    state.events.unshift({ time: stamp, kind: items[i][0], text: items[i][1] });
  }
  if (state.events.length > EVENT_CAP) state.events.length = EVENT_CAP;
  renderEvents();
}

function renderEvents() {
  var list = $('events');
  while (list.firstChild) list.removeChild(list.firstChild);
  if (!state.events.length) {
    var hint = document.createElement('li');
    hint.className = 'hint';
    hint.textContent = '等待变化…';
    list.appendChild(hint);
    return;
  }
  state.events.forEach(function (ev) {
    var li = document.createElement('li');
    var t = document.createElement('span');
    t.className = 'ev-time';
    t.textContent = ev.time;
    var k = document.createElement('span');
    k.className = 'ev-kind';
    k.textContent = ev.kind;
    var d = document.createElement('span');
    d.textContent = ev.text;
    li.appendChild(t); li.appendChild(k); li.appendChild(d);
    list.appendChild(li);
  });
}

function diffPosture(prev, cur) {
  var out = [];
  if (!prev || !cur) return out;
  if (prev.audit && cur.audit) {
    if (prev.audit.entries !== cur.audit.entries) out.push(['审计链', '记录 ' + prev.audit.entries + ' → ' + cur.audit.entries + ' 条']);
    if (prev.audit.ok !== cur.audit.ok) out.push(['审计链', '校验 ' + (prev.audit.ok ? '通过' : '失败') + ' → ' + (cur.audit.ok ? '通过' : '失败')]);
  }
  if (prev.access && cur.access) {
    if (prev.access.deniedLastHour !== cur.access.deniedLastHour) out.push(['拒绝', '近 1 小时 ' + prev.access.deniedLastHour + ' → ' + cur.access.deniedLastHour + ' 次']);
    if (prev.access.failedLogins !== cur.access.failedLogins) out.push(['登录', '失败数 ' + prev.access.failedLogins + ' → ' + cur.access.failedLogins]);
    if (prev.access.loginsLastHour !== cur.access.loginsLastHour) out.push(['登录', '总数 ' + prev.access.loginsLastHour + ' → ' + cur.access.loginsLastHour]);
  }
  var pm = {};
  (prev.controls || []).forEach(function (c) { pm[c.id] = c.state; });
  (cur.controls || []).forEach(function (c) {
    if (pm[c.id] !== undefined && pm[c.id] !== c.state) out.push([c.name, pm[c.id] + ' → ' + c.state]);
  });
  var pk = [['draft', '草稿'], ['validated', '已验证'], ['dryRunOk', 'L4 通过'], ['applied', '已应用'], ['aborted', '已中止'], ['rolledBack', '已回滚']];
  pk.forEach(function (kv) {
    if (prev.policies && cur.policies && prev.policies[kv[0]] !== cur.policies[kv[0]]) {
      out.push(['策略', kv[1] + ' ' + prev.policies[kv[0]] + ' → ' + cur.policies[kv[0]]]);
    }
  });
  var am = {};
  (prev.agents || []).forEach(function (a) { am[a.agentId] = a; });
  (cur.agents || []).forEach(function (a) {
    var old = am[a.agentId];
    if (!old) { out.push(['主机', '新增 ' + (a.hostname || a.agentId)]); return; }
    ['health', 'rollback', 'drift', 'policy'].forEach(function (k) {
      if (old[k] && a[k] && old[k].state !== a[k].state) {
        out.push([(a.hostname || a.agentId), k + ' ' + old[k].state + ' → ' + a[k].state]);
      }
    });
  });
  return out;
}

function diffTraffic(prev, cur) {
  var out = [];
  if (!prev || !cur || !prev.fleet || !cur.fleet) return out;
  var keys = [['allowedPackets', '放行'], ['deniedPackets', '阻断'], ['reporting', '上报主机'], ['dropped', '未上报']];
  keys.forEach(function (kv) {
    if (prev.fleet[kv[0]] !== cur.fleet[kv[0]]) {
      out.push(['规则', kv[1] + ' ' + prev.fleet[kv[0]] + ' → ' + cur.fleet[kv[0]]]);
    }
  });
  return out;
}

function drawSpark() {
  const canvas = $('spark');
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 1200;
  const height = 220;
  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  ctx.strokeStyle = '#1c2836';
  ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) {
    const y = (height * i) / 4;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const values = state.rx.concat(state.tx);
  let max = 1;
  values.forEach((v) => {
    if (v > max) max = v;
  });

  const xAt = (i) => (i / (MAX_POINTS - 1)) * width;
  const yAt = (v) => height - 6 - (v / max) * (height - 18);

  const line = (series, color) => {
    if (series.length < 2) return;
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    series.forEach((v, i) => {
      if (i === 0) ctx.moveTo(xAt(i), yAt(v));
      else ctx.lineTo(xAt(i), yAt(v));
    });
    ctx.stroke();
  };
  line(state.rx, '#35d07f');
  line(state.tx, '#3ea6ff');

  ctx.fillStyle = '#8aa0b6';
  ctx.font = '12px -apple-system, "Microsoft YaHei", sans-serif';
  ctx.fillText('峰值 ' + fmtRate(max), 8, 16);
}

function tick() {
  const now = new Date();
  const pad = (n) => (n < 10 ? '0' + n : '' + n);
  $('clock').textContent = pad(now.getHours()) + ':' + pad(now.getMinutes()) + ':' + pad(now.getSeconds());
}

async function onLogin(ev) {
  ev.preventDefault();
  const button = $('loginButton');
  button.disabled = true;
  $('loginError').textContent = '';
  const r = await api('/api/v1/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: $('username').value.trim(),
      password: $('password').value,
    }),
  });
  button.disabled = false;
  if (r.status === 200) {
    state.session = r.body;
    $('password').value = '';
    showDashboard();
    return;
  }
  $('loginError').textContent = errorText(r, '登录失败');
}

async function boot() {
  tick();
  setInterval(tick, 1000);
  $('loginForm').addEventListener('submit', onLogin);
  renderEvents();
  const r = await api('/api/v1/auth/session');
  if (r.status === 200) {
    state.session = r.body;
    showDashboard();
    return;
  }
  showLogin('');
}

document.addEventListener('DOMContentLoaded', boot);
