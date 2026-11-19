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
    return;
  }
  state.posture = r.body;
  renderControls(r.body, '');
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
    box.appendChild(chip(c));
  });
  $('postureAt').textContent = '更新于 ' + (posture.at ? posture.at.substring(11, 19) : '—') + '（每 5 秒）';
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
  const r = await api('/api/v1/auth/session');
  if (r.status === 200) {
    state.session = r.body;
    showDashboard();
    return;
  }
  showLogin('');
}

document.addEventListener('DOMContentLoaded', boot);
