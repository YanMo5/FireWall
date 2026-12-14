'use strict';

// CrossGuard operations console — dependency-free browser code.
//
// Invariants kept from the original console, because they are safety rules and
// not style preferences:
//   - server-supplied strings are written with textContent, never innerHTML;
//   - a missing sample renders as '—', never as 0 (an offline host must not look idle);
//   - 401 always returns to the login screen; 403 is a role problem, not a bug;
//   - the console never invents a number: every value comes from the last API answer.
//
// New in this revision: hash routing / back-forward, a real throttled poller,
// responsive navigation, a score ring, layered defence summary, chart hover,
// searchable tables, editable protection budgets, and CSP-safe event binding
// (no inline onclick anywhere in index.html).

const POLL_MS = 2000;
const POSTURE_MS = 5000;
const MODULE_MS = 30000;
const PAGE_MS = 30000;
const REQUEST_TIMEOUT_MS = 15000;
const MAX_POINTS = 180;
const EVENT_CAP = 40;

const PAGE_META = {
  dashboard: ['SERVER FIREWALL / OPS', '安全总览', '机群、暴露面、基线与防护状态'],
  exposure: ['SERVER FIREWALL / EXPOSURE', '服务暴露面', '已确认策略版本的服务、端口与允许来源'],
  baseline: ['SERVER FIREWALL / COMPLIANCE', '安全基线', '23 项服务器检查单；需外接能力单独标注'],
  rules: ['SERVER FIREWALL / RULES', '规则审计', '0 命中规则与当前规则命中明细'],
  audit: ['SERVER FIREWALL / AUDIT', '审计日志', '管理面操作、登录、拒绝与审计读取的哈希链记录'],
  hardening: ['SERVER FIREWALL / HARDENING', '防护策略', '主机级抗滥用与暴破封禁开关'],
  manual: ['SERVER FIREWALL / REVIEW', '人工复验', '不确定防护因素的二次确认队列'],
  module: ['SERVER FIREWALL / MODULE', '防护模块', '证据、整改动作与人工二次复验'],
};

const STATUS_LABEL = {
  enforced: '已落实', partial: '部分落实', off: '未开启', external: '需外接', unknown: '未知',
};
const VERIFICATION_LABEL = {
  auto: '自动判定', pending: '待复验', stale: '已过期', confirmed: '已确认',
  rejected: '已拒绝', action_required: '待整改',
};
const BASELINE_CATEGORIES = {
  access: '一、访问控制',
  attack: '二、抗攻击',
  l7: '三、应用层（需外接）',
  egress: '四、出站与横向',
  ops: '五、运维与高可用',
};
const SEVERITY_LABEL = { critical: '严重', warn: '警告', info: '提示' };

// The session cookie is HttpOnly + Secure, so the documented plaintext loopback
// development listener cannot set it. In that one case the console uses the
// bearer mode the API already offers: the token lives in sessionStorage and is
// sent only to the same origin. HTTPS deployments keep the cookie path.
const BEARER_DEV = window.location.protocol === 'http:';
const TOKEN_KEY = 'cg_dev_bearer';

const state = {
  session: null,
  page: 'dashboard',
  moduleId: null,
  modules: null,
  moduleDetail: null,
  posture: null,
  exposure: null,
  baseline: null,
  ruleAudit: null,
  summary: null,
  hardening: null,
  auditCursor: '',
  auditCount: 0,
  auditVerified: false,
  traffic: null,
  prevPosture: null,
  prevTraffic: null,
  events: [],
  points: [],
  range: 30,
  selected: null,
  hostQuery: '',
  exposureQuery: '',
  alertFilter: 'all',
  baselineFilter: 'all',
  lastAt: null,
  timers: {},
  busy: {},
  failures: {},
  nextRetry: {},
  chartGeom: null,
  hover: null,
  drawerOpen: false,
  lastFocus: null,
  savingHardening: false,
  lastAgentsSig: '',
};

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function svgIcon(id, cls) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', 'icon' + (cls ? ' ' + cls : ''));
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(ns, 'use');
  use.setAttribute('href', '#' + id);
  svg.appendChild(use);
  return svg;
}

function clear(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

function fmtBytes(v) {
  if (typeof v !== 'number' || !isFinite(v) || v < 0) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = v;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return (i === 0 ? Math.round(value) : value.toFixed(value >= 100 ? 0 : 1)) + ' ' + units[i];
}

function fmtRate(v) {
  if (typeof v !== 'number' || !isFinite(v)) return '—';
  return fmtBytes(v) + '/s';
}

function fmtRateShort(v) {
  if (typeof v !== 'number' || !isFinite(v)) return '—';
  return fmtBytes(v);
}

function fmtInt(v) {
  if (typeof v !== 'number' || !isFinite(v)) return '—';
  return new Intl.NumberFormat('zh-CN').format(Math.round(v));
}

function fmtPct(part, total) {
  if (!total || !isFinite(total)) return '—';
  return ((100 * part) / total).toFixed(1) + '%';
}

function timeOnly(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso.length >= 19 ? iso.substring(11, 19) : '—';
  return d.toTimeString().substring(0, 8);
}

function dateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  const p = (n) => (n < 10 ? '0' + n : String(n));
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
    p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function relTime(date) {
  if (!(date instanceof Date)) return '—';
  const sec = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
  if (sec < 5) return '刚刚';
  if (sec < 60) return sec + ' 秒前';
  if (sec < 3600) return Math.round(sec / 60) + ' 分钟前';
  return Math.round(sec / 3600) + ' 小时前';
}

function devToken() {
  try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; }
}

function csrfHeaders(extra) {
  const headers = Object.assign({ Accept: 'application/json' }, extra || {});
  if (state.session && state.session.csrfToken) headers['X-CSRF-Token'] = state.session.csrfToken;
  return headers;
}

async function api(path, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const opts = Object.assign({ credentials: 'same-origin' }, options || {});
  opts.headers = Object.assign({ Accept: 'application/json' }, (options && options.headers) || {});
  if (BEARER_DEV) {
    const token = devToken();
    if (token) opts.headers.Authorization = 'Bearer ' + token;
  }
  opts.signal = controller.signal;
  try {
    const res = await fetch(path, opts);
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (res.status === 401 && BEARER_DEV) {
      try { sessionStorage.removeItem(TOKEN_KEY); } catch (e) { /* ignore */ }
    }
    return { status: res.status, body: body, headers: res.headers };
  } finally {
    clearTimeout(timer);
  }
}

function errorText(r, fallback) {
  if (r && r.body && r.body.error) {
    return r.body.error.message || r.body.error.code || fallback;
  }
  return fallback + '（HTTP ' + (r ? r.status : '?') + '）';
}

// ---------------------------------------------------------------------------
// Session shell
// ---------------------------------------------------------------------------

function setBanner(text, kind) {
  const banner = $('banner');
  if (!text) {
    banner.classList.add('hidden');
    banner.textContent = '';
    return;
  }
  banner.textContent = text;
  banner.className = 'banner' + (kind === 'info' ? ' info' : '');
  banner.classList.remove('hidden');
}

let toastTimer = null;
function showToast(text, kind) {
  const toast = $('toast');
  toast.textContent = text;
  toast.className = 'toast' + (kind === 'error' ? ' error' : '');
  toast.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add('hidden'), 4200);
}

function showLogin(message) {
  stopPolling();
  // Drop the previous operator's view state; the login screen may be shown to a
  // different person on the same workstation.
  state.session = null;
  state.posture = null;
  state.summary = null;
  state.hardening = null;
  state.traffic = null;
  state.exposure = null;
  state.baseline = null;
  state.ruleAudit = null;
  state.modules = null;
  state.points = [];
  state.events = [];
  state.failures = {};
  state.nextRetry = {};
  state.busy = {};
  state.selected = null;
  state.lastAgentsSig = '';
  state.lastAt = null;
  state.auditCursor = '';
  state.auditCount = 0;
  state.auditVerified = false;
  $('app').classList.add('hidden');
  $('login').classList.remove('hidden');
  $('loginError').textContent = message || '';
  $('fleetState').textContent = '未连接';
  $('fleetDot').className = 'status-dot';
  document.title = '登录 · CrossGuard 服务器防火墙';
  renderEvents();
  updateLiveState();
  closeNav();
  closeDrawer();
  $('username').focus();
}

function showDashboard() {
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  applyRoleVisibility();
  startPolling();
  // The chart cannot measure a hidden container; paint once the dashboard has a
  // layout instead of leaving a 320px canvas stretched by CSS.
  requestAnimationFrame(() => drawChart());
}

function canManage() {
  return !!(state.session && state.session.user && state.session.user.role === 'admin');
}

function canAudit() {
  const role = state.session && state.session.user && state.session.user.role;
  return role === 'admin' || role === 'auditor';
}

function applyRoleVisibility() {
  const btn = document.querySelector('#nav button[data-page=audit]');
  if (btn) btn.classList.toggle('hidden', !canAudit());
}

async function onLogin(ev) {
  ev.preventDefault();
  const button = $('loginButton');
  button.disabled = true;
  button.textContent = '登录中…';
  $('loginError').textContent = '';
  const headers = { 'Content-Type': 'application/json' };
  if (BEARER_DEV) headers['X-CrossGuard-Auth-Mode'] = 'bearer';
  let r;
  try {
    r = await api('/api/v1/auth/login', {
      method: 'POST',
      headers: headers,
      body: JSON.stringify({ username: $('username').value.trim(), password: $('password').value }),
    });
  } catch (e) {
    button.disabled = false;
    button.textContent = '登录';
    $('loginError').textContent = '登录请求失败：' + e.message;
    return;
  }
  button.disabled = false;
  button.textContent = '登录';
  if (r.status === 200) {
    if (BEARER_DEV && r.body && r.body.token) {
      try { sessionStorage.setItem(TOKEN_KEY, r.body.token); } catch (e) { /* ignore */ }
    }
    state.session = r.body;
    $('password').value = '';
    showDashboard();
    applyRoute(true);
    return;
  }
  $('loginError').textContent = errorText(r, '登录失败');
}

async function logout() {
  try {
    await api('/api/v1/auth/logout', { method: 'POST', headers: csrfHeaders() });
  } catch (e) { /* the local session is dropped either way */ }
  try { sessionStorage.removeItem(TOKEN_KEY); } catch (e) { /* ignore */ }
  history.replaceState(null, '', location.pathname + location.search);
  showLogin('已退出登录');
}

// ---------------------------------------------------------------------------
// Polling: one interval per feed, backoff on failure, paused when the tab is hidden
// ---------------------------------------------------------------------------

function startPolling() {
  stopPolling();
  pollTraffic();
  pollPosture();
  pollSummary();
  pollModules();
  pollHardening();
  startTimers();
}

function startTimers() {
  clearTimers();
  state.timers.traffic = setInterval(pollTraffic, POLL_MS);
  state.timers.posture = setInterval(pollPosture, POSTURE_MS);
  state.timers.summary = setInterval(pollSummary, POSTURE_MS);
  state.timers.modules = setInterval(pollModules, MODULE_MS);
  state.timers.hardening = setInterval(pollHardening, 15000);
  state.timers.page = setInterval(refreshActivePage, PAGE_MS);
}

function clearTimers() {
  Object.keys(state.timers).forEach((k) => {
    if (state.timers[k]) clearInterval(state.timers[k]);
    delete state.timers[k];
  });
}

function stopPolling() {
  clearTimers();
}

function handleVisibility() {
  if (!state.session) return;
  if (document.hidden) {
    stopPolling();
  } else {
    refreshAll();
    startTimers();
  }
}

function noteFailure(kind) {
  state.failures[kind] = (state.failures[kind] || 0) + 1;
  const n = state.failures[kind];
  const delay = Math.min(30000, 2000 * Math.pow(2, Math.min(n, 4)));
  state.nextRetry[kind] = Date.now() + delay;
  updateLiveState();
}

function noteSuccess(kind) {
  if (state.failures[kind]) {
    delete state.failures[kind];
    delete state.nextRetry[kind];
    updateLiveState();
    if (!Object.keys(state.failures).length) setBanner('');
  }
}

function shouldSkip(kind) {
  if (document.hidden) return true;
  return !!(state.nextRetry[kind] && Date.now() < state.nextRetry[kind]);
}

function updateLiveState() {
  const failed = Object.keys(state.failures).length;
  const pill = $('liveState');
  const label = pill.querySelector('span');
  pill.className = 'live-pill ' + (failed === 0 ? 'ok' : (failed < 2 ? 'warn' : 'bad'));
  if (label) label.textContent = failed === 0 ? '实时' : (failed < 2 ? '降级' : '离线');
}

async function pollTraffic() {
  if (state.busy.traffic || shouldSkip('traffic')) return;
  state.busy.traffic = true;
  let r;
  try {
    r = await api('/api/v1/traffic');
  } catch (e) {
    noteFailure('traffic');
    $('trafficState').textContent = '不可达';
    $('trafficState').className = 'pill bad';
    setBanner('管理面不可达：' + e.message);
    state.busy.traffic = false;
    return;
  }
  state.busy.traffic = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status === 503) {
    // No sampler is a deployment fact, not an outage: say so once and keep the
    // rest of the console live instead of flashing a red banner every two seconds.
    $('trafficState').textContent = '未配置';
    $('trafficState').className = 'pill warn';
    setBanner(errorText(r, '该部署没有配置流量采样（-local-agent 或远端 Agent）'), 'info');
    return;
  }
  if (r.status !== 200) {
    noteFailure('traffic');
    setBanner(errorText(r, '读取机群流量失败'));
    $('trafficState').textContent = '错误';
    $('trafficState').className = 'pill bad';
    return;
  }
  noteSuccess('traffic');
  setBanner('');
  $('trafficState').textContent = '实时';
  $('trafficState').className = 'pill ok';
  state.lastAt = new Date();
  renderTraffic(r.body);
}

async function pollPosture() {
  if (state.busy.posture || shouldSkip('posture')) return;
  state.busy.posture = true;
  let r;
  try { r = await api('/api/v1/posture'); } catch (e) {
    noteFailure('posture');
    state.busy.posture = false;
    renderControls(null, '读取防护态势失败：' + e.message);
    renderAlerts();
    return;
  }
  state.busy.posture = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) {
    noteFailure('posture');
    renderControls(null, errorText(r, '读取防护态势失败'));
    renderAlerts();
    return;
  }
  noteSuccess('posture');
  const changes = diffPosture(state.prevPosture, r.body);
  state.prevPosture = r.body;
  state.posture = r.body;
  renderControls(r.body, '');
  renderAlerts();
  pushEvents(changes);
}

async function pollSummary() {
  if (state.busy.summary || shouldSkip('summary')) return;
  state.busy.summary = true;
  let r;
  try { r = await api('/api/v1/ops/summary'); } catch (e) {
    noteFailure('summary');
    state.busy.summary = false;
    return;
  }
  state.busy.summary = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) { noteFailure('summary'); return; }
  noteSuccess('summary');
  state.summary = r.body;
  renderSummary(r.body);
  renderAlerts();
  if (!state.hardening) renderSwitches(effectiveHardening());
}

async function pollModules() {
  if (state.busy.modules || shouldSkip('modules')) return;
  state.busy.modules = true;
  let r;
  try { r = await api('/api/v1/protection/modules'); } catch (e) {
    noteFailure('modules');
    state.busy.modules = false;
    return;
  }
  state.busy.modules = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) { noteFailure('modules'); return; }
  noteSuccess('modules');
  state.modules = r.body;
  renderModuleNav(r.body);
}

async function pollHardening() {
  if (state.busy.hardening || shouldSkip('hardening')) return;
  state.busy.hardening = true;
  let r;
  try { r = await api('/api/v1/hardening'); } catch (e) {
    state.busy.hardening = false;
    renderSwitches(effectiveHardening());
    return;
  }
  state.busy.hardening = false;
  if (r.status === 200) {
    state.hardening = r.body;
    renderSwitches(r.body);
    return;
  }
  // Viewer/auditor: the profile is still safe to display from the summary.
  renderSwitches(effectiveHardening());
}

async function pollExposure() {
  if (state.busy.exposure) return;
  state.busy.exposure = true;
  let r;
  try { r = await api('/api/v1/exposure'); } catch (e) {
    state.busy.exposure = false;
    renderExposure(null);
    return;
  }
  state.busy.exposure = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) { renderExposure(null); return; }
  state.exposure = r.body;
  renderExposure(r.body);
  renderAlerts();
}

async function pollBaseline() {
  if (state.busy.baseline) return;
  state.busy.baseline = true;
  let r;
  try { r = await api('/api/v1/baseline'); } catch (e) {
    state.busy.baseline = false;
    renderBaseline(null);
    return;
  }
  state.busy.baseline = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) { renderBaseline(null); return; }
  state.baseline = r.body;
  renderBaseline(r.body);
  renderAlerts();
}

async function pollRuleAudit() {
  if (state.busy.ruleAudit) return;
  state.busy.ruleAudit = true;
  let r;
  try { r = await api('/api/v1/rules/audit'); } catch (e) {
    state.busy.ruleAudit = false;
    renderRuleAudit(null);
    return;
  }
  state.busy.ruleAudit = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) { renderRuleAudit(null); return; }
  state.ruleAudit = r.body;
  renderRuleAudit(r.body);
}

async function pollManual() {
  if (state.busy.manual) return;
  state.busy.manual = true;
  let r;
  try { r = await api('/api/v1/protection/manual'); } catch (e) {
    state.busy.manual = false;
    $('manualHint').textContent = '读取复验队列失败：' + e.message;
    return;
  }
  state.busy.manual = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) { $('manualHint').textContent = errorText(r, '读取复验队列失败'); return; }
  renderManual(r.body);
}

function refreshActivePage() {
  if (state.page === 'exposure') pollExposure();
  if (state.page === 'baseline') pollBaseline();
  if (state.page === 'rules') { pollRuleAudit(); pollTraffic(); }
  if (state.page === 'hardening') { pollHardening(); pollPosture(); }
  if (state.page === 'module' && state.moduleId) loadModule(state.moduleId);
  if (state.page === 'manual') { pollManual(); pollModules(); }
}

function refreshAll() {
  const btn = $('refreshBtn');
  btn.classList.add('loading');
  btn.disabled = true;
  const jobs = [pollTraffic(), pollPosture(), pollSummary(), pollModules(), pollHardening()];
  if (state.page === 'exposure') jobs.push(pollExposure());
  if (state.page === 'baseline') jobs.push(pollBaseline());
  if (state.page === 'rules') jobs.push(pollRuleAudit());
  if (state.page === 'audit') jobs.push(loadAudit(true));
  if (state.page === 'manual') jobs.push(pollManual());
  Promise.allSettled(jobs).then(() => {
    btn.classList.remove('loading');
    btn.disabled = false;
  });
}

// ---------------------------------------------------------------------------
// Routing and shell interactions
// ---------------------------------------------------------------------------

function parseRoute() {
  const raw = (location.hash || '').replace(/^#\/?/, '');
  if (!raw) return { page: 'dashboard' };
  const parts = raw.split('/').filter(Boolean);
  if (parts[0] === 'module' && parts[1]) {
    return { page: 'module', id: decodeURIComponent(parts[1]) };
  }
  if (PAGE_META[parts[0]]) return { page: parts[0] };
  return { page: 'dashboard' };
}

function applyRoute(replace) {
  const route = parseRoute();
  if (route.page === 'module') {
    showModule(route.id, true, replace);
  } else {
    showPage(route.page, true, replace);
  }
}

function goPage(name) {
  if (!PAGE_META[name]) name = 'dashboard';
  history.pushState(null, '', '#/' + name);
  showPage(name, true);
}

function goModule(id) {
  history.pushState(null, '', '#/module/' + encodeURIComponent(id));
  showModule(id, true);
}

function showPage(name, fromRoute, replace) {
  if (!PAGE_META[name] || name === 'module') name = 'dashboard';
  if (name === 'audit' && !canAudit()) name = 'dashboard';
  if (!fromRoute) {
    history.pushState(null, '', '#/' + name);
  } else if (replace) {
    history.replaceState(null, '', '#/' + name);
  }
  state.page = name;
  state.moduleId = null;
  document.querySelectorAll('.page').forEach((node) => {
    node.classList.toggle('hidden', node.getAttribute('data-page') !== name);
  });
  document.querySelectorAll('#nav button[data-page], #nav button[data-module]').forEach((btn) => {
    const isPage = btn.getAttribute('data-page') === name;
    btn.classList.toggle('active', isPage);
  });
  const meta = PAGE_META[name];
  $('pageEyebrow').textContent = meta[0];
  $('pageTitle').textContent = meta[1];
  $('pageSubtitle').textContent = meta[2];
  document.title = meta[1] + ' · CrossGuard';
  setBanner('');
  closeNav();
  window.scrollTo({ top: 0, behavior: 'auto' });
  if (name === 'exposure') pollExposure();
  if (name === 'baseline') pollBaseline();
  if (name === 'rules') { pollRuleAudit(); pollTraffic(); }
  if (name === 'audit') { loadAudit(true); }
  if (name === 'hardening') { pollHardening(); pollPosture(); }
  if (name === 'manual') { pollManual(); pollModules(); }
}

function showModule(id, fromRoute, replace) {
  state.page = 'module';
  state.moduleId = id;
  if (!fromRoute) {
    history.pushState(null, '', '#/module/' + encodeURIComponent(id));
  } else if (replace) {
    history.replaceState(null, '', '#/module/' + encodeURIComponent(id));
  }
  let module = null;
  if (state.modules && state.modules.modules) {
    state.modules.modules.forEach((m) => { if (m.id === id) module = m; });
  }
  document.querySelectorAll('.page').forEach((node) => {
    node.classList.toggle('hidden', node.getAttribute('data-page') !== 'module');
  });
  document.querySelectorAll('#nav button').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-module') === id);
  });
  $('pageEyebrow').textContent = 'SERVER FIREWALL / MODULE ' + id;
  $('pageTitle').textContent = module ? module.name : '防护模块 ' + id;
  $('pageSubtitle').textContent = module
    ? (module.categoryName + ' · ' + STATUS_LABEL[module.status] + ' · ' + VERIFICATION_LABEL[module.verification])
    : '证据、整改动作与人工二次复验';
  document.title = $('pageTitle').textContent + ' · CrossGuard';
  $('verifyNote').value = '';
  $('verifyError').textContent = '';
  setBanner('');
  closeNav();
  window.scrollTo({ top: 0, behavior: 'auto' });
  loadModule(id);
}

function openNav() {
  $('app').classList.add('nav-open');
  $('navScrim').hidden = false;
  $('menuBtn').setAttribute('aria-expanded', 'true');
}

function closeNav() {
  $('app').classList.remove('nav-open');
  $('navScrim').hidden = true;
  $('menuBtn').setAttribute('aria-expanded', 'false');
}

// ---------------------------------------------------------------------------
// Summary, score, defence layers, alerts
// ---------------------------------------------------------------------------

function renderSummary(s) {
  const sec = s.security || {};
  const fleet = s.fleet || {};
  const hard = s.hardening || {};
  const audit = s.audit || {};
  const configured = !!sec.configured;

  renderScore(configured ? sec.score : null, sec.grade, sec);
  renderBreakdown(sec.baseline || {});

  $('kpiServices').textContent = configured ? fmtInt(sec.services || 0) : '—';
  $('kpiAny').textContent = configured ? fmtInt(sec.anySource || 0) : '—';
  const anySource = sec.anySource || 0;
  setMiniBar('exposureMiniBar', configured && (sec.services || 0) > 0
    ? Math.max(8, 100 - (100 * anySource / Math.max(1, sec.services || 1)))
    : 0, anySource > 0 ? 'linear-gradient(90deg,#fbbf24,#fb923c)' : null);

  $('kpiHosts').textContent = fmtInt(fleet.online || 0) + '/' + fmtInt(fleet.agents || 0);
  $('kpiHostSub').textContent = 'Linux ' + (fleet.linux || 0) + ' · Windows ' + (fleet.windows || 0) +
    ' · 已应用 ' + (fleet.applied || 0);
  setMiniBar('hostMiniBar', fleet.agents > 0 ? (100 * (fleet.online || 0)) / fleet.agents : 0,
    fleet.agents > 0 && fleet.online === fleet.agents ? null : 'linear-gradient(90deg,#fbbf24,#fb923c)');

  $('kpiHardening').textContent = (hard.enabled || 0) + '/' + (hard.total || 0);
  $('kpiHardeningSub').textContent = (hard.disabled && hard.disabled.length)
    ? '已关闭：' + hard.disabled.join('、') : '全部防护开启';
  setMiniBar('hardeningMiniBar', hard.total ? (100 * (hard.enabled || 0)) / hard.total : 0,
    hard.disabled && hard.disabled.length ? 'linear-gradient(90deg,#fbbf24,#fb923c)' : null);

  $('kpiAudit').textContent = audit.ok ? '正常' : '异常';
  $('kpiAuditEntries').textContent = fmtInt(audit.entries || 0) + ' 条';
  $('kpiAuditSub').textContent = audit.ok ? '哈希链完整，可追溯' : '哈希链校验失败，请立即排查';
  setMiniBar('auditMiniBar', audit.ok ? 100 : 8, audit.ok ? null : 'linear-gradient(90deg,#f87171,#fb7185)');

  const pending = manualCount(s.protection);
  $('kpiManual').textContent = fmtInt(pending);
  setMiniBar('manualMiniBar', pending === 0 ? 100 : Math.max(10, 100 - pending * 8),
    pending === 0 ? null : 'linear-gradient(90deg,#fbbf24,#fb923c)');
  updateManualBadge(pending);

  const stateTxt = (fleet.online || 0) + '/' + (fleet.agents || 0) + ' 在线';
  $('fleetState').textContent = stateTxt;
  $('fleetDot').className = 'status-dot ' + (fleet.agents > 0 && fleet.online === fleet.agents ? 'ok'
    : (fleet.online > 0 ? 'warn' : 'bad'));
  $('fleetState').title = 'Linux ' + (fleet.linux || 0) + ' / Windows ' + (fleet.windows || 0) +
    '；已应用 ' + (fleet.applied || 0);
  $('updatedAt').textContent = '更新 ' + timeOnly(s.at);
  renderDefenseLayers(s);
  renderAlerts();
}

function renderScore(score, grade, sec) {
  const ring = $('scoreRingFg');
  const circumference = 2 * Math.PI * 50;
  const configured = score !== null && score !== undefined;
  if (!configured) {
    $('kpiScore').textContent = '—';
    $('kpiScoreGrade').textContent = '—';
    $('scoreHint').textContent = '尚未应用策略，评分不成立';
    // SVGElement.className is an SVGAnimatedString, not a string: assigning it
    // throws in strict mode and would abort the whole summary render.
    ring.setAttribute('class', 'ring-fg none');
    ring.style.strokeDashoffset = String(circumference);
    return;
  }
  const clamped = Math.max(0, Math.min(100, score));
  $('kpiScore').textContent = String(clamped);
  $('kpiScoreGrade').textContent = grade || '—';
  ring.setAttribute('class', 'ring-fg ' + (clamped >= 75 ? 'good' : (clamped >= 60 ? 'mid' : 'bad')));
  ring.style.strokeDashoffset = String(circumference * (1 - clamped / 100));
  const b = sec && sec.baseline ? sec.baseline : {};
  const high = (sec && sec.highFindings) || 0;
  $('scoreHint').textContent = '已落实 ' + (b.enforced || 0) + ' 项 · 高危发现 ' + high + ' 个';
}

function renderBreakdown(baseline) {
  const box = $('scoreBreakdown');
  clear(box);
  const rows = [
    ['enforced', '已落实', '#34d399'],
    ['partial', '部分', '#fbbf24'],
    ['off', '未开启', '#f87171'],
    ['external', '需外接', '#a78bfa'],
    ['unknown', '未知', '#647c94'],
  ];
  const total = rows.reduce((n, r) => n + (baseline[r[0]] || 0), 0);
  rows.forEach((row) => {
    const value = baseline[row[0]] || 0;
    const line = el('div', 'score-row');
    line.appendChild(el('span', '', row[1]));
    const bar = el('span', 'bar');
    const fill = el('i');
    fill.style.width = (total ? (100 * value) / total : 0) + '%';
    fill.style.background = row[2];
    bar.appendChild(fill);
    line.appendChild(bar);
    line.appendChild(el('b', '', String(value)));
    box.appendChild(line);
  });
  if (!total) box.appendChild(el('span', 'hint', '尚未评估'));
}

function setMiniBar(id, pct, background) {
  const node = $(id);
  if (!node) return;
  node.style.width = Math.max(0, Math.min(100, pct || 0)) + '%';
  node.style.background = background || '';
}

function renderDefenseLayers(s) {
  const box = $('defenseLayers');
  if (!box) return;
  clear(box);
  const sec = s.security || {};
  const b = sec.baseline || {};
  const hard = s.hardening || {};
  const audit = s.audit || {};
  const configured = !!sec.configured;
  const assessed = (b.enforced || 0) + (b.partial || 0) + (b.off || 0);
  const baselineState = (b.off || 0) > 0 ? 'bad' : ((b.partial || 0) > 0 ? 'warn' : (assessed > 0 ? 'ok' : 'idle'));
  const exposureState = !configured ? 'idle' : ((sec.anySource || 0) > 0 ? 'warn' : ((sec.services || 0) > 0 ? 'ok' : 'idle'));
  const hardeningState = !hard.total ? 'idle' : ((hard.disabled || []).length ? 'warn' : 'ok');
  const auditState = audit.ok ? 'ok' : 'bad';
  const layers = [
    {
      icon: 'i-shield', name: '安全基线', state: baselineState,
      value: (b.enforced || 0) + ' / ' + assessed,
      detail: (b.partial || 0) + ' 部分 · ' + (b.off || 0) + ' 未开启 · ' + (b.external || 0) + ' 需外接',
    },
    {
      icon: 'i-layers', name: '服务暴露面', state: exposureState,
      value: configured ? String(sec.services || 0) : '—',
      detail: !configured ? '尚未应用策略' : ((sec.anySource || 0) + ' 个对任意来源开放'),
    },
    {
      icon: 'i-sliders', name: '主机防护', state: hardeningState,
      value: (hard.enabled || 0) + ' / ' + (hard.total || 0),
      detail: (hard.disabled || []).length ? '已关闭 ' + hard.disabled.length + ' 项' : '九类防护全部开启',
    },
    {
      icon: 'i-lock', name: '审计链', state: auditState,
      value: fmtInt(audit.entries || 0),
      detail: audit.ok ? '哈希链完整' : '校验失败，需立即处置',
    },
  ];
  layers.forEach((l) => {
    const layer = el('div', 'layer ' + l.state);
    const top = el('div', 'l-top');
    const name = el('span', 'l-name');
    name.appendChild(svgIcon(l.icon));
    name.appendChild(document.createTextNode(l.name));
    top.appendChild(name);
    top.appendChild(el('span', 'l-state', ({
      ok: '正常', warn: '关注', bad: '风险', idle: '待配置',
    })[l.state] || l.state));
    layer.appendChild(top);
    layer.appendChild(el('div', 'l-value', l.value));
    layer.appendChild(el('div', 'l-detail', l.detail));
    box.appendChild(layer);
  });
}

function manualCount(p) {
  if (!p) return 0;
  return (p.manualPending || 0) + (p.manualStale || 0) + (p.manualRejected || 0) + (p.actionRequired || 0);
}

function updateManualBadge(count) {
  const badge = $('manualBadge');
  if (!badge) return;
  badge.textContent = String(count);
  badge.className = 'nav-badge' + (count === 0 ? ' zero' : '');
}

function alertList() {
  const sum = state.summary;
  if (sum && Array.isArray(sum.alerts)) return sum.alerts;
  const items = [];
  const posture = state.posture;
  if (posture) {
    (posture.controls || []).forEach((c) => {
      if (c.state === 'warn' || c.state === 'off') {
        items.push({ severity: c.state === 'off' ? 'critical' : 'warn', title: c.name, detail: c.detail || c.id, source: 'posture' });
      }
    });
    (posture.agents || []).forEach((a) => {
      ['health', 'rollback', 'drift', 'policy'].forEach((k) => {
        const pr = a[k];
        if (pr && (pr.state === 'warn' || pr.state === 'unknown')) {
          items.push({ severity: 'warn', title: (a.hostname || a.agentId) + ' ' + k, detail: pr.detail || pr.state, source: 'agent' });
        }
      });
    });
  }
  if (state.exposure && state.exposure.summary && state.exposure.summary.anySource > 0) {
    items.push({ severity: 'warn', title: '服务暴露面', detail: state.exposure.summary.anySource + ' 个服务对任意来源开放（0.0.0.0/0）', source: 'exposure' });
  }
  if (state.baseline) {
    (state.baseline.items || []).forEach((it) => {
      if (it.status === 'off') items.push({ severity: 'warn', title: '基线 ' + it.id + ' ' + it.name, detail: it.evidence, source: 'baseline' });
    });
    (state.baseline.findings || []).forEach((f) => {
      if (f.severity === 'high') items.push({ severity: 'critical', title: '策略审计 ' + (f.ruleId || f.policy || ''), detail: f.message, source: 'policy' });
    });
  }
  return items;
}

function renderAlerts() {
  const box = $('alerts');
  if (!box) return;
  clear(box);
  const all = alertList();
  const counts = { all: all.length, critical: 0, warn: 0, info: 0 };
  all.forEach((a) => {
    const sev = a.severity || 'warn';
    counts[sev] = (counts[sev] || 0) + 1;
  });
  const filter = state.alertFilter || 'all';
  const shown = filter === 'all' ? all : all.filter((a) => (a.severity || 'warn') === filter);
  $('alertCount').textContent = filter === 'all' ? String(all.length) : shown.length + ' / ' + all.length;
  document.querySelectorAll('#alertFilters .tab').forEach((tab) => {
    const key = tab.getAttribute('data-severity');
    tab.classList.toggle('active', key === filter);
    const base = tab.textContent.replace(/\s*\d+$/, '');
    tab.textContent = base + (key !== 'all' && counts[key] ? ' ' + counts[key] : '');
  });
  if (!all.length) {
    box.appendChild(emptyState('i-shield', '没有告警：基线、暴露面与审计未发现待办'));
    return;
  }
  if (!shown.length) {
    box.appendChild(emptyState('i-eye', '该级别暂无告警'));
    return;
  }
  shown.forEach((a) => {
    const sev = a.severity || 'warn';
    const row = el('div', 'alert ' + sev);
    row.appendChild(el('span', 'a-sev', sev === 'critical' ? '!!' : (sev === 'warn' ? '!' : 'i')));
    const body = el('div', 'a-body');
    body.appendChild(el('span', 'who', a.title || '告警'));
    body.appendChild(el('span', 'why', a.detail || ''));
    row.appendChild(body);
    if (a.source) row.appendChild(el('span', 'a-src', a.source));
    box.appendChild(row);
  });
}

function emptyState(icon, text) {
  const box = el('div', 'empty-state');
  box.appendChild(svgIcon(icon));
  box.appendChild(el('span', '', text));
  return box;
}

// ---------------------------------------------------------------------------
// Traffic, hosts and rule hits
// ---------------------------------------------------------------------------

function renderTraffic(overview) {
  state.traffic = overview;
  const fleet = overview.fleet || {};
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
  $('denyRatio').textContent = total > 0 ? '阻断占比 ' + fmtPct(denied, total) : (overview.note || '尚无规则命中数据');

  const at = overview.at ? new Date(overview.at) : new Date();
  const last = state.points[state.points.length - 1];
  if (!last || last.at !== overview.at) {
    state.points.push({
      at: overview.at || at.toISOString(),
      rx: fleet.rxBytesPerSecond || 0,
      tx: fleet.txBytesPerSecond || 0,
      denied: denied,
      t: at.getTime(),
    });
    if (state.points.length > MAX_POINTS) state.points.shift();
  }

  $('chartEmpty').classList.toggle('hidden', state.points.length >= 2);
  drawChart();
  renderAgents(overview.agents || []);
  renderRules(overview.agents || []);

  const changes = diffTraffic(state.prevTraffic, overview);
  state.prevTraffic = overview;
  pushEvents(changes);
  $('updatedAt').textContent = '更新 ' + timeOnly(overview.at);
}

// niceMax chooses a readable ceiling without wasting half the plot. Working one
// decade below the value keeps the candidate steps dense enough that a 10 MiB
// peak does not get a 20 MiB axis (which would flatten the line against the floor).
function niceMax(value) {
  if (!(value > 0)) return 1;
  const exponent = Math.floor(Math.log10(value)) - 1;
  const base = Math.pow(10, exponent);
  const steps = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10, 12, 15, 20];
  // 5% headroom keeps the line off the top border; a ceiling below the peak
  // would clamp the series and paint a solid block.
  for (let i = 0; i < steps.length; i++) {
    if (steps[i] * base >= value * 1.05) return steps[i] * base;
  }
  return 20 * base;
}

function drawChart() {
  const canvas = $('spark');
  const wrap = $('chartWrap');
  if (!canvas || !wrap) return;
  if (wrap.clientWidth < 10) return;
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(320, wrap.clientWidth);
  const height = wrap.clientHeight || 240;
  if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
  }
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const points = state.points.slice(-state.range);
  const pad = { left: 58, right: 14, top: 16, bottom: 26 };
  const plotW = Math.max(10, width - pad.left - pad.right);
  const plotH = Math.max(10, height - pad.top - pad.bottom);

  let max = 1;
  points.forEach((p) => { max = Math.max(max, p.rx, p.tx); });
  const top = niceMax(max);

  // Grid and y labels.
  ctx.font = '10px "Segoe UI", "Microsoft YaHei", sans-serif';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (let i = 0; i <= 4; i++) {
    const y = pad.top + (plotH * i) / 4;
    ctx.strokeStyle = i === 4 ? 'rgba(126,161,199,.24)' : 'rgba(126,161,199,.1)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(pad.left, y + 0.5);
    ctx.lineTo(pad.left + plotW, y + 0.5);
    ctx.stroke();
    const value = top * (1 - i / 4);
    ctx.fillStyle = 'rgba(148,169,192,.7)';
    ctx.fillText(fmtRateShort(value), pad.left - 8, y);
  }

  if (points.length < 2) {
    state.chartGeom = null;
    $('chartPeak').textContent = '峰值 —';
    return;
  }

  const xAt = (i) => pad.left + (points.length === 1 ? plotW : (plotW * i) / (points.length - 1));
  const yAt = (v) => pad.top + plotH - (Math.min(top, v) / top) * plotH;

  // Area under RX, then both lines with a soft glow.
  const rxGradient = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
  rxGradient.addColorStop(0, 'rgba(52,211,153,.18)');
  rxGradient.addColorStop(.6, 'rgba(52,211,153,.07)');
  rxGradient.addColorStop(1, 'rgba(52,211,153,0)');
  ctx.beginPath();
  points.forEach((p, i) => {
    const x = xAt(i);
    const y = yAt(p.rx);
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.lineTo(xAt(points.length - 1), pad.top + plotH);
  ctx.lineTo(xAt(0), pad.top + plotH);
  ctx.closePath();
  ctx.fillStyle = rxGradient;
  ctx.fill();

  const line = (key, color, glow) => {
    ctx.beginPath();
    points.forEach((p, i) => {
      const x = xAt(i);
      const y = yAt(p[key]);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.lineWidth = 2;
    ctx.strokeStyle = color;
    ctx.shadowColor = glow;
    ctx.shadowBlur = 10;
    ctx.stroke();
    ctx.shadowBlur = 0;
  };
  line('rx', '#34d399', 'rgba(52,211,153,.35)');
  line('tx', '#60a5fa', 'rgba(96,165,250,.3)');

  // X labels: oldest and newest sample.
  ctx.textBaseline = 'alphabetic';
  ctx.textAlign = 'left';
  ctx.fillStyle = 'rgba(100,124,148,.85)';
  ctx.fillText(timeOnly(points[0].at), pad.left, height - 8);
  ctx.textAlign = 'right';
  ctx.fillText(timeOnly(points[points.length - 1].at), pad.left + plotW, height - 8);

  state.chartGeom = { points: points, xAt: xAt, yAt: yAt, pad: pad, plotW: plotW, plotH: plotH, top: top, width: width, height: height };
  $('chartPeak').textContent = '峰值 ' + fmtRate(max);

  if (state.hover !== null && state.hover < points.length) drawHover(ctx, points, xAt, yAt, pad, plotH);
}

function drawHover(ctx, points, xAt, yAt, pad, plotH) {
  const i = Math.max(0, Math.min(points.length - 1, state.hover));
  const p = points[i];
  const x = xAt(i);
  ctx.save();
  ctx.strokeStyle = 'rgba(148,169,192,.35)';
  ctx.setLineDash([4, 4]);
  ctx.beginPath();
  ctx.moveTo(x, pad.top);
  ctx.lineTo(x, pad.top + plotH);
  ctx.stroke();
  ctx.setLineDash([]);
  [[p.rx, '#34d399'], [p.tx, '#60a5fa']].forEach((pair) => {
    ctx.beginPath();
    ctx.arc(x, yAt(pair[0]), 3.4, 0, Math.PI * 2);
    ctx.fillStyle = pair[1];
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = 'rgba(7,14,23,.9)';
    ctx.stroke();
  });
  ctx.restore();

  const tip = $('chartTip');
  clear(tip);
  tip.appendChild(el('div', 't', dateTime(p.at)));
  const r1 = el('div', 'r rx');
  r1.appendChild(el('span', '', '入向'));
  r1.appendChild(el('b', '', fmtRate(p.rx)));
  tip.appendChild(r1);
  const r2 = el('div', 'r tx');
  r2.appendChild(el('span', '', '出向'));
  r2.appendChild(el('b', '', fmtRate(p.tx)));
  tip.appendChild(r2);
  tip.hidden = false;
  const left = Math.max(70, Math.min(state.chartGeom.width - 70, x));
  tip.style.left = left + 'px';
  tip.style.top = Math.min(yAt(p.rx), yAt(p.tx)) + 'px';
}

function onChartMove(ev) {
  const geom = state.chartGeom;
  if (!geom || !geom.points.length) { state.hover = null; $('chartTip').hidden = true; return; }
  const rect = $('chartWrap').getBoundingClientRect();
  const x = ev.clientX - rect.left;
  const ratio = (x - geom.pad.left) / geom.plotW;
  const index = Math.round(Math.max(0, Math.min(1, ratio)) * (geom.points.length - 1));
  if (state.hover === index) return;
  state.hover = index;
  drawChart();
}

function onChartLeave() {
  state.hover = null;
  $('chartTip').hidden = true;
  drawChart();
}

function renderAgents(agents) {
  const query = state.hostQuery.trim().toLowerCase();
  const filtered = agents.filter((a) => {
    if (!query) return true;
    return [a.hostname, a.agentId, a.os, a.status, a.error].some((v) => String(v || '').toLowerCase().indexOf(query) >= 0);
  });
  filtered.sort((a, b) => String(a.hostname || a.agentId).localeCompare(String(b.hostname || b.agentId), 'zh-CN'));
  const sig = JSON.stringify([state.selected, query, filtered.map((a) => [
    a.agentId, a.hostname, a.os, a.status, a.error,
    a.traffic ? [a.traffic.totals.rxBytesPerSecond, a.traffic.totals.txBytesPerSecond, a.traffic.rules ? a.traffic.rules.length : 0] : null,
  ])]);
  $('hostCount').textContent = String(filtered.length);
  if (sig === state.lastAgentsSig) return;
  state.lastAgentsSig = sig;

  const tbody = $('agentsTable').querySelector('tbody');
  clear(tbody);
  if (!agents.length) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', '尚未登记主机；请以 -local-agent 启动或等待 Agent 注册');
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  if (!filtered.length) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', '没有匹配“' + state.hostQuery + '”的主机');
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach((a) => {
    const t = a.traffic || null;
    const tr = el('tr');
    if (a.agentId === state.selected) tr.className = 'selected';
    const hostCell = el('td');
    hostCell.appendChild(el('span', '', a.hostname || a.agentId));
    tr.appendChild(hostCell);
    const osCell = el('td');
    const os = String(a.os || '').toLowerCase();
    osCell.appendChild(el('span', 'os-badge ' + (os === 'windows' ? 'windows' : (os === 'linux' ? 'linux' : '')), a.os || '—'));
    tr.appendChild(osCell);
    const statusCell = el('td');
    const status = a.error ? 'offline' : (a.status === 'online' ? 'online' : 'offline');
    const statusLabelText = a.error ? '异常' : (a.status === 'online' ? '在线' : (a.status === 'offline' ? '离线' : (a.status || '—')));
    const st = el('span', 'state ' + status);
    st.appendChild(el('i'));
    st.appendChild(document.createTextNode(statusLabelText));
    statusCell.appendChild(st);
    tr.appendChild(statusCell);
    tr.appendChild(el('td', 'num', t ? fmtRate(t.totals.rxBytesPerSecond) : '—'));
    tr.appendChild(el('td', 'num', t ? fmtRate(t.totals.txBytesPerSecond) : '—'));
    tr.appendChild(el('td', 'num', t ? fmtInt(sumDrops(t)) : '—'));
    const guard = el('td');
    const pp = postureFor(a.agentId);
    if (pp) {
      guard.appendChild(badge('健康', pp.health && pp.health.state));
      guard.appendChild(badge('回滚', pp.rollback && pp.rollback.state));
      guard.appendChild(badge('漂移', pp.drift && pp.drift.state));
    } else {
      guard.textContent = '—';
    }
    tr.appendChild(guard);
    if (a.error) tr.title = a.error;
    tr.addEventListener('click', () => {
      state.selected = a.agentId;
      state.lastAgentsSig = '';
      renderAgents(agents);
      renderRules(agents);
    });
    tbody.appendChild(tr);
  });

  if (!filtered.some((a) => a.agentId === state.selected)) {
    const first = filtered.filter((a) => a.traffic).map((a) => a.agentId)[0] || (filtered[0] && filtered[0].agentId);
    state.selected = first || null;
    state.lastAgentsSig = '';
  }
}

function sumDrops(t) {
  let n = 0;
  (t.interfaces || []).forEach((i) => { n += (i.rxDropped || 0) + (i.txDropped || 0); });
  return n;
}

function renderRules(agents) {
  const tbody = $('rulesTable').querySelector('tbody');
  clear(tbody);
  const agent = agents.filter((a) => a.agentId === state.selected)[0];
  const hint = $('rulesHint');
  if (!agent) {
    $('rulesAgent').textContent = '';
    hint.textContent = '选择一台主机查看规则命中。';
    const tr = el('tr');
    const td = el('td', 'empty-cell', '尚未选择主机');
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  $('rulesAgent').textContent = agent.hostname || agent.agentId;
  if (!agent.traffic) {
    hint.textContent = agent.error || '该主机未上报。';
    const tr = el('tr');
    const td = el('td', 'empty-cell', agent.error || '等待该主机上报样本');
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const rules = (agent.traffic.rules || []).slice().sort((x, y) => (y.packets || 0) - (x.packets || 0));
  if (!rules.length) {
    hint.textContent = '该主机没有规则计数：nft 版本不支持 JSON 导出，或规则集尚未加载。';
    const tr = el('tr');
    const td = el('td', 'empty-cell', '无可读规则计数');
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  hint.textContent = '按命中包数排序，显示前 8 条。';
  const max = Math.max(1, rules[0].packets || 1);
  rules.slice(0, 8).forEach((r) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', r.ruleId || '—'));
    const actCell = el('td');
    actCell.appendChild(el('span', 'badge ' + (r.action === 'accept' ? 'ok' : (r.action === 'drop' ? 'bad' : 'idle')), r.action || '—'));
    tr.appendChild(actCell);
    const packets = el('td', 'num');
    packets.appendChild(el('span', '', fmtInt(r.packets)));
    const bar = el('span', 'hit-bar');
    bar.style.width = Math.max(18, 92 * (r.packets || 0) / max) + 'px';
    bar.style.marginLeft = '8px';
    packets.appendChild(bar);
    tr.appendChild(packets);
    tr.appendChild(el('td', 'num', fmtBytes(r.bytes)));
    tbody.appendChild(tr);
  });
}

function postureFor(agentId) {
  const p = state.posture;
  if (!p || !p.agents) return null;
  for (let i = 0; i < p.agents.length; i++) {
    if (p.agents[i].agentId === agentId) return p.agents[i];
  }
  return null;
}

function badge(label, stateValue) {
  const span = el('span', 'badge ' + (stateValue || 'unknown'), label);
  span.title = label + '：' + (stateValue || 'unknown');
  return span;
}

// ---------------------------------------------------------------------------
// Posture chips
// ---------------------------------------------------------------------------

function renderControls(posture, errText) {
  const box = $('controls');
  clear(box);
  if (!posture) {
    box.appendChild(el('span', 'hint', errText || '防护态势不可用'));
    $('postureAt').textContent = '';
    $('postureSummary').textContent = '';
    return;
  }
  const controls = posture.controls || [];
  const byState = { ok: 0, warn: 0, off: 0, idle: 0, unknown: 0 };
  controls.forEach((c) => { byState[c.state] = (byState[c.state] || 0) + 1; });
  $('postureSummary').textContent = controls.length
    ? '共 ' + controls.length + ' 项：' + (byState.ok || 0) + ' 正常 · ' + ((byState.warn || 0) + (byState.off || 0)) + ' 关注 · ' + (byState.idle || 0) + ' 待配置'
    : '';
  controls.forEach((c) => {
    const chip = el('div', 'chip ctl ' + (c.state || 'unknown'));
    chip.title = c.detail || '';
    chip.setAttribute('role', 'button');
    chip.tabIndex = 0;
    const name = el('span', 'name');
    name.appendChild(el('span', 'dot'));
    name.appendChild(document.createTextNode(c.name || c.id || ''));
    chip.appendChild(name);
    chip.appendChild(el('span', 'detail', c.detail || ''));
    const open = () => openDetail(c.id);
    chip.addEventListener('click', open);
    chip.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(); }
    });
    box.appendChild(chip);
  });
  $('postureAt').textContent = '更新于 ' + (posture.at ? timeOnly(posture.at) : '—');
}

// ---------------------------------------------------------------------------
// Exposure
// ---------------------------------------------------------------------------

function statCard(icon, value, label, sub, cls) {
  const box = el('div', 'stat' + (cls ? ' ' + cls : ''));
  const iconBox = el('div', 's-icon');
  iconBox.appendChild(svgIcon(icon));
  box.appendChild(iconBox);
  const body = el('div', 's-body');
  body.appendChild(el('div', 's-value', value));
  body.appendChild(el('div', 's-label', label));
  if (sub) body.appendChild(el('div', 's-sub', sub));
  box.appendChild(body);
  return box;
}

function renderExposure(rep) {
  const statsBox = $('exposureStats');
  clear(statsBox);
  if (!rep) {
    $('exposureHint').textContent = '读取服务暴露面失败';
    return;
  }
  const sum = rep.summary || {};
  statsBox.appendChild(statCard('i-layers', fmtInt(sum.services || 0), '暴露服务', '来自已确认的策略版本'));
  statsBox.appendChild(statCard('i-server', fmtInt(sum.agents || 0), '承载主机', '仅统计有服务目录的主机'));
  statsBox.appendChild(statCard('i-alert', fmtInt(sum.anySource || 0), '对任意来源开放',
    (sum.anySource || 0) ? '建议收敛为来源白名单' : '没有 allowFrom=any 的服务',
    (sum.anySource || 0) ? 'warn' : ''));

  const tbody = $('exposureTable').querySelector('tbody');
  clear(tbody);
  const query = state.exposureQuery.trim().toLowerCase();
  const rows = [];
  (rep.agents || []).forEach((a) => {
    const host = a.hostname || a.agentId;
    const policy = a.policyName ? a.policyName + ' v' + a.version : '—';
    const services = a.services || [];
    if (!services.length) {
      rows.push({ host: host, policy: policy, service: null, note: a.error ? '读取失败：' + a.error : (a.note || '无服务目录'), error: !!a.error });
      return;
    }
    services.forEach((svc) => rows.push({ host: host, policy: policy, service: svc }));
  });
  const filtered = rows.filter((row) => {
    if (!query) return true;
    const hay = row.service
      ? [row.host, row.policy, row.service.name, row.service.protocol, row.service.port, (row.service.allowFrom || []).join(' ')].join(' ')
      : [row.host, row.policy, row.note].join(' ');
    return hay.toLowerCase().indexOf(query) >= 0;
  });
  if (!filtered.length) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', rows.length ? '没有匹配筛选条件的服务' : (rep.note || '没有已确认的服务目录'));
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    $('exposureHint').textContent = rep.note || '没有已确认的服务目录';
    return;
  }
  let lastHost = null;
  filtered.forEach((row) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', row.host === lastHost ? '' : row.host));
    tr.appendChild(el('td', '', row.host === lastHost ? '' : row.policy));
    if (!row.service) {
      const cell = el('td', row.error ? 'warn-cell' : '', row.note);
      cell.colSpan = 4;
      tr.appendChild(cell);
    } else {
      tr.appendChild(el('td', '', row.service.name || '—'));
      tr.appendChild(el('td', '', (row.service.protocol || '—') + ' / ' + (row.service.port || '—')));
      const srcCell = el('td');
      const sources = row.service.allowFrom || [];
      sources.forEach((src, i) => {
        if (i) srcCell.appendChild(document.createTextNode('、'));
        const isAny = src === 'any' || src === '0.0.0.0/0';
        if (isAny) {
          srcCell.appendChild(el('span', 'badge-public', 'any（公开）'));
        } else {
          srcCell.appendChild(document.createTextNode(src));
        }
      });
      if (!sources.length) srcCell.textContent = '—';
      tr.appendChild(srcCell);
      const logCell = el('td');
      logCell.appendChild(el('span', 'badge ' + (row.service.log ? 'ok' : 'idle'), row.service.log ? '开' : '关'));
      tr.appendChild(logCell);
    }
    lastHost = row.host;
    tbody.appendChild(tr);
  });
  $('exposureHint').textContent = '汇总：' + (sum.services || 0) + ' 个服务 / ' + (sum.agents || 0) +
    ' 台主机，其中 ' + (sum.anySource || 0) + ' 个对任意来源开放。' + (rep.note ? ' ' + rep.note : '');
}

// ---------------------------------------------------------------------------
// Baseline
// ---------------------------------------------------------------------------

function renderBaseline(rep) {
  const groupsBox = $('baselineGroups');
  const summaryBox = $('baselineSummary');
  const findingsBox = $('baselineFindings');
  const bar = $('baselineBar');
  clear(groupsBox);
  clear(summaryBox);
  clear(findingsBox);
  clear(bar);
  if (!rep) {
    $('baselineHint').textContent = '读取安全基线失败';
    groupsBox.appendChild(el('span', 'hint', '基线数据不可用'));
    return;
  }
  const summary = rep.summary || {};
  const states = ['enforced', 'partial', 'off', 'external', 'unknown'];
  const total = states.reduce((n, s) => n + (summary[s] || 0), 0);
  states.forEach((key) => {
    const chip = el('button', 'bl-stat ' + key);
    chip.type = 'button';
    chip.appendChild(el('i'));
    chip.appendChild(document.createTextNode((STATUS_LABEL[key] || key) + ' ' + (summary[key] || 0)));
    chip.title = '筛选：' + (STATUS_LABEL[key] || key);
    chip.addEventListener('click', () => {
      state.baselineFilter = state.baselineFilter === key ? 'all' : key;
      syncBaselineTabs();
      renderBaseline(rep);
    });
    summaryBox.appendChild(chip);
  });

  const colors = { enforced: '#34d399', partial: '#fbbf24', off: '#f87171', external: '#a78bfa', unknown: '#647c94' };
  states.forEach((key) => {
    const value = summary[key] || 0;
    if (!value) return;
    const seg = el('i');
    seg.style.width = (total ? (100 * value) / total : 0) + '%';
    seg.style.background = colors[key];
    bar.appendChild(seg);
  });

  const groups = {};
  (rep.items || []).forEach((it) => { (groups[it.category] = groups[it.category] || []).push(it); });
  Object.keys(BASELINE_CATEGORIES).forEach((cat) => {
    if (!groups[cat]) return;
    const items = groups[cat].filter((it) => state.baselineFilter === 'all' || it.status === state.baselineFilter);
    if (!items.length) return;
    const group = el('div', 'bl-group');
    const head = el('h3');
    head.appendChild(document.createTextNode(BASELINE_CATEGORIES[cat]));
    head.appendChild(el('em', '', items.length + ' 项'));
    group.appendChild(head);
    items.forEach((it) => {
      const row = el('button', 'bl-item ' + (it.status || 'unknown'));
      row.type = 'button';
      row.title = it.evidence || '';
      row.appendChild(el('span', 'bl-dot'));
      row.appendChild(el('span', 'bl-name', it.id + '. ' + it.name));
      row.appendChild(el('span', 'bl-st', STATUS_LABEL[it.status] || it.status));
      row.appendChild(svgIcon('i-chevron', 'bl-chev'));
      row.addEventListener('click', () => openBaselineDetail(it));
      group.appendChild(row);
    });
    groupsBox.appendChild(group);
  });
  if (!groupsBox.firstChild) groupsBox.appendChild(emptyState('i-shield', '当前筛选下没有基线项'));

  (rep.findings || []).slice(0, 8).forEach((f) => {
    const div = el('div', 'bl-finding ' + (f.severity || 'medium'),
      '[' + (f.severity || 'medium') + '] ' + (f.policy || '') + ' ' + (f.ruleId || '') + ' — ' + f.message);
    findingsBox.appendChild(div);
  });

  $('baselineHint').textContent = rep.note || ('共 ' + total + ' 项；其中 ' + (summary.off || 0) + ' 项当前未开启，' +
    (summary.external || 0) + ' 项需要外接产品或网络侧能力。');
}

function syncBaselineTabs() {
  document.querySelectorAll('#baselineFilter .tab').forEach((tab) => {
    tab.classList.toggle('active', tab.getAttribute('data-status') === state.baselineFilter);
  });
}

function openBaselineDetail(item) {
  openDrawer(item.id + '. ' + item.name, (body) => {
    addKV(body, '状态', STATUS_LABEL[item.status] || item.status, 'status-' + item.status);
    addKV(body, '判定依据', item.evidence || '—');
    addKV(body, '整改动作', item.action || '无需整改动作；保持证据可追溯。');
    if (item.manualRequired) addKV(body, '复核要求', '该项需要人工二次复验，可在对应模块页提交。');
    const related = (state.baseline && state.baseline.findings || []).filter((f) => {
      if (item.id === '2') return f.code === 'public-database-port';
      if (item.id === '3') return f.code === 'public-admin-port' || f.code === 'management-any-source';
      if (item.id === '17') return f.code === 'high-risk-egress';
      return false;
    });
    related.forEach((f) => addKV(body, '策略发现', f.message));
  });
}

function addKV(body, key, value, cls) {
  const row = el('div', 'kv');
  row.appendChild(el('div', 'k', key));
  row.appendChild(el('div', 'v' + (cls ? ' ' + cls : ''), value === null || value === undefined || value === '' ? '—' : value));
  body.appendChild(row);
}

// ---------------------------------------------------------------------------
// Rule audit
// ---------------------------------------------------------------------------

function renderRuleAudit(rep) {
  const tbody = $('ruleAuditTable').querySelector('tbody');
  clear(tbody);
  const hint = $('ruleAuditHint');
  if (!rep) {
    hint.textContent = '读取规则命中审计失败';
    const tr = el('tr');
    const td = el('td', 'empty-cell', '规则命中审计不可用');
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  const agents = rep.agents || [];
  if (!agents.length) {
    hint.textContent = rep.note || '没有主机';
    const tr = el('tr');
    const td = el('td', 'empty-cell', rep.note || '没有主机');
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  agents.forEach((row) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', row.hostname || row.agentId));
    tr.appendChild(el('td', '', row.policy ? (row.policy + ' v' + row.version) : '—'));
    tr.appendChild(el('td', 'num', fmtInt(row.checked)));
    const unused = (row.unused || []).length;
    const unusedCell = el('td', 'num');
    unusedCell.appendChild(el('span', 'badge ' + (unused ? 'warn' : 'ok'), fmtInt(unused)));
    tr.appendChild(unusedCell);
    tr.appendChild(el('td', row.error ? 'warn-cell' : '', row.error || row.note || '可审计'));
    if (!row.error) tr.addEventListener('click', () => openRuleAuditDetail(row.agentId));
    tbody.appendChild(tr);
  });
  const sum = rep.summary || {};
  hint.textContent = rep.note || ('汇总：检查 ' + (sum.checked || 0) + ' 条规则，0 命中 ' + (sum.unused || 0) + ' 条。点击某台主机查看明细。');
}

function openRuleAuditDetail(agentId) {
  const rep = state.ruleAudit;
  if (!rep) return;
  let row = null;
  (rep.agents || []).forEach((x) => { if (x.agentId === agentId) row = x; });
  if (!row) return;
  openDrawer('规则命中：' + (row.hostname || row.agentId), (body) => {
    addKV(body, '策略', row.policy ? (row.policy + ' v' + row.version) : '—');
    addKV(body, '检查规则', String(row.checked));
    addKV(body, '0 命中', String((row.unused || []).length));
    (row.unused || []).slice(0, 50).forEach((u) => {
      addKV(body, u.ruleId, u.action + ' ' + u.protocol + '/' + u.port + ' ' + u.source + ' → ' + u.destination);
    });
    if (!row.unused || !row.unused.length) addKV(body, '说明', '没有 0 命中规则');
    else addKV(body, '处理建议', '每条 0 命中规则都要有保留理由或删除工单；此项对应基线第 5 项。');
  });
}

// ---------------------------------------------------------------------------
// Hardening
// ---------------------------------------------------------------------------

function effectiveHardening() {
  if (state.hardening) return state.hardening;
  const p = state.summary && state.summary.hardening && state.summary.hardening.profile;
  if (!p) return null;
  return {
    invalidDrop: p.invalidDrop,
    synRatePerSecond: p.synRatePerSecond, synBurst: p.synBurst,
    sourceRatePerSecond: p.sourceRatePerSecond, sourceBurst: p.sourceBurst,
    sourceMaxConns: p.sourceMaxConns,
    icmpRatePerSecond: p.icmpRatePerSecond, icmpBurst: p.icmpBurst,
    udpRatePerSecond: p.udpRatePerSecond, udpBurst: p.udpBurst,
    httpRatePerSecond: p.httpRatePerSecond, httpBurst: p.httpBurst,
    malformedDrop: p.malformedDrop,
    bruteForce: {
      enabled: p.bruteForceEnabled,
      ports: p.bruteForcePorts || [22],
      attemptsPerMinute: p.bruteForceAttemptsPerMinute || 0,
      banSeconds: p.bruteForceBanSeconds || 0,
      maxEntries: 0,
    },
  };
}

function hardeningGroups(h) {
  const bf = h.bruteForce || {};
  return [
    {
      title: '连接状态', note: '丢弃不该出现的包，不依赖应用层',
      items: [
        { key: 'invalid', title: '非法状态丢弃', sub: 'ct state invalid drop', on: !!h.invalidDrop, detail: '丢弃不匹配任何连接状态的包' },
        { key: 'malformed', title: '畸形 TCP 标志', sub: '空标志 / FIN+SYN', on: !!h.malformedDrop, detail: '空标志、FIN+SYN 等不会有正常栈发出的组合' },
      ],
    },
    {
      title: '速率与并发', note: '限制单机与单源的新建连接预算',
      items: [
        { key: 'syn', title: 'SYN 速率上限', sub: '全局 ' + (h.synRatePerSecond || 0) + '/s · 突发 ' + (h.synBurst || 0), on: h.synRatePerSecond > 0, edit: 'syn', detail: '全局 SYN 包速率与突发' },
        { key: 'source', title: '按源新建速率', sub: (h.sourceRatePerSecond || 0) + '/s 每源 · 突发 ' + (h.sourceBurst || 0), on: h.sourceRatePerSecond > 0, edit: 'source', detail: '每个源地址的新建连接速率' },
        { key: 'conn', title: '按源并发上限', sub: (h.sourceMaxConns || 0) + ' 条每源', on: h.sourceMaxConns > 0, edit: 'source', detail: '每个源地址的并发连接数' },
      ],
    },
    {
      title: '洪泛防护', note: 'ICMP / UDP / HTTP(S) 分类限速',
      items: [
        { key: 'icmp', title: 'ICMP 洪泛上限', sub: 'echo-request ' + (h.icmpRatePerSecond || 0) + '/s · 突发 ' + (h.icmpBurst || 0), on: h.icmpRatePerSecond > 0, edit: 'icmp', detail: '入向 echo-request 速率' },
        { key: 'udp', title: 'UDP 洪泛上限', sub: '每源 ' + (h.udpRatePerSecond || 0) + '/s · 突发 ' + (h.udpBurst || 0), on: h.udpRatePerSecond > 0, edit: 'udp', detail: '每个源的 UDP 新流速率' },
        { key: 'http', title: 'HTTP(S) 速率', sub: '每源 ' + (h.httpRatePerSecond || 0) + '/s · 突发 ' + (h.httpBurst || 0), on: h.httpRatePerSecond > 0, edit: 'http', detail: '80/443 每源新建连接速率' },
      ],
    },
    {
      title: '暴力破解', note: '达到阈值后自动加入封禁集合',
      items: [
        {
          key: 'bf', title: '暴破封禁',
          sub: '每源 ' + (bf.attemptsPerMinute || 0) + '/分钟 → 封禁 ' + (bf.banSeconds || 0) + ' 秒',
          on: !!bf.enabled, edit: 'bf',
          detail: '端口 ' + ((bf.ports || []).join('、') || '—') + '；集合上限 ' + (bf.maxEntries || '—'),
        },
      ],
    },
  ];
}

function renderSwitches(h) {
  h = h || effectiveHardening();
  const box = $('switches');
  clear(box);
  if (!h) {
    box.appendChild(el('p', 'hint', '无法读取防护档'));
    return;
  }
  const editable = canManage() && !!state.hardening;
  const readOnly = !canManage();
  hardeningGroups(h).forEach((group) => {
    const section = el('section', 'sw-group');
    const head = el('div', 'sw-group-head');
    head.appendChild(el('h3', '', group.title));
    head.appendChild(el('span', '', group.note));
    section.appendChild(head);
    const grid = el('div', 'sw-grid');
    group.items.forEach((item) => {
      const card = el('div', 'sw ' + (item.on ? 'on' : 'off'));
      const top = el('div', 'sw-top');
      const text = el('div', 't');
      text.appendChild(el('b', '', item.title));
      text.appendChild(el('small', '', item.sub));
      top.appendChild(text);
      const toggle = el('button', 'toggle');
      toggle.type = 'button';
      toggle.setAttribute('role', 'switch');
      toggle.setAttribute('aria-pressed', item.on ? 'true' : 'false');
      toggle.setAttribute('aria-label', item.title);
      toggle.disabled = readOnly;
      toggle.title = readOnly ? '只读角色不能修改防护档' : (item.on ? '点击关闭（会写入审计）' : '点击开启');
      if (!readOnly) {
        toggle.addEventListener('click', () => toggleHardening(item.key, !item.on, toggle));
      }
      top.appendChild(toggle);
      card.appendChild(top);
      const meta = el('div', 'sw-meta');
      meta.appendChild(el('span', 'budget', item.on ? '运行中' : '已关闭'));
      meta.appendChild(el('span', 'sw-hint', item.detail));
      card.appendChild(meta);
      if (item.edit) {
        const actions = el('div', 'sw-actions');
        const stateText = el('span', 'sw-hint', editable ? '阈值可调整，保存后写入审计' : '阈值只读');
        actions.appendChild(stateText);
        if (editable) {
          const edit = el('button', 'link');
          edit.type = 'button';
          edit.appendChild(svgIcon('i-edit'));
          edit.appendChild(document.createTextNode('调整阈值'));
          edit.addEventListener('click', () => openThresholdEditor(item.edit));
          actions.appendChild(edit);
        }
        card.appendChild(actions);
      }
      grid.appendChild(card);
    });
    section.appendChild(grid);
    box.appendChild(section);
  });
  const hint = $('hardeningHint');
  if (readOnly) hint.textContent = '只读角色：可以查看防护状态，修改需要管理员账号。';
  else if (!state.hardening) hint.textContent = '防护档尚未完整加载，暂不能修改。';
  else hint.textContent = '关闭任意一项都会写入审计链；阈值保存后对下一次候选渲染生效。';
  renderHardeningSummary(h);
}

function renderHardeningSummary(h) {
  const box = $('hardeningSummary');
  clear(box);
  const groups = hardeningGroups(h);
  const items = groups.reduce((all, g) => all.concat(g.items), []);
  const on = items.filter((i) => i.on).length;
  const total = items.length;
  const bf = h.bruteForce || {};
  const entries = [
    { value: on + ' / ' + total, label: '已开启防护', pct: total ? (100 * on) / total : 0 },
    { value: String(total - on), label: '已关闭', pct: total ? (100 * (total - on)) / total : 0 },
    { value: bf.enabled ? '运行中' : '已关闭', label: '暴破封禁', pct: bf.enabled ? 100 : 0 },
    { value: h.profileVersion ? 'v' + h.profileVersion : '—', label: '防护档版本' },
  ];
  entries.forEach((e) => {
    const item = el('div', 'hs-item');
    item.appendChild(el('span', 'hs-value', e.value));
    item.appendChild(el('span', 'hs-label', e.label));
    if (typeof e.pct === 'number') {
      const bar = el('span', 'hs-bar');
      bar.appendChild(el('i')).style.width = e.pct + '%';
      item.appendChild(bar);
    }
    box.appendChild(item);
  });
  if (h.updatedBy || h.updatedAt) {
    const item = el('div', 'hs-item');
    item.appendChild(el('span', 'hs-value', h.updatedBy || '—'));
    item.appendChild(el('span', 'hs-label', '最近修改 ' + (h.updatedAt ? dateTime(h.updatedAt) : '—')));
    box.appendChild(item);
  }
}

const HARDENING_LABELS = {
  invalid: '非法状态丢弃', malformed: '畸形 TCP 标志', syn: 'SYN 速率上限',
  source: '按源新建速率', conn: '按源并发上限', icmp: 'ICMP 洪泛上限',
  udp: 'UDP 洪泛上限', http: 'HTTP(S) 速率', bf: '暴破封禁',
};

// Weakening a host is a decision, not a toggle: turning one off asks for an
// explicit confirmation first. Turning one on is immediate because it restores
// the safe state.
function toggleHardening(key, on, button) {
  if (!canManage()) { setBanner('只读角色不能修改防护档'); return; }
  if (!state.hardening) { setBanner('防护档尚未加载，无法修改'); return; }
  if (state.savingHardening) return;
  if (!on) { confirmDisableHardening(key); return; }
  applyHardeningToggle(key, true, button);
}

function confirmDisableHardening(key) {
  openDrawer('关闭防护 · ' + (HARDENING_LABELS[key] || key), (body) => {
    body.appendChild(el('p', 'hint',
      '关闭后该项防护会从下一次候选渲染中移除，主机在重新开启前不再受该规则保护。' +
      '操作会写入审计链并出现在总览告警中。'));
    const warning = el('div', 'bl-finding high',
      '这是降低防护的变更，不是普通设置。请确认已经评估过暴露窗口与回滚方式。');
    body.appendChild(warning);
    const actions = el('div', 'form-actions');
    const cancel = el('button', 'btn ghost', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeDrawer);
    const confirm = el('button', 'btn danger', '确认关闭并写入审计');
    confirm.type = 'button';
    confirm.addEventListener('click', () => {
      closeDrawer();
      applyHardeningToggle(key, false);
    });
    actions.appendChild(cancel);
    actions.appendChild(confirm);
    body.appendChild(actions);
  });
}

async function applyHardeningToggle(key, on, button) {
  if (!canManage()) { setBanner('只读角色不能修改防护档'); return; }
  if (!state.hardening) { setBanner('防护档尚未加载，无法修改'); return; }
  if (state.savingHardening) return;
  const next = JSON.parse(JSON.stringify(state.hardening));
  if (key === 'invalid') next.invalidDrop = on;
  if (key === 'malformed') next.malformedDrop = on;
  if (key === 'syn') { next.synRatePerSecond = on ? 200 : 0; next.synBurst = on ? 400 : 0; }
  if (key === 'source') { next.sourceRatePerSecond = on ? 50 : 0; next.sourceBurst = on ? 100 : 0; }
  if (key === 'conn') next.sourceMaxConns = on ? 200 : 0;
  if (key === 'icmp') { next.icmpRatePerSecond = on ? 100 : 0; next.icmpBurst = on ? 200 : 0; }
  if (key === 'udp') { next.udpRatePerSecond = on ? 200 : 0; next.udpBurst = on ? 400 : 0; }
  if (key === 'http') { next.httpRatePerSecond = on ? 30 : 0; next.httpBurst = on ? 60 : 0; }
  if (key === 'bf') {
    next.bruteForce = Object.assign({ ports: [22], attemptsPerMinute: 6, banSeconds: 3600, maxEntries: 65536 }, next.bruteForce || {});
    next.bruteForce.enabled = on;
    if (on && (!next.bruteForce.ports || !next.bruteForce.ports.length)) next.bruteForce.ports = [22];
  }
  if (button) button.disabled = true;
  state.savingHardening = true;
  const r = await putHardening(next);
  state.savingHardening = false;
  if (button) button.disabled = false;
  if (r.status === 200) {
    state.hardening = r.body;
    renderSwitches(r.body);
    pollPosture();
    pollSummary();
    showToast(on ? '防护已开启：' + key : '防护已关闭：' + key, on ? '' : 'error');
  } else {
    setBanner(errorText(r, '修改防护档失败'));
  }
}

async function putHardening(next) {
  let r;
  try {
    r = await api('/api/v1/hardening', {
      method: 'PUT',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(next),
    });
  } catch (e) {
    return { status: 0, body: { error: { message: '请求失败：' + e.message } } };
  }
  return r;
}

const THRESHOLD_SPEC = {
  syn: { title: 'SYN 速率上限', fields: [
    { key: 'synRatePerSecond', label: '每秒包数', min: 0, max: 100000, hint: '0 表示关闭该防护' },
    { key: 'synBurst', label: '突发包数', min: 0, max: 100000, hint: '速率大于 0 时必须大于 0' },
  ] },
  source: { title: '按源速率与并发', fields: [
    { key: 'sourceRatePerSecond', label: '每源每秒新建', min: 0, max: 100000 },
    { key: 'sourceBurst', label: '每源突发', min: 0, max: 100000 },
    { key: 'sourceMaxConns', label: '每源并发上限', min: 0, max: 1000000 },
  ] },
  icmp: { title: 'ICMP 洪泛上限', fields: [
    { key: 'icmpRatePerSecond', label: '每秒 echo 请求', min: 0, max: 100000 },
    { key: 'icmpBurst', label: '突发', min: 0, max: 100000 },
  ] },
  udp: { title: 'UDP 洪泛上限', fields: [
    { key: 'udpRatePerSecond', label: '每源每秒新流', min: 0, max: 100000 },
    { key: 'udpBurst', label: '突发', min: 0, max: 100000 },
  ] },
  http: { title: 'HTTP(S) 速率', fields: [
    { key: 'httpRatePerSecond', label: '每源每秒新建', min: 0, max: 100000 },
    { key: 'httpBurst', label: '突发', min: 0, max: 100000 },
  ] },
  bf: { title: '暴破封禁阈值', fields: [
    { key: 'ports', label: '监听端口', type: 'ports', hint: '逗号分隔，例如 22,3389' },
    { key: 'attemptsPerMinute', label: '每分钟尝试', min: 1, max: 1000 },
    { key: 'banSeconds', label: '封禁秒数', min: 60, max: 86400 },
    { key: 'maxEntries', label: '集合上限', min: 1024, max: 1000000 },
  ] },
};

function openThresholdEditor(kind) {
  const spec = THRESHOLD_SPEC[kind];
  if (!spec) return;
  const h = state.hardening;
  if (!h) return;
  const bf = h.bruteForce || {};
  openDrawer('调整阈值 · ' + spec.title, (body) => {
    const intro = el('p', 'hint', '保存会写入审计链。速率与突发必须同时为正；0 表示关闭该防护。');
    body.appendChild(intro);
    const form = el('form');
    const grid = el('div', 'form-grid');
    spec.fields.forEach((field) => {
      const wrap = el('label', 'form-field');
      wrap.appendChild(document.createTextNode(field.label));
      const input = el('input');
      input.type = field.type === 'ports' ? 'text' : 'number';
      if (field.type !== 'ports') {
        input.min = String(field.min);
        input.max = String(field.max);
        input.step = '1';
      }
      if (field.key === 'ports') input.value = (bf.ports || []).join(',');
      else if (kind === 'bf') input.value = String(bf[field.key] === undefined ? '' : bf[field.key]);
      else input.value = String(h[field.key] === undefined ? 0 : h[field.key]);
      input.name = field.key;
      wrap.appendChild(input);
      if (field.hint) wrap.appendChild(el('small', '', field.hint));
      grid.appendChild(wrap);
    });
    form.appendChild(grid);
    const error = el('p', 'form-error');
    form.appendChild(error);
    const actions = el('div', 'form-actions');
    const save = el('button', 'btn primary', '保存并写入审计');
    save.type = 'submit';
    const cancel = el('button', 'btn ghost', '取消');
    cancel.type = 'button';
    cancel.addEventListener('click', closeDrawer);
    actions.appendChild(save);
    actions.appendChild(cancel);
    form.appendChild(actions);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      error.textContent = '';
      const next = JSON.parse(JSON.stringify(h));
      const values = {};
      const formData = new FormData(form);
      for (const field of spec.fields) {
        const raw = String(formData.get(field.key) || '').trim();
        if (field.type === 'ports') {
          const ports = raw.split(/[,，\s]+/).filter(Boolean).map(Number);
          if (!ports.length || ports.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) {
            error.textContent = '端口必须是 1..65535 的整数，用逗号分隔';
            return;
          }
          values.ports = ports;
          continue;
        }
        const num = Number(raw);
        if (!Number.isFinite(num) || !Number.isInteger(num) || num < field.min || num > field.max) {
          error.textContent = field.label + ' 必须是 ' + field.min + '..' + field.max + ' 的整数';
          return;
        }
        values[field.key] = num;
      }
      if (kind === 'bf') {
        if (values.attemptsPerMinute < 1 || values.banSeconds < 60 || values.maxEntries < 1024) {
          error.textContent = '暴破阈值超出允许范围';
          return;
        }
        next.bruteForce = Object.assign({}, bf, values);
      } else {
        Object.keys(values).forEach((k) => { next[k] = values[k]; });
        const pairs = { syn: ['synRatePerSecond', 'synBurst'], source: ['sourceRatePerSecond', 'sourceBurst'], icmp: ['icmpRatePerSecond', 'icmpBurst'], udp: ['udpRatePerSecond', 'udpBurst'], http: ['httpRatePerSecond', 'httpBurst'] };
        const pair = pairs[kind];
        if (pair && next[pair[0]] > 0 && next[pair[1]] <= 0) {
          error.textContent = '速率大于 0 时突发必须大于 0';
          return;
        }
      }
      save.disabled = true;
      const r = await putHardening(next);
      save.disabled = false;
      if (r.status === 200) {
        state.hardening = r.body;
        renderSwitches(r.body);
        pollPosture();
        pollSummary();
        closeDrawer();
        showToast('阈值已保存并写入审计链');
      } else {
        error.textContent = errorText(r, '保存阈值失败');
      }
    });
    body.appendChild(form);
  });
}

// ---------------------------------------------------------------------------
// Protection modules / manual review
// ---------------------------------------------------------------------------

function renderModuleNav(rep) {
  const box = $('moduleNav');
  const nav = $('nav');
  const scrollTop = nav ? nav.scrollTop : 0;
  clear(box);
  const groups = [];
  const byName = {};
  (rep.modules || []).forEach((m) => {
    if (!byName[m.categoryName]) { byName[m.categoryName] = []; groups.push(m.categoryName); }
    byName[m.categoryName].push(m);
  });
  groups.forEach((name) => {
    box.appendChild(el('div', 'nav-label', name));
    byName[name].forEach((m) => {
      const btn = el('button');
      btn.type = 'button';
      btn.setAttribute('data-module', m.id);
      btn.className = 'st-' + m.status + (state.moduleId === m.id ? ' active' : '');
      btn.title = m.name + '：' + statusOf(m.status) + ' / ' + verificationOf(m.verification);
      btn.appendChild(el('span', 'nav-dot'));
      btn.appendChild(el('span', 'nav-name', m.id + '. ' + m.name));
      if (m.verification === 'pending' || m.verification === 'stale' || m.verification === 'rejected' || m.verification === 'action_required') {
        btn.appendChild(el('span', 'nav-badge', '!'));
      }
      btn.addEventListener('click', () => goModule(m.id));
      box.appendChild(btn);
    });
  });
  $('moduleCount').textContent = String((rep.modules || []).length || 23);
  updateManualBadge(manualCount(rep.summary));
  // Re-rendering every 30s must not yank the operator back to the top of a
  // 23-module list while they are reading it.
  if (nav) nav.scrollTop = scrollTop;
}

function statusOf(s) { return STATUS_LABEL[s] || s || '—'; }
function verificationOf(s) { return VERIFICATION_LABEL[s] || s || '—'; }

async function loadModule(id) {
  let r;
  try { r = await api('/api/v1/protection/modules/' + encodeURIComponent(id)); } catch (e) {
    $('verifyError').textContent = '读取模块失败：' + e.message;
    return;
  }
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) {
    $('verifyError').textContent = errorText(r, '读取模块失败');
    return;
  }
  state.moduleDetail = r.body;
  renderModuleDetail(r.body);
}

function renderModuleDetail(d) {
  // A deep link (#/module/19) can arrive before the module list has loaded, so
  // the fallback title from showModule is replaced as soon as the detail lands.
  $('pageTitle').textContent = d.name || ('防护模块 ' + d.id);
  $('pageSubtitle').textContent = (d.categoryName || '') + ' · ' + statusOf(d.status) +
    ' · ' + verificationOf(d.verification);
  document.title = $('pageTitle').textContent + ' · CrossGuard';
  $('moduleCategory').textContent = (d.categoryName || '') + ' · MODULE ' + d.id;
  $('moduleName').textContent = d.name || '—';
  $('moduleEvidence').textContent = d.evidence || '—';
  $('moduleAction').textContent = d.action || '无需整改动作；保持证据可追溯。';
  const st = $('moduleStatus');
  st.textContent = statusOf(d.status);
  st.className = 'pill st-' + d.status;
  const v = $('moduleVerification');
  v.textContent = verificationOf(d.verification);
  v.className = 'pill v-' + d.verification;
  let meta = '证据哈希 ' + String(d.evidenceHash || '—').replace('sha256:', '').slice(0, 16) + '…';
  if (d.verifiedAt) {
    meta += ' · 最近复验 ' + dateTime(d.verifiedAt) + ' · ' + (d.verifiedBy || '—');
  }
  if (d.expiresAt) meta += ' · 有效期至 ' + String(d.expiresAt).substring(0, 10);
  $('moduleMeta').textContent = meta;
  $('verifyWho').textContent = canManage() ? '管理员可提交' : '只读角色：不可提交';
  const isOff = d.status === 'off';
  const admin = canManage();
  $('verifyNote').disabled = !admin;
  $('verifyConfirm').disabled = !admin || isOff;
  $('verifyConfirm').title = isOff ? '该项防护未开启，不能确认通过；请先整改' : '';
  $('verifyReject').disabled = !admin;

  const checks = $('moduleChecks');
  clear(checks);
  (d.checks || []).forEach((c, i) => {
    const row = el('div', 'check-item');
    row.appendChild(el('span', 'check-idx', String(i + 1)));
    const body = el('div');
    body.appendChild(el('div', 'check-title', c.title || c.id));
    body.appendChild(el('div', 'check-detail', c.detail || ''));
    row.appendChild(body);
    row.appendChild(el('span', 'check-manual', c.manual ? '需人工' : '自动证据'));
    checks.appendChild(row);
  });
  if (!checks.firstChild) checks.appendChild(el('p', 'hint', '该模块没有附加复核清单。'));

  const hist = $('moduleHistory');
  clear(hist);
  if (!d.history || !d.history.length) {
    hist.appendChild(el('p', 'hint', d.manualRequired
      ? '还没有人工复验记录；该模块在队列中等待确认。'
      : '自动判定成立，无需强制人工复验；如需留痕可提交一次。'));
    return;
  }
  d.history.forEach((h) => {
    const row = el('div', 'history-row');
    row.appendChild(el('span', 'h-dec ' + h.decision, h.decision === 'confirmed' ? '确认通过' : '拒绝/整改'));
    row.appendChild(el('span', 'h-note', h.note || '—'));
    const meta = el('span', 'h-meta', (h.actorUsername || '—') + ' · ' + dateTime(h.createdAt));
    if (h.stale) meta.appendChild(el('span', 'h-stale', ' · ' + (h.staleReason || '已过期')));
    row.appendChild(meta);
    hist.appendChild(row);
  });
}

async function submitVerification(decision) {
  if (!canManage()) { $('verifyError').textContent = '只读角色不能提交复验'; return; }
  const note = $('verifyNote').value.trim();
  if (note.length < 12) {
    $('verifyError').textContent = '复核说明至少 12 个字符：写清证据、测试方法和结论';
    return;
  }
  $('verifyConfirm').disabled = true;
  $('verifyReject').disabled = true;
  $('verifyError').textContent = '';
  let r;
  try {
    r = await api('/api/v1/protection/modules/' + encodeURIComponent(state.moduleId) + '/verify', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ decision: decision, note: note }),
    });
  } catch (e) {
    $('verifyError').textContent = '提交失败：' + e.message;
    $('verifyConfirm').disabled = false;
    $('verifyReject').disabled = false;
    return;
  }
  if (r.status !== 200) {
    $('verifyError').textContent = errorText(r, '提交复验失败');
    $('verifyConfirm').disabled = false;
    $('verifyReject').disabled = false;
    return;
  }
  state.moduleDetail = r.body;
  $('verifyNote').value = '';
  renderModuleDetail(r.body);
  pollModules();
  pollSummary();
  showToast(decision === 'confirmed' ? '已确认通过并写入审计' : '已提交整改要求并写入审计',
    decision === 'confirmed' ? '' : 'error');
}

function renderManual(rep) {
  const sum = rep.summary || {};
  const box = $('manualSummary');
  clear(box);
  const add = (cls, text) => {
    const s = el('span', 'bl-stat ' + cls);
    s.appendChild(el('i'));
    s.appendChild(document.createTextNode(text));
    box.appendChild(s);
  };
  add('off', '待复验 ' + (sum.manualPending || 0));
  add('partial', '已过期 ' + (sum.manualStale || 0));
  add('off', '已拒绝 ' + (sum.manualRejected || 0));
  add('partial', '待整改 ' + (sum.actionRequired || 0));
  add('enforced', '已确认 ' + (sum.manualConfirmed || 0));

  const tbody = $('manualTable').querySelector('tbody');
  clear(tbody);
  const rows = rep.modules || [];
  if (!rows.length) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', '没有待人工复验的模块。');
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    $('manualHint').textContent = '所有不确定项都已确认且证据未变化。';
    return;
  }
  rows.forEach((m) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', m.id + '. ' + m.name));
    const st = el('td');
    st.appendChild(el('span', 'pill st-' + m.status, statusOf(m.status)));
    tr.appendChild(st);
    const v = el('td');
    v.appendChild(el('span', 'pill v-' + m.verification, verificationOf(m.verification)));
    tr.appendChild(v);
    tr.appendChild(el('td', 'warn-cell', m.evidence || '—'));
    const action = el('td');
    const btn = el('button', 'btn ghost', '打开模块');
    btn.type = 'button';
    btn.addEventListener('click', (ev) => { ev.stopPropagation(); goModule(m.id); });
    action.appendChild(btn);
    tr.appendChild(action);
    tr.addEventListener('click', () => goModule(m.id));
    tbody.appendChild(tr);
  });
  $('manualHint').textContent = '共 ' + rows.length + ' 项待处理；打开模块后可提交人工复验。';
}

// ---------------------------------------------------------------------------
// Audit trail
// ---------------------------------------------------------------------------

function auditQuery(reset) {
  const params = new URLSearchParams();
  params.set('limit', '100');
  params.set('order', $('auditOrder') ? $('auditOrder').value : 'desc');
  const add = (id, key) => {
    const node = $(id);
    const value = node && String(node.value || '').trim();
    if (value) params.set(key, value);
  };
  add('auditActor', 'actor');
  add('auditAction', 'action');
  add('auditOutcome', 'outcome');
  add('auditRequestId', 'requestId');
  add('auditSourceIp', 'sourceIp');
  add('auditStatus', 'status');
  if (!reset && state.auditCursor) params.set('cursor', state.auditCursor);
  return params;
}

async function loadAudit(reset) {
  if (!canAudit()) {
    $('auditHint').textContent = '当前角色没有 audit:read 权限，无法查看审计日志。';
    return;
  }
  if (state.busy.audit) return;
  state.busy.audit = true;
  if (reset) {
    state.auditCursor = '';
    state.auditCount = 0;
    clear($('auditTable').querySelector('tbody'));
  }
  const params = auditQuery(reset);
  let r;
  try {
    r = await api('/api/v1/audit?' + params.toString());
  } catch (e) {
    state.busy.audit = false;
    $('auditHint').textContent = '读取审计失败：' + e.message;
    return;
  }
  state.busy.audit = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status === 403) {
    $('auditHint').textContent = '当前角色没有 audit:read 权限，无法查看审计日志。';
    return;
  }
  if (r.status !== 200) {
    $('auditHint').textContent = errorText(r, '读取审计失败');
    return;
  }
  const items = (r.body && r.body.items) || [];
  state.auditCursor = (r.body && r.body.nextCursor) || '';
  state.auditCount += items.length;
  renderAuditRows(items, reset);
  $('auditEntries').textContent = fmtInt(state.auditCount) + ' 条';
  $('auditMore').classList.toggle('hidden', !state.auditCursor);
  $('auditHint').textContent = '已加载 ' + fmtInt(state.auditCount) + ' 条；读取审计本身也会写入审计链。';
  if (reset && !state.auditVerified) {
    // The list's own audit.read completion row is appended after the handler
    // returns; give it a moment so the chain count is not one row stale.
    setTimeout(() => { if (!state.auditVerified) verifyAudit(); }, 350);
  }
}

function renderAuditRows(items, reset) {
  const tbody = $('auditTable').querySelector('tbody');
  if (reset) clear(tbody);
  if (!items.length) {
    if (reset) {
      const tr = el('tr');
      const td = el('td', 'empty-cell', '没有匹配的审计记录。');
      td.colSpan = 10;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
    return;
  }
  const outcomeClass = (o) => {
    if (o === 'succeeded') return 'ok';
    if (o === 'failed' || o === 'aborted') return 'bad';
    if (o === 'denied') return 'warn';
    return 'idle';
  };
  items.forEach((row) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', String(row.seq)));
    tr.appendChild(el('td', '', dateTime(row.timestamp)));
    tr.appendChild(el('td', '', row.actorUsername || row.actorId || '—'));
    tr.appendChild(el('td', '', row.actorRole || '—'));
    tr.appendChild(el('td', '', row.action || '—'));
    tr.appendChild(el('td', '', (row.resourceType || '—') + (row.resourceId ? '/' + row.resourceId : '')));
    const out = el('td');
    out.appendChild(el('span', 'badge ' + outcomeClass(row.outcome), row.outcome || '—'));
    tr.appendChild(out);
    tr.appendChild(el('td', 'num', row.statusCode ? String(row.statusCode) : '—'));
    tr.appendChild(el('td', '', row.sourceIp || '—'));
    const req = el('td', '', row.requestId ? row.requestId.slice(0, 14) + (row.requestId.length > 14 ? '…' : '') : '—');
    req.title = row.requestId || '';
    tr.appendChild(req);
    tr.addEventListener('click', () => openAuditDetail(row));
    tbody.appendChild(tr);
  });
}

function openAuditDetail(row) {
  openDrawer('审计 #' + row.seq, (body) => {
    addKV(body, '时间', dateTime(row.timestamp));
    addKV(body, '用户', (row.actorUsername || '—') + ' / ' + (row.actorId || '—'));
    addKV(body, '角色', row.actorRole || '—');
    addKV(body, '动作', row.action || '—');
    addKV(body, '资源', (row.resourceType || '—') + (row.resourceId ? '/' + row.resourceId : ''));
    addKV(body, '结果', row.outcome || '—');
    addKV(body, 'HTTP', row.statusCode ? String(row.statusCode) : '—');
    addKV(body, '方法 / 路径', (row.method || '—') + ' ' + (row.path || '—'));
    addKV(body, '源 IP', row.sourceIp || '—');
    addKV(body, 'User-Agent', row.userAgent || '—');
    addKV(body, 'requestId', row.requestId || '—');
    addKV(body, 'detail', row.detail || '—', 'mono');
    addKV(body, 'hash', row.hash || '—', 'mono');
    addKV(body, 'prevHash', row.prevHash || '—', 'mono');
  });
}

async function verifyAudit() {
  if (state.busy.auditVerify) return;
  state.busy.auditVerify = true;
  const pill = $('auditChainState');
  pill.textContent = '校验中';
  pill.className = 'pill';
  let r;
  try {
    r = await api('/api/v1/audit/verify');
  } catch (e) {
    state.busy.auditVerify = false;
    pill.textContent = '校验失败';
    pill.className = 'pill bad';
    showToast('审计链校验请求失败：' + e.message, 'error');
    return;
  }
  state.busy.auditVerify = false;
  if (r.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (r.status !== 200) {
    pill.textContent = '校验失败';
    pill.className = 'pill bad';
    showToast(errorText(r, '审计链校验失败'), 'error');
    return;
  }
  state.auditVerified = true;
  if (r.body && r.body.ok) {
    // The page's own audit.read rows land after this check; showing a total
    // here would disagree with the table. Keep the verdict, expose the count in
    // the tooltip only.
    pill.textContent = '链完整';
    pill.title = '校验时 ' + fmtInt(r.body.entries) + ' 条';
    pill.className = 'pill ok';
    showToast('审计链校验通过');
  } else {
    pill.textContent = '链已断开';
    pill.className = 'pill bad';
    showToast('审计链校验失败：' + ((r.body && r.body.detail) || 'unknown'), 'error');
  }
}

async function exportAudit() {
  if (!canAudit()) return;
  const params = auditQuery(true);
  params.set('limit', '10000');
  const headers = { Accept: 'application/x-ndjson' };
  if (BEARER_DEV) {
    const token = devToken();
    if (token) headers.Authorization = 'Bearer ' + token;
  }
  let res;
  try {
    res = await fetch('/api/v1/audit/export?' + params.toString(), { credentials: 'same-origin', headers });
  } catch (e) {
    showToast('导出失败：' + e.message, 'error');
    return;
  }
  if (res.status === 401) { showLogin('会话已失效，请重新登录'); return; }
  if (!res.ok) {
    let body = null;
    try { body = await res.json(); } catch (e) { /* ignore */ }
    showToast((body && body.error && body.error.message) || ('导出失败（HTTP ' + res.status + '）'), 'error');
    return;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'audit-' + new Date().toISOString().replace(/[:.]/g, '-') + '.ndjson';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  showToast('审计导出已开始');
}

function resetAuditFilters() {
  ['auditActor', 'auditAction', 'auditOutcome', 'auditRequestId', 'auditSourceIp', 'auditStatus', 'auditOrder'].forEach((id) => {
    const node = $(id);
    if (!node) return;
    node.value = id === 'auditOrder' ? 'desc' : '';
  });
}

// ---------------------------------------------------------------------------
// Drawer
// ---------------------------------------------------------------------------

function openDrawer(title, build) {
  const body = $('drawerBody');
  clear(body);
  $('drawerTitle').textContent = title;
  build(body);
  state.lastFocus = document.activeElement;
  $('scrim').hidden = false;
  $('drawer').hidden = false;
  state.drawerOpen = true;
  $('drawerClose').focus();
}

function closeDrawer() {
  if (!state.drawerOpen) return;
  state.drawerOpen = false;
  $('scrim').hidden = true;
  $('drawer').hidden = true;
  $('chartTip').hidden = true;
  if (state.lastFocus && typeof state.lastFocus.focus === 'function') state.lastFocus.focus();
  state.lastFocus = null;
}

function trapFocus(ev) {
  if (!state.drawerOpen) return;
  if (ev.key === 'Escape') { ev.preventDefault(); closeDrawer(); return; }
  if (ev.key !== 'Tab') return;
  const drawer = $('drawer');
  const focusable = Array.from(drawer.querySelectorAll('button, [href], input, textarea, select, [tabindex]:not([tabindex="-1"])'))
    .filter((node) => !node.disabled && node.offsetParent !== null);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (ev.shiftKey && document.activeElement === first) {
    ev.preventDefault();
    last.focus();
  } else if (!ev.shiftKey && document.activeElement === last) {
    ev.preventDefault();
    first.focus();
  }
}

function openDetail(id) {
  const p = state.posture;
  if (!p) return;
  let c = null;
  (p.controls || []).forEach((x) => { if (x.id === id) c = x; });
  openDrawer((c && c.name) || id, (body) => {
    if (c) {
      addKV(body, '状态', c.state);
      addKV(body, '判定依据', c.detail || '—');
    }
    const audit = p.audit || {};
    const access = p.access || {};
    const policies = p.policies || {};
    if (id === 'audit-chain') {
      addKV(body, '审计记录', String(audit.entries));
      addKV(body, '链校验', audit.ok ? '通过' : '失败');
    }
    if (id === 'login-lockout') {
      addKV(body, '近 1 小时登录', String(access.loginsLastHour));
      addKV(body, '近 1 小时失败', String(access.failedLogins));
    }
    if (id === 'deny-audit') {
      addKV(body, '近 1 小时被拒绝', String(access.deniedLastHour));
    }
    if (id === 'gates') {
      addKV(body, '草稿', String(policies.draft));
      addKV(body, '已验证', String(policies.validated));
      addKV(body, 'L4 通过', String(policies.dryRunOk));
      addKV(body, '已应用', String(policies.applied));
      addKV(body, '已中止', String(policies.aborted));
      addKV(body, '已回滚', String(policies.rolledBack));
    }
    if (id === 'dataplane-abuse') {
      const h = state.hardening;
      if (h) {
        addKV(body, '非法状态丢弃', h.invalidDrop ? '开' : '关');
        addKV(body, 'SYN 限速', h.synRatePerSecond + '/s，突发 ' + h.synBurst);
        addKV(body, '按源新建', h.sourceRatePerSecond + '/s，突发 ' + h.sourceBurst);
        addKV(body, '按源并发', h.sourceMaxConns + ' 条');
        addKV(body, 'ICMP 洪泛', h.icmpRatePerSecond + '/s，突发 ' + h.icmpBurst);
        addKV(body, 'UDP 洪泛', h.udpRatePerSecond + '/s，突发 ' + h.udpBurst);
        addKV(body, 'HTTP(S) 速率', h.httpRatePerSecond + '/s，突发 ' + h.httpBurst);
        addKV(body, '畸形 TCP 标志', h.malformedDrop ? '开' : '关');
        const bf = h.bruteForce || {};
        addKV(body, '暴破封禁', bf.enabled
          ? '开：端口 ' + (bf.ports || []).join('、') + '，每源 ' + bf.attemptsPerMinute + '/分钟，封禁 ' + bf.banSeconds + ' 秒'
          : '关');
        addKV(body, '已关闭项', (h.disabled || []).join('、') || '无');
        addKV(body, '最近修改', (h.updatedBy || '—') + ' @ ' + (h.updatedAt ? dateTime(h.updatedAt) : '—'));
      }
    }
    if (id === 'rollback' || id === 'drift') {
      (p.agents || []).forEach((ag) => {
        const pr = ag[id];
        if (pr) addKV(body, ag.hostname || ag.agentId, pr.state + ' — ' + (pr.detail || ''));
      });
    }
    if (id === 'rbac') {
      addKV(body, '角色', 'admin / auditor / viewer');
      addKV(body, '权限', '9 项；未知角色与权限默认拒绝');
    }
    if (id === 'tls') {
      addKV(body, '生产要求', 'TLS 1.3 下限，建议同时启用 mTLS（serve -client-ca）');
    }
    if (!body.firstChild) addKV(body, '说明', '该项暂无额外数据');
  });
}

// ---------------------------------------------------------------------------
// Events and diffs
// ---------------------------------------------------------------------------

function pushEvents(items) {
  if (!items || !items.length) return;
  const stamp = new Date().toTimeString().substring(0, 8);
  for (let i = 0; i < items.length; i++) {
    const text = items[i][1];
    let cls = '';
    if (/失败|断|异常|未开启|回滚/.test(text)) cls = 'bad';
    else if (/→|关闭|降级/.test(text)) cls = 'warn';
    else if (/恢复|通过|已应用|开启/.test(text)) cls = 'ok';
    state.events.unshift({ time: stamp, kind: items[i][0], text: text, cls: cls });
  }
  if (state.events.length > EVENT_CAP) state.events.length = EVENT_CAP;
  renderEvents();
}

function renderEvents() {
  const list = $('events');
  clear(list);
  if (!state.events.length) {
    list.appendChild(el('li', 'hint', '等待变化…'));
    return;
  }
  state.events.forEach((ev) => {
    const li = el('li', ev.cls || '');
    li.appendChild(el('span', 'ev-time', ev.time));
    li.appendChild(el('span', 'ev-kind', ev.kind));
    li.appendChild(el('span', '', ev.text));
    list.appendChild(li);
  });
}

function diffPosture(prev, cur) {
  const out = [];
  if (!prev || !cur) return out;
  if (prev.audit && cur.audit) {
    if (prev.audit.entries !== cur.audit.entries) out.push(['审计链', '记录 ' + prev.audit.entries + ' → ' + cur.audit.entries + ' 条']);
    if (prev.audit.ok !== cur.audit.ok) out.push(['审计链', '校验 ' + (prev.audit.ok ? '通过' : '失败') + ' → ' + (cur.audit.ok ? '通过' : '失败')]);
  }
  if (prev.access && cur.access) {
    if (prev.access.deniedLastHour !== cur.access.deniedLastHour) out.push(['拒绝', '近 1 小时 ' + prev.access.deniedLastHour + ' → ' + cur.access.deniedLastHour + ' 次']);
    if (prev.access.failedLogins !== cur.access.failedLogins) out.push(['登录', '失败数 ' + prev.access.failedLogins + ' → ' + cur.access.failedLogins]);
  }
  const prevMap = {};
  (prev.controls || []).forEach((c) => { prevMap[c.id] = c.state; });
  (cur.controls || []).forEach((c) => {
    if (prevMap[c.id] !== undefined && prevMap[c.id] !== c.state) out.push([c.name, prevMap[c.id] + ' → ' + c.state]);
  });
  const keys = [['draft', '草稿'], ['validated', '已验证'], ['dryRunOk', 'L4 通过'], ['applied', '已应用'], ['aborted', '已中止'], ['rolledBack', '已回滚']];
  keys.forEach((kv) => {
    if (prev.policies && cur.policies && prev.policies[kv[0]] !== cur.policies[kv[0]]) {
      out.push(['策略', kv[1] + ' ' + prev.policies[kv[0]] + ' → ' + cur.policies[kv[0]]]);
    }
  });
  const prevAgents = {};
  (prev.agents || []).forEach((a) => { prevAgents[a.agentId] = a; });
  (cur.agents || []).forEach((a) => {
    const old = prevAgents[a.agentId];
    if (!old) { out.push(['主机', '新增 ' + (a.hostname || a.agentId)]); return; }
    ['health', 'rollback', 'drift', 'policy'].forEach((k) => {
      if (old[k] && a[k] && old[k].state !== a[k].state) {
        out.push([(a.hostname || a.agentId), k + ' ' + old[k].state + ' → ' + a[k].state]);
      }
    });
  });
  return out;
}

function diffTraffic(prev, cur) {
  const out = [];
  if (!prev || !cur || !prev.fleet || !cur.fleet) return out;
  [['allowedPackets', '放行'], ['deniedPackets', '阻断'], ['reporting', '上报主机'], ['dropped', '未上报']].forEach((kv) => {
    if (prev.fleet[kv[0]] !== cur.fleet[kv[0]]) out.push(['规则', kv[1] + ' ' + prev.fleet[kv[0]] + ' → ' + cur.fleet[kv[0]]]);
  });
  return out;
}

// ---------------------------------------------------------------------------
// Clock and boot
// ---------------------------------------------------------------------------

function tick() {
  const now = new Date();
  const pad = (n) => (n < 10 ? '0' + n : String(n));
  $('clock').textContent = pad(now.getHours()) + ':' + pad(now.getMinutes()) + ':' + pad(now.getSeconds());
  if (state.lastAt) {
    const age = relTime(state.lastAt);
    $('liveState').title = '最近成功采样：' + age;
  }
}

function bindEvents() {
  $('loginForm').addEventListener('submit', onLogin);
  $('logoutBtn').addEventListener('click', logout);
  $('refreshBtn').addEventListener('click', refreshAll);
  $('menuBtn').addEventListener('click', openNav);
  $('navClose').addEventListener('click', closeNav);
  $('navScrim').addEventListener('click', closeNav);
  $('drawerClose').addEventListener('click', closeDrawer);
  $('scrim').addEventListener('click', closeDrawer);
  $('verifyConfirm').addEventListener('click', () => submitVerification('confirmed'));
  $('verifyReject').addEventListener('click', () => submitVerification('rejected'));
  $('auditFilters').addEventListener('submit', (ev) => {
    ev.preventDefault();
    state.auditVerified = false;
    loadAudit(true);
  });
  $('auditClear').addEventListener('click', () => {
    resetAuditFilters();
    state.auditVerified = false;
    loadAudit(true);
  });
  $('auditMore').addEventListener('click', () => loadAudit(false));
  $('auditExport').addEventListener('click', exportAudit);
  $('auditVerifyBtn').addEventListener('click', verifyAudit);

  document.querySelectorAll('#nav button[data-page]').forEach((btn) => {
    btn.addEventListener('click', () => goPage(btn.getAttribute('data-page')));
  });
  document.querySelectorAll('#alertFilters .tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.alertFilter = tab.getAttribute('data-severity');
      renderAlerts();
    });
  });
  document.querySelectorAll('#baselineFilter .tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.baselineFilter = tab.getAttribute('data-status');
      syncBaselineTabs();
      renderBaseline(state.baseline);
    });
  });
  document.querySelectorAll('#rangeBtns .tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.range = Number(tab.getAttribute('data-range')) || 60;
      document.querySelectorAll('#rangeBtns .tab').forEach((t) => t.classList.toggle('active', t === tab));
      state.hover = null;
      $('chartTip').hidden = true;
      drawChart();
    });
  });
  $('hostSearch').addEventListener('input', (ev) => {
    state.hostQuery = ev.target.value || '';
    state.lastAgentsSig = '';
    renderAgents((state.traffic && state.traffic.agents) || []);
  });
  $('exposureFilter').addEventListener('input', (ev) => {
    state.exposureQuery = ev.target.value || '';
    renderExposure(state.exposure);
  });

  const wrap = $('chartWrap');
  wrap.addEventListener('mousemove', onChartMove);
  wrap.addEventListener('mouseleave', onChartLeave);

  window.addEventListener('popstate', () => applyRoute(true));
  window.addEventListener('resize', () => { drawChart(); });
  document.addEventListener('visibilitychange', handleVisibility);
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      if (state.drawerOpen) { ev.preventDefault(); closeDrawer(); }
      else if ($('app').classList.contains('nav-open')) closeNav();
      return;
    }
    trapFocus(ev);
  });
  // The slash key focuses the host search on the overview; it never steals focus
  // from an input the operator is already typing in.
  document.addEventListener('keydown', (ev) => {
    if (ev.key !== '/' || state.page !== 'dashboard') return;
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (tag === 'INPUT' || tag === 'TEXTAREA') return;
    ev.preventDefault();
    $('hostSearch').focus();
  });
}

async function boot() {
  tick();
  setInterval(tick, 1000);
  bindEvents();
  renderEvents();
  drawChart();
  let r;
  try {
    r = await api('/api/v1/auth/session');
  } catch (e) {
    showLogin('管理面不可达：' + e.message);
    return;
  }
  if (r.status === 200) {
    state.session = r.body;
    showDashboard();
    applyRoute(true);
    return;
  }
  showLogin('');
}

document.addEventListener('DOMContentLoaded', boot);
