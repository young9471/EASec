'use strict';

/* ============================== helpers ============================== */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const SEV = {
  critical: { label: '严重', color: '#ff5c5c' },
  high: { label: '高危', color: '#ffa94d' },
  medium: { label: '中危', color: '#ffd43b' },
  low: { label: '低危', color: '#4dabf7' },
  info: { label: '信息', color: '#8ea3c1' },
};
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const STATUS_LABEL = {
  queued: '排队中', running: '运行中', completed: '已完成', failed: '失败',
  observed: '观察到', verified: '已验证', unverified: '未确认',
  false_positive: '误报', risk_accepted: '风险接受',
  executed: '已执行', no_finding: '无发现', skipped: '跳过', error: '错误',
  confirmed: 'confirmed', not_confirmed: 'not confirmed', not_run: '未运行',
};
const SAFETY_LABEL = {
  read_only: '只读', reversible: '可逆', intrusive: '侵入', destructive: '破坏性',
};
const NAV = [
  { label: '功能', items: [
    { route: 'dashboard', label: '仪表盘', icon: 'dashboard', href: '#/dashboard' },
    { route: 'app', label: 'APP 逆向', icon: 'phone', href: '#/app' },
    { route: 'device', label: '实机验证', icon: 'device', href: '#/device' },
    { route: 'campaigns', label: '评估任务', icon: 'layers', href: '#/campaigns' },
    { route: 'findings', label: '发现', icon: 'bug', href: '#/findings' },
    { route: 'packs', label: '知识库', icon: 'book', href: '#/packs' },
    { route: 'profiles', label: '设备 Profile', icon: 'cpu', href: '#/profiles' },
  ]},
  { label: '系统', items: [
    { route: 'artex', label: 'ARTEX 集成', icon: 'plug', href: '#/artex' },
    { route: 'settings', label: '能力与设置', icon: 'settings', href: '#/settings' },
  ]},
];
const PAGE_META = {
  dashboard: ['控制台', '仪表盘'],
  app: ['资产', 'APP 逆向'],
  device: ['评估', '实机验证'],
  campaigns: ['评估', '评估任务'],
  campaign: ['评估', '任务详情'],
  findings: ['结果', '漏洞发现'],
  packs: ['知识', '检测知识库'],
  profiles: ['资产', '设备 Profile'],
  artex: ['集成', 'ARTEX-IOT'],
  settings: ['系统', '能力与设置'],
};

const ICONS = {
  dashboard: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M10 18h4"/>',
  device: '<path d="M12 2v6"/><path d="M8 8h8"/><circle cx="12" cy="16" r="6"/><path d="M9 16h.01M15 16h.01"/>',
  layers: '<path d="M12 2 22 7 12 12 2 7 12 2Z"/><path d="m2 12 10 5 10-5"/><path d="m2 17 10 5 10-5"/>',
  bug: '<path d="m8 2 1.5 2M16 2l-1.5 2"/><path d="M9 9h6v5a3 3 0 0 1-6 0V9Z"/><path d="M12 9v8M3 13h3M18 13h3M4 7l2 2M20 7l-2 2M4 19l2-2M20 19l-2-2"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2Z"/>',
  cpu: '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
  plug: '<path d="M9 2v6M15 2v6"/><path d="M7 8h10v3a5 5 0 0 1-10 0V8Z"/><path d="M12 16v6"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.83 2.83-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 .6 1.7 1.7 0 0 0-.4 1.1V21h-4v-.1A1.7 1.7 0 0 0 8.6 19.4a1.7 1.7 0 0 0-1.88.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-.6-1 1.7 1.7 0 0 0-1.1-.4H3v-4h.1A1.7 1.7 0 0 0 4.6 8.6a1.7 1.7 0 0 0-.34-1.88l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-.6 1.7 1.7 0 0 0 .4-1.1V3h4v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.88-.34l.06-.06 2.83 2.83-.06.06A1.7 1.7 0 0 0 19.4 9c.14.36.36.68.65.94.3.26.68.4 1.07.4H21v4h-.1a1.7 1.7 0 0 0-1.5.66Z"/>',
  upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 9 5-5 5 5M12 4v12"/>',
  play: '<path d="m7 4 13 8-13 8V4Z"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 3v5h-5"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
  chevron: '<path d="m9 18 6-6-6-6"/>',
  external: '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M21 14v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h6"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/>',
  terminal: '<path d="m4 17 6-5-6-5"/><path d="M12 19h8"/>',
  alert: '<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>',
  check: '<path d="m20 6-11 11-5-5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
};
function icon(name, size = 18) {
  return `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ICONS.target}</svg>`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[ch]));
}
function pretty(value) {
  try { return esc(JSON.stringify(value, null, 2)); } catch { return esc(String(value)); }
}
function fmtDate(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return esc(iso);
  return date.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}
function fmtBytes(n) {
  if (!n && n !== 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let value = n, index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
  return `${value.toFixed(value >= 10 || index === 0 ? 0 : 1)} ${units[index]}`;
}
function mqttLabel(profile) {
  const mqtt = profile.mqtt || {};
  if (!mqtt.enabled) return '未声明';
  return mqtt.host ? `${mqtt.host}:${mqtt.port}` : '已发现 MQTT SDK（broker 待确认）';
}
function sevBadge(sev) {
  const meta = SEV[sev] || SEV.info;
  return `<span class="badge sev-${esc(sev)}">${meta.label}</span>`;
}
function statusBadge(status) {
  const label = STATUS_LABEL[status] || status || '—';
  return `<span class="badge status ${esc(status || '')}">${esc(label)}</span>`;
}
function safetyBadge(safety) {
  return `<span class="tag">${esc(SAFETY_LABEL[safety] || safety || '—')}</span>`;
}
function sevBar(counts = {}) {
  const total = SEV_ORDER.reduce((sum, key) => sum + (counts[key] || 0), 0);
  if (!total) return '<div class="sev-bar"></div>';
  return `<div class="sev-bar">${SEV_ORDER.map((key) => {
    const width = ((counts[key] || 0) / total) * 100;
    return width ? `<span style="width:${width}%;background:${SEV[key].color}"></span>` : '';
  }).join('')}</div>`;
}
function sevLegend(counts = {}) {
  return `<div class="sev-legend">${SEV_ORDER.map((key) => (
    `<span><i style="background:${SEV[key].color}"></i>${SEV[key].label} ${counts[key] || 0}</span>`
  )).join('')}</div>`;
}
function emptyState(title, sub = '') {
  return `<div class="empty"><div class="big">${esc(title)}</div>${sub ? esc(sub) : ''}</div>`;
}
function loadingBlock(text = '加载中…') {
  return `<div class="loading"><span class="spinner"></span>${esc(text)}</div>`;
}
function errorBlock(error) {
  return `<div class="card"><div class="notice red">${esc(error.message || error)}</div></div>`;
}
function toast(message, isError = false) {
  const el = $('#toast');
  el.textContent = message;
  el.classList.toggle('error', isError);
  el.classList.add('show');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.remove('show'), 2600);
}
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制到剪贴板');
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
    toast('已复制到剪贴板');
  }
}

/* ============================== API ============================== */

const TOKEN_KEY = 'easec_api_token';
function readApiToken() {
  try {
    const query = new URLSearchParams(location.search).get('token');
    if (query && query.trim()) {
      localStorage.setItem(TOKEN_KEY, query.trim());
      const url = new URL(location.href);
      url.searchParams.delete('token');
      history.replaceState(null, '', url.toString());
      return query.trim();
    }
    return localStorage.getItem(TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

async function api(path, options = {}, retry = true) {
  const init = { ...options };
  if (init.body && typeof init.body !== 'string' && !(init.body instanceof FormData)) {
    init.headers = { 'Content-Type': 'application/json', ...(init.headers || {}) };
    init.body = JSON.stringify(init.body);
  }
  const token = readApiToken();
  if (token) init.headers = { Authorization: `Bearer ${token}`, ...(init.headers || {}) };
  const response = await fetch(path, init);
  if (!response.ok) {
    if (response.status === 401 && retry) {
      const entered = window.prompt('该服务启用了 EASEC_API_TOKEN，请输入 Token：');
      if (entered && entered.trim()) {
        try { localStorage.setItem(TOKEN_KEY, entered.trim()); } catch { /* ignore */ }
        return api(path, options, false);
      }
    }
    let detail = response.statusText;
    try {
      const payload = await response.json();
      detail = payload.detail || payload.error || JSON.stringify(payload);
    } catch { /* ignore */ }
    throw new Error(`${response.status} ${detail}`);
  }
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) return response.json();
  return response.text();
}
function uploadFile(file) {
  const form = new FormData();
  form.append('file', file, file.name);
  return api('/api/app/upload', { method: 'POST', body: form });
}

/* ============================== state / router ============================== */

const state = {
  route: 'dashboard',
  overview: null,
  campaigns: [],
  analyses: [],
  packs: [],
  profiles: [],
  globalFindings: [],
  findingFilter: { severity: '', status: '', campaign: '', q: '' },
  appDetail: null,
  appTab: 'overview',
  campaignId: '',
  campaignData: null,
  campaignFindings: [],
  campaignCoverage: [],
  campaignTab: 'findings',
  poll: null,
  drawerPoc: null,
};

function parseRoute() {
  const raw = (location.hash || '#/dashboard').replace(/^#/, '');
  const [pathPart, queryPart] = raw.split('?');
  return {
    parts: pathPart.split('/').filter(Boolean),
    params: new URLSearchParams(queryPart || ''),
  };
}

function renderNav() {
  const nav = $('#nav');
  nav.innerHTML = NAV.map((group) => `
    <div class="nav-group">
      <div class="nav-label">${esc(group.label)}</div>
      ${group.items.map((item) => `
        <a href="${item.href}" data-route="${item.route}" class="${state.route === item.route ? 'active' : ''}">
          ${icon(item.icon)}<span>${esc(item.label)}</span>
        </a>`).join('')}
    </div>`).join('');
}

async function render() {
  const route = parseRoute();
  state.route = route.parts[0] || 'dashboard';
  if (state.poll) { clearInterval(state.poll); state.poll = null; }
  renderNav();
  const meta = PAGE_META[state.route] || ['控制台', state.route];
  $('#eyebrow').textContent = meta[0];
  $('#page-title').textContent = meta[1];
  const view = $('#view');
  view.innerHTML = loadingBlock();
  try {
    switch (state.route) {
      case 'dashboard': await viewDashboard(); break;
      case 'app': await viewApp(route); break;
      case 'device': await viewDevice(route); break;
      case 'campaigns': await viewCampaigns(); break;
      case 'campaign': await viewCampaign(route); break;
      case 'findings': await viewFindings(); break;
      case 'packs': await viewPacks(); break;
      case 'profiles': await viewProfiles(); break;
      case 'artex': await viewArtex(); break;
      case 'settings': await viewSettings(); break;
      default: view.innerHTML = emptyState('页面不存在', location.hash); break;
    }
  } catch (error) {
    view.innerHTML = errorBlock(error);
  }
}

/* ============================== dashboard ============================== */

async function viewDashboard() {
  const [overview, campaigns] = await Promise.all([
    api('/api/overview'),
    api('/api/campaigns'),
  ]);
  state.overview = overview;
  state.campaigns = campaigns;
  const counts = overview.severity || {};
  const recent = (overview.recent || []).map(campaignRow).join('');
  $('#view').innerHTML = `
    <section class="hero">
      <div>
        <h2>从设备 APP 到实机验证的一体化工作台</h2>
        <p>上传 APK 自动生成设备画像，按授权范围执行网络/协议检测，生成可复现的 PoC 与证据化报告。</p>
      </div>
      <div class="hero-actions">
        <button class="btn primary" data-action="run-demo">${icon('play')}运行 Mock 全链路</button>
        <button class="btn" data-nav="#/app">${icon('upload')}上传 APK</button>
        <button class="btn" data-nav="#/device">${icon('device')}实机验证</button>
      </div>
    </section>

    <div class="stats">
      <div class="stat blue"><div class="label">评估任务</div><div class="value">${overview.campaigns}</div><div class="hint">Mock / 实机</div></div>
      <div class="stat"><div class="label">发现总数</div><div class="value">${overview.findings}</div><div class="hint">所有 Campaign</div></div>
      <div class="stat green"><div class="label">PoC 已验证</div><div class="value">${overview.verified}</div><div class="hint">oracle confirmed</div></div>
      <div class="stat orange"><div class="label">APP 分析</div><div class="value">${overview.apps}</div><div class="hint">静态逆向</div></div>
      <div class="stat"><div class="label">检测项</div><div class="value">${overview.packs}</div><div class="hint">10 packs / 34 checks</div></div>
    </div>

    <div class="grid two">
      <section class="card">
        <div class="card-head">
          <div><h2>风险分布</h2><div class="sub">所有 campaign 的发现按严重等级聚合</div></div>
          <div class="right"><a class="btn sm" href="#/findings">查看全部</a></div>
        </div>
        ${sevBar(counts)}
        ${sevLegend(counts)}
        <div class="hr"></div>
        <div class="grid three">
          <div class="mini-stat"><span class="n" style="color:var(--red)">${counts.critical || 0}</span><span class="l">严重</span></div>
          <div class="mini-stat"><span class="n" style="color:var(--orange)">${counts.high || 0}</span><span class="l">高危</span></div>
          <div class="mini-stat"><span class="n" style="color:var(--green)">${overview.verified}</span><span class="l">已验证 PoC</span></div>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div><h2>最近评估</h2><div class="sub">点击进入任务详情、报告与 PoC</div></div>
          <div class="right"><a class="btn sm" href="#/campaigns">全部任务</a></div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>任务</th><th>目标</th><th>状态</th><th>发现</th></tr></thead>
            <tbody>${recent || `<tr><td colspan="4">${emptyState('还没有评估任务')}</td></tr>`}</tbody>
          </table>
        </div>
      </section>
    </div>

    <div class="grid three mt">
      <a class="card" href="#/app" style="text-decoration:none">
        <div class="card-head"><div><h2>APP 逆向</h2><div class="sub">Manifest / 权限 / 导出组件 / 凭据 / BLE / 云 API</div></div><div class="right">${icon('phone')}</div></div>
        <div class="muted small">上传 APK 或输入服务器路径，自动生成 DeviceProfile。</div>
      </a>
      <a class="card" href="#/device" style="text-decoration:none">
        <div class="card-head"><div><h2>实机验证</h2><div class="sub">Profile + target + safety + PoC 验证</div></div><div class="right">${icon('target')}</div></div>
        <div class="muted small">默认只读；侵入测试需显式授权与 allow-intrusive。</div>
      </a>
      <a class="card" href="#/artex" style="text-decoration:none">
        <div class="card-head"><div><h2>ARTEX-IOT</h2><div class="sub">MCP + Skill + findings/components 导出</div></div><div class="right">${icon('plug')}</div></div>
        <div class="muted small">${esc((overview.runs_root || '').split('\\').pop() || '本地评估面')} · 与 ARTEX 控制面协同。</div>
      </a>
    </div>`;
}

function campaignRow(campaign) {
  const severity = campaign.severity || {};
  return `<tr class="clickable" data-campaign="${esc(campaign.id)}">
    <td><div class="mono">${esc(campaign.id)}</div><div class="muted small">${esc(campaign.profile || '')}</div></td>
    <td class="mono">${esc(campaign.target || '—')}</td>
    <td>${statusBadge(campaign.status)} <span class="tag">${esc(campaign.mode || '')}</span></td>
    <td>${campaign.findings || 0} <span class="muted small">/ ${campaign.verified || 0} verified</span></td>
  </tr>`;
}

/* ============================== APP analysis ============================== */

async function viewApp(route) {
  const id = route.parts[1] ? decodeURIComponent(route.parts[1]) : '';
  if (id) {
    state.appDetail = await api(`/api/app/analyses/${encodeURIComponent(id)}`);
    state.appTab = 'overview';
    paintAppDetail();
    return;
  }
  const analyses = await api('/api/app/analyses');
  state.analyses = analyses;
  const rows = analyses.map((item) => `
    <tr class="clickable" data-app="${esc(item.id)}">
      <td><div class="mono">${esc(item.package || item.id)}</div><div class="muted small">${esc(item.profile_id || '')}</div></td>
      <td>${esc(item.version || '—')}</td>
      <td><div class="row">${(item.frameworks || []).map((f) => `<span class="tag">${esc(f)}</span>`).join('') || '—'}</div></td>
      <td>${item.endpoints} / ${item.cloud_endpoints}</td>
      <td>${item.observations}</td>
      <td class="mono">${fmtDate(item.created_at)}</td>
    </tr>`).join('');
  $('#view').innerHTML = `
    <section class="card">
      <div class="card-head">
        <div><h2>输入设备 APP</h2><div class="sub">上传 APK 后自动解析 Manifest、JS/DEX 字符串、BLE UUID、本地端口与云端接口</div></div>
      </div>
      <div class="grid two">
        <div class="dropzone" id="dropzone">
          <input type="file" id="apk-file" accept=".apk,.zip" hidden>
          ${icon('upload', 30)}
          <div class="big">点击选择或拖拽 APK 到此处</div>
          <div class="tiny">支持 .apk / .zip · 最大 300MB · 分析在本地完成</div>
        </div>
        <div class="stack">
          <label class="field">
            <span>或输入服务器路径</span>
            <input type="text" id="apk-path" placeholder="F:\\evidence\\ROVER.apk">
            <span class="hint">适用于文件已在评估机上的场景</span>
          </label>
          <div><button class="btn" id="btn-analyze-path">${icon('search')}分析该路径</button></div>
          <div class="notice blue">APP 静态分析不会执行 APK 代码；凭据会脱敏后进入报告。</div>
        </div>
      </div>
    </section>

    <section class="card mt">
      <div class="card-head">
        <div><h2>分析记录</h2><div class="sub">点击查看设备画像、协议面与静态发现</div></div>
        <div class="right"><span class="pill">${analyses.length} 个</span></div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>包名</th><th>版本</th><th>框架</th><th>本地/云端端点</th><th>发现</th><th>时间</th></tr></thead>
          <tbody>${rows || `<tr><td colspan="6">${emptyState('还没有 APP 分析', '上传一个 APK 开始')}</td></tr>`}</tbody>
        </table>
      </div>
    </section>`;
  bindUpload();
  $$('[data-app]').forEach((row) => {
    row.addEventListener('click', () => { location.hash = `#/app/${encodeURIComponent(row.dataset.app)}`; });
  });
}

function bindUpload() {
  const dropzone = $('#dropzone');
  const input = $('#apk-file');
  if (!dropzone || !input) return;
  dropzone.addEventListener('click', () => input.click());
  dropzone.addEventListener('dragover', (event) => { event.preventDefault(); dropzone.classList.add('drag'); });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag'));
  dropzone.addEventListener('drop', async (event) => {
    event.preventDefault();
    dropzone.classList.remove('drag');
    const file = event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) await doUpload(file);
  });
  input.addEventListener('change', async () => {
    if (input.files && input.files[0]) await doUpload(input.files[0]);
  });
  const pathButton = $('#btn-analyze-path');
  if (pathButton) {
    pathButton.addEventListener('click', async () => {
      const apkPath = $('#apk-path').value.trim();
      if (!apkPath) { toast('请输入 APK 路径', true); return; }
      pathButton.disabled = true;
      pathButton.textContent = '分析中…';
      try {
        const result = await api('/api/app/analyze', { method: 'POST', body: { apk_path: apkPath } });
        toast('分析完成');
        location.hash = `#/app/${encodeURIComponent(result.id || (result.out || '').split(/[\\/]/).pop())}`;
      } catch (error) {
        toast(error.message, true);
        pathButton.disabled = false;
        pathButton.textContent = '分析该路径';
      }
    });
  }
}

async function doUpload(file) {
  const dropzone = $('#dropzone');
  if (dropzone) {
    dropzone.innerHTML = `<span class="spinner"></span><div class="big">上传并分析中…</div><div class="tiny">${esc(file.name)} · ${fmtBytes(file.size)}</div>`;
  }
  try {
    const result = await uploadFile(file);
    toast('APK 分析完成');
    location.hash = `#/app/${encodeURIComponent(result.id)}`;
  } catch (error) {
    toast(error.message, true);
    render();
  }
}

function paintAppDetail() {
  const data = state.appDetail;
  if (!data) return;
  const summary = data.summary || {};
  const profile = data.profile || {};
  const app = profile.app || {};
  const observations = data.observations || [];
  const sevCounts = {};
  observations.forEach((item) => { sevCounts[item.severity] = (sevCounts[item.severity] || 0) + 1; });
  const tabs = [
    ['overview', '概览'],
    ['network', '网络与协议面'],
    ['components', '组件与权限'],
    ['findings', `静态发现 (${observations.length})`],
  ];
  const content = state.appTab === 'network' ? appNetwork(data)
    : state.appTab === 'components' ? appComponents(data)
    : state.appTab === 'findings' ? appFindings(observations)
    : appOverview(data);
  $('#view').innerHTML = `
    <div class="row between" style="margin-bottom:14px">
      <div class="row">
        <a class="btn ghost" href="#/app">← 返回</a>
        <div>
          <div class="mono">${esc(data.id)}</div>
          <div class="muted small">${esc(summary.apk || '')}</div>
        </div>
      </div>
      <div class="row">
        <button class="btn" data-action="app-mock" data-profile="${esc(data.profile_path)}">${icon('play')}Mock 验证</button>
        <button class="btn primary" data-action="app-live" data-profile="${esc(data.profile_path)}">${icon('device')}实机验证</button>
      </div>
    </div>

    <section class="card">
      <div class="card-head">
        <div>
          <h2>${esc(app.package || profile.name || data.id)}</h2>
          <div class="sub">${esc(app.version_name || summary.version || '')} · ${esc(profile.vendor || '')} ${esc(profile.model || '')} · ${esc(profile.category || '')}</div>
        </div>
        <div class="right">${sevBar(sevCounts)}</div>
      </div>
      <div class="grid three">
        <div class="mini-stat"><span class="n">${summary.endpoints || (profile.endpoints || []).length}</span><span class="l">本地端点</span></div>
        <div class="mini-stat"><span class="n">${summary.cloud_endpoints || (profile.cloud || []).length}</span><span class="l">云端/第三方</span></div>
        <div class="mini-stat"><span class="n">${summary.urls || (app.urls || []).length}</span><span class="l">URL</span></div>
      </div>
      <div class="hr"></div>
      <dl class="kv">
        <dt>SHA-256</dt><dd class="mono">${esc(summary.sha256 || app.sha256 || '—')}</dd>
        <dt>文件大小</dt><dd>${fmtBytes(summary.size || app.size)}</dd>
        <dt>框架</dt><dd>${(summary.frameworks || app.frameworks || []).map((f) => `<span class="tag">${esc(f)}</span>`).join(' ') || '—'}</dd>
        <dt>Profile</dt><dd class="mono">${esc(data.profile_path || '')}</dd>
      </dl>
    </section>

    <div class="tabs">
      ${tabs.map(([key, label]) => `<button class="tab ${state.appTab === key ? 'active' : ''}" data-app-tab="${key}">${esc(label)}</button>`).join('')}
    </div>
    <div id="app-detail-content">${content}</div>`;

  $$('[data-app-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      state.appTab = button.dataset.appTab;
      paintAppDetail();
    });
  });
  $$('[data-observation]').forEach((element) => {
    element.addEventListener('click', () => openObservation(element.dataset.observation));
  });
}

function appOverview(data) {
  const profile = data.profile || {};
  const summary = data.summary || {};
  const observations = data.observations || [];
  const sevCounts = {};
  observations.forEach((item) => { sevCounts[item.severity] = (sevCounts[item.severity] || 0) + 1; });
  return `
    <div class="grid two">
      <section class="card">
        <div class="card-head"><div><h2>画像摘要</h2><div class="sub">由 APK 自动提取，实机测试前请核对</div></div></div>
        ${sevBar(sevCounts)}${sevLegend(sevCounts)}
        <div class="hr"></div>
        <dl class="kv">
          <dt>厂商 / 型号</dt><dd>${esc(profile.vendor || '—')} / ${esc(profile.model || '—')}</dd>
          <dt>类别</dt><dd>${esc(profile.category || '—')}</dd>
          <dt>BLE Service</dt><dd class="mono">${esc((profile.ble || {}).service_uuid || '—')}</dd>
          <dt>DDS</dt><dd>${profile.dds && profile.dds.enabled ? `domain ${esc(profile.dds.domain)} · ports ${esc((profile.dds.ports || []).join(','))}` : '未声明'}</dd>
          <dt>MQTT</dt><dd>${esc(mqttLabel(profile))}</dd>
        </dl>
        <div class="hr"></div>
        <div class="stack">
          ${(profile.notes || []).map((note) => `<div class="muted small">· ${esc(note)}</div>`).join('') || '<div class="muted small">无备注</div>'}
        </div>
      </section>
      <section class="card">
        <div class="card-head"><div><h2>静态发现</h2><div class="sub">点击查看详情与证据</div></div></div>
        <div class="list">
          ${observations.map((item, index) => `
            <div class="list-item" data-observation="${index}" style="cursor:pointer">
              <div class="grow">
                <div class="row">${sevBadge(item.severity)} <span class="mono small">${esc(item.check_id)}</span></div>
                <div style="margin-top:4px">${esc(item.title)}</div>
                <div class="muted small">${esc((item.summary || '').slice(0, 120))}</div>
              </div>
              ${icon('chevron', 16)}
            </div>`).join('') || emptyState('没有静态发现')}
        </div>
      </section>
    </div>`;
}

function appNetwork(data) {
  const profile = data.profile || {};
  const summary = data.summary || {};
  const endpoints = profile.endpoints || [];
  const cloud = profile.cloud || [];
  const urls = (profile.app && profile.app.urls) || [];
  return `
    <div class="grid two">
      <section class="card">
        <div class="card-head"><div><h2>本地服务端点</h2><div class="sub">${esc(summary.endpoints || endpoints.length)} 个 · 来自 APP 字符串</div></div></div>
        <div class="table-wrap"><table>
          <thead><tr><th>协议</th><th>端口</th><th>路径</th><th>说明</th></tr></thead>
          <tbody>${endpoints.map((endpoint) => `<tr>
            <td>${esc(endpoint.protocol)}</td><td class="mono">${esc(endpoint.port)}</td>
            <td class="mono">${esc(endpoint.path || '—')}</td><td class="muted small">${esc(endpoint.note || '')}</td>
          </tr>`).join('') || `<tr><td colspan="4">${emptyState('未提取到本地端点')}</td></tr>`}</tbody>
        </table></div>
      </section>
      <section class="card">
        <div class="card-head"><div><h2>BLE / DDS / MQTT</h2><div class="sub">近场与消息总线线索</div></div></div>
        <dl class="kv">
          <dt>BLE Service</dt><dd class="mono">${esc((profile.ble || {}).service_uuid || '—')}</dd>
          <dt>BLE Characteristic</dt><dd class="mono">${esc((profile.ble || {}).characteristic_uuid || '—')}</dd>
          <dt>BLE 帧格式</dt><dd class="mono">${esc((profile.ble || {}).frame_format || '—')}</dd>
          <dt>DDS</dt><dd>${profile.dds && profile.dds.enabled ? `domain ${esc(profile.dds.domain)} / ${esc((profile.dds.ports || []).join(','))}` : '未声明'}</dd>
          <dt>MQTT</dt><dd>${esc(mqttLabel(profile))}</dd>
        </dl>
        <div class="hr"></div>
        <div class="notice blue">这些是静态线索，需在授权实机上用对应适配器确认。</div>
      </section>
    </div>

    <section class="card mt">
      <div class="card-head"><div><h2>云端 / 第三方端点</h2><div class="sub">${cloud.length} 个 · 默认只做清单，不主动请求</div></div></div>
      <div class="table-wrap"><table>
        <thead><tr><th>主机</th><th>端口</th><th>协议</th><th>分类</th></tr></thead>
        <tbody>${cloud.slice(0, 80).map((endpoint) => `<tr>
          <td class="mono">${esc(endpoint.host)}</td><td class="mono">${esc(endpoint.port)}</td>
          <td>${esc(endpoint.protocol)}</td><td class="muted small">${esc(endpoint.note || '')}</td>
        </tr>`).join('') || `<tr><td colspan="4">${emptyState('未提取到云端端点')}</td></tr>`}</tbody>
      </table></div>
    </section>

    <section class="card mt">
      <div class="card-head"><div><h2>URL 样本</h2><div class="sub">${urls.length} 个 · 仅展示前 60 个</div></div></div>
      <details><summary>展开 URL 列表</summary><pre>${esc(urls.slice(0, 60).join('\n'))}</pre></details>
    </section>`;
}

function appComponents(data) {
  const profile = data.profile || {};
  const app = profile.app || {};
  const permissions = app.permissions || [];
  const exported = app.exported_components || [];
  return `
    <div class="grid two">
      <section class="card">
        <div class="card-head"><div><h2>安全标志</h2><div class="sub">来自 AndroidManifest</div></div></div>
        <dl class="kv">
          <dt>debuggable</dt><dd>${app.debuggable ? '<span class="badge sev-high">true</span>' : '<span class="badge status completed">false</span>'}</dd>
          <dt>allowBackup</dt><dd>${app.allow_backup ? '<span class="badge sev-medium">true</span>' : '<span class="badge status completed">false / 未声明</span>'}</dd>
          <dt>cleartextTraffic</dt><dd>${app.cleartext_traffic ? '<span class="badge sev-medium">true</span>' : '<span class="badge status completed">false / 未声明</span>'}</dd>
          <dt>min / target SDK</dt><dd>${esc(app.min_sdk || '—')} / ${esc(app.target_sdk || '—')}</dd>
          <dt>native libs</dt><dd>${(app.native_libs || []).length}</dd>
        </dl>
      </section>
      <section class="card">
        <div class="card-head"><div><h2>导出组件</h2><div class="sub">${exported.length} 个显式 exported=true</div></div></div>
        <div class="table-wrap"><table>
          <thead><tr><th>类型</th><th>名称</th><th>Action</th></tr></thead>
          <tbody>${exported.map((item) => `<tr>
            <td>${esc(item.type)}</td><td class="mono">${esc(item.name)}</td><td class="muted small">${esc(item.actions || '')}</td>
          </tr>`).join('') || `<tr><td colspan="3">${emptyState('没有显式导出组件')}</td></tr>`}</tbody>
        </table></div>
      </section>
    </div>
    <section class="card mt">
      <div class="card-head"><div><h2>权限 (${permissions.length})</h2><div class="sub">核对最小权限原则</div></div></div>
      <div class="chip-list">${permissions.map((permission) => `<span class="tag mono">${esc(permission)}</span>`).join('') || '<span class="muted">无</span>'}</div>
    </section>`;
}

function appFindings(observations) {
  return `<section class="card"><div class="list">${observations.map((item, index) => `
    <div class="list-item" data-observation="${index}" style="cursor:pointer">
      <div class="grow">
        <div class="row">${sevBadge(item.severity)} <span class="mono small">${esc(item.check_id)}</span> <span class="tag">${esc(item.confidence || '')}</span></div>
        <div style="margin-top:5px;font-weight:600">${esc(item.title)}</div>
        <div class="muted small">${esc(item.summary || '')}</div>
        <div class="muted small" style="margin-top:4px">${esc(item.component || '')}</div>
      </div>${icon('chevron', 16)}
    </div>`).join('') || emptyState('没有静态发现')}</div></section>`;
}

function openObservation(index) {
  const data = state.appDetail;
  if (!data) return;
  const observation = (data.observations || [])[Number(index)];
  if (!observation) return;
  const evidence = (observation.evidence || []).map((record) => `
    <div class="list-item"><div class="grow"><div class="mono">${esc(record.id)}</div>
      <div class="muted small">${esc(record.name)} · ${fmtBytes(record.size)}</div>
      <div class="muted small mono">${esc(record.sha256 || '')}</div></div></div>`).join('');
  openDrawer(`
    <div class="drawer-head">
      <div style="flex:1">
        <div class="row">${sevBadge(observation.severity)}<span class="mono small">${esc(observation.check_id)}</span></div>
        <h3>${esc(observation.title)}</h3>
        <div class="muted small">${esc(observation.component || '')}</div>
      </div>
      <button class="icon-btn" data-close>${icon('x')}</button>
    </div>
    <div class="drawer-body">
      <p>${esc(observation.summary || '')}</p>
      <div class="hr"></div>
      <details><summary>技术细节 JSON</summary><pre>${pretty(observation.details || {})}</pre></details>
      <h3 style="margin-top:18px">证据</h3>
      <div class="list">${evidence || '<div class="muted">无证据</div>'}</div>
      <h3 style="margin-top:18px">修复建议</h3>
      <p class="muted">${esc(observation.remediation || '—')}</p>
      ${(observation.references || []).length ? `<h3 style="margin-top:18px">参考</h3><div class="stack">${observation.references.map((ref) => `<div class="small">· ${esc(ref)}</div>`).join('')}</div>` : ''}
    </div>`);
}

/* ============================== device verification ============================== */

async function viewDevice(route) {
  const [analyses, profiles, packs] = await Promise.all([
    api('/api/app/analyses'),
    api('/api/profiles'),
    api('/api/packs'),
  ]);
  state.analyses = analyses;
  state.profiles = profiles;
  state.packs = packs;
  const params = route.params;
  const mode = params.get('mode') === 'live' ? 'live' : 'mock';
  const preselected = params.get('profile') || '';
  const analysisId = params.get('analysis') || '';
  const options = [];
  options.push('<option value="">使用内置 Mock Profile（仅 Mock 模式）</option>');
  if (analyses.length) {
    options.push('<optgroup label="已分析 APP">');
    analyses.forEach((item) => {
      const selected = preselected && (item.profile_path === preselected || item.id === analysisId);
      options.push(`<option value="${esc(item.profile_path)}" ${selected ? 'selected' : ''}>${esc(item.package || item.id)} · ${esc(item.version || '')}</option>`);
    });
    options.push('</optgroup>');
  }
  options.push('<optgroup label="内置设备模板">');
  profiles.forEach((item) => {
    options.push(`<option value="${esc(item.path)}" ${preselected === item.path ? 'selected' : ''}>${esc(item.name)} · ${esc(item.category)}</option>`);
  });
  options.push('</optgroup>');

  $('#view').innerHTML = `
    <div class="grid two">
      <section class="card">
        <div class="card-head"><div><h2>新建安全评估</h2><div class="sub">选择设备画像与授权目标；默认只读</div></div></div>
        <form id="device-form" class="stack">
          <div class="seg" id="mode-seg">
            <button type="button" class="tab ${mode === 'mock' ? 'active' : ''}" data-mode="mock">实验室 Mock</button>
            <button type="button" class="tab ${mode === 'live' ? 'active' : ''}" data-mode="live">真实设备</button>
          </div>
          <label class="field">
            <span>设备 Profile</span>
            <select id="device-profile">${options.join('')}</select>
            <span class="hint">可由 APP 自动生成，或使用 profiles/ 下的内置模板</span>
          </label>
          <label class="field">
            <span>目标地址 <span class="muted">(实机必填)</span></span>
            <input type="text" id="device-target" placeholder="192.168.8.58" value="${esc(params.get('target') || '')}" ${mode === 'mock' ? 'disabled' : ''}>
            <span class="hint">目标必须是你拥有或获得书面授权的设备；EASec 会在发包前做 ScopeGuard 校验</span>
          </label>
          <div class="grid two">
            <label class="field"><span>安全等级上限</span>
              <select id="device-safety">
                <option value="read_only">只读（推荐首次）</option>
                <option value="reversible">可逆（无效动作探测）</option>
                <option value="intrusive">侵入（命令注入/PoC）</option>
              </select>
            </label>
            <div class="stack">
              <label class="check"><input type="checkbox" id="device-verify" checked> 自动生成并验证 PoC</label>
              <label class="check"><input type="checkbox" id="device-intrusive"> 允许 intrusive（需明确授权）</label>
            </div>
          </div>
          <div>
            <div class="row between" style="margin-bottom:7px"><span class="small">检测包</span><a class="small" href="#/packs">查看知识库</a></div>
            <div class="chip-list" id="pack-list">
              ${packs.map((pack) => `<label class="chip-opt"><input type="checkbox" value="${esc(pack.id)}" checked>${esc(pack.name)} <span class="muted">${pack.checks.length}</span></label>`).join('')}
            </div>
          </div>
          <div class="row" style="margin-top:6px">
            <button class="btn primary" type="submit" id="device-submit">${icon('play')}启动评估</button>
            <span class="muted small" id="device-mode-hint">${mode === 'mock' ? 'Mock 模式不会接触真实设备' : '实机模式：请确认授权与物理安全'}</span>
          </div>
        </form>
      </section>

      <aside class="stack">
        <section class="card">
          <div class="card-head"><div><h2>安全边界</h2><div class="sub">平台会强制检查，但不能替代授权</div></div></div>
          <div class="stack small">
            <div class="notice">只读：端口/HTTP 读取、MQTT 订阅、DDS 监听、Modbus 只读。</div>
            <div class="notice">可逆：无效动作 ID、OPTIONS 等不影响设备状态的请求。</div>
            <div class="notice red">侵入：命令注入时间盲注、OTA 元数据探测；实机前必须抬升/清场/急停/断电预案。</div>
            <div class="muted">破坏性动作（运动/急停/刷写/恢复出厂）永不自动化。</div>
          </div>
        </section>
        <section class="card">
          <div class="card-head"><div><h2>推荐流程</h2><div class="sub">从 APP 到实机</div></div></div>
          <div class="stack small muted">
            <div>1. 在 APP 逆向上传 APK，生成 profile。</div>
            <div>2. 先用 Mock 跑通检测链与 PoC。</div>
            <div>3. 实机先 read_only，确认结果。</div>
            <div>4. 获授权后再 intrusive，并保留回滚方案。</div>
          </div>
        </section>
      </aside>
    </div>`;

  let currentMode = mode;
  $$('#mode-seg [data-mode]').forEach((button) => {
    button.addEventListener('click', () => {
      currentMode = button.dataset.mode;
      $$('#mode-seg [data-mode]').forEach((item) => item.classList.toggle('active', item === button));
      const target = $('#device-target');
      target.disabled = currentMode === 'mock';
      $('#device-mode-hint').textContent = currentMode === 'mock' ? 'Mock 模式不会接触真实设备' : '实机模式：请确认授权与物理安全';
    });
  });

  $('#device-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const profilePath = $('#device-profile').value;
    const target = $('#device-target').value.trim();
    const safety = $('#device-safety').value;
    const verifyPocs = $('#device-verify').checked;
    const allowIntrusive = $('#device-intrusive').checked;
    const selectedPacks = $$('#pack-list input:checked').map((input) => input.value);
    if (currentMode === 'live' && !target) { toast('实机评估必须填写目标地址', true); return; }
    if (currentMode === 'live' && !profilePath) { toast('实机评估必须选择设备 Profile', true); return; }
    if (safety === 'intrusive' && !allowIntrusive) { toast('intrusive 需要勾选“允许 intrusive”', true); return; }
    const submit = $('#device-submit');
    submit.disabled = true;
    submit.innerHTML = '<span class="spinner"></span>提交中…';
    try {
      const result = await api('/api/campaigns', {
        method: 'POST',
        body: {
          mock: currentMode === 'mock',
          profile_path: profilePath || null,
          target: currentMode === 'live' ? target : null,
          packs: selectedPacks,
          safety,
          verify_pocs: verifyPocs,
          allow_intrusive: allowIntrusive,
        },
      });
      toast('评估已启动');
      location.hash = `#/campaign/${encodeURIComponent(result.job_id)}`;
    } catch (error) {
      toast(error.message, true);
      submit.disabled = false;
      submit.innerHTML = `${icon('play')}启动评估`;
    }
  });
}

/* ============================== campaigns ============================== */

async function viewCampaigns() {
  const campaigns = await api('/api/campaigns');
  state.campaigns = campaigns;
  const rows = campaigns.map((campaign) => `
    <tr class="clickable" data-campaign="${esc(campaign.id)}">
      <td><div class="mono">${esc(campaign.id)}</div><div class="muted small">${esc(campaign.profile || '')}</div></td>
      <td><span class="tag">${esc(campaign.mode || '')}</span> ${esc(campaign.target || '—')}</td>
      <td>${statusBadge(campaign.status)}</td>
      <td>${campaign.findings || 0} <span class="muted small">/ ${campaign.verified || 0} verified</span></td>
      <td>${sevBar(campaign.severity || {})}</td>
      <td class="mono">${fmtDate(campaign.started_at)}</td>
    </tr>`).join('');
  $('#view').innerHTML = `
    <div class="row between" style="margin-bottom:14px">
      <div class="muted">Mock 与实机评估任务；运行中的任务会自动刷新进度。</div>
      <button class="btn primary" data-nav="#/device">${icon('plus')}新建评估</button>
    </div>
    <section class="card">
      <div class="table-wrap"><table>
        <thead><tr><th>任务</th><th>目标 / 模式</th><th>状态</th><th>发现</th><th>风险分布</th><th>开始时间</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="6">${emptyState('还没有评估任务', '点击右上角新建，或运行 Mock 演示')}</td></tr>`}</tbody>
      </table></div>
    </section>`;
}

async function viewCampaign(route) {
  const id = route.parts[1] ? decodeURIComponent(route.parts[1]) : '';
  if (!id) { location.hash = '#/campaigns'; return; }
  if (state.campaignId !== id) {
    state.campaignId = id;
    state.campaignTab = 'findings';
  }
  await loadCampaign(id, route.params);
}

async function loadCampaign(id, params = null, silent = false) {
  if (state.poll) { clearInterval(state.poll); state.poll = null; }
  let data;
  try {
    data = await api(`/api/campaigns/${encodeURIComponent(id)}`);
  } catch (error) {
    if (!silent) $('#view').innerHTML = errorBlock(error);
    return;
  }
  state.campaignData = data;
  let findings = [];
  let coverage = [];
  if (data.campaign) {
    [findings, coverage] = await Promise.all([
      api(`/api/campaigns/${encodeURIComponent(id)}/findings`).catch(() => []),
      api(`/api/campaigns/${encodeURIComponent(id)}/coverage`).catch(() => []),
    ]);
  }
  state.campaignFindings = findings;
  state.campaignCoverage = coverage;
  paintCampaign();
  if (params && params.get('finding') && findings.length) {
    const target = findings.find((item) => item.id === params.get('finding'));
    if (target) openFinding(id, target);
  }
  const running = data.job && ['queued', 'running'].includes(data.job.status)
    || data.campaign && data.campaign.status === 'running';
  if (running) {
    state.poll = setInterval(() => { loadCampaign(id, null, true).catch(() => {}); }, 3000);
  }
}

function paintCampaign() {
  const data = state.campaignData;
  if (!data) return;
  const campaign = data.campaign;
  const job = data.job;
  if (!campaign) {
    const status = job ? job.status : 'queued';
    const failed = status === 'failed';
    $('#view').innerHTML = `
      <div class="row between" style="margin-bottom:14px"><a class="btn ghost" href="#/campaigns">← 返回任务</a>${statusBadge(status)}</div>
      <section class="card">
        ${failed ? `<div class="notice red">${esc((job && job.error) || '评估任务失败')}</div>` : loadingBlock('评估任务初始化中…')}
        ${failed ? '' : `<div class="notice blue mt">任务 ${esc(job ? job.id : state.campaignId)} 正在启动；完成后会自动显示 findings、覆盖率和报告。</div>`}
      </section>`;
    return;
  }
  const severity = campaign.severity || {};
  const tabs = [
    ['findings', `发现 (${state.campaignFindings.length})`],
    ['coverage', `覆盖率 (${state.campaignCoverage.length})`],
    ['report', '报告与导出'],
    ['poc', 'PoC 验证'],
  ];
  const tabContent = state.campaignTab === 'coverage' ? coverageTab()
    : state.campaignTab === 'report' ? reportTab(campaign)
    : state.campaignTab === 'poc' ? pocTab()
    : findingsTab();
  $('#view').innerHTML = `
    <div class="row between" style="margin-bottom:14px">
      <div class="row">
        <a class="btn ghost" href="#/campaigns">← 返回</a>
        <div>
          <div class="row"><h2 style="margin:0">${esc(campaign.id)}</h2>${statusBadge(campaign.status)}<span class="tag">${esc(campaign.mode)}</span><span class="tag">${esc(campaign.safety || '')}</span></div>
          <div class="muted small">${esc(campaign.profile || '')} · 目标 ${esc(campaign.target || '—')} · 开始 ${fmtDate(campaign.started_at)}</div>
        </div>
      </div>
      <div class="row">
        <button class="btn" data-action="refresh">${icon('refresh')}刷新</button>
        ${campaign.report_ready ? `<a class="btn primary" href="/api/campaigns/${encodeURIComponent(campaign.id)}/report/report.html" target="_blank">${icon('file')}打开报告</a>` : `<button class="btn" data-action="build-report">${icon('file')}生成报告</button>`}
      </div>
    </div>
    ${campaign.error ? `<div class="notice red" style="margin-bottom:14px">${esc(campaign.error)}</div>` : ''}
    <div class="stats">
      <div class="stat"><div class="label">发现</div><div class="value">${campaign.findings}</div><div class="hint">critical ${severity.critical || 0} / high ${severity.high || 0}</div></div>
      <div class="stat green"><div class="label">PoC 已验证</div><div class="value">${campaign.verified}</div><div class="hint">confirmed</div></div>
      <div class="stat blue"><div class="label">覆盖率</div><div class="value">${campaign.coverage_done}/${campaign.coverage_total}</div><div class="hint">执行 / 总检测项</div></div>
      <div class="stat orange"><div class="label">风险分布</div><div style="margin-top:6px">${sevBar(severity)}</div><div class="hint">${sevLegend(severity)}</div></div>
      <div class="stat"><div class="label">耗时</div><div class="value" style="font-size:20px">${fmtDate(campaign.finished_at)}</div><div class="hint">完成时间</div></div>
    </div>
    <div class="tabs">${tabs.map(([key, label]) => `<button class="tab ${state.campaignTab === key ? 'active' : ''}" data-campaign-tab="${key}">${esc(label)}</button>`).join('')}</div>
    <div id="campaign-tab-content">${tabContent}</div>`;

  $$('[data-campaign-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      state.campaignTab = button.dataset.campaignTab;
      paintCampaign();
    });
  });
}

function findingsTab() {
  const rows = state.campaignFindings.map((finding) => `
    <tr class="clickable" data-direct="1" data-cid="${esc(state.campaignId)}" data-finding="${esc(finding.id)}">
      <td class="mono">${esc(finding.id)}</td>
      <td>${sevBadge(finding.severity)}</td>
      <td><div>${esc(finding.title)}</div><div class="muted small">${esc(finding.component || '')}</div></td>
      <td>${statusBadge(finding.status)} ${finding.verification ? `<span class="badge status ${esc(finding.verification.verdict)}">${esc(STATUS_LABEL[finding.verification.verdict] || finding.verification.verdict)}</span>` : ''}</td>
      <td class="mono">${esc(finding.cvss_score ?? '—')}</td>
      <td class="muted small">${esc((finding.poc_files || []).length ? '有' : '—')}</td>
    </tr>`).join('');
  return `<section class="card"><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>等级</th><th>标题 / 组件</th><th>状态</th><th>CVSS</th><th>PoC</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="6">${emptyState('暂无发现')}</td></tr>`}</tbody>
  </table></div></section>`;
}

function coverageTab() {
  const rows = state.campaignCoverage.map((entry) => `
    <tr>
      <td class="mono">${esc(entry.check_id)}</td>
      <td>${esc(entry.title)}</td>
      <td>${esc(entry.adapter)}</td>
      <td>${safetyBadge(entry.safety)}</td>
      <td>${statusBadge(entry.outcome)}</td>
      <td>${entry.findings}</td>
      <td class="muted small">${esc(entry.reason || '')}</td>
      <td class="mono">${entry.duration_ms}ms</td>
    </tr>`).join('');
  return `<section class="card"><div class="table-wrap"><table>
    <thead><tr><th>检测项</th><th>标题</th><th>适配器</th><th>安全</th><th>结果</th><th>发现</th><th>说明</th><th>耗时</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="8">${emptyState('暂无覆盖率数据')}</td></tr>`}</tbody>
  </table></div></section>`;
}

function reportTab(campaign) {
  const base = `/api/campaigns/${encodeURIComponent(campaign.id)}/report`;
  return `<section class="card">
    <div class="card-head"><div><h2>报告与证据</h2><div class="sub">Markdown / HTML / CSV / JSON / SHA-256 清单</div></div></div>
    <div class="grid three">
      <a class="list-item" href="${base}/report.html" target="_blank" style="text-decoration:none">${icon('file')}<div class="grow"><div>HTML 报告</div><div class="muted small">适合浏览器阅读</div></div>${icon('external', 15)}</a>
      <a class="list-item" href="${base}/report.md" target="_blank" style="text-decoration:none">${icon('file')}<div class="grow"><div>Markdown</div><div class="muted small">可归档/二次编辑</div></div>${icon('external', 15)}</a>
      <a class="list-item" href="${base}/findings.csv" target="_blank" style="text-decoration:none">${icon('download')}<div class="grow"><div>findings.csv</div><div class="muted small">Excel 可打开</div></div>${icon('external', 15)}</a>
      <a class="list-item" href="${base}/manifest.sha256" target="_blank" style="text-decoration:none">${icon('shield')}<div class="grow"><div>manifest.sha256</div><div class="muted small">证据完整性</div></div>${icon('external', 15)}</a>
    </div>
    <div class="hr"></div>
    <div class="row">
      <button class="btn" data-action="build-report">${icon('refresh')}重新生成报告</button>
      <button class="btn" data-action="export-artex">${icon('plug')}导出 ARTEX findings/components</button>
    </div>
  </section>`;
}

function pocTab() {
  const items = state.campaignFindings.filter((finding) => (finding.poc_files || []).length);
  const rows = items.map((finding) => `
    <tr>
      <td class="mono">${esc(finding.id)}</td>
      <td>${sevBadge(finding.severity)}</td>
      <td>${esc(finding.title)}</td>
      <td>${esc(finding.poc_template || '—')}</td>
      <td>${finding.verification ? statusBadge(finding.verification.verdict) : statusBadge('not_run')}</td>
      <td class="mono small">${esc(finding.verification ? JSON.stringify(finding.verification.oracle) : '—')}</td>
      <td><button class="btn sm" data-direct="1" data-cid="${esc(state.campaignId)}" data-finding="${esc(finding.id)}">查看脚本</button></td>
    </tr>`).join('');
  return `<section class="card"><div class="table-wrap"><table>
    <thead><tr><th>Finding</th><th>等级</th><th>标题</th><th>模板</th><th>验证</th><th>Oracle</th><th>操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="7">${emptyState('本次没有生成 PoC')}</td></tr>`}</tbody>
  </table></div></section>`;
}

/* ============================== finding drawer ============================== */

async function openFinding(campaignId, finding) {
  let poc = null;
  if ((finding.poc_files || []).length) {
    try {
      poc = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/poc/${encodeURIComponent(finding.id)}`);
    } catch { poc = null; }
  }
  state.drawerPoc = poc;
  const evidenceIds = (finding.evidence_ids || []).slice(0, 4);
  const evidence = (await Promise.all(evidenceIds.map(async (id) => {
    try { return await api(`/api/campaigns/${encodeURIComponent(campaignId)}/evidence/${encodeURIComponent(id)}`); }
    catch { return null; }
  }))).filter(Boolean);

  const evidenceHtml = evidence.map((record) => `
    <details class="mt-sm"><summary>${esc(record.name)} · ${fmtBytes(record.size)} · <span class="mono">${esc(record.id)}</span></summary>
      ${record.is_text ? `<pre>${esc((record.text || '').slice(0, 12000))}</pre>` : `<div class="muted small">二进制证据（base64 未展开）</div>`}
      <div class="mono small mt-sm">${esc(record.sha256)}</div>
    </details>`).join('') || '<div class="muted small">无证据记录</div>';

  const verification = finding.verification;
  openDrawer(`
    <div class="drawer-head">
      <div style="flex:1">
        <div class="row">${sevBadge(finding.severity)}${statusBadge(finding.status)}<span class="mono small">${esc(finding.id)}</span></div>
        <h3>${esc(finding.title)}</h3>
        <div class="muted small">${esc(finding.component || '')} · ${esc(finding.target || '')}</div>
      </div>
      <button class="icon-btn" data-close>${icon('x')}</button>
    </div>
    <div class="drawer-body">
      <p>${esc(finding.summary || '')}</p>
      <dl class="kv mt">
        <dt>检测项</dt><dd class="mono">${esc(finding.check_id)}</dd>
        <dt>CVSS</dt><dd>${esc(finding.cvss || '—')} ${finding.cvss_score != null ? `· ${esc(finding.cvss_score)}` : ''}</dd>
        <dt>置信度</dt><dd>${esc(finding.confidence || '—')}</dd>
        <dt>安全等级</dt><dd>${safetyBadge(finding.safety)}</dd>
        <dt>目标</dt><dd class="mono">${esc(finding.target || '—')}</dd>
      </dl>

      <div class="hr"></div>
      <details><summary>技术细节 JSON</summary><pre>${pretty(finding.details || {})}</pre></details>

      <h3 class="mt">证据</h3>
      ${evidenceHtml}

      <h3 class="mt">PoC / 复现</h3>
      ${poc ? `
        <div class="row">
          <span class="mono small">${esc(poc.path)}</span>
          <button class="btn sm" data-action="copy-script">${icon('copy')}复制脚本</button>
          <button class="btn sm" data-action="verify-poc" data-cid="${esc(campaignId)}" data-finding="${esc(finding.id)}">${icon('play')}重新验证</button>
        </div>
        <pre class="mt-sm">${esc(poc.script)}</pre>
        ${verification ? `<div class="mt-sm">${statusBadge(verification.verdict)} <span class="muted small">exit ${esc(verification.exit_code)} · ${verification.duration_ms}ms</span><pre class="mt-sm">${pretty(verification.oracle)}</pre></div>` : ''}
      ` : `<div class="muted small">该发现未生成 PoC（只读检测或模板未覆盖）。</div>`}

      <h3 class="mt">修复建议</h3>
      <p class="muted">${esc(finding.remediation || '—')}</p>
      ${(finding.references || []).length ? `<h3 class="mt">参考</h3><div class="stack">${finding.references.map((ref) => `<div class="small">· ${esc(ref)}</div>`).join('')}</div>` : ''}
    </div>`);
  const verifyButton = $('#drawer [data-action="verify-poc"]');
  if (verifyButton) {
    verifyButton.addEventListener('click', async () => {
      const intrusive = finding.safety === 'intrusive' || finding.safety === 'destructive';
      if (intrusive && !window.confirm('这是 intrusive PoC。确认已获得授权、设备已清场/抬升、急停可用？')) return;
      verifyButton.disabled = true;
      verifyButton.textContent = '验证中…';
      try {
        const result = await api(`/api/campaigns/${encodeURIComponent(campaignId)}/poc/${encodeURIComponent(finding.id)}/verify`, {
          method: 'POST',
          body: { target: (state.campaignData && state.campaignData.campaign || {}).target, allow_intrusive: intrusive },
        });
        toast(`PoC ${result.verdict}`);
        closeDrawer();
        loadCampaign(campaignId, null, true);
      } catch (error) {
        toast(error.message, true);
        verifyButton.disabled = false;
        verifyButton.textContent = '重新验证';
      }
    });
  }
  const copyButton = $('#drawer [data-action="copy-script"]');
  if (copyButton) {
    copyButton.addEventListener('click', () => copyText(state.drawerPoc ? state.drawerPoc.script : ''));
  }
}

/* ============================== findings page ============================== */

async function viewFindings() {
  const [campaigns, findings] = await Promise.all([
    api('/api/campaigns'),
    api('/api/findings'),
  ]);
  state.campaigns = campaigns;
  state.globalFindings = findings;
  paintFindings();
}

function paintFindings() {
  const counts = {};
  state.globalFindings.forEach((finding) => { counts[finding.severity] = (counts[finding.severity] || 0) + 1; });
  const filter = state.findingFilter;
  const campaignOptions = [`<option value="">全部任务</option>`].concat(
    state.campaigns.map((campaign) => `<option value="${esc(campaign.id)}" ${filter.campaign === campaign.id ? 'selected' : ''}>${esc(campaign.id)}</option>`)
  ).join('');
  $('#view').innerHTML = `
    <div class="stats">
      <div class="stat red"><div class="label">严重</div><div class="value">${counts.critical || 0}</div></div>
      <div class="stat orange"><div class="label">高危</div><div class="value">${counts.high || 0}</div></div>
      <div class="stat"><div class="label">中危</div><div class="value">${counts.medium || 0}</div></div>
      <div class="stat blue"><div class="label">低危</div><div class="value">${counts.low || 0}</div></div>
      <div class="stat"><div class="label">信息</div><div class="value">${counts.info || 0}</div></div>
    </div>
    <section class="card">
      <div class="row" style="margin-bottom:12px">
        <label class="field" style="min-width:170px"><span>等级</span>
          <select id="filter-severity"><option value="">全部</option>${SEV_ORDER.map((key) => `<option value="${key}" ${filter.severity === key ? 'selected' : ''}>${SEV[key].label}</option>`).join('')}</select>
        </label>
        <label class="field" style="min-width:170px"><span>状态</span>
          <select id="filter-status"><option value="">全部</option>${['observed','verified','unverified'].map((key) => `<option value="${key}" ${filter.status === key ? 'selected' : ''}>${STATUS_LABEL[key]}</option>`).join('')}</select>
        </label>
        <label class="field" style="min-width:190px"><span>任务</span><select id="filter-campaign">${campaignOptions}</select></label>
        <label class="field" style="flex:1"><span>搜索</span><input type="text" id="filter-q" placeholder="标题 / 组件 / ID" value="${esc(filter.q)}"></label>
      </div>
      <div id="findings-result"></div>
    </section>`;
  const bind = (selector, key) => {
    const element = $(selector);
    if (!element) return;
    const update = () => { state.findingFilter[key] = element.value; renderFindingsTable(); };
    element.addEventListener('input', update);
    element.addEventListener('change', update);
  };
  bind('#filter-severity', 'severity');
  bind('#filter-status', 'status');
  bind('#filter-campaign', 'campaign');
  bind('#filter-q', 'q');
  renderFindingsTable();
}

function renderFindingsTable() {
  const target = $('#findings-result');
  if (!target) return;
  const filter = state.findingFilter;
  const filtered = state.globalFindings.filter((finding) => {
    if (filter.severity && finding.severity !== filter.severity) return false;
    if (filter.status && finding.status !== filter.status) return false;
    if (filter.campaign && finding.campaign_id !== filter.campaign) return false;
    if (filter.q) {
      const haystack = `${finding.title} ${finding.summary} ${finding.component} ${finding.id}`.toLowerCase();
      if (!haystack.includes(filter.q.toLowerCase())) return false;
    }
    return true;
  });
  const rows = filtered.map((finding) => `
    <tr class="clickable" data-cid="${esc(finding.campaign_id)}" data-finding="${esc(finding.id)}" data-goto="campaign">
      <td class="mono">${esc(finding.id)}</td>
      <td>${sevBadge(finding.severity)}</td>
      <td><div>${esc(finding.title)}</div><div class="muted small">${esc(finding.component || '')}</div></td>
      <td>${statusBadge(finding.status)}</td>
      <td class="mono small">${esc(finding.campaign_id)}</td>
      <td>${finding.verification ? statusBadge(finding.verification.verdict) : '—'}</td>
      <td class="mono">${esc(finding.cvss_score ?? '—')}</td>
    </tr>`).join('');
  target.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>等级</th><th>标题 / 组件</th><th>状态</th><th>任务</th><th>PoC</th><th>CVSS</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="7">${emptyState('没有匹配的发现')}</td></tr>`}</tbody>
  </table></div>`;
}

/* ============================== packs / profiles ============================== */

async function viewPacks() {
  const packs = await api('/api/packs');
  state.packs = packs;
  paintPacks('');
}

function paintPacks(query) {
  const packs = state.packs.filter((pack) => {
    const haystack = `${pack.id} ${pack.name} ${(pack.checks || []).map((c) => `${c.id} ${c.title}`).join(' ')}`.toLowerCase();
    return !query || haystack.includes(query.toLowerCase());
  });
  $('#view').innerHTML = `
    <div class="row between" style="margin-bottom:14px">
      <div class="muted">${state.packs.length} 个检测包 / ${state.packs.reduce((sum, pack) => sum + pack.checks.length, 0)} 个检测项</div>
      <input type="text" id="pack-search" placeholder="搜索 pack / check" value="${esc(query)}" style="width:280px">
    </div>
    <div class="stack">
      ${packs.map((pack) => `
        <section class="card">
          <div class="card-head">
            <div><h2>${esc(pack.name)}</h2><div class="sub mono">${esc(pack.id)} · ${pack.checks.length} checks</div></div>
            <div class="right"><span class="pill">${esc((pack.applies_to || []).join(' / '))}</span></div>
          </div>
          <div class="muted small" style="margin-bottom:10px">${esc(pack.description || '')}</div>
          <div class="table-wrap"><table>
            <thead><tr><th>ID</th><th>等级</th><th>安全</th><th>适配器</th><th>标题</th></tr></thead>
            <tbody>${pack.checks.map((check) => `<tr>
              <td class="mono">${esc(check.id)}</td><td>${sevBadge(check.severity)}</td>
              <td>${safetyBadge(check.safety)}</td><td><span class="tag">${esc(check.adapter)}</span></td>
              <td>${esc(check.title)}</td>
            </tr>`).join('')}</tbody>
          </table></div>
        </section>`).join('') || emptyState('没有匹配的检测包')}
    </div>`;
  const search = $('#pack-search');
  if (search) {
    search.addEventListener('change', () => paintPacks(search.value));
    search.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') paintPacks(search.value);
    });
  }
}

async function viewProfiles() {
  const profiles = await api('/api/profiles');
  state.profiles = profiles;
  $('#view').innerHTML = `
    <div class="notice blue" style="margin-bottom:14px">内置模板是起点：实机测试前请把 hosts/端点改成当前设备地址，或在“实机验证”里用 target 覆盖。</div>
    <div class="grid three">
      ${profiles.map((profile) => `
        <section class="card">
          <div class="card-head"><div><h2>${esc(profile.name)}</h2><div class="sub mono">${esc(profile.id)}</div></div><div class="right"><span class="pill">${esc(profile.category)}</span></div></div>
          <dl class="kv">
            <dt>厂商</dt><dd>${esc(profile.vendor || '—')}</dd>
            <dt>端点</dt><dd>${profile.endpoints}</dd>
          </dl>
          <div class="row mt">
            <button class="btn sm" data-action="profile-detail" data-profile-id="${esc(profile.id)}">查看详情</button>
            <button class="btn sm primary" data-action="profile-live" data-profile="${esc(profile.path)}">实机验证</button>
          </div>
        </section>`).join('') || emptyState('没有 profile')}
    </div>`;
}

async function openProfile(profileId) {
  try {
    const data = await api(`/api/profiles/${encodeURIComponent(profileId)}`);
    const profile = data.profile;
    const endpoints = profile.endpoints || [];
    openDrawer(`
      <div class="drawer-head">
        <div style="flex:1"><div class="mono small">${esc(profile.id)}</div><h3>${esc(profile.name)}</h3><div class="muted small">${esc(profile.vendor || '')} ${esc(profile.model || '')} · ${esc(profile.category)}</div></div>
        <button class="icon-btn" data-close>${icon('x')}</button>
      </div>
      <div class="drawer-body">
        <dl class="kv">
          <dt>Profile 文件</dt><dd class="mono">${esc(data.path)}</dd>
          <dt>BLE Service</dt><dd class="mono">${esc((profile.ble || {}).service_uuid || '—')}</dd>
          <dt>BLE Characteristic</dt><dd class="mono">${esc((profile.ble || {}).characteristic_uuid || '—')}</dd>
          <dt>DDS</dt><dd>${profile.dds && profile.dds.enabled ? `domain ${esc(profile.dds.domain)} · ${esc((profile.dds.ports || []).join(','))}` : '未声明'}</dd>
          <dt>MQTT</dt><dd>${esc(mqttLabel(profile))}</dd>
        </dl>
        <h3 class="mt">端点</h3>
        <div class="table-wrap"><table><thead><tr><th>协议</th><th>主机</th><th>端口</th><th>路径</th><th>备注</th></tr></thead>
          <tbody>${endpoints.map((endpoint) => `<tr><td>${esc(endpoint.protocol)}</td><td class="mono">${esc(endpoint.host || '—')}</td><td class="mono">${esc(endpoint.port)}</td><td class="mono">${esc(endpoint.path || '—')}</td><td class="muted small">${esc(endpoint.note || '')}</td></tr>`).join('')}</tbody>
        </table></div>
        ${(profile.notes || []).length ? `<h3 class="mt">备注</h3><div class="stack">${profile.notes.map((note) => `<div class="muted small">· ${esc(note)}</div>`).join('')}</div>` : ''}
        <div class="row mt"><button class="btn primary" data-action="profile-live" data-profile="${esc(data.path)}">${icon('device')}用于实机验证</button></div>
      </div>`);
  } catch (error) {
    toast(error.message, true);
  }
}

/* ============================== ARTEX / settings ============================== */

async function viewArtex() {
  const status = await api('/api/artex/status');
  const config = JSON.stringify({
    mcpServers: {
      easec: { type: 'http', url: status.mcp_url },
    },
  }, null, 2);
  $('#view').innerHTML = `
    <div class="stats">
      <div class="stat green"><div class="label">ARTEX-IOT 仓库</div><div class="value" style="font-size:22px">${status.exists ? '已就绪' : '缺失'}</div><div class="hint mono">${esc(status.commit || '')}</div></div>
      <div class="stat blue"><div class="label">Skill</div><div class="value" style="font-size:22px">${status.skill_installed ? '已安装' : '未安装'}</div><div class="hint">embodied-security</div></div>
      <div class="stat"><div class="label">MCP 工具</div><div class="value">${status.tools.length}</div><div class="hint">analyze_apk / run_assessment / ...</div></div>
      <div class="stat orange"><div class="label">集成方式</div><div class="value" style="font-size:20px">MCP + Skill</div><div class="hint">控制面 + 评估面</div></div>
    </div>
    <div class="grid two">
      <section class="card">
        <div class="card-head"><div><h2>接入 ARTEX-IOT</h2><div class="sub">系统设置 → MCP → 新增 Streamable HTTP</div></div></div>
        <div class="stack">
          <dl class="kv">
            <dt>MCP URL</dt><dd class="mono">${esc(status.mcp_url)}</dd>
            <dt>仓库路径</dt><dd class="mono">${esc(status.artex_root)}</dd>
            <dt>Skill 路径</dt><dd class="mono">${esc(status.skill_path)}</dd>
          </dl>
          <div class="row"><button class="btn sm" data-action="copy-mcp" data-copy="${esc(status.mcp_url)}">${icon('copy')}复制 MCP 地址</button><a class="btn sm" href="/api/docs" target="_blank">打开 API 文档</a></div>
          <details><summary>MCP 配置示例</summary><pre>${esc(config)}</pre></details>
        </div>
      </section>
      <section class="card">
        <div class="card-head"><div><h2>工具与导出</h2><div class="sub">ARTEX Agent 可直接调用</div></div></div>
        <div class="chip-list">${status.tools.map((tool) => `<span class="tag mono">${esc(tool)}</span>`).join('')}</div>
        <div class="hr"></div>
        <div class="small muted">导出 ARTEX 兼容 findings/components：</div>
        <pre class="mt-sm">${esc(status.export_hint)}</pre>
        <div class="notice blue mt">EASec 作为独立进程通过 MCP 接入；不 fork ARTEX-IOT 的 Go 核心。Skill 已安装到上游 skills 目录。</div>
      </section>
    </div>`;
}

async function viewSettings() {
  const [doctor, overview] = await Promise.all([api('/api/doctor'), api('/api/overview')]);
  const modules = doctor.modules || {};
  const tools = doctor.tools || {};
  $('#view').innerHTML = `
    <div class="stats">
      <div class="stat"><div class="label">EASec</div><div class="value" style="font-size:22px">v${esc(doctor.version)}</div><div class="hint">${esc(doctor.python)}</div></div>
      <div class="stat blue"><div class="label">检测包</div><div class="value">${(doctor.packs || []).length}</div><div class="hint">${(doctor.packs || []).reduce((sum, pack) => sum + pack.checks, 0)} checks</div></div>
      <div class="stat green"><div class="label">Campaigns</div><div class="value">${overview.campaigns}</div><div class="hint">runs/</div></div>
      <div class="stat orange"><div class="label">运行目录</div><div class="value mono" style="font-size:16px">${esc((overview.runs_root || '').split('\\\\').pop() || 'runs')}</div><div class="hint mono truncate">${esc(overview.runs_root || '')}</div></div>
    </div>
    <div class="grid two">
      <section class="card">
        <div class="card-head"><div><h2>可选依赖</h2><div class="sub">缺失时对应适配器会跳过并给出原因</div></div></div>
        <div class="table-wrap"><table><thead><tr><th>模块</th><th>状态</th></tr></thead><tbody>
          ${Object.entries(modules).map(([name, ok]) => `<tr><td class="mono">${esc(name)}</td><td>${ok ? '<span class="badge status completed">可用</span>' : '<span class="badge status observed">未安装</span>'}</td></tr>`).join('')}
        </tbody></table></div>
      </section>
      <section class="card">
        <div class="card-head"><div><h2>外部工具</h2><div class="sub">adb / docker / go / java / ghidra ...</div></div></div>
        <div class="table-wrap"><table><thead><tr><th>工具</th><th>路径</th></tr></thead><tbody>
          ${Object.entries(tools).map(([name, path]) => `<tr><td class="mono">${esc(name)}</td><td class="mono small">${esc(path || '—')}</td></tr>`).join('')}
        </tbody></table></div>
      </section>
    </div>
    <section class="card mt">
      <div class="card-head"><div><h2>运行与安全</h2><div class="sub">平台默认只绑 127.0.0.1</div></div></div>
      <div class="grid two">
        <div class="stack small muted">
          <div>· 实机目标必须显式传入，ScopeGuard 会在发包前拒绝未授权主机。</div>
          <div>· intrusive 检测/PoC 需要 allow_intrusive；破坏性动作永不自动化。</div>
          <div>· 报告脱敏；evidence/campaign.json 保留原始输出。</div>
          <div>· 远程访问请加 TLS + 反向代理 + EASEC_API_TOKEN。</div>
          <div class="row" style="margin-top:8px">
            <button class="btn sm" data-action="set-token">设置 API Token</button>
            <button class="btn sm ghost" data-action="clear-token">清除 Token</button>
            <span class="pill">${readApiToken() ? 'Token 已配置' : 'Token 未配置'}</span>
          </div>
        </div>
        <div class="notice">Mock 演示：点击仪表盘“运行 Mock 全链路”，约 30 秒完成 15 个发现与 9 个 PoC 验证。</div>
      </div>
    </section>`;
}

/* ============================== drawer / actions ============================== */

function openDrawer(html) {
  const drawer = $('#drawer');
  drawer.innerHTML = html;
  drawer.classList.remove('hidden');
  $('#overlay').classList.remove('hidden');
  const close = $('[data-close]', drawer);
  if (close) close.addEventListener('click', closeDrawer);
}
function closeDrawer() {
  $('#drawer').classList.add('hidden');
  $('#overlay').classList.add('hidden');
  $('#drawer').innerHTML = '';
  state.drawerPoc = null;
}

async function handleAction(element) {
  const action = element.dataset.action;
  if (action === 'run-demo') {
    element.disabled = true;
    try {
      const result = await api('/api/campaigns', { method: 'POST', body: { mock: true, safety: 'intrusive', verify_pocs: true, allow_intrusive: true } });
      toast('Mock 全链路演示已启动');
      location.hash = `#/campaign/${encodeURIComponent(result.job_id)}`;
    } catch (error) {
      toast(error.message, true);
      element.disabled = false;
    }
    return;
  }
  if (action === 'app-mock' || action === 'app-live') {
    const mode = action === 'app-live' ? 'live' : 'mock';
    location.hash = `#/device?mode=${mode}&profile=${encodeURIComponent(element.dataset.profile || '')}`;
    return;
  }
  if (action === 'profile-detail') {
    await openProfile(element.dataset.profileId);
    return;
  }
  if (action === 'profile-live') {
    location.hash = `#/device?mode=live&profile=${encodeURIComponent(element.dataset.profile || '')}`;
    return;
  }
  if (action === 'copy-mcp') {
    await copyText(element.dataset.copy || '');
    return;
  }
  if (action === 'set-token') {
    const token = window.prompt('输入 EASEC_API_TOKEN（留空取消）：');
    if (token !== null) {
      try { localStorage.setItem(TOKEN_KEY, token.trim()); } catch { /* ignore */ }
      toast(token.trim() ? 'Token 已保存' : 'Token 已清空');
      render();
    }
    return;
  }
  if (action === 'clear-token') {
    try { localStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ }
    toast('Token 已清除');
    render();
    return;
  }
  if (action === 'build-report') {
    element.disabled = true;
    try {
      await api(`/api/campaigns/${encodeURIComponent(state.campaignId)}/report/build`, { method: 'POST' });
      toast('报告已生成');
      await loadCampaign(state.campaignId, null, true);
    } catch (error) {
      toast(error.message, true);
      element.disabled = false;
    }
    return;
  }
  if (action === 'export-artex') {
    element.disabled = true;
    try {
      const info = await api(`/api/campaigns/${encodeURIComponent(state.campaignId)}/export-artex`, { method: 'POST' });
      toast(`已导出 ${info.findings} findings / ${info.components} components`);
    } catch (error) {
      toast(error.message, true);
    }
    element.disabled = false;
    return;
  }
  if (action === 'refresh') {
    render();
  }
}

/* ============================== global events / boot ============================== */

document.addEventListener('click', (event) => {
  const nav = event.target.closest('[data-nav]');
  if (nav) { event.preventDefault(); location.hash = nav.dataset.nav; return; }
  const action = event.target.closest('[data-action]');
  if (action) { event.preventDefault(); handleAction(action); return; }
  const campaign = event.target.closest('[data-campaign]');
  if (campaign) { location.hash = `#/campaign/${encodeURIComponent(campaign.dataset.campaign)}`; return; }
  const finding = event.target.closest('[data-finding]');
  if (finding) {
    if (finding.dataset.direct === '1' && finding.dataset.cid === state.campaignId) {
      const targetFinding = state.campaignFindings.find((item) => item.id === finding.dataset.finding);
      if (targetFinding) openFinding(state.campaignId, targetFinding);
      return;
    }
    if (finding.dataset.cid) {
      const query = `?finding=${encodeURIComponent(finding.dataset.finding)}`;
      location.hash = `#/campaign/${encodeURIComponent(finding.dataset.cid)}${query}`;
      return;
    }
  }
  const app = event.target.closest('[data-app]');
  if (app) { location.hash = `#/app/${encodeURIComponent(app.dataset.app)}`; return; }
});

$('#overlay').addEventListener('click', closeDrawer);
$('#btn-refresh').addEventListener('click', () => render());
window.addEventListener('hashchange', () => render());
window.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeDrawer(); });

api('/api/health').then((health) => {
  $('#version').textContent = `v${health.version}`;
  $('#api-status').textContent = 'API 在线';
  $('#api-dot').classList.remove('error');
}).catch(() => {
  $('#api-status').textContent = 'API 离线';
  $('#api-dot').style.background = 'var(--red)';
});

render();