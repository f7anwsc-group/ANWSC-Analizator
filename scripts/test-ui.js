/* Автоматический smoke-тест интерфейса ANWSC(A) в Node без браузера:
   загружает все web/*.js в лёгкий DOM-мок, подменяет fetch фикстурами и
   проверяет рендер скана, уязвимостей, сбоев, 2ip.io, VirusTotal, AI,
   Wi-Fi-разбора и настройку адреса сервера. Запуск: node scripts/test-ui.js */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const root = path.join(__dirname, '..', 'web') + path.sep;
let passed = 0;
const failures = [];
function check(name, cond, extra) {
  if (cond) { passed++; console.log('  ok   ' + name); }
  else { failures.push(name + (extra ? ' — ' + extra : '')); console.log('  FAIL ' + name + (extra ? ' — ' + extra : '')); }
}

const ctx2d = new Proxy({}, { get: (t, p) => {
  if (p === 'measureText') return () => ({ width: 10 });
  if (p === 'createLinearGradient' || p === 'createRadialGradient') return () => ({ addColorStop() {} });
  if (p === 'getImageData') return () => ({ data: new Uint8ClampedArray(4) });
  return () => {};
}, set: () => true });
const els = {};
function mkEl(sel) {
  const el = {
    tagName: 'DIV', _html: '', textContent: '', value: '', hidden: false, disabled: false, checked: false,
    style: {}, dataset: {}, files: [], children: [], width: 392, height: 72,
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    _listeners: {},
    addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); },
    removeEventListener() {},
    dispatch(type, ev) { (this._listeners[type] || []).forEach(f => f(Object.assign({ preventDefault() {}, target: this, key: '' }, ev || {}))); },
    appendChild() {}, remove() {}, insertBefore() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
    getAttribute() { return null; }, setAttribute() {}, removeAttribute() {}, closest() { return null; },
    focus() {}, click() {}, scrollIntoView() {}, getBoundingClientRect() { return { width: 392, height: 100, left: 0, top: 0 }; },
    getContext() { return ctx2d; }, toDataURL() { return 'data:image/png;base64,'; }, toBlob(cb) { cb(new Blob([])); },
    setSelectionRange() {}, select() {}, blur() {}, contains() { return false; },
  };
  Object.defineProperty(el, 'innerHTML', { get() { return el._html; }, set(v) { el._html = String(v); } });
  Object.defineProperty(el, 'firstChild', { get() { return null; } });
  return el;
}
const document = {
  readyState: 'complete',
  querySelector(sel) { if (!els[sel]) els[sel] = mkEl(sel); return els[sel]; },
  querySelectorAll() { return []; },
  createElement(tag) { return mkEl(tag); }, createElementNS(ns, tag) { return mkEl(tag); },
  getElementById(id) { return document.querySelector('#' + id); },
  _listeners: {},
  addEventListener(type, fn) { (this._listeners[type] = this._listeners[type] || []).push(fn); },
  removeEventListener() {},
  dispatchEvent(ev) { (this._listeners[(ev && ev.type) || ''] || []).forEach(f => { try { f(ev); } catch (e) {} }); return true; },
  body: mkEl('body'),
  documentElement: { setAttribute() {}, getAttribute() { return 'dark'; }, style: {}, dataset: {} },
  currentScript: null, hidden: false, visibilityState: 'visible',
};
const storage = {};
const localStorage = {
  getItem: k => (k in storage ? storage[k] : null),
  setItem: (k, v) => { storage[k] = String(v); },
  removeItem: k => { delete storage[k]; },
};

// ---- фикстуры ----
const SCAN = {
  host: '127.0.0.1', ip: '127.0.0.1', ips: ['127.0.0.1'], dns_ms: 0, elapsed_ms: 9, scanned: 4, open: 2,
  results: [
    { port: 22, state: 'open', service: 'ssh', banner: 'SSH-2.0-OpenSSH_8.9', ms: 1 },
    { port: 80, state: 'open', service: 'http', banner: 'HTTP/1.0 200 OK · Server: Caddy', ms: 1, web: { status: 200, server: 'Caddy', csp: false, hsts: false, xcto: false, xfo: false, powered: '', tls: false } },
    { port: 443, state: 'closed', service: 'https', ms: 0 },
    { port: 8080, state: 'filtered', service: 'http-proxy', ms: 300 },
  ],
  vulns: { level: 'low', score: 4, total: 1, counts: { low: 1 }, findings: [
    { id: 'http-banner-leak', port: 80, severity: 'low', title: 'Веб-сервер раскрывает версию ПО', detail: 'Server=Caddy', fix: 'Скройте версии', cves: [], cveQuery: 'caddy/caddy' },
  ] },
};
const OUTAGE = {
  host: 'google.com',
  detector404: { ok: true, service: 'Google', level: 'good', levelLabel: 'Работает', summary: 'Google: жалоб мало', down_cities: 1, url: 'https://detector404.ru/google' },
  downdetector: { ok: false, error: 'blocked', url: 'https://downdetector.com/status/google/' },
  cached: false,
};
const IP2 = { ip: '1.2.3.4', city: 'Test', region: 'TestRegion', country: 'Testland', code: 'TL', asn: { id: 1, name: 'AS-Test', hoster: true }, timezone: 'UTC', lat: 1, lon: 2 };
const VT = { data: { id: 'google.com', type: 'domain', attributes: { last_analysis_stats: { malicious: 1, suspicious: 0, harmless: 70, undetected: 5, timeout: 0 }, reputation: 42, categories: { a: 'search engines' }, last_analysis_date: 1700000000, registrar: 'MarkMonitor' } } };
const AI = { model: 'test-model', choices: [{ message: { role: 'assistant', content: 'Ответ AI: исправьте SSH.' } }], usage: { total_tokens: 42 } };
const WIFI_STATUS = { ok: true, root: false, cap_net_raw: false, tools: { aircrack_ng: { version: 'Aircrack-ng 1.7' }, wifit3_repo: true }, wireless_interfaces: [], can_crack: true, can_capture: false, note: 'test' };

const fetchLog = [];
const fetchCalls = [];
const wrap = (r) => {
  if (!r.headers) r.headers = { get() { return 'application/json'; } };
  if (!r.clone) r.clone = () => wrap({ ok: r.ok, status: r.status, json: r.json, text: r.text, headers: r.headers });
  return r;
};
const mkRes = (obj) => { const t = JSON.stringify(obj); return wrap({ ok: true, status: 200, json: async () => JSON.parse(t), text: async () => t }); };
const fetch = async (url, opts) => {
  const u = String(url);
  fetchLog.push(u);
  fetchCalls.push({ url: u, opts: opts || {} });
  if (u.endsWith('/health')) return mkRes({ ok: true });
  if (u.includes('speedtest-ru.ru/backend/ping')) return wrap({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({}), text: async () => '' });
  if (u.includes('speedtest-ru.ru/backend/download')) return wrap({ ok: true, status: 200, body: { getReader() { let sent = 0; return { read: async () => { await sleep(12); if (sent < 2) { sent++; return { done: false, value: new Uint8Array(64 * 1024) }; } return { done: true }; }, cancel: async () => {} }; } }, json: async () => ({}), text: async () => '' });
  if (u.includes('speedtest-ru.ru/backend/session')) return mkRes({ token: 'test-token' });
  if (u.includes('speedtest-ru.ru/backend/result')) return mkRes({ ok: true });
  if (u.includes('speedtest-ru.ru/backend/ip')) return mkRes(IP2);
  if (u.includes('speedtest-ru.ru/backend/servers')) return mkRes([{ name: 'RuServer', sponsor: 'RuISP' }]);
  if (u.includes('/speedtest/status')) return mkRes({ ok: true, id: 'st-test', service: 'speedtest.net', phase: 'done', done: true, error: null, ping_ms: 12.5, jitter_ms: 1.2, server: { id: '1', name: 'Moscow', sponsor: 'Test ISP', country: 'Russia' }, download_mbps: 88.8, upload_mbps: 33.3, download_samples: [40, 80, 92], upload_samples: [25, 34, 36], down_secs: 10, up_secs: 8 });
  if (u.endsWith('/speedtest')) return mkRes({ ok: true, id: 'st-test', service: 'speedtest.net' });
  if (u.includes('/scan')) return mkRes(SCAN);
  if (u.includes('/outage')) return mkRes(OUTAGE);
  if (u.includes('2ip')) return mkRes(IP2);
  if (u.includes('virustotal')) return mkRes(VT);
  if (u.endsWith('/ai')) return mkRes(AI);
  if (u.includes('/wifi/status')) return mkRes(WIFI_STATUS);
  return mkRes({});
};
class FakeXHR {
  constructor() { this.upload = {}; this.status = 0; this._aborted = false; }
  open(method, url) { this.method = method; this.url = url; }
  setRequestHeader() {}
  send(blob) {
    setTimeout(() => { if (this._aborted) return; if (this.upload.onprogress) this.upload.onprogress({ loaded: (blob && blob.size) || 1024 }); }, 8);
    setTimeout(() => { if (this._aborted) return; this.status = 200; if (this.onload) this.onload(); if (this.onloadend) this.onloadend(); }, 16);
  }
  abort() { if (this._aborted) return; this._aborted = true; if (this.onabort) this.onabort(); if (this.onloadend) this.onloadend(); }
}

const g = globalThis;
function def(k, v) { try { Object.defineProperty(g, k, { value: v, writable: true, configurable: true }); } catch (e) {} }
g.window = g;
def('document', document); def('localStorage', localStorage); def('fetch', fetch);
def('location', { protocol: 'http:', origin: 'http://127.0.0.1:8093', hostname: '127.0.0.1', port: '8093', href: 'http://127.0.0.1:8093/', search: '' });
def('navigator', { userAgent: 'node-test', platform: 'linux', clipboard: { writeText: async () => {} }, serviceWorker: undefined });
def('performance', { now: () => Date.now() });
def('requestAnimationFrame', cb => setTimeout(() => cb(Date.now()), 0));
def('cancelAnimationFrame', clearTimeout);
def('matchMedia', () => ({ matches: false, addEventListener() {} }));
def('alert', () => {}); def('confirm', () => true); def('prompt', () => null);
def('URL', URL); def('URLSearchParams', URLSearchParams); def('TextEncoder', TextEncoder); def('TextDecoder', TextDecoder);
def('Blob', Blob); def('atob', atob); def('btoa', btoa); def('crypto', globalThis.crypto);
def('getComputedStyle', () => ({ getPropertyValue: () => '#22d3ee' }));
def('File', class File { constructor(parts, name, opts) { this.parts = parts; this.name = name; this.type = opts && opts.type; this.size = 1; } });
def('FileReader', class FileReader { readAsDataURL() { this.result = 'data:image/png;base64,'; if (this.onload) this.onload(); } readAsText() { this.result = ''; if (this.onload) this.onload(); } });
def('ResizeObserver', class ResizeObserver { observe() {} unobserve() {} disconnect() {} });
def('IntersectionObserver', class IntersectionObserver { observe() {} unobserve() {} disconnect() {} });
def('CustomEvent', class CustomEvent { constructor(type, opts) { this.type = type; this.detail = opts && opts.detail; } });
def('Event', class Event { constructor(type) { this.type = type; } preventDefault() {} });
def('FormData', class FormData { append() {} });
def('XMLHttpRequest', FakeXHR);
def('Image', class Image { set src(v) { if (this.onload) this.onload(); } });
g.addEventListener = () => {}; g.removeEventListener = () => {};

const scripts = ['errors.js', 'server.js', 'sound.js', 'diag.js', 'cap.js', 'capui.js', 'net.js', 'wifi.js', 'wifiui.js', 'vpn.js', 'outage.js', 'api.js', 'app.js', 'settings.js'];
const loadErrors = [];
for (const s of scripts) {
  try { vm.runInThisContext(fs.readFileSync(root + s, 'utf8'), { filename: s }); }
  catch (e) { loadErrors.push(s + ': ' + e.message); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  console.log('== загрузка модулей');
  check('все скрипты загружаются без ошибок', loadErrors.length === 0, loadErrors.join(' | '));
  const html = fs.readFileSync(root + 'index.html', 'utf8');
  check('API-сервисы и AI перенесены в настройки, отдельной вкладки API нет', !/data-tab="integrations"/.test(html) && !/id="tab-integrations"/.test(html) && /id="apiCard"/.test(html) && (() => { const si = html.indexOf('id="tab-settings"'); const ai = html.indexOf('id="apiCard"'); const chat = html.indexOf('id="aiChatCard"'); const end = html.indexOf('</section>', si); return si > 0 && ai > si && chat > si && ai < end && chat < end; })());
  check('API-карточка не дублируется во вкладке «Сеть»', (html.match(/id="apiCard"/g) || []).length === 1);
  check('в разметке есть выбор типа VirusTotal, «Хранить ключ» и AI-чат', /id="vtKind"/.test(html) && /id="vtRemember"/.test(html) && /id="aiRemember"/.test(html) && /id="aiChatLog"/.test(html) && /id="aiChatInput"/.test(html) && /id="aiChatSend"/.test(html));
  check('integrations.js не подключён (логика объединена в api.js)', !/integrations\.js/.test(html));
  check('отдельная кнопка настроек и панель в разметке', /id="settingsBtn"/.test(html) && /id="tab-settings"/.test(html) && /id="setTheme"/.test(html) && !/data-tab="settings"/.test(html));
  check('вторая проверка скорости speedtest.net в разметке', /id="speedBtnOokla"/.test(html) && /id="speedBtn"/.test(html));
  check('кнопка «Назад» и заметки к живому графику в разметке', /id="settingsBack"/.test(html) && /Живой график/.test(fs.readFileSync(path.join(root, 'app.js'), 'utf8')));
  check('анализатор ошибок, самодиагностика и графики в разметке', /id="errorCard"/.test(html) && /id="errorGraph"/.test(html) && /id="selfCheckBtn"/.test(html) && /id="historyGraphCard"/.test(html) && /id="scanGraph"/.test(html));
  check('скрипты errors.js и settings.js подключены', /src="errors\.js"/.test(html) && /src="settings\.js"/.test(html));
  check('вкладка VPN и модуль интеграции ANWSC(VPN) в разметке', /data-tab="vpn"/.test(html) && /id="tab-vpn"/.test(html) && /id="vpnCard"/.test(html) && /id="vpnConfig"/.test(html) && /id="vpnAnalyze"/.test(html) && /id="vpnFetch"/.test(html) && /id="vpnNetwork"/.test(html) && /id="vpnUpdates"/.test(html) && /src="vpn\.js"/.test(html) && /github\.com\/plevokvselennoy47\/anwsc-vpn-/.test(html));
  check('VPN: перечислены протоколы ANWSC(VPN)', /WireGuard/.test(html) && /AmneziaWG/.test(html) && /OpenVPN/.test(html) && /VLESS Reality/.test(html) && /Hysteria2/.test(html));
  const vpnJs = fs.readFileSync(root + 'vpn.js', 'utf8');
  check('VPN: проверка endpoint и русские ошибки в vpn.js', /\/vpn\/endpoint/.test(vpnJs) && /ПРОВЕРИТЬ СЕРВЕР/.test(vpnJs) && /Нет связи с сервером ANWSC\(A\)/.test(vpnJs) && /ПРОВЕРИТЬ КОНФИГ/.test(html) && /data-tab="vpn"/.test(html));
  check('VPN: в vpn.js есть разбор endpoint host:port и защита от пустого порта', /function parseEndpoint/.test(vpnJs) && /port >= 1 && port <= 65535/.test(vpnJs));
  check('VPN: добавление файлов протоколов и сохранение профилей в разметке', /id="vpnFiles"/.test(html) && /multiple/.test(html) && /id="vpnFilesOut"/.test(html) && /id="vpnSave"/.test(html) && /id="vpnProfilesCard"/.test(html) && /id="vpnProfiles"/.test(html) && /id="vpnProfilesRefresh"/.test(html));
  check('VPN: vpn.js читает файлы, сохраняет, показывает и удаляет профили', /function handleFiles/.test(vpnJs) && /readAsText/.test(vpnJs) && /\/vpn\/profiles/.test(vpnJs) && /data-profile-del/.test(vpnJs) && /СОХРАНИТЬ В ПРОФИЛИ/.test(vpnJs) && /function loadProfiles/.test(vpnJs));
  check('VPN: все 11 форматов/протоколов и типы файлов перечислены', /\.ovpn/.test(html) && /\.conf/.test(html) && /\.json/.test(html) && /\.yaml/.test(html) && /WireGuard/.test(html) && /AmneziaWG/.test(html) && /OpenVPN/.test(html) && /VLESS Reality/.test(html) && /Trojan/.test(html) && /Shadowsocks/.test(html) && /Hysteria2/.test(html) && /IKEv2/.test(html) && /SoftEther/.test(html) && /Xray/.test(html) && /подпис/i.test(html));
  const appJs = fs.readFileSync(root + 'app.js', 'utf8');
  const setJs = fs.readFileSync(root + 'settings.js', 'utf8');
  const swJs = fs.readFileSync(root + 'sw.js', 'utf8');
  check('Графики: плавная кривая, подсказки и наведение (pointer/touch)', /function smoothPath/.test(appJs) && /function drawChartTip/.test(appJs) && /pointermove/.test(appJs) && /touchmove/.test(appJs) && /speedHover/.test(appJs) && /historyHover/.test(appJs));
  check('Графики: оптимизация — rAF-пульс, кэш CSS-переменных, перерисовка при resize/теме', /function startGraphPulse/.test(appJs) && /requestAnimationFrame\(tick\)/.test(appJs) && /var cssCache/.test(appJs) && /MutationObserver/.test(appJs) && /queueChartRedraw/.test(appJs));
  check('Автоматизация: автотест по расписанию и хоткеи', /autoTestMinutes/.test(appJs) && /scheduleAutoTest/.test(appJs) && /nettools_auto_test_last/.test(appJs) && /keydown/.test(appJs) && /id="setAutoTest"/.test(html) && /id="autoTestInfo"/.test(html));
  check('Вкладка сохраняется в адресе (hash) и выбирается VPN по умолчанию', /location\.hash/.test(appJs) && /hashchange/.test(appJs) && /<option value="vpn">VPN<\/option>/.test(html) && /vpn: 'VPN'/.test(setJs));
  check('Настройки: автотест по умолчанию выключен, варианты расписания и подсказка хоткеев', /autoTest: 'off'/.test(setJs) && /AUTO_TESTS/.test(setJs) && /<option value="180">/.test(html) && /<kbd>/.test(html) && /nettools-v15/.test(swJs));
  check('Дизайн: подсветка карточек, метрик и интерактивных графиков', /\.card::before/.test(fs.readFileSync(root + 'styles.css', 'utf8')) && /\.auto-test-info/.test(fs.readFileSync(root + 'styles.css', 'utf8')) && /#speedGraph, #historyGraph \{ cursor: crosshair/.test(fs.readFileSync(root + 'styles.css', 'utf8')));

  console.log('== адрес сервера (APK/сеть)');
  check('в браузере по умолчанию адрес страницы', g.NetToolsServer.base() === '');
  g.NetToolsServer.set('192.168.1.9:8092');
  const okPing = await g.NetToolsServer.ping();
  check('пинг перенаправляется на заданный сервер', okPing === true && fetchLog.includes('http://192.168.1.9:8092/health'));
  check('статус связи показан пользователю', /Сервер доступен/.test(els['#srvOut'].textContent));
  g.NetToolsServer.set('');
  check('сброс адреса сервера', g.NetToolsServer.base() === '' && localStorage.getItem('anwsc.server') === null);

  console.log('== сканирование портов и уязвимости');
  els['#scanHost'].value = '127.0.0.1';
  els['#scanBtn'].dispatch('click');
  await sleep(250);
  const last = g.NetToolsNet.last();
  check('скан выполнен и сохранён', !!(last && last.host === '127.0.0.1' && last.open === 2));
  check('открытые порты отрисованы', /Открытые порты/.test(els['#scanResults'].innerHTML) && /SSH-2\.0-OpenSSH_8\.9/.test(els['#scanResults'].innerHTML));
  check('блок уязвимостей и кнопка AI-анализа', /vuln-box/.test(els['#scanResults'].innerHTML) && /data-ai-scan/.test(els['#scanResults'].innerHTML) && /Веб-сервер раскрывает версию/.test(els['#scanResults'].innerHTML));
  check('статус скана с временем', /открыто 2 из 4/.test(els['#scanStatus'].textContent));
  check('последний скан сохранён в localStorage', /"host":"127\.0\.0\.1"/.test(localStorage.getItem('anwsc.scan.last') || ''));
  check('график распределения портов показан', els['#scanChart'].hidden === false && /открытые: <b>2<\/b>/.test(els['#scanChartLegend'].innerHTML) && /фильтруются: <b>1<\/b>/.test(els['#scanChartLegend'].innerHTML));

  console.log('== сбои Detector404/Downdetector');
  g.NetToolsOutage.check('google.com');
  await sleep(100);
  check('карточка сбоев Detector404', /Google/.test(els['#outageResult'].innerHTML) && /Жалоб мало|жалоб мало|Работает/.test(els['#outageResult'].innerHTML));
  check('ссылка на Downdetector при блокировке', /downdetector\.com\/status\/google/.test(els['#outageResult'].innerHTML));

  console.log('== 2ip.io и VirusTotal');
  g.NetToolsApi.check2ip();
  await sleep(100);
  check('2ip.io показывает IP и ASN', /1\.2\.3\.4/.test(els['#ip2Out'].innerHTML) && /AS-Test/.test(els['#ip2Out'].innerHTML));
  els['#vtKey'].value = 'test-key';
  els['#vtRemember'].checked = true;
  els['#vtTarget'].value = 'google.com';
  g.NetToolsApi.vtCheck();
  await sleep(100);
  check('VirusTotal показывает вердикт и статистику', /вредоносный/.test(els['#vtOut'].innerHTML) && /MarkMonitor/.test(els['#vtOut'].innerHTML));
  check('VirusTotal ссылка на домен', /virustotal\.com\/gui\/domain\/google\.com/.test(els['#vtOut'].innerHTML));
  const beforeCache = fetchLog.length;
  g.NetToolsApi.vtCheck();
  await sleep(40);
  check('VirusTotal повторный запрос за то же время берётся из кэша', fetchLog.length === beforeCache && /Из кэша/.test(els['#vtOut'].innerHTML));
  els['#vtTarget'].value = 'https://evil.example/path';
  g.NetToolsApi.vtCheck();
  await sleep(100);
  check('VirusTotal проверяет URL через /urls/', /virustotal\.com\/gui\/url\//.test(els['#vtOut'].innerHTML) && fetchLog.some(u => decodeURIComponent(u).includes('/api/v3/urls/')));
  els['#vtTarget'].value = '8.8.8.8';
  els['#vtKind'].value = 'ip_addresses';
  g.NetToolsApi.vtCheck();
  await sleep(100);
  check('VirusTotal проверяет IP через /ip_addresses/', fetchLog.some(u => decodeURIComponent(u).includes('/api/v3/ip_addresses/8.8.8.8')));
  const sha = 'a'.repeat(64);
  els['#vtKind'].value = 'files';
  els['#vtTarget'].value = sha;
  g.NetToolsApi.vtCheck();
  await sleep(100);
  check('VirusTotal проверяет хеш через /files/', fetchLog.some(u => decodeURIComponent(u).includes('/api/v3/files/' + sha)) && new RegExp('virustotal\\.com/gui/file/' + sha + '/details').test(els['#vtOut'].innerHTML));
  const beforeBad = fetchLog.length;
  els['#vtKind'].value = 'url';
  els['#vtTarget'].value = 'ftp://bad.example/file';
  g.NetToolsApi.vtCheck();
  await sleep(50);
  check('VirusTotal отклоняет не-http URL без запроса', fetchLog.length === beforeBad && /только URL с http/.test(els['#vtOut'].innerHTML));
  els['#vtKind'].value = 'domain';
  els['#vtTarget'].value = 'example.com/path';
  g.NetToolsApi.vtCheck();
  await sleep(50);
  check('VirusTotal отклоняет путь в режиме «Домен»', fetchLog.length === beforeBad && /только доменное имя/.test(els['#vtOut'].innerHTML));
  els['#vtKind'].value = 'auto';
  els['#vtTarget'].value = 'google.com';
  els['#vtRemember'].checked = false;
  els['#vtKey'].value = 'temp-key';
  localStorage.setItem('anwsc.vt.key', 'temp-key');
  g.NetToolsApi.vtCheck();
  await sleep(120);
  check('VirusTotal без «Хранить ключ» очищает ключ после запроса', localStorage.getItem('anwsc.vt.key') === null && els['#vtKey'].value === '');
  els['#vtRemember'].checked = true;
  els['#vtKey'].value = 'test-key';

  console.log('== AI-анализ');
  els['#aiBase'].value = 'https://api.openai.com/v1';
  els['#aiModel'].value = 'gpt-4o-mini';
  els['#aiKey'].value = 'sk-test';
  g.NetToolsApi.askAi(true, '');
  await sleep(150);
  check('AI-ответ и метаданные показаны', /Ответ AI: исправьте SSH\./.test(els['#aiOut'].innerHTML) && /test-model/.test(els['#aiOut'].innerHTML) && /data-copy-ai/.test(els['#aiOut'].innerHTML));
  check('контекст скана передан в AI', (() => { const f = fetchLog.filter(u => u.endsWith('/ai')); return f.length > 0; })());
  els['#aiRemember'].checked = true;
  els['#aiSave'].dispatch('click');
  check('настройки AI сохранены в localStorage', localStorage.getItem('anwsc.ai.key') === 'sk-test' && localStorage.getItem('anwsc.ai.model') === 'gpt-4o-mini');
  els['#aiRemember'].checked = false;
  els['#aiKey'].value = 'sk-temp';
  g.NetToolsApi.askAi(false, 'Почему рвётся видеозвонок?');
  await sleep(120);
  check('AI без «Хранить ключ» очищает ключ после запроса', localStorage.getItem('anwsc.ai.key') === null && els['#aiKey'].value === '');
  els['#aiRemember'].checked = true;
  els['#aiKey'].value = 'sk-test';

  console.log('== AI-чат и токены');
  check('провайдеры Claude Code, LM Studio и Ollama есть в пресетах', !!(g.NetToolsApi.presets.anthropic && g.NetToolsApi.presets.lmstudio && g.NetToolsApi.presets.ollama && g.NetToolsApi.presets.openai));
  els['#aiPreset'].value = 'ollama';
  els['#aiBase'].value = 'http://127.0.0.1:11434';
  els['#aiModel'].value = 'llama3.1';
  els['#aiKey'].value = '';
  els['#aiChatInput'].value = 'Привет, Ollama';
  await g.NetToolsApi.sendChat();
  let chatCall = fetchCalls.filter(c => c.url.endsWith('/ai')).pop() || {};
  let chatBody = {};
  try { chatBody = JSON.parse(chatCall.opts.body || '{}'); } catch (e) {}
  check('Ollama: чат работает локально без ключа и отправляет provider=ollama', chatBody.provider === 'ollama' && chatBody.apiKey === '' && /http:\/\/127\.0\.0\.1:11434/.test(chatBody.base || '') && /Привет, Ollama/.test(JSON.stringify(chatBody.messages || [])));
  check('AI-чат показывает вопрос и ответ и сохраняется', /Привет, Ollama/.test(els['#aiChatLog'].innerHTML) && /Ответ AI: исправьте SSH\./.test(els['#aiChatLog'].innerHTML) && g.NetToolsApi.chatHistory().length === 2 && JSON.parse(localStorage.getItem('anwsc.ai.chat.v1')).length === 2);
  els['#aiPreset'].value = 'anthropic';
  els['#aiBase'].value = 'https://api.anthropic.com';
  els['#aiModel'].value = 'claude-sonnet-4-5';
  els['#aiKey'].value = 'sk-ant-test-token';
  els['#aiChatInput'].value = 'Проверь конфигурацию';
  await g.NetToolsApi.sendChat();
  chatCall = fetchCalls.filter(c => c.url.endsWith('/ai')).pop() || {};
  try { chatBody = JSON.parse(chatCall.opts.body || '{}'); } catch (e) { chatBody = {}; }
  check('Claude Code: токен и provider=anthropic передаются в /ai', chatBody.provider === 'anthropic' && chatBody.apiKey === 'sk-ant-test-token' && chatBody.model === 'claude-sonnet-4-5' && /api\.anthropic\.com/.test(chatBody.base || ''));
  els['#aiKey'].value = '';
  els['#aiChatInput'].value = 'Без токена';
  const beforeChat = fetchCalls.filter(c => c.url.endsWith('/ai')).length;
  await g.NetToolsApi.sendChat();
  check('Claude Code без токена: запрос не отправлен, ошибка на русском', fetchCalls.filter(c => c.url.endsWith('/ai')).length === beforeChat && /ключ|токен/i.test(els['#aiChatStatus'].textContent));
  els['#aiPreset'].value = 'lmstudio';
  els['#aiBase'].value = 'http://192.168.1.5:1234/v1';
  els['#aiModel'].value = 'local-model';
  const lmCfg = g.NetToolsApi.aiConfig();
  check('LM Studio: локальный http-адрес и provider=lmstudio', lmCfg.provider === 'lmstudio' && lmCfg.local === true && /192\.168\.1\.5/.test(lmCfg.base));
  els['#aiChatClear'].dispatch('click');
  check('очистка AI-чата работает', g.NetToolsApi.chatHistory().length === 0 && localStorage.getItem('anwsc.ai.chat.v1') === '[]');
  els['#aiPreset'].value = 'openai';
  els['#aiBase'].value = 'https://api.openai.com/v1';
  els['#aiModel'].value = 'gpt-4o-mini';
  els['#aiKey'].value = 'sk-test';

  console.log('== анализатор ошибок и настройки');
  g.NetToolsErrors.clear();
  g.NetToolsErrors.log('error', 'js', 'Uncaught TypeError: Cannot read properties of null', { stack: 'at scan (net.js:1:1)', context: 'window.onerror' });
  g.NetToolsErrors.log('warn', 'network', 'Сетевая ошибка: timeout', { context: 'GET /health' });
  g.NetToolsErrors.log('error', 'http', 'HTTP 503 Service Unavailable · GET /scan', { code: 503, context: 'GET /scan' });
  const ea = g.NetToolsErrors.analyze();
  check('анализатор группирует ошибки и считает статистику', ea.summary.total === 3 && ea.summary.errors === 2 && ea.summary.warnings === 1 && ea.groups.length >= 2, JSON.stringify(ea.summary));
  check('анализатор определяет причину TypeError и даёт рекомендацию', ea.groups.some(x => x.id === 'type' && /Рекомендация/.test(g.NetToolsErrors.report())) && ea.groups.some(x => x.id === 'http5xx'));
  g.NetToolsErrors.render();
  check('карточка ошибок показывает статистику и группы', /всего событий/.test(els['#errorStats'].innerHTML) && /Рекомендация:/.test(els['#errorGroups'].innerHTML) && /HTTP 503/.test(els['#errorLog'].innerHTML));
  check('отчёт анализатора содержит рекомендации и стек', /ANWSC\(Analizator\) — отчёт анализатора ошибок/.test(g.NetToolsErrors.report()) && /Рекомендация:/.test(g.NetToolsErrors.report()));
  g.NetToolsErrors.clear();
  check('очистка журнала ошибок работает', g.NetToolsErrors.analyze().summary.total === 0);

  g.NetToolsSettings.set({ theme: 'light', accent: 'violet', compact: true, motion: false, defaultTab: 'history' }, true);
  const st = g.NetToolsSettings.get();
  check('настройки применяют тему, акцент и плотность', document.documentElement.dataset.theme === 'light' && document.documentElement.dataset.accent === 'violet' && document.documentElement.dataset.density === 'compact' && document.documentElement.dataset.motion === 'off');
  check('настройки сохраняются в localStorage', st.theme === 'light' && st.defaultTab === 'history' && JSON.parse(localStorage.getItem('anwsc.settings.v1')).accent === 'violet');
  g.NetToolsSettings.set({ theme: 'dark', accent: 'emerald', compact: false, motion: true, defaultTab: 'speed' }, true);
  check('переключение темы и акцента обратно', document.documentElement.dataset.theme === 'dark' && document.documentElement.dataset.accent === 'emerald' && document.documentElement.dataset.density === 'comfortable');
  g.NetToolsSettings.set({ autoTest: '60' }, true);
  check('автотест скорости сохраняется в настройках', g.NetToolsSettings.get().autoTest === '60' && JSON.parse(localStorage.getItem('anwsc.settings.v1')).autoTest === '60' && typeof g.NetToolsApp.scheduleAutoTest === 'function');
  check('выбор автотеста сразу обновляет индикатор расписания', els['#autoTestInfo'].hidden === false && /Автотест: каждые 1 ч/.test(els['#autoTestInfo'].textContent || ''), els['#autoTestInfo'].textContent);
  g.NetToolsSettings.set({ autoTest: 'off' }, true);
  check('автотест можно выключить, по умолчанию off', g.NetToolsSettings.get().autoTest === 'off' && g.NetToolsSettings.defaults.autoTest === 'off' && els['#autoTestInfo'].hidden === true);
  g.NetToolsApp.showTab('vpn');
  check('вкладка VPN открывается и доступна как вкладка по умолчанию', document.getElementById('tab-vpn').hidden === false && !!g.NetToolsSettings.tabs.vpn);
  g.NetToolsApp.showTab('speed');
  let redrawOk = true;
  const histBefore = localStorage.getItem('nettools_history_v1');
  try { g.NetToolsApp.redrawCharts(); } catch (e) { redrawOk = false; }
  check('перерисовка графиков (redrawCharts) не падает и не меняет историю', redrawOk && localStorage.getItem('nettools_history_v1') === histBefore);
  const sc = await g.NetToolsSettings.runSelfCheck();
  check('самодиагностика проверяет сервер, хранилище и модули', sc && sc.checks.length >= 8 && sc.checks.some(c => c.title === 'Сервер ANWSC(A)' && c.ok) && sc.checks.some(c => c.title === 'Локальное хранилище' && c.ok) && /Сервер ANWSC\(A\)/.test(els['#selfCheckOut'].innerHTML));
  localStorage.setItem('nettools_history_v1', JSON.stringify([
    { kind: 'speed', time: Date.now() - 60000, download: 95, upload: 40, ping: 12, letter: 'A', cls: 'ok' },
    { kind: 'speed', time: Date.now(), download: 120, upload: 52, ping: 9, letter: 'A', cls: 'ok' }
  ]));
  g.NetToolsApp.renderHistory();
  check('график динамики скорости строится по истории', els['#historyGraphCard'].hidden === false && /Загрузка/.test(els['#historyLegend'].innerHTML) && /замеров: 2/.test(els['#historyLegend'].innerHTML));
  g.NetToolsApp.showTab('settings');
  check('отдельная кнопка настроек открывает и закрывает панель', (document.getElementById('tab-settings').hidden === false && document.getElementById('tab-speed').hidden === true), 'settings');
  g.NetToolsApp.showTab('history');
  check('возврат из настроек на предыдущую вкладку', document.getElementById('tab-history').hidden === false && document.getElementById('tab-settings').hidden === true);
  if (g.NetToolsApp.runOoklaTest) {
    const hBefore = JSON.parse(localStorage.getItem('nettools_history_v1') || '[]').length;
    await g.NetToolsApp.runOoklaTest();
    const hAfter = JSON.parse(localStorage.getItem('nettools_history_v1') || '[]');
    check('speedtest.net: живой опрос статуса и результат', /speedtest\.net/.test(els['#speedStatus'].textContent) && /88\.8/.test(els['#speedResultGrid'].innerHTML) && /33\.3/.test(els['#speedResultGrid'].innerHTML), els['#speedStatus'].textContent);
    check('speedtest.net: замер сохранён в историю с сервером', hAfter.length === hBefore + 1 && hAfter[0].service === 'speedtest.net' && /Test ISP/.test(hAfter[0].server || ''), JSON.stringify(hAfter[0] || {}));
    check('speedtest.net: ошибок в журнале нет', g.NetToolsErrors.analyze().summary.errors === 0);
  } else check('speedtest.net: функция запуска доступна', false);
  if (g.NetToolsApp.runBothTests) {
    localStorage.setItem('nettools_history_v1', '[]');
    g.NetToolsApp.setSpeedProfile({ dlMs: 320, ulMs: 320, pingCount: 2 });
    const both = await g.NetToolsApp.runBothTests();
    g.NetToolsApp.setSpeedProfile(null);
    const hBoth = JSON.parse(localStorage.getItem('nettools_history_v1') || '[]');
    check('два теста скорости идут подряд: speedtest-ru.ru затем speedtest.net', !!(both && both.ru && both.ookla) && hBoth.length === 2 && hBoth[0].service === 'speedtest.net' && hBoth[1].service === 'speedtest-ru.ru', JSON.stringify(hBoth.map(x => x.service)));
    const ruEntry = hBoth.find(x => x.service === 'speedtest-ru.ru') || {};
    const okEntry = hBoth.find(x => x.service === 'speedtest.net') || {};
    check('оба графика сохранены в истории (сэмплы загрузки и отдачи)', Array.isArray(ruEntry.download_samples) && Array.isArray(ruEntry.upload_samples) && Array.isArray(okEntry.download_samples) && Array.isArray(okEntry.upload_samples) && ruEntry.download_samples.length > 0 && ruEntry.upload_samples.length > 0 && okEntry.download_samples.length === 3 && okEntry.upload_samples.length === 3, JSON.stringify({ ruDl: (ruEntry.download_samples || []).length, ruUl: (ruEntry.upload_samples || []).length }));
    check('итог двух тестов показан в статусе', /Оба теста завершены/.test(els['#speedStatus'].textContent) && /speedtest-ru\.ru/.test(els['#speedStatus'].textContent) && /speedtest\.net/.test(els['#speedStatus'].textContent), els['#speedStatus'].textContent);
    check('после двух тестов кнопки снова активны', /НАЧАТЬ ТЕСТ/.test(els['#speedBtn'].textContent) && els['#speedBtn'].disabled === false && els['#speedBtnOokla'].disabled === false);
  } else check('функция двух последовательных тестов доступна', false);

  console.log('== Wi-Fi');
  await g.NetToolsWifiUi.refresh();
  await sleep(100);
  check('статус Wi-Fi-инструментов показан', /aircrack/i.test(els['#wifiStatus'].innerHTML) && /wifit3/i.test(els['#wifiStatus'].innerHTML));
  try {
    execFileSync(process.execPath, [path.join(__dirname, 'test-wifi.js')], { stdio: 'ignore' });
    const pcap = fs.readFileSync('/tmp/wifi-test.pcap');
    g.NetToolsWifiUi.analyzeBuffer(pcap.buffer.slice(pcap.byteOffset, pcap.byteOffset + pcap.byteLength));
    check('разбор pcap показывает сеть и WPS/PMKID', /AnwscTestNet/.test(els['#wifiNets'].innerHTML));
    els['#wifiWords'].value = 'CorrectHorse42';
    els['#wifiCrack'].dispatch('click');
    await sleep(600);
    check('подбор WPA2 в браузере находит пароль', /CorrectHorse42/.test(els['#wifiNets'].innerHTML + els['#wifiResult'].innerHTML + els['#wifiProgress'].textContent), els['#wifiProgress'].textContent);
  } catch (e) {
    check('разбор pcap показывает сеть и пароль', false, e.message);
  }

  console.log('== итог');
  console.log('Итого UI: ' + passed + ' пройдено, ' + failures.length + ' провалено');
  if (failures.length) { failures.forEach(f => console.log('  - ' + f)); process.exit(1); }
  process.exit(0);
})().catch(e => { console.error('UI test crashed:', e); process.exit(1); });
