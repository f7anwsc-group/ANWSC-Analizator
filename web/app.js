(function () {
  'use strict';

  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  var SPEED_BASE = 'https://speedtest-ru.ru';
  var CHECK_BASE = 'https://check-host.net';
  var ANCHORS = [0, 1, 5, 10, 20, 30, 50, 75, 100, 250, 500, 750, 1000];
  var ARC_LEN = Math.PI * 120;
  var IS_ANDROID = !!(window.NetKit && typeof window.NetKit.request === 'function');

  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function onWindow(type, fn, opts) {
    try { if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') window.addEventListener(type, fn, opts); } catch (e) {}
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmtMs(ms) {
    if (!isFinite(ms) || ms < 0) return '—';
    if (ms < 10) return ms.toFixed(2);
    if (ms < 100) return ms.toFixed(1);
    return ms.toFixed(0);
  }
  function fmtSec(sec) { return fmtMs(sec * 1000); }
  function fmtSpeed(v) {
    if (!isFinite(v) || v < 0) return '—';
    if (v >= 100) return v.toFixed(0);
    if (v >= 10) return v.toFixed(1);
    return v.toFixed(2);
  }
  function fmtTime(ts) {
    try {
      return new Date(ts).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    } catch (e) { return new Date(ts).toLocaleString(); }
  }
  function typeTitle(t) {
    return ({ ping: 'PING', http: 'HTTP', tcp: 'TCP', udp: 'UDP', dns: 'DNS' })[t] || String(t || '').toUpperCase();
  }
  function jitterOf(arr) {
    if (!arr || arr.length < 2) return 0;
    var j = 0;
    for (var i = 1; i < arr.length; i++) j += Math.abs(arr[i] - arr[i - 1]);
    return j / (arr.length - 1);
  }
  function median(arr) {
    if (!arr || !arr.length) return 0;
    var s = arr.slice().sort(function (a, b) { return a - b; });
    return s[Math.floor(s.length / 2)];
  }
  var cssCache = { key: '', vals: {} };
  function cssVar(name) {
    var root = document.documentElement;
    var key = (root.dataset && root.dataset.theme || '') + '|' + (root.dataset && root.dataset.accent || '') +
      '|' + (root.getAttribute ? (root.getAttribute('data-theme') || '') + '|' + (root.getAttribute('data-accent') || '') : '');
    if (cssCache.key !== key) { cssCache.key = key; cssCache.vals = {}; }
    if (cssCache.vals[name] != null) return cssCache.vals[name];
    var v = '';
    try { v = getComputedStyle(root).getPropertyValue(name).trim(); } catch (e) {}
    v = v || '#2fe0a0';
    cssCache.vals[name] = v;
    return v;
  }
  function hexToRgba(hex, a) {
    var h = hex.replace('#', '');
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    var n = parseInt(h, 16);
    if (isNaN(n)) return 'rgba(47,224,160,' + a + ')';
    return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + a + ')';
  }

  function statusLabel(st) {
    if (st === 'ok') return 'ОК';
    if (st === 'warn') return 'внимание';
    if (st === 'bad') return 'ошибка';
    if (st === 'pending') return 'ждём';
    return 'инфо';
  }
  function statusWord(st) {
    if (st === 'ok') return 'ОК';
    if (st === 'warn') return 'ВНИМАНИЕ';
    if (st === 'bad') return 'ОШИБКА';
    if (st === 'pending') return 'ОЖИДАНИЕ';
    return 'ИНФО';
  }
  function statusClass(st) {
    if (st === 'ok' || st === 'warn' || st === 'bad' || st === 'info') return st;
    return 'info';
  }
  function statHtml(label, value, cls) {
    return '<div class="stat' + (cls ? ' ' + cls : '') + '"><b>' + esc(String(value)) + '</b>' + esc(label) + '</div>';
  }
  function diagItemHtml(it) {
    var st = statusClass(it.status || 'pending');
    return '<div class="diag-item ' + st + '"><div class="diag-head"><div class="diag-title">' + esc(it.title || '') +
      '</div><span class="chip ' + st + '">' + statusLabel(st) + '</span></div>' +
      (it.text ? '<div class="diag-text">' + esc(it.text) + '</div>' : '') +
      (it.html || '') +
      (it.advice ? '<div class="diag-advice">' + esc(it.advice) + '</div>' : '') + '</div>';
  }
  function strHash(s) {
    var h = 2166136261;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  }
  function itemSig(it) {
    return (it.status || '') + '|' + (it.title || '') + '|' + (it.text || '') + '|' +
      (it.advice || '') + '|' + strHash(it.html || '');
  }
  function renderItemList(containerId, items) {
    var box = $(containerId);
    if (!box) return;
    if (box.children.length !== items.length) {
      while (box.children.length > items.length) box.removeChild(box.lastElementChild);
    }
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      var sig = itemSig(it);
      var cur = box.children[i];
      if (cur && cur.dataset && cur.dataset.sig === sig) continue;
      var tmp = document.createElement('div');
      tmp.innerHTML = diagItemHtml(it);
      var node = tmp.firstElementChild;
      if (!node) continue;
      node.dataset.sig = sig;
      if (cur) box.replaceChild(node, cur);
      else box.appendChild(node);
    }
    while (box.children.length > items.length) box.removeChild(box.lastElementChild);
  }
  async function speedPost(path, bodyObj, tmo) {
    var body = JSON.stringify(bodyObj);
    var init = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body };
    function withTmo(promise) {
      return new Promise(function (resolve, reject) {
        var t = setTimeout(function () { reject(new Error('timeout')); }, tmo || 15000);
        promise.then(function (v) { clearTimeout(t); resolve(v); }, function (e) { clearTimeout(t); reject(e); });
      });
    }
    try {
      return await withTmo(fetch(SPEED_BASE + path, init));
    } catch (e) {
      return await withTmo(fetch('/proxy?url=' + encodeURIComponent(SPEED_BASE + path), init));
    }
  }
  function saveBlob(blob, name) {
    var mime = blob.type || 'application/octet-stream';
    if (window.NetKit && typeof window.NetKit.saveFile === 'function') {
      return new Promise(function (resolve) {
        var fr = new FileReader();
        fr.onload = function () {
          try {
            var b64 = String(fr.result || '').split(',')[1] || '';
            resolve(String(window.NetKit.saveFile(name, mime, b64) || 'ok'));
          } catch (e) { resolve('error'); }
        };
        fr.onerror = function () { resolve('error'); };
        fr.readAsDataURL(blob);
      });
    }
    try {
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url; a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { document.body.removeChild(a); URL.revokeObjectURL(url); }, 1500);
      return Promise.resolve('download');
    } catch (e) { return Promise.resolve('error'); }
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function fileStamp(d) {
    return d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate()) + '-' + pad2(d.getHours()) + pad2(d.getMinutes());
  }
  function roundRect(x, px, py, w, h, r) {
    x.beginPath();
    x.moveTo(px + r, py);
    x.arcTo(px + w, py, px + w, py + h, r);
    x.arcTo(px + w, py + h, px, py + h, r);
    x.arcTo(px, py + h, px, py, r);
    x.arcTo(px, py, px + w, py, r);
    x.closePath();
  }
  function fitText(x, text, maxW) {
    var s = String(text || '');
    if (x.measureText(s).width <= maxW) return s;
    while (s.length > 1 && x.measureText(s + '…').width > maxW) s = s.slice(0, -1);
    return s + '…';
  }

  // Плавная монотонная кривая (Catmull-Rom с ограничением наклона) — без выбросов.
  function smoothPath(ctx, pts, move) {
    if (!pts || !pts.length) return;
    if (move) ctx.moveTo(pts[0][0], pts[0][1]);
    if (pts.length === 1) return;
    if (pts.length === 2) { ctx.lineTo(pts[1][0], pts[1][1]); return; }
    var n = pts.length, dx = [], dy = [], sl = [], tan = [], i;
    for (i = 0; i < n - 1; i++) {
      dx[i] = pts[i + 1][0] - pts[i][0];
      dy[i] = pts[i + 1][1] - pts[i][1];
      sl[i] = dx[i] === 0 ? 0 : dy[i] / dx[i];
    }
    tan[0] = sl[0];
    tan[n - 1] = sl[n - 2];
    for (i = 1; i < n - 1; i++) {
      if (sl[i - 1] * sl[i] <= 0) tan[i] = 0;
      else {
        var lim = 3 * Math.min(Math.abs(sl[i - 1]), Math.abs(sl[i]));
        tan[i] = (sl[i - 1] + sl[i]) / 2;
        if (Math.abs(tan[i]) > lim) tan[i] = tan[i] > 0 ? lim : -lim;
      }
    }
    for (i = 0; i < n - 1; i++) {
      var h = dx[i] / 3;
      ctx.bezierCurveTo(
        pts[i][0] + h, pts[i][1] + (sl[i] === 0 ? 0 : tan[i] * h),
        pts[i + 1][0] - h, pts[i + 1][1] - (sl[i] === 0 ? 0 : tan[i + 1] * h),
        pts[i + 1][0], pts[i + 1][1]
      );
    }
  }
  function chartPoints(xs, ys) {
    var pts = [];
    for (var i = 0; i < ys.length; i++) pts.push([xs(i), ys[i]]);
    return pts;
  }
  // Всплывающая подсказка на холсте (не зависит от DOM и работает на touch).
  function drawChartTip(ctx, w, h, px, py, title, rows, accent) {
    ctx.save();
    ctx.font = '700 10.5px sans-serif';
    var tw = ctx.measureText(String(title || '')).width;
    ctx.font = '10px sans-serif';
    for (var i = 0; i < rows.length; i++) {
      var rt = String(rows[i].text || '');
      tw = Math.max(tw, ctx.measureText(rt).width + (rows[i].color ? 12 : 0));
    }
    var bw = Math.min(w - 8, Math.ceil(tw) + 20);
    var bh = 16 + rows.length * 14 + 8;
    var bx = px + 12;
    if (bx + bw > w - 4) bx = px - bw - 12;
    if (bx < 4) bx = 4;
    var by = Math.max(4, Math.min(h - bh - 4, py - bh / 2));
    roundRect(ctx, bx, by, bw, bh, 10);
    ctx.fillStyle = hexToRgba(cssVar('--bg2'), 0.96);
    ctx.fill();
    ctx.strokeStyle = hexToRgba(accent || cssVar('--accent'), 0.55);
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.textAlign = 'left';
    ctx.textBaseline = 'alphabetic';
    ctx.font = '700 10.5px sans-serif';
    ctx.fillStyle = cssVar('--text');
    ctx.fillText(fitText(ctx, title, bw - 16), bx + 10, by + 15);
    ctx.font = '10px sans-serif';
    for (var k = 0; k < rows.length; k++) {
      var yy = by + 29 + k * 14;
      var tx = bx + 10;
      if (rows[k].color) {
        ctx.fillStyle = rows[k].color;
        ctx.beginPath();
        ctx.arc(bx + 12, yy - 3.5, 2.6, 0, Math.PI * 2);
        ctx.fill();
        tx = bx + 19;
      }
      ctx.fillStyle = rows[k].bold ? cssVar('--text') : cssVar('--muted');
      ctx.fillText(fitText(ctx, rows[k].text, bw - (tx - bx) - 8), tx, yy);
    }
    ctx.restore();
  }

  var toastTimer = 0;
  function toast(msg) {
    var t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2600);
  }

  // ---------------- theme ----------------
  var themeBtn = $('#themeBtn');
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    themeBtn.textContent = theme === 'light' ? '☾' : '☀';
    themeBtn.setAttribute('aria-label', theme === 'light' ? 'Включить тёмную тему' : 'Включить светлую тему');
    themeBtn.setAttribute('title', theme === 'light' ? 'Тёмная тема' : 'Светлая тема');
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#eef2f7' : '#071426');
    try { localStorage.setItem('nettools_theme', theme); } catch (e) {}
  }
  var savedTheme = null;
  try { savedTheme = localStorage.getItem('nettools_theme'); } catch (e) {}
  if (!savedTheme) {
    savedTheme = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
  }
  applyTheme(savedTheme);
  themeBtn.addEventListener('click', function () {
    applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light');
    try { document.dispatchEvent(new CustomEvent('anwsc:theme', { detail: { theme: document.documentElement.dataset.theme } })); } catch (e) {}
  });

  // ---------------- tabs ----------------
  var lastTab = 'speed';
  var settingsBtn = $('#settingsBtn');
  var TAB_NAMES = ['speed', 'check', 'diag', 'site', 'net', 'vpn', 'history', 'settings'];
  function showTab(name) {
    if (!name || TAB_NAMES.indexOf(name) < 0) name = 'speed';
    if (name !== 'settings') lastTab = name;
    var tabs = $$('.tab');
    if (!tabs.length) tabs = ['speed', 'check', 'diag', 'site', 'net', 'vpn', 'history'].map(function (n) {
      var el = document.querySelector('.tab[data-tab="' + n + '"]');
      return el || { dataset: { tab: n }, classList: { toggle: function () {} } };
    });
    tabs.forEach(function (b) { b.classList.toggle('active', b.dataset.tab === name); });
    var panels = $$('.panel');
    if (!panels.length) {
      ['speed', 'check', 'diag', 'site', 'net', 'vpn', 'history', 'settings'].forEach(function (n) {
        var el = null;
        try { el = document.getElementById('tab-' + n); } catch (e) {}
        if (el) el.hidden = n !== name;
      });
    } else {
      panels.forEach(function (p) { p.hidden = p.id !== 'tab-' + name; });
    }
    if (settingsBtn) {
      settingsBtn.classList.toggle('active', name === 'settings');
      settingsBtn.setAttribute('aria-pressed', name === 'settings' ? 'true' : 'false');
    }
    if (name === 'history') renderHistory();
    if (name === 'settings' && window.NetToolsSettings && window.NetToolsSettings.refresh) window.NetToolsSettings.refresh();
    if (name === 'speed') { try { drawGraph(graphState.series, graphState.avg, graphState.variable); } catch (e) {} }
    try { document.dispatchEvent(new CustomEvent('anwsc:tab', { detail: { name: name } })); } catch (e) {}
    if (name === 'net') {
      if (window.NetToolsCap && window.NetToolsCap.refresh) window.NetToolsCap.refresh();
      if (window.NetToolsNet && window.NetToolsNet.refresh) window.NetToolsNet.refresh();
      if (window.NetToolsWifiUi && window.NetToolsWifiUi.refresh) window.NetToolsWifiUi.refresh();
    }
    if (name === 'vpn' && window.NetToolsVpn && window.NetToolsVpn.refresh) window.NetToolsVpn.refresh();
    // Состояние вкладки сохраняется в адресе (#vpn, #history…), чтобы перезагрузка возвращала туда же.
    try {
      if (location && typeof location.hash === 'string' && location.hash !== '#' + name && window.history && window.history.replaceState) {
        window.history.replaceState(null, '', '#' + name);
      }
    } catch (e) {}
  }
  onWindow('hashchange', function () {
    var h = '';
    try { h = String(location.hash || '').replace(/^#/, ''); } catch (e) {}
    if (TAB_NAMES.indexOf(h) >= 0 && h !== 'settings') showTab(h);
  });
  $$('.tab').forEach(function (b) { b.addEventListener('click', function () { showTab(b.dataset.tab); }); });
  if (settingsBtn) settingsBtn.addEventListener('click', function () {
    showTab(document.getElementById('tab-settings') && !document.getElementById('tab-settings').hidden ? lastTab : 'settings');
  });
  var settingsBack = $('#settingsBack');
  if (settingsBack) settingsBack.addEventListener('click', function () { showTab(lastTab || 'speed'); });

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }
  function legacyCopy(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (e) { return false; }
  }

  // ---------------- history ----------------
  var HKEY = 'nettools_history_v1';
  function loadHistory() {
    try {
      var a = JSON.parse(localStorage.getItem(HKEY) || '[]');
      return Array.isArray(a) ? a : [];
    } catch (e) { return []; }
  }
  function saveHistory(a) {
    try { localStorage.setItem(HKEY, JSON.stringify(a.slice(0, 40))); } catch (e) {}
  }
  function addHistory(item) {
    var a = loadHistory();
    a.unshift(item);
    saveHistory(a);
    renderHistory();
  }
  function updateHistoryHost(reqId, ok, total, status) {
    var a = loadHistory();
    for (var i = 0; i < a.length; i++) {
      if (a[i].kind === 'host' && a[i].reqId === reqId) {
        a[i].ok = ok; a[i].total = total; a[i].status = status;
        saveHistory(a);
        renderHistory();
        return;
      }
    }
  }
  var historyHover = { idx: -1, layout: null };
  function drawHistoryGraph(list) {
    var card = $('#historyGraphCard');
    var cv = $('#historyGraph');
    if (!card || !cv || !cv.getContext) return;
    var speeds = list.filter(function (e) { return e && e.kind === 'speed' && isFinite(Number(e.download)); }).slice(0, 12).reverse();
    card.hidden = speeds.length === 0;
    if (!speeds.length) { historyHover.idx = -1; historyHover.layout = null; return; }
    var legend = $('#historyLegend');
    if (legend) {
      legend.innerHTML = '<span><i style="background:var(--dl)"></i>Загрузка</span><span><i style="background:var(--ul)"></i>Отдача</span><span><i style="background:var(--ping)"></i>Пинг</span><span class="muted">замеров: ' + speeds.length + '</span>';
    }
    var cssW = cv.clientWidth || 360, cssH = 150, dpr = window.devicePixelRatio || 1;
    if (cv.width !== Math.round(cssW * dpr) || cv.height !== Math.round(cssH * dpr)) { cv.width = Math.round(cssW * dpr); cv.height = Math.round(cssH * dpr); }
    var ctx = cv.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);
    var padL = 38, padR = 14, padT = 14, padB = 24;
    var plotW = cssW - padL - padR, plotH = cssH - padT - padB;
    var dl = speeds.map(function (e) { return Math.max(0, Number(e.download) || 0); });
    var ul = speeds.map(function (e) { return Math.max(0, Number(e.upload) || 0); });
    var pg = speeds.map(function (e) { return Math.max(0, Number(e.ping) || 0); });
    var maxSpeed = nicerMax(Math.max.apply(null, dl.concat(ul).concat([1])) * 1.12);
    var maxPing = Math.max.apply(null, pg.concat([1])) * 1.25;
    var muted = cssVar('--muted'), stroke = cssVar('--stroke');
    ctx.lineWidth = 1; ctx.font = '9.5px sans-serif';
    var i;
    for (i = 0; i <= 4; i++) {
      var gy = padT + plotH * i / 4;
      ctx.beginPath();
      ctx.setLineDash(i === 4 ? [] : [2, 4]);
      ctx.strokeStyle = i === 4 ? stroke : 'rgba(128,150,180,.20)';
      ctx.moveTo(padL, gy); ctx.lineTo(cssW - padR, gy); ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = muted; ctx.textAlign = 'right';
      var lv = maxSpeed * (4 - i) / 4;
      ctx.fillText(lv >= 100 ? lv.toFixed(0) : lv >= 10 ? lv.toFixed(0) : lv.toFixed(1), padL - 5, gy + 3);
    }
    ctx.textAlign = 'left'; ctx.fillStyle = muted;
    ctx.fillText('Мбит/с', 4, 10);
    function xAt(idx) { return speeds.length === 1 ? padL + plotW / 2 : padL + plotW * idx / (speeds.length - 1); }
    function yAt(v, max) { return padT + plotH - plotH * Math.max(0, Math.min(1, v / max)); }
    function trace(data, max) {
      ctx.beginPath();
      smoothPath(ctx, chartPoints(xAt, data.map(function (v) { return yAt(v, max); })), true);
    }
    // средняя загрузка
    if (dl.length > 1) {
      var avgDl = dl.reduce(function (a, b) { return a + b; }, 0) / dl.length;
      ctx.beginPath();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = hexToRgba(cssVar('--dl'), 0.45);
      ctx.lineWidth = 1;
      ctx.moveTo(padL, yAt(avgDl, maxSpeed)); ctx.lineTo(cssW - padR, yAt(avgDl, maxSpeed));
      ctx.stroke();
      ctx.setLineDash([]);
    }
    // полупрозрачная заливка под загрузкой
    if (dl.length > 1) {
      trace(dl, maxSpeed);
      ctx.lineTo(xAt(dl.length - 1), padT + plotH);
      ctx.lineTo(xAt(0), padT + plotH);
      ctx.closePath();
      var grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
      var dlCol = cssVar('--dl');
      grad.addColorStop(0, hexToRgba(dlCol, 0.26));
      grad.addColorStop(1, hexToRgba(dlCol, 0.02));
      ctx.fillStyle = grad;
      ctx.fill();
    }
    function line(data, color, max, dashed, glow) {
      trace(data, max);
      ctx.setLineDash(dashed ? [5, 4] : []);
      ctx.strokeStyle = color;
      ctx.lineWidth = dashed ? 1.6 : 2.4;
      ctx.lineJoin = 'round'; ctx.lineCap = 'round';
      if (glow) { ctx.shadowColor = hexToRgba(color, 0.5); ctx.shadowBlur = 6; }
      ctx.stroke();
      ctx.shadowBlur = 0;
      ctx.setLineDash([]);
      ctx.fillStyle = color;
      data.forEach(function (v, idx) {
        ctx.beginPath();
        ctx.arc(xAt(idx), yAt(v, max), speeds.length > 8 ? 2.4 : 3.2, 0, Math.PI * 2);
        ctx.fill();
      });
    }
    line(pg, cssVar('--ping'), maxPing, true, false);
    line(ul, cssVar('--ul'), maxSpeed, false, false);
    line(dl, cssVar('--dl'), maxSpeed, false, true);
    // подписи последних значений у правого края
    function lastLabel(data, color, max, dy) {
      if (!data.length) return;
      var v = data[data.length - 1];
      var lx = xAt(data.length - 1), ly = yAt(v, max) + dy;
      ctx.font = '700 10px sans-serif';
      ctx.fillStyle = color;
      ctx.textAlign = 'right';
      ctx.fillText('↓ ' + fmtSpeed(v), Math.max(padL + 30, lx - 5), Math.max(padT + 10, Math.min(padT + plotH - 2, ly)));
    }
    lastLabel(dl, cssVar('--dl'), maxSpeed, -6);
    lastLabel(ul, cssVar('--ul'), maxSpeed, 11);
    ctx.fillStyle = muted; ctx.font = '9.5px sans-serif'; ctx.textAlign = 'center';
    var step = Math.max(1, Math.ceil(speeds.length / 6));
    speeds.forEach(function (e, idx) {
      if (idx % step !== 0 && idx !== speeds.length - 1) return;
      var d = new Date(e.time);
      ctx.fillText(pad2(d.getHours()) + ':' + pad2(d.getMinutes()), xAt(idx), cssH - 6);
    });
    // наведение: вертикаль, точки и подсказка
    historyHover.layout = { padL: padL, plotW: plotW, n: speeds.length, speeds: speeds };
    if (historyHover.idx >= speeds.length) historyHover.idx = -1;
    if (historyHover.idx >= 0) {
      var hi = historyHover.idx, hx = xAt(hi), e = speeds[hi];
      ctx.beginPath();
      ctx.strokeStyle = hexToRgba(cssVar('--text'), 0.25);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.moveTo(hx, padT); ctx.lineTo(hx, padT + plotH); ctx.stroke();
      ctx.setLineDash([]);
      var dots = [[dl[hi], maxSpeed, cssVar('--dl')], [ul[hi], maxSpeed, cssVar('--ul')], [pg[hi], maxPing, cssVar('--ping')]];
      dots.forEach(function (dt) {
        ctx.beginPath();
        ctx.arc(hx, yAt(dt[0], dt[1]), 4, 0, Math.PI * 2);
        ctx.fillStyle = cssVar('--bg2');
        ctx.fill();
        ctx.strokeStyle = dt[2]; ctx.lineWidth = 2; ctx.stroke();
      });
      drawChartTip(ctx, cssW, cssH, hx, yAt(dl[hi], maxSpeed), fmtTime(e.time), [
        { text: 'Загрузка: ' + fmtSpeed(dl[hi]) + ' Мбит/с', color: cssVar('--dl'), bold: true },
        { text: 'Отдача: ' + fmtSpeed(ul[hi]) + ' Мбит/с', color: cssVar('--ul') },
        { text: 'Пинг: ' + fmtMs(pg[hi]) + ' мс', color: cssVar('--ping') }
      ], cssVar('--dl'));
    }
  }
  function drawHistMini(cv, data, varName) {
    if (!cv || !cv.getContext) return;
    var vals = (Array.isArray(data) ? data : []).filter(function (v) { return isFinite(Number(v)) && Number(v) >= 0; }).map(Number);
    var dpr = window.devicePixelRatio || 1;
    var w = cv.clientWidth || 300, h = 68;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); }
    var ctx = cv.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    var col = cssVar(varName || '--dl');
    var muted = cssVar('--muted');
    if (!vals.length) {
      ctx.fillStyle = muted; ctx.font = '10px sans-serif'; ctx.textAlign = 'center';
      ctx.fillText('нет данных графика', w / 2, h / 2 + 3);
      return;
    }
    var padL = 8, padR = 8, padT = 8, padB = 14;
    var plotW = w - padL - padR, plotH = h - padT - padB;
    var max = nicerMax(Math.max.apply(null, vals.concat([1])) * 1.1);
    function x(i) { return vals.length === 1 ? padL + plotW / 2 : padL + plotW * i / (vals.length - 1); }
    function y(v) { return padT + plotH - plotH * Math.max(0, Math.min(1, v / max)); }
    var pts = chartPoints(x, vals.map(y));
    ctx.beginPath();
    smoothPath(ctx, pts, true);
    ctx.lineTo(x(vals.length - 1), padT + plotH);
    ctx.lineTo(x(0), padT + plotH);
    ctx.closePath();
    var grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
    grad.addColorStop(0, hexToRgba(col, 0.30)); grad.addColorStop(1, hexToRgba(col, 0.02));
    ctx.fillStyle = grad; ctx.fill();
    ctx.beginPath();
    smoothPath(ctx, pts, true);
    ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.lineJoin = 'round'; ctx.lineCap = 'round';
    ctx.shadowColor = hexToRgba(col, 0.45); ctx.shadowBlur = 5;
    ctx.stroke();
    ctx.shadowBlur = 0;
    var lx = x(vals.length - 1), ly = y(vals[vals.length - 1]);
    ctx.beginPath(); ctx.arc(lx, ly, 3, 0, Math.PI * 2);
    ctx.fillStyle = col; ctx.fill();
    ctx.strokeStyle = cssVar('--surface'); ctx.lineWidth = 1.2; ctx.stroke();
    // мини-подписи максимума и последнего значения
    ctx.fillStyle = muted; ctx.font = '9px sans-serif'; ctx.textAlign = 'left';
    ctx.fillText(fmtSpeed(Math.max.apply(null, vals)) + ' макс', padL, 9);
    ctx.textAlign = 'right';
    ctx.fillStyle = col;
    ctx.fillText(fmtSpeed(vals[vals.length - 1]) + ' Мбит/с', w - padR, h - 2);
  }
  function renderHistory() {
    var list = loadHistory();
    var box = $('#historyList');
    $('#historyEmpty').hidden = list.length > 0;
    $('#clearHistory').hidden = list.length === 0;
    drawHistoryGraph(list);
    if (!list.length) { box.innerHTML = ''; return; }
    box.innerHTML = list.map(function (e, idx) {
      if (e.kind === 'speed') {
        var svc = e.service === 'speedtest.net' ? 'speedtest.net · ' : (e.service === 'speedtest-ru.ru' ? 'speedtest-ru.ru · ' : 'Скорость · ');
        var title = svc + fmtSpeed(e.download) + ' / ' + fmtSpeed(e.upload) + ' Мбит/с';
        var meta = esc(fmtTime(e.time)) + ' · пинг ' + fmtMs(e.ping) + ' мс' +
          (e.server ? ' · ' + esc(e.server) : '') +
          (e.isp ? ' · ' + esc(e.isp) : '') + (e.city ? ' · ' + esc(e.city) : '');
        var sbadge = e.letter ? '<span class="chip ' + statusClass(e.cls) + '">' + esc(e.letter) + '</span>' : '';
        var dlS = Array.isArray(e.download_samples) ? e.download_samples : [];
        var ulS = Array.isArray(e.upload_samples) ? e.upload_samples : [];
        var graphs = (dlS.length || ulS.length) ? '<div class="hist-graphs">' +
          '<div class="hist-graph-box"><span class="muted small">График загрузки</span><canvas class="hist-mini-graph" data-hist-graph="' + idx + '" data-kind="dl" height="68"></canvas></div>' +
          '<div class="hist-graph-box"><span class="muted small">График отдачи</span><canvas class="hist-mini-graph" data-hist-graph="' + idx + '" data-kind="ul" height="68"></canvas></div>' +
          '</div>' : '';
        return '<div class="card hist"><div class="hist-top"><div class="hist-title">' + esc(title) +
          '</div>' + sbadge + '</div><div class="hist-meta">' + meta + '</div>' + graphs +
          '<div class="hist-actions"><button class="pill small" data-speed="' + idx + '" type="button">ОТКРЫТЬ ТЕСТ</button></div></div>';
      }
      if (e.kind === 'site') {
        var sTitle = 'Сайт · ' + e.host;
        var sMeta = esc(fmtTime(e.time)) + ' · оценка ' + esc(e.word || '—') + ' · ок: ' + (e.ok || 0) +
          ' · внимание: ' + (e.warn || 0) + ' · проблемы: ' + (e.bad || 0);
        return '<div class="card hist"><div class="hist-top"><div class="hist-title">' + esc(sTitle) +
          '</div><span class="chip ' + statusClass(e.status) + '">' + esc(e.letter || '—') + '</span></div>' +
          '<div class="hist-meta">' + sMeta + '</div><div class="hist-actions">' +
          '<button class="pill small" data-site="' + idx + '" type="button">ПОВТОРИТЬ</button></div></div>';
      }
      var badge = '';
      if (e.status && e.total) {
        badge = '<span class="chip ' + statusClass(e.status) + '">' + esc(e.ok + '/' + e.total) + '</span>';
      }
      var htitle = typeTitle(e.type) + ' · ' + e.input;
      var hmeta = esc(fmtTime(e.time)) + ' · узлов: ' + (e.total || e.nodes) +
        (e.host && e.host !== e.input ? ' · запрос: ' + esc(e.host) : '');
      var actions = '<button class="pill small" data-retry="' + idx + '" type="button">ПОВТОРИТЬ</button>';
      if (e.link) actions += '<a class="pill small" href="' + esc(e.link) + '" target="_blank" rel="noopener">ОТЧЁТ</a>';
      return '<div class="card hist"><div class="hist-top"><div class="hist-title">' + esc(htitle) + '</div>' + badge +
        '</div><div class="hist-meta">' + hmeta + '</div><div class="hist-actions">' + actions + '</div></div>';
    }).join('');
    $$('[data-site]', box).forEach(function (btn) {
      btn.addEventListener('click', function () {
        var e = loadHistory()[Number(btn.dataset.site)];
        if (!e) return;
        showTab('site');
        $('#siteInput').value = e.host || '';
        runSiteCheck();
      });
    });
    $$('[data-retry]', box).forEach(function (btn) {
      btn.addEventListener('click', function () {
        var e = loadHistory()[Number(btn.dataset.retry)];
        if (!e) return;
        showTab('check');
        $('#hostInput').value = e.input || '';
        $('#portInput').value = e.port || '80';
        CHECK.type = e.type || 'ping';
        CHECK.count = Number(e.nodes) || 5;
        syncCheckPills();
        $('#portRow').hidden = !(CHECK.type === 'tcp' || CHECK.type === 'udp');
        startCheck();
      });
    });
    $$('[data-hist-graph]', box).forEach(function (cv) {
      var e = list[Number(cv.getAttribute && cv.getAttribute('data-hist-graph'))];
      if (!e) return;
      var kind = cv.getAttribute ? cv.getAttribute('data-kind') : 'dl';
      drawHistMini(cv, kind === 'ul' ? e.upload_samples : e.download_samples, kind === 'ul' ? '--ul' : '--dl');
    });
    $$('[data-speed]', box).forEach(function (btn) {
      btn.addEventListener('click', function () {
        showTab('speed');
        if (!speedState.running) runBothTests();
      });
    });
  }
  $('#clearHistory').addEventListener('click', function () {
    if (!confirm('Очистить историю проверок и тестов?')) return;
    try { localStorage.removeItem(HKEY); } catch (e) {}
    renderHistory();
  });

  // ---------------- speed test ----------------
  function valueToFrac(v) {
    if (v <= 0) return 0;
    var last = ANCHORS.length - 1;
    if (v >= ANCHORS[last]) return 1;
    for (var i = 0; i < last; i++) {
      if (v >= ANCHORS[i] && v <= ANCHORS[i + 1]) {
        return (i + (v - ANCHORS[i]) / (ANCHORS[i + 1] - ANCHORS[i])) / last;
      }
    }
    return 1;
  }
  (function buildTicks() {
    var g = $('#gaugeTicks');
    if (!g) return;
    var svgNS = 'http://www.w3.org/2000/svg';
    [0, 10, 50, 100, 250, 500, 1000].forEach(function (val) {
      var f = valueToFrac(val);
      var a = Math.PI + f * Math.PI;
      var cos = Math.cos(a), sin = Math.sin(a);
      var line = document.createElementNS(svgNS, 'line');
      line.setAttribute('x1', (160 + 127 * cos).toFixed(1));
      line.setAttribute('y1', (150 + 127 * sin).toFixed(1));
      line.setAttribute('x2', (160 + 135 * cos).toFixed(1));
      line.setAttribute('y2', (150 + 135 * sin).toFixed(1));
      line.setAttribute('stroke', 'var(--muted)');
      line.setAttribute('stroke-width', '1.5');
      line.setAttribute('opacity', '.55');
      g.appendChild(line);
      var label = document.createElementNS(svgNS, 'text');
      label.setAttribute('x', (160 + 146 * cos).toFixed(1));
      label.setAttribute('y', (150 + 146 * sin + 3).toFixed(1));
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('font-size', '8.5');
      label.setAttribute('fill', 'var(--muted)');
      label.setAttribute('opacity', '.8');
      label.textContent = String(val);
      g.appendChild(label);
    });
  })();

  var PHASE_LABEL = { idle: 'ГОТОВ', ping: 'ЗАДЕРЖКА', dl: 'ЗАГРУЗКА', ul: 'ОТДАЧА', done: 'ГОТОВО' };
  var PHASE_COLOR = { idle: '--muted', ping: '--ping', dl: '--dl', ul: '--ul', done: '--accent' };
  var gauge = { shown: 0, target: 0, phase: 'idle', raf: 0, last: 0 };

  function setPhase(phase) {
    gauge.phase = phase;
    $('#gaugePhase').textContent = PHASE_LABEL[phase] || '';
    $('#gaugeArc').style.stroke = 'var(' + (PHASE_COLOR[phase] || '--ping') + ')';
  }
  function setGauge(v, phase) {
    if (phase) setPhase(phase);
    gauge.target = Math.max(0, Number(v) || 0);
    soundFrame(gauge.target, gauge.phase);
    if (!gauge.raf) {
      gauge.last = performance.now();
      gauge.raf = requestAnimationFrame(tickGauge);
    }
  }
  function tickGauge(now) {
    var dt = Math.min(0.1, Math.max(0.001, (now - gauge.last) / 1000));
    gauge.last = now;
    var k = 1 - Math.exp(-dt * 7.5);
    gauge.shown += (gauge.target - gauge.shown) * k;
    var done = Math.abs(gauge.target - gauge.shown) < Math.max(0.0015, gauge.target * 0.002);
    if (done) gauge.shown = gauge.target;
    drawGauge();
    if (!done) gauge.raf = requestAnimationFrame(tickGauge);
    else gauge.raf = 0;
  }
  function drawGauge() {
    var f = valueToFrac(gauge.shown);
    $('#gaugeArc').style.strokeDashoffset = String(ARC_LEN * (1 - f));
    $('#gaugeNeedle').setAttribute('transform', 'rotate(' + (-90 + 180 * f).toFixed(2) + ' 160 150)');
    $('#gaugeValue').textContent = gauge.shown < 0.005 ? '0' : fmtSpeed(gauge.shown);
  }
  function resetGauge() {
    if (gauge.raf) { cancelAnimationFrame(gauge.raf); gauge.raf = 0; }
    gauge.shown = 0; gauge.target = 0;
    setPhase('idle');
    soundFrame(0, 'idle');
    drawGauge();
  }

  // ---------------- sound ----------------
  var SKEY = 'nettools_sound';
  var soundSelect = $('#soundMode');
  function initSound() {
    var S = window.NetToolsSound;
    if (!S || !soundSelect) return;
    var saved = 'off';
    try { saved = localStorage.getItem(SKEY) || 'off'; } catch (e) {}
    if (!S.MODES.some(function (m) { return m[0] === saved; })) saved = 'off';
    soundSelect.innerHTML = S.MODES.map(function (m) {
      return '<option value="' + esc(m[0]) + '"' + (m[0] === saved ? ' selected' : '') + '>' + esc(m[1]) + '</option>';
    }).join('');
    soundSelect.value = saved;
    soundSelect.addEventListener('change', function () {
      try { localStorage.setItem(SKEY, soundSelect.value); } catch (e) {}
    });
  }
  function soundStart() {
    var S = window.NetToolsSound;
    if (!S || !soundSelect) return;
    if (soundSelect.value && soundSelect.value !== 'off') S.start(soundSelect.value);
  }
  function soundFrame(value, phase) {
    var S = window.NetToolsSound;
    if (S) S.frame(valueToFrac(value), phase);
  }
  function soundStop() {
    var S = window.NetToolsSound;
    if (S) S.stop();
  }

  var graphState = { series: [], avg: 0, variable: '--dl' };
  var graphPulse = 0;
  var speedHover = { idx: -1, layout: null };
  function startGraphPulse() {
    if (graphPulse) return;
    var last = 0;
    function tick(now) {
      if (!graphPulse) return;
      // В скрытой вкладке не крутим кадры вообще; пульс возобновится по visibilitychange.
      if (document.hidden) { graphPulse = 0; return; }
      graphPulse = requestAnimationFrame(tick);
      now = now || Date.now();
      if (now - last < 55) return;
      last = now;
      if (graphState.series.length >= 2) {
        try { drawGraph(graphState.series, graphState.avg, graphState.variable); } catch (e) {}
      }
    }
    graphPulse = requestAnimationFrame(tick);
  }
  function stopGraphPulse() {
    if (graphPulse) { cancelAnimationFrame(graphPulse); graphPulse = 0; }
  }
  function nicerMax(v) {
    if (!(v > 0)) return 10;
    var p = Math.pow(10, Math.floor(Math.log(v) / Math.LN10));
    var n = v / p;
    var m = n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10;
    return m * p;
  }
  function drawGraph(series, avg, variable) {
    graphState.series = series || [];
    graphState.avg = avg || 0;
    graphState.variable = variable || '--dl';
    if (!graphState.series.length) speedHover.idx = -1;
    var cv = $('#speedGraph');
    if (!cv || !cv.getContext) return;
    var dpr = window.devicePixelRatio || 1;
    var w = cv.clientWidth || 320;
    var h = 118;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
    }
    var ctx = cv.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    var col = cssVar(graphState.variable);
    var accent = cssVar('--accent');
    var muted = cssVar('--muted');
    var stroke = cssVar('--stroke');
    var textCol = cssVar('--text');
    var data = graphState.series.slice(-140).filter(function (v) { return isFinite(v) && v >= 0; });
    var padL = 42, padR = 12, padT = 14, padB = 20;
    var plotW = w - padL - padR, plotH = h - padT - padB;
    var peak = data.length ? Math.max.apply(null, data.concat([avg || 0])) : (avg || 0);
    var max = nicerMax(Math.max(peak * 1.18, 5));

    // сетка и подписи оси Y
    ctx.font = '9.5px sans-serif';
    ctx.lineWidth = 1;
    for (var g = 0; g <= 4; g++) {
      var gy = padT + plotH * g / 4;
      ctx.beginPath();
      ctx.setLineDash(g === 4 ? [] : [2, 4]);
      ctx.strokeStyle = g === 4 ? stroke : 'rgba(128,150,180,.20)';
      ctx.moveTo(padL, gy);
      ctx.lineTo(w - padR, gy);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = muted;
      ctx.textAlign = 'right';
      var lv = max * (4 - g) / 4;
      ctx.fillText(lv >= 100 ? lv.toFixed(0) : lv >= 10 ? lv.toFixed(0) : lv.toFixed(1), padL - 5, gy + 3);
    }
    // водяной знак единицы измерения
    ctx.textAlign = 'left';
    ctx.fillStyle = muted;
    ctx.fillText('Мбит/с', 5, 10);

    if (data.length < 2) {
      speedHover.layout = null;
      ctx.textAlign = 'center';
      ctx.fillStyle = muted;
      ctx.font = '11px sans-serif';
      ctx.fillText('Живой график появится с первыми отсчётами…', padL + plotW / 2, padT + plotH / 2 + 4);
      return;
    }

    var x = function (i) { return padL + plotW * i / (data.length - 1); };
    var y = function (v) { return padT + plotH - plotH * Math.max(0, Math.min(1, v / max)); };
    var pts = chartPoints(x, data.map(y));

    // заливка под кривой
    ctx.beginPath();
    smoothPath(ctx, pts, true);
    ctx.lineTo(x(data.length - 1), padT + plotH);
    ctx.lineTo(x(0), padT + plotH);
    ctx.closePath();
    var grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
    grad.addColorStop(0, hexToRgba(col, 0.36));
    grad.addColorStop(0.6, hexToRgba(col, 0.11));
    grad.addColorStop(1, hexToRgba(col, 0.01));
    ctx.fillStyle = grad;
    ctx.fill();

    // линия с мягким свечением
    ctx.beginPath();
    smoothPath(ctx, pts, true);
    ctx.save();
    ctx.strokeStyle = col;
    ctx.lineWidth = 2.4;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.shadowColor = hexToRgba(col, 0.55);
    ctx.shadowBlur = 8;
    ctx.stroke();
    ctx.restore();

    // горизонталь среднего
    if (avg > 0) {
      ctx.beginPath();
      ctx.setLineDash([4, 4]);
      ctx.moveTo(padL, y(avg));
      ctx.lineTo(w - padR, y(avg));
      ctx.strokeStyle = hexToRgba(col, 0.6);
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = muted;
      ctx.font = '9.5px sans-serif';
      ctx.textAlign = 'right';
      ctx.fillText('среднее ' + fmtSpeed(avg) + ' Мбит/с', w - padR - 2, Math.max(padT + 9, y(avg) - 4));
    }

    // маркер пика
    var peakIdx = 0;
    for (var pi = 1; pi < data.length; pi++) if (data[pi] > data[peakIdx]) peakIdx = pi;
    if (peakIdx !== data.length - 1 || data.length > 6) {
      var pkx = x(peakIdx), pky = y(data[peakIdx]);
      ctx.beginPath();
      ctx.arc(pkx, pky, 2.6, 0, Math.PI * 2);
      ctx.fillStyle = hexToRgba(textCol, 0.85);
      ctx.fill();
      ctx.font = '9px sans-serif';
      ctx.fillStyle = muted;
      ctx.textAlign = 'center';
      ctx.fillText('пик ' + fmtSpeed(data[peakIdx]), Math.max(padL + 34, Math.min(w - padR - 34, pkx)), Math.max(padT - 2, pky - 7));
    }

    // подписи оси X: секунды
    ctx.fillStyle = muted;
    ctx.font = '9.5px sans-serif';
    ctx.textAlign = 'center';
    var n = data.length;
    var secStep = Math.max(1, Math.ceil((n - 1) / 5));
    for (var si = 0; si < n; si += secStep) {
      ctx.fillText((si + 1) + 'с', x(si), h - 6);
    }
    if ((n - 1) % secStep !== 0) ctx.fillText(n + 'с', x(n - 1), h - 6);

    // живая точка на конце кривой с пульсацией
    var lx = x(data.length - 1), ly = y(data[data.length - 1]);
    var pulse = 0.5 + 0.5 * Math.sin(Date.now() / 160);
    ctx.beginPath();
    ctx.arc(lx, ly, 6 + pulse * 4, 0, Math.PI * 2);
    ctx.fillStyle = hexToRgba(col, 0.16 + pulse * 0.14);
    ctx.fill();
    ctx.beginPath();
    ctx.arc(lx, ly, 3.4, 0, Math.PI * 2);
    ctx.fillStyle = col;
    ctx.fill();
    ctx.strokeStyle = accent;
    ctx.lineWidth = 1.2;
    ctx.stroke();
    // текущее значение рядом с точкой
    var lastVal = data[data.length - 1];
    var lbl = fmtSpeed(lastVal);
    ctx.font = '700 10.5px sans-serif';
    var tw = ctx.measureText(lbl).width + 12;
    var bx = Math.max(padL + 2, Math.min(w - padR - tw, lx - tw / 2));
    var by = Math.max(padT + 2, ly - 23);
    ctx.fillStyle = hexToRgba(col, 0.18);
    ctx.fillRect(bx, by, tw, 17);
    ctx.strokeStyle = hexToRgba(col, 0.55);
    ctx.lineWidth = 1;
    ctx.strokeRect(bx + 0.5, by + 0.5, tw - 1, 16);
    ctx.fillStyle = col;
    ctx.textAlign = 'center';
    ctx.fillText(lbl, bx + tw / 2, by + 12);

    // наведение/касание: вертикаль, точка и подсказка с точным значением
    speedHover.layout = { padL: padL, plotW: plotW, n: data.length, data: data, max: max, avg: avg, variable: graphState.variable };
    if (speedHover.idx >= data.length) speedHover.idx = -1;
    if (speedHover.idx >= 0) {
      var hi = speedHover.idx, hx = x(hi), hy = y(data[hi]);
      ctx.beginPath();
      ctx.strokeStyle = hexToRgba(textCol, 0.25);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.moveTo(hx, padT); ctx.lineTo(hx, padT + plotH); ctx.stroke();
      ctx.setLineDash([]);
      ctx.beginPath();
      ctx.arc(hx, hy, 4.2, 0, Math.PI * 2);
      ctx.fillStyle = cssVar('--bg2'); ctx.fill();
      ctx.strokeStyle = col; ctx.lineWidth = 2.2; ctx.stroke();
      var rows = [{ text: 'Скорость: ' + fmtSpeed(data[hi]) + ' Мбит/с', color: col, bold: true }];
      if (avg > 0) rows.push({ text: 'Среднее: ' + fmtSpeed(avg) + ' Мбит/с' });
      drawChartTip(ctx, w, h, hx, hy, (hi + 1) + ' с · ' + (graphState.variable === '--ul' ? 'отдача' : 'загрузка'), rows, col);
    }
  }

  var speedState = { running: false, gen: 0, ipInfo: null, server: null, profile: null };
  var lastSpeed = null;
  var rateState = { stars: 0, sent: false };
  var GRADE_WORDS = { A: 'отлично', B: 'хорошо', C: 'средне', D: 'слабовато', F: 'плохо' };

  function speedVerdict(r) {
    var dl = r.download, ul = r.upload, ping = r.ping || 0;
    var loaded = Math.max(r.dlPing || 0, r.ulPing || 0);
    var rise = loaded > ping ? loaded - ping : 0;
    var parts = [];
    if (dl >= 200) parts.push('Загрузка очень быстрая: 4K-видео на нескольких устройствах одновременно и большие файлы за секунды.');
    else if (dl >= 100) parts.push('Загрузка быстрая: 4K-видео без буферизации, большие файлы скачиваются за секунды.');
    else if (dl >= 50) parts.push('Скорости достаточно для 4K-видео и работы нескольких устройств.');
    else if (dl >= 25) parts.push('Хватит на 4K-видео в одном потоке и уверенную работу пары устройств.');
    else if (dl >= 10) parts.push('Достаточно для Full HD-видео и обычных сайтов, но 4K и большие загрузки будут ждать.');
    else parts.push('Скорость низкая: Full HD-видео может буферизоваться, загрузки идут долго.');
    if (ul >= 50) parts.push('Отдача высокая — удобно загружать файлы, вести эфиры и работать с облаком.');
    else if (ul >= 10) parts.push('Отдачи хватает для видеозвонков и облачных дисков.');
    else parts.push('Отдача низкая: видеозвонки и загрузка файлов будут затруднены.');
    if (ping > 0) {
      if (ping <= 20) parts.push('Пинг ' + fmtMs(ping) + ' мс — подходит для онлайн-игр.');
      else if (ping <= 60) parts.push('Пинг ' + fmtMs(ping) + ' мс — комфортно для звонков и большинства игр.');
      else if (ping <= 120) parts.push('Пинг ' + fmtMs(ping) + ' мс — заметна задержка в играх, для звонков приемлемо.');
      else parts.push('Пинг ' + fmtMs(ping) + ' мс — игры и видеозвонки будут с задержкой.');
    }
    if (rise > 100) parts.push('Под нагрузкой задержка выросла на ' + fmtMs(rise) + ' мс (bufferbloat): во время скачивания звонки и игры могут подвисать. Помогает включить SQM/QoS на роутере или ограничить фоновые загрузки.');
    else if (rise > 50) parts.push('Под нагрузкой задержка растёт на ' + fmtMs(rise) + ' мс — при активной загрузке звонки могут слегка подтормаживать.');
    else if (loaded > 0) parts.push('Под нагрузкой задержка почти не растёт — очередь пакетов (bufferbloat) не выражена.');
    var score = 0;
    if (dl >= 100) score += 2; else if (dl >= 50) score += 1; else if (dl < 10) score -= 2; else if (dl < 25) score -= 1;
    if (ul >= 20) score += 1; else if (ul < 5) score -= 1;
    if (ping > 0) { if (ping <= 30) score += 1; else if (ping > 100) score -= 1; }
    if (rise <= 30) score += 1; else if (rise > 150) score -= 2; else if (rise > 70) score -= 1;
    var letter = score >= 4 ? 'A' : score >= 2 ? 'B' : score >= 0 ? 'C' : score >= -2 ? 'D' : 'F';
    var cls = (letter === 'A' || letter === 'B') ? 'ok' : (letter === 'C' || letter === 'D') ? 'warn' : 'bad';
    return { letter: letter, cls: cls, word: GRADE_WORDS[letter], rise: rise, text: parts.join(' ') };
  }

  function renderSpeedResult(r, v) {
    var loaded = Math.max(r.dlPing || 0, r.ulPing || 0);
    $('#speedResultGrid').innerHTML =
      '<div class="res-tile dl"><span>Загрузка</span><b>' + fmtSpeed(r.download) + '</b><small>Мбит/с · 4 потока</small></div>' +
      '<div class="res-tile ul"><span>Отдача</span><b>' + fmtSpeed(r.upload) + '</b><small>Мбит/с · 3 потока</small></div>' +
      '<div class="res-tile"><span>Задержка</span><b>' + fmtMs(r.ping) + '</b><small>мс · джиттер ' + fmtMs(r.jitter) + ' мс · под нагрузкой ' + fmtMs(loaded) + ' мс</small></div>' +
      '<div class="res-tile grade"><span>Оценка</span><b>' + v.letter + '</b><small>' + esc(v.word) + '</small></div>';
    var vd = $('#speedVerdict');
    vd.textContent = v.text;
    vd.className = 'verdict' + (v.cls === 'warn' ? ' warn' : v.cls === 'bad' ? ' bad' : '');
    $('#speedResult').hidden = false;
  }

  function resetRateUi() {
    rateState.stars = 0;
    rateState.sent = false;
    $('#rateBox').hidden = true;
    $('#rateToggle').textContent = 'Оценить провайдера';
    $('#rateStatus').textContent = '';
    $('#rateComment').value = '';
    $('#rateSend').disabled = false;
    $$('#rateStars button').forEach(function (b) { b.classList.toggle('on', false); });
  }

  function pingOnce() {
    var t0 = performance.now();
    return fetch(SPEED_BASE + '/backend/ping?p=' + Math.random(), { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('http ' + r.status);
      return r.arrayBuffer();
    }).then(function () { return performance.now() - t0; });
  }

  async function measurePing(count, gen, onProgress) {
    try { await pingOnce(); } catch (e) {}
    var times = [];
    for (var i = 0; i < count && gen === speedState.gen; i++) {
      try {
        var t = await pingOnce();
        times.push(t);
      } catch (e) {}
      if (times.length && onProgress) {
        onProgress(Math.min.apply(null, times), times.length > 1 ? jitterOf(times) : 0, i + 1, count);
      }
      await sleep(110);
    }
    if (!times.length) throw new Error('ping failed');
    return { latency: Math.min.apply(null, times), jitter: jitterOf(times) };
  }

  function startLoadedPinger(gen) {
    var lat = [];
    var stopped = false;
    (async function () {
      while (!stopped && gen === speedState.gen) {
        try { var t = await pingOnce(); if (gen === speedState.gen) lat.push(t); } catch (e) {}
        await sleep(160);
      }
    })();
    return {
      stop: function () { stopped = true; },
      value: function () {
        return lat.length ? { latency: median(lat), jitter: jitterOf(lat) } : { latency: 0, jitter: 0 };
      }
    };
  }

  async function runDownload(gen, durationMs, streams, onTick) {
    var start = performance.now();
    var end = start + durationMs;
    var total = 0, lastBytes = 0, lastT = start;
    var active = true;
    var ctrl = new AbortController();
    var sig = ctrl.signal;
    var pinger = startLoadedPinger(gen);
    var workers = [];
    for (var s = 0; s < streams; s++) {
      workers.push((async function () {
        while (active && gen === speedState.gen && performance.now() < end) {
          try {
            var r = await fetch(SPEED_BASE + '/backend/download?size=' + (25 * 1024 * 1024) + '&_=' + Math.random(), { cache: 'no-store', signal: sig });
            if (!r.ok || !r.body) throw new Error('bad download');
            var reader = r.body.getReader();
            while (active && gen === speedState.gen && performance.now() < end) {
              var chunk = await reader.read();
              if (chunk.done) break;
              if (chunk.value) total += chunk.value.byteLength;
            }
            try { await reader.cancel(); } catch (e) {}
          } catch (e) {
            if (!active) break;
            await sleep(120);
          }
        }
      })());
    }
    var timer = setInterval(function () {
      var now = performance.now();
      var dt = (now - lastT) / 1000;
      if (dt <= 0) return;
      var inst = (total - lastBytes) * 8 / 1e6 / dt;
      var avg = total * 8 / 1e6 / Math.max(0.05, (now - start) / 1000);
      var lp = pinger.value();
      if (onTick) onTick(inst, avg, lp, streams);
      lastBytes = total;
      lastT = now;
    }, 180);
    while (performance.now() < end && gen === speedState.gen) await sleep(80);
    active = false;
    try { ctrl.abort(); } catch (e) {}
    clearInterval(timer);
    pinger.stop();
    var elapsed = (performance.now() - start) / 1000;
    var loaded = pinger.value();
    try { await Promise.allSettled(workers); } catch (e) {}
    return { mbps: total * 8 / 1e6 / Math.max(0.05, elapsed), loaded: loaded, series: [] };
  }

  var uploadBlobCache = null;
  function getUploadBlob() {
    if (uploadBlobCache) return uploadBlobCache;
    var size = 10 * 1024 * 1024;
    var bytes = new Uint8Array(size);
    try {
      var seed = new Uint8Array(4096);
      crypto.getRandomValues(seed);
      for (var i = 0; i < size; i += 4096) {
        bytes.set(seed.subarray(0, Math.min(4096, size - i)), i);
        seed[i % 4096] = (seed[i % 4096] + 31 + (i >> 12)) & 255;
      }
    } catch (e) {
      for (var j = 0; j < size; j++) bytes[j] = (j * 31 + 7) & 255;
    }
    uploadBlobCache = new Blob([bytes], { type: 'application/octet-stream' });
    return uploadBlobCache;
  }

  function startUpload(blob, onDelta, track, untrack) {
    return new Promise(function (resolve, reject) {
      var xhr = new XMLHttpRequest();
      var last = 0;
      xhr.open('POST', SPEED_BASE + '/backend/upload?_=' + Math.random(), true);
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.upload.onprogress = function (e) {
        if (e.loaded > last) {
          var d = e.loaded - last;
          last = e.loaded;
          onDelta(d);
        }
      };
      xhr.onload = function () { if (last === 0) onDelta(blob.size); };
      xhr.onerror = function () {};
      xhr.onabort = function () {};
      xhr.onloadend = function () {
        untrack(xhr);
        if (xhr.status >= 200 && xhr.status < 400) resolve(xhr.status);
        else reject(new Error('upload'));
      };
      track(xhr);
      try { xhr.send(blob); } catch (e) { untrack(xhr); reject(e); }
    });
  }

  async function runUpload(gen, durationMs, streams, onTick) {
    var blob = getUploadBlob();
    var start = performance.now();
    var end = start + durationMs;
    var total = 0, lastBytes = 0, lastT = start;
    var active = true;
    var xhrs = [];
    var pinger = startLoadedPinger(gen);
    var onDelta = function (d) { if (active && d > 0) total += d; };
    var track = function (x) { xhrs.push(x); };
    var untrack = function (x) { var i = xhrs.indexOf(x); if (i >= 0) xhrs.splice(i, 1); };
    var workers = [];
    for (var s = 0; s < streams; s++) {
      workers.push((async function () {
        while (active && gen === speedState.gen && performance.now() < end) {
          try {
            await startUpload(blob, onDelta, track, untrack);
          } catch (e) {
            if (!active) break;
            await sleep(120);
          }
        }
      })());
    }
    var timer = setInterval(function () {
      var now = performance.now();
      var dt = (now - lastT) / 1000;
      if (dt <= 0) return;
      var inst = (total - lastBytes) * 8 / 1e6 / dt;
      var avg = total * 8 / 1e6 / Math.max(0.05, (now - start) / 1000);
      var lp = pinger.value();
      if (onTick) onTick(inst, avg, lp, streams);
      lastBytes = total;
      lastT = now;
    }, 180);
    while (performance.now() < end && gen === speedState.gen) await sleep(80);
    active = false;
    xhrs.slice().forEach(function (x) { try { x.abort(); } catch (e) {} });
    clearInterval(timer);
    pinger.stop();
    var elapsed = (performance.now() - start) / 1000;
    var loaded = pinger.value();
    try { await Promise.allSettled(workers); } catch (e) {}
    return { mbps: total * 8 / 1e6 / Math.max(0.05, elapsed), loaded: loaded, series: [] };
  }

  function getClientId() {
    var id = null;
    try { id = localStorage.getItem('nettools_client_id'); } catch (e) {}
    if (!id) {
      try {
        if (window.crypto && crypto.randomUUID) id = crypto.randomUUID();
        else id = 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
          var r = Math.random() * 16 | 0;
          return (c === 'x' ? r : (r & 3 | 8)).toString(16);
        });
        localStorage.setItem('nettools_client_id', id);
      } catch (e) { id = 'web-' + Date.now(); }
    }
    return id;
  }

  async function saveSpeedResult(r) {
    try {
      var sr = await fetch(SPEED_BASE + '/backend/session', { cache: 'no-store' });
      var sj = await sr.json();
      if (!sj || !sj.token) return false;
      var payload = {
        token: sj.token,
        download: r.download, upload: r.upload, ping: r.ping, jitter: r.jitter,
        dlPing: r.dlPing, dlJitter: r.dlJitter, ulPing: r.ulPing, ulJitter: r.ulJitter,
        durationMs: r.durationMs, dlStreams: 4, ulStreams: 3,
        connType: (navigator.connection && navigator.connection.effectiveType) || 'unknown',
        deviceType: Math.min(screen.width, screen.height) >= 600 ? 'tablet' : 'mobile',
        os: (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '',
        browser: navigator.userAgent,
        screen: screen.width + 'x' + screen.height + '@' + (window.devicePixelRatio || 1),
        tzOffset: -new Date().getTimezoneOffset(),
        clientId: getClientId()
      };
      var resp = await fetch(SPEED_BASE + '/backend/result', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
      });
      if (!resp.ok) return false;
      var j = await resp.json().catch(function () { return {}; });
      return !j.error;
    } catch (e) { return false; }
  }

  function resetSpeedMetrics() {
    var gt0 = $('#graphTitle'), gh0 = $('#graphHint');
    if (gt0) gt0.textContent = 'Скорость по секундам';
    if (gh0) gh0.textContent = '4 потока загрузки · 3 потока отдачи';
    $('#mPing').textContent = '—';
    $('#mJitter').textContent = '—';
    $('#mDown').textContent = '—';
    $('#mUp').textContent = '—';
    $('#mPingSub').textContent = 'в покое';
    $('#mJitterSub').textContent = 'в покое';
    $('#mDlLoaded').textContent = '—';
    $('#mUlLoaded').textContent = '—';
    drawGraph([], 0, '--dl');
  }

  function setSpeedSummary(text, cls) {
    var el = $('#speedStatus');
    el.textContent = text;
    el.className = 'status' + (cls ? ' ' + cls : '');
  }

  function resetSpeedButtons() {
    var b = $('#speedBtn'), o = $('#speedBtnOokla');
    if (b) { b.textContent = 'НАЧАТЬ ТЕСТ'; b.classList.remove('stop'); b.disabled = false; }
    if (o) { o.textContent = 'ТЕСТ SPEEDTEST.NET'; o.classList.remove('stop'); o.disabled = false; }
  }
  function stopSpeedTest() {
    if (!speedState.running) return;
    speedState.gen++;
    speedState.running = false;
    speedState.mode = '';
    stopGraphPulse();
    resetSpeedButtons();
    soundStop();
    resetGauge();
    setSpeedSummary('Тест остановлен.', '');
  }

  async function runRuCore(gen) {
    var prof = speedState.profile || {};
    var dlMs = prof.dlMs || 15000, ulMs = prof.ulMs || 15000, pingN = prof.pingCount || 15;
    $('#speedBtn').textContent = 'ОСТАНОВИТЬ';
    $('#speedBtn').classList.add('stop');
    var ooklaBtn = $('#speedBtnOokla');
    if (ooklaBtn) ooklaBtn.disabled = true;
    var gt = $('#graphTitle'), gh = $('#graphHint');
    if (gt) gt.textContent = 'Скорость по секундам · speedtest-ru.ru';
    if (gh) gh.textContent = 'живой замер · 4 потока загрузки · 3 потока отдачи';
    startGraphPulse();
    resetSpeedMetrics();
    resetGauge();
    lastSpeed = null;
    $('#speedResult').hidden = true;
    resetRateUi();
    soundStart();
    var t0 = performance.now();
    try {
      // --- ping ---
      setGauge(0, 'ping');
      setSpeedSummary('Проверяем задержку…', '');
      var idle = await measurePing(pingN, gen, function (best, jit, done, total) {
        if (gen !== speedState.gen) return null;
        setGauge(best, 'ping');
        $('#mPing').textContent = fmtMs(best);
        $('#mJitter').textContent = fmtMs(jit);
        $('#mPingSub').textContent = 'в покое · ' + done + ' из ' + total;
        setSpeedSummary('Задержка: ' + fmtMs(best) + ' мс · джиттер ' + fmtMs(jit) + ' мс (' + done + '/' + total + ')', '');
      });
      if (gen !== speedState.gen) return null;
      setGauge(idle.latency, 'ping');
      $('#mPing').textContent = fmtMs(idle.latency);
      $('#mJitter').textContent = fmtMs(idle.jitter);
      $('#mPingSub').textContent = 'в покое · 15 замеров';
      $('#mJitterSub').textContent = 'разброс ' + fmtMs(idle.jitter) + ' мс';
      await sleep(450);
      if (gen !== speedState.gen) return null;

      // --- download ---
      setGauge(0, 'dl');
      drawGraph([], 0, '--dl');
      setSpeedSummary('Загрузка…', '');
      var dlSeries = [];
      var dlShown = 0;
      var dl = await runDownload(gen, dlMs, 4, function (inst, avg, lp, streams) {
        if (gen !== speedState.gen) return null;
        dlSeries.push(inst);
        dlShown = dlShown * 0.55 + inst * 0.45;
        setGauge(dlShown, 'dl');
        $('#mDown').textContent = fmtSpeed(avg);
        $('#mDlLoaded').textContent = 'под нагрузкой ' + fmtMs(lp.latency) + ' мс';
        setSpeedSummary('Загрузка: ' + fmtSpeed(avg) + ' Мбит/с', '');
        drawGraph(dlSeries, avg, '--dl');
      });
      if (gen !== speedState.gen) return null;
      $('#mDown').textContent = fmtSpeed(dl.mbps);
      $('#mDlLoaded').textContent = 'под нагрузкой ' + fmtMs(dl.loaded.latency) + ' мс';
      setGauge(0, 'done');
      await sleep(800);
      if (gen !== speedState.gen) return null;

      // --- upload ---
      setGauge(0, 'ul');
      drawGraph([], 0, '--ul');
      setSpeedSummary('Отдача…', '');
      var ulSeries = [];
      var ulShown = 0;
      var ul = await runUpload(gen, ulMs, 3, function (inst, avg, lp, streams) {
        if (gen !== speedState.gen) return null;
        ulSeries.push(inst);
        ulShown = ulShown * 0.55 + inst * 0.45;
        setGauge(ulShown, 'ul');
        $('#mUp').textContent = fmtSpeed(avg);
        $('#mUlLoaded').textContent = 'под нагрузкой ' + fmtMs(lp.latency) + ' мс';
        setSpeedSummary('Отдача: ' + fmtSpeed(avg) + ' Мбит/с', '');
        drawGraph(ulSeries, avg, '--ul');
      });
      if (gen !== speedState.gen) return null;
      $('#mUp').textContent = fmtSpeed(ul.mbps);
      $('#mUlLoaded').textContent = 'под нагрузкой ' + fmtMs(ul.loaded.latency) + ' мс';
      setGauge(0, 'done');
      soundStop();

      var result = {
        time: Date.now(),
        download: dl.mbps, upload: ul.mbps,
        ping: idle.latency, jitter: idle.jitter,
        dlPing: dl.loaded.latency, dlJitter: dl.loaded.jitter,
        ulPing: ul.loaded.latency, ulJitter: ul.loaded.jitter,
        durationMs: Math.round(performance.now() - t0),
        service: 'speedtest-ru.ru',
        download_samples: dlSeries.slice(),
        upload_samples: ulSeries.slice()
      };
      var ip = speedState.ipInfo || {};
      var verdict = speedVerdict(result);
      lastSpeed = { result: result, ip: ip, server: speedState.server || null, verdict: verdict, time: result.time };
      renderSpeedResult(result, verdict);
      addHistory({
        kind: 'speed', service: 'speedtest-ru.ru', time: result.time,
        download: Math.round(result.download * 100) / 100,
        download_samples: dlSeries.slice(), upload_samples: ulSeries.slice(),
        upload: Math.round(result.upload * 100) / 100,
        ping: Math.round(result.ping * 10) / 10,
        jitter: Math.round(result.jitter * 10) / 10,
        isp: ip.isp || ip.org || '', city: ip.cityRu || ip.city || '', ip: ip.ip || '',
        letter: verdict.letter, cls: verdict.cls, status: 'ok'
      });
      var msg = 'Готово: загрузка ' + fmtSpeed(result.download) + ' Мбит/с · отдача ' +
        fmtSpeed(result.upload) + ' Мбит/с · пинг ' + fmtMs(result.ping) + ' мс · оценка ' + verdict.letter;
      setSpeedSummary(msg, 'ok');
      saveSpeedResult(result).then(function (saved) {
        if (gen !== speedState.gen) return null;
        if (saved) setSpeedSummary(msg + ' · результат отправлен на сервис', 'ok');
      });
      return result;
    } catch (e) {
      if (gen === speedState.gen) {
        soundStop();
        resetGauge();
        setSpeedSummary('Не удалось выполнить тест speedtest-ru.ru: ' + (e && e.message ? e.message : 'ошибка сети') + '. Проверьте интернет и повторите.', 'bad');
        if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'network', 'speedtest-ru.ru: тест скорости не выполнен', { context: String(e && e.message ? e.message : e) });
      }
      return null;
    }
  }
  async function runSpeedTest() {
    if (speedState.running) return null;
    var gen = ++speedState.gen;
    speedState.running = true;
    speedState.mode = 'ru';
    var res = null;
    try { res = await runRuCore(gen); } finally {
      if (gen === speedState.gen) {
        speedState.running = false;
        speedState.mode = '';
        stopGraphPulse();
        resetSpeedButtons();
      }
    }
    return res;
  }
  async function runOoklaTest() {
    if (speedState.running) return null;
    var gen = ++speedState.gen;
    speedState.running = true;
    speedState.mode = 'ookla';
    var res = null;
    try { res = await runOoklaCore(gen); } finally {
      if (gen === speedState.gen) {
        speedState.running = false;
        speedState.mode = '';
        stopGraphPulse();
        resetSpeedButtons();
      }
    }
    return res;
  }
  // Два теста подряд: speedtest-ru.ru, затем speedtest.net. Оба результата и графика — в истории.
  async function runBothTests() {
    if (speedState.running) return null;
    var gen = ++speedState.gen;
    speedState.running = true;
    speedState.mode = 'both';
    var r1 = null, r2 = null;
    try {
      r1 = await runRuCore(gen);
      if (gen !== speedState.gen) return null;
      if (r1) await sleep(700);
      if (gen !== speedState.gen) return null;
      r2 = await runOoklaCore(gen);
    } finally {
      if (gen === speedState.gen) {
        speedState.running = false;
        speedState.mode = '';
        stopGraphPulse();
        soundStop();
        resetSpeedButtons();
        if (r1 && r2) {
          setSpeedSummary('Оба теста завершены. speedtest-ru.ru: ' + fmtSpeed(r1.download) + ' / ' + fmtSpeed(r1.upload) +
            ' Мбит/с, пинг ' + fmtMs(r1.ping) + ' мс. speedtest.net: ' + fmtSpeed(r2.download) + ' / ' + fmtSpeed(r2.upload) +
            ' Мбит/с, пинг ' + fmtMs(r2.ping) + ' мс. Оба графика и результата сохранены в истории.', 'ok');
        } else if (r1 || r2) {
          setSpeedSummary((r1 ? 'speedtest-ru.ru завершён и сохранён. ' : '') +
            (r2 ? 'speedtest.net завершён и сохранён. ' : '') +
            (r1 ? '' : 'speedtest.net: тест не выполнен. ') + 'Проверьте журнал ошибок в настройках.', 'warn');
        }
      }
    }
    return { ru: r1, ookla: r2 };
  }
  $('#speedBtn').addEventListener('click', function () {
    if (speedState.running) stopSpeedTest();
    else runBothTests();
  });

  // Вторая проверка — через speedtest.net (Ookla): сервер измеряет, статус опрашивается
  // каждые 350 мс, поэтому график и метрики обновляются в реальном времени.
  async function runOoklaCore(gen) {
    var ob = $('#speedBtnOokla'), rb = $('#speedBtn');
    if (ob) { ob.textContent = 'ОСТАНОВИТЬ'; ob.classList.add('stop'); }
    if (rb) rb.disabled = true;
    var gt = $('#graphTitle'), gh = $('#graphHint');
    if (gt) gt.textContent = 'Скорость по секундам · speedtest.net';
    if (gh) gh.textContent = 'живые сэмплы с сервера Ookla';
    resetSpeedMetrics();
    resetGauge();
    lastSpeed = null;
    $('#speedResult').hidden = true;
    resetRateUi();
    soundStart();
    startGraphPulse();
    setGauge(0, 'ping');
    setSpeedSummary('speedtest.net: ищем ближайший сервер…', '');
    var t0 = performance.now();
    try {
      var resp = await fetch('/speedtest', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}', cache: 'no-store' });
      var start = await resp.json();
      if (!start || !start.id) throw new Error((start && (start.message || start.error)) || 'сервер не запустил тест speedtest.net');
      var d = null, guard = 0, lastPhase = '';
      while (gen === speedState.gen) {
        await sleep(350);
        if (gen !== speedState.gen) return null;
        var r = await fetch('/speedtest/status?id=' + encodeURIComponent(start.id), { cache: 'no-store' });
        d = await r.json();
        if (!d || (d.error && !d.phase)) throw new Error((d && d.error) || 'нет статуса теста');
        if (d.server && (d.server.sponsor || d.server.name)) {
          $('#speedServer').textContent = [d.server.name, d.server.sponsor].filter(Boolean).join(' · ') + ' · speedtest.net';
        }
        if (d.phase === 'starting' || d.phase === 'finding') {
          setSpeedSummary('speedtest.net: подбираем ближайший сервер…', '');
        }
        if (d.phase === 'ping') {
          if (lastPhase !== 'ping') { setSpeedSummary('speedtest.net: измеряем задержку…', ''); }
          if (d.ping_ms > 0) {
            setGauge(d.ping_ms, 'ping');
            $('#mPing').textContent = fmtMs(d.ping_ms);
            $('#mJitter').textContent = fmtMs(d.jitter_ms || 0);
            $('#mPingSub').textContent = 'speedtest.net · сервер ' + (d.server ? (d.server.name || d.server.sponsor || '') : '');
            $('#mJitterSub').textContent = 'разброс ' + fmtMs(d.jitter_ms || 0) + ' мс';
          }
        } else if (d.phase === 'download') {
          if (lastPhase !== 'download') {
            setGauge(0, 'dl'); drawGraph([], 0, '--dl');
            $('#mPing').textContent = fmtMs(d.ping_ms); $('#mJitter').textContent = fmtMs(d.jitter_ms || 0);
            setSpeedSummary('speedtest.net · загрузка…', '');
          }
          var ds = d.download_samples || [];
          setGauge(d.download_mbps || 0, 'dl');
          $('#mDown').textContent = fmtSpeed(d.download_mbps || 0);
          $('#mDlLoaded').textContent = 'speedtest.net · ' + ds.length + ' с';
          setSpeedSummary('speedtest.net · загрузка: ' + fmtSpeed(d.download_mbps || 0) + ' Мбит/с', '');
          drawGraph(ds, d.download_mbps || 0, '--dl');
        } else if (d.phase === 'upload') {
          if (lastPhase !== 'upload') {
            setGauge(0, 'ul'); drawGraph([], 0, '--ul'); setGauge(0, 'done'); setGauge(0, 'ul');
            $('#mDown').textContent = fmtSpeed(d.download_mbps || 0);
            $('#mDlLoaded').textContent = 'speedtest.net · ' + (d.download_samples || []).length + ' с';
            setSpeedSummary('speedtest.net · отдача…', '');
          }
          var us = d.upload_samples || [];
          setGauge(d.upload_mbps || 0, 'ul');
          $('#mUp').textContent = fmtSpeed(d.upload_mbps || 0);
          $('#mUlLoaded').textContent = 'speedtest.net · ' + us.length + ' с';
          setSpeedSummary('speedtest.net · отдача: ' + fmtSpeed(d.upload_mbps || 0) + ' Мбит/с', '');
          drawGraph(us, d.upload_mbps || 0, '--ul');
        }
        lastPhase = d.phase || '';
        if (d.done) break;
        if (++guard > 220) throw new Error('сервер не ответил вовремя');
      }
      if (gen !== speedState.gen) return null;
      if (d && d.error) throw new Error(d.error === 'timeout' ? 'сервер не успел завершить замер' : d.error);
      soundStop();
      stopGraphPulse();
      setGauge(0, 'done');
      var result = {
        time: Date.now(),
        download: Number(d.download_mbps) || 0,
        upload: Number(d.upload_mbps) || 0,
        ping: Number(d.ping_ms) || 0,
        jitter: Number(d.jitter_ms) || 0,
        dlPing: Number(d.ping_ms) || 0, dlJitter: 0,
        ulPing: Number(d.ping_ms) || 0, ulJitter: 0,
        durationMs: Math.round(performance.now() - t0),
        service: 'speedtest.net',
        download_samples: (d.download_samples || []).slice(),
        upload_samples: (d.upload_samples || []).slice()
      };
      var ip = speedState.ipInfo || {};
      var verdict = speedVerdict(result);
      lastSpeed = { result: result, ip: ip, server: d.server || null, verdict: verdict, time: result.time };
      renderSpeedResult(result, verdict);
      var srvName = d.server ? [d.server.name, d.server.sponsor].filter(Boolean).join(' · ') : 'speedtest.net';
      addHistory({
        kind: 'speed', service: 'speedtest.net', time: result.time,
        download: Math.round(result.download * 100) / 100,
        upload: Math.round(result.upload * 100) / 100,
        ping: Math.round(result.ping * 10) / 10,
        jitter: Math.round(result.jitter * 10) / 10,
        isp: ip.isp || ip.org || '', city: ip.cityRu || ip.city || '', ip: ip.ip || '',
        server: srvName,
        download_samples: (d.download_samples || []).slice(),
        upload_samples: (d.upload_samples || []).slice(),
        letter: verdict.letter, cls: verdict.cls, status: 'ok'
      });
      var msg = 'speedtest.net · ' + srvName + ': загрузка ' + fmtSpeed(result.download) + ' Мбит/с · отдача ' +
        fmtSpeed(result.upload) + ' Мбит/с · пинг ' + fmtMs(result.ping) + ' мс · оценка ' + verdict.letter;
      setSpeedSummary(msg, 'ok');
      return result;
    } catch (e) {
      if (gen === speedState.gen) {
        stopGraphPulse();
        soundStop();
        resetGauge();
        var em = e && e.message ? e.message : 'ошибка сети';
        setSpeedSummary('speedtest.net: не удалось выполнить тест — ' + em + '. Проверьте адрес сервера ANWSC(A) в настройках и повторите.', 'bad');
        if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'server', 'speedtest.net: тест скорости не выполнен', { context: em });
      }
      return null;
    }
  }
  (function () {
    var ob = $('#speedBtnOokla');
    if (ob) ob.addEventListener('click', function () {
      if (speedState.running) stopSpeedTest();
      else runOoklaTest();
    });
  })();

  var lastIpAt = 0;
  function loadIpInfo() {
    lastIpAt = Date.now();
    fetch(SPEED_BASE + '/backend/ip', { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('http');
      return r.json();
    }).then(function (j) {
      speedState.ipInfo = j;
      var parts = [];
      if (j.isp || j.org) parts.push(j.isp || j.org);
      if (j.cityRu || j.city) parts.push(j.cityRu || j.city);
      if (j.country) parts.push(j.country);
      if (j.ip) parts.push(j.ip);
      var html = '<span class="dot ok"></span><span><b>' + esc(parts.join(' · ') || 'Подключение определено') + '</b>';
      if (j.proxy) html += ' · <span class="warnText">VPN/прокси</span>';
      html += '</span>';
      $('#netInfo').innerHTML = html;
    }).catch(function () {
      $('#netInfo').innerHTML = '<span class="dot bad"></span><span>Не удалось определить подключение — проверьте интернет</span>';
    });
  }

  function loadServerInfo() {
    fetch(SPEED_BASE + '/backend/servers', { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('http');
      return r.json();
    }).then(function (list) {
      var s = Array.isArray(list) && list[0] ? list[0] : null;
      if (!s) return;
      speedState.server = s;
      $('#speedServer').textContent = [s.name, s.sponsor].filter(Boolean).join(' · ') || 'speedtest-ru.ru';
    }).catch(function () {});
  }

  // ---------------- share card / protocol / rating ----------------
  function protocolSections() {
    if (!lastSpeed) return null;
    var r = lastSpeed.result, v = lastSpeed.verdict, ip = lastSpeed.ip || {}, sv = lastSpeed.server || {};
    var d = new Date(lastSpeed.time);
    var tz = -d.getTimezoneOffset() / 60;
    var tzText = 'UTC' + (tz >= 0 ? '+' : '') + tz;
    return {
      when: d.toLocaleString('ru-RU'),
      sections: [
        { title: 'Замер', rows: [
          ['Дата и время', d.toLocaleString('ru-RU') + ' (' + tzText + ')'],
          ['Сервер', [sv.name, sv.sponsor].filter(Boolean).join(' · ') || 'speedtest-ru.ru'],
          ['Длительность', (r.durationMs / 1000).toFixed(1) + ' с']
        ] },
        { title: 'Скорость', rows: [
          ['Загрузка', fmtSpeed(r.download) + ' Мбит/с (4 потока, 15 с)'],
          ['Отдача', fmtSpeed(r.upload) + ' Мбит/с (3 потока, 15 с)'],
          ['Задержка в покое', fmtMs(r.ping) + ' мс'],
          ['Джиттер в покое', fmtMs(r.jitter) + ' мс'],
          ['Под нагрузкой (загрузка)', fmtMs(r.dlPing) + ' мс · джиттер ' + fmtMs(r.dlJitter) + ' мс'],
          ['Под нагрузкой (отдача)', fmtMs(r.ulPing) + ' мс · джиттер ' + fmtMs(r.ulJitter) + ' мс'],
          ['Рост задержки', fmtMs(v.rise) + ' мс']
        ] },
        { title: 'Подключение', rows: [
          ['Провайдер', ip.isp || ip.org || '—'],
          ['Город / страна', [ip.cityRu || ip.city, ip.country].filter(Boolean).join(', ') || '—'],
          ['IP-адрес', ip.ip || '—'],
          ['ASN', [ip.asn, ip.asName].filter(Boolean).join(' · ') || '—'],
          ['VPN / прокси', (ip.proxy || ip.hosting) ? 'да' : 'нет'],
          ['TLS до сервера', ip.tls || '—']
        ] },
        { title: 'Оценка', rows: [
          ['Оценка', v.letter + ' — ' + v.word]
        ] }
      ],
      verdictText: v.text
    };
  }
  function protocolBodyHtml(sections, verdictText) {
    return sections.map(function (sec) {
      return '<h3>' + esc(sec.title) + '</h3>' + sec.rows.map(function (r) {
        return '<div class="p-row"><span>' + esc(r[0]) + '</span><b>' + esc(r[1]) + '</b></div>';
      }).join('');
    }).join('') + '<p class="p-note"><b>Вывод:</b> ' + esc(verdictText) + '</p>';
  }
  function protocolText(data) {
    var out = ['ANWSC(A) — протокол замера скорости', ''];
    data.sections.forEach(function (sec) {
      out.push(sec.title.toUpperCase());
      sec.rows.forEach(function (r) { out.push(r[0] + ': ' + r[1]); });
      out.push('');
    });
    out.push('Вывод: ' + data.verdictText);
    return out.join('\n');
  }
  function protocolDoc(data) {
    return '<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>Протокол замера — ANWSC(A)</title><style>' +
      'body{font-family:-apple-system,"Segoe UI",Roboto,Arial,sans-serif;max-width:680px;margin:32px auto;padding:0 20px;color:#0e1b2e;font-size:14px;line-height:1.55}' +
      'h1{font-size:22px;margin:0 0 4px}h2{font-size:13px;color:#5d7190;font-weight:400;margin:0 0 22px}' +
      'h3{font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:#5d7190;margin:20px 0 6px}' +
      '.p-row{display:flex;justify-content:space-between;gap:16px;padding:5px 0;border-bottom:1px dashed #d8e2ef}.p-row span{color:#5d7190;flex:none}.p-row b{text-align:right;overflow-wrap:anywhere}' +
      '.p-note{color:#5d7190;font-size:13px;margin-top:16px}.foot{margin-top:26px;font-size:12px;color:#5d7190}' +
      '</style></head><body><h1>Протокол замера скорости</h1><h2>ANWSC(A) · ' + esc(data.when) + '</h2>' +
      protocolBodyHtml(data.sections, data.verdictText) +
      '<p class="foot">ANWSC(A) — скорость интернета, проверка хостов и сайтов, диагностика · speedtest-ru.ru</p></body></html>';
  }

  (function initProtocol() {
    var modal = $('#protocolModal');
    function close() { modal.hidden = true; }
    function open() {
      var data = protocolSections();
      if (!data) { toast('Сначала выполните тест скорости'); return; }
      $('#protocolContent').innerHTML = protocolBodyHtml(data.sections, data.verdictText);
      modal.hidden = false;
    }
    $('#protocolBtn').addEventListener('click', open);
    $('#protocolClose').addEventListener('click', close);
    modal.addEventListener('click', function (e) { if (e.target === modal) close(); });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !modal.hidden) close(); });
    $('#protocolPrint').addEventListener('click', function () {
      try { window.print(); } catch (e) {}
    });
    $('#protocolCopy').addEventListener('click', function () {
      var data = protocolSections();
      if (!data) return;
      copyText(protocolText(data)).then(function (ok) { toast(ok ? 'Текст протокола скопирован' : 'Не удалось скопировать'); });
    });
    $('#protocolSave').addEventListener('click', function () {
      var data = protocolSections();
      if (!data) return;
      saveBlob(new Blob([protocolDoc(data)], { type: 'text/html' }), 'nettools-protocol-' + fileStamp(new Date()) + '.html').then(function (res) {
        toast(res === 'ok' ? 'Протокол сохранён в «Загрузки»' : res === 'error' ? 'Не удалось сохранить' : 'Протокол скачивается…');
      });
    });
  })();

  function drawShareCard(r, v, ip, sv, time) {
    var W = 1080, H = 1350;
    var c = document.createElement('canvas');
    c.width = W; c.height = H;
    var x = c.getContext('2d');
    if (!x) return null;
    var FONT = '-apple-system, "Segoe UI", Roboto, Arial, sans-serif';
    var g = x.createLinearGradient(0, 0, W, H);
    g.addColorStop(0, '#071426'); g.addColorStop(0.55, '#0a1a33'); g.addColorStop(1, '#04101f');
    x.fillStyle = g; x.fillRect(0, 0, W, H);
    var rg = x.createRadialGradient(W * 0.85, H * 0.05, 0, W * 0.85, H * 0.05, W * 0.75);
    rg.addColorStop(0, 'rgba(47,224,160,.30)'); rg.addColorStop(1, 'rgba(47,224,160,0)');
    x.fillStyle = rg; x.fillRect(0, 0, W, H);
    var rg2 = x.createRadialGradient(W * 0.06, H * 0.95, 0, W * 0.06, H * 0.95, W * 0.7);
    rg2.addColorStop(0, 'rgba(176,123,255,.24)'); rg2.addColorStop(1, 'rgba(176,123,255,0)');
    x.fillStyle = rg2; x.fillRect(0, 0, W, H);

    x.textAlign = 'left'; x.textBaseline = 'alphabetic';
    x.fillStyle = '#eaf2ff';
    x.font = '800 56px ' + FONT;
    x.fillText('ANWSC(A)', 84, 132);
    x.fillStyle = '#8ea5c4';
    x.font = '600 26px ' + FONT;
    x.fillText('СКОРОСТЬ ИНТЕРНЕТА', 84, 180);

    var gcol = v.cls === 'bad' ? '#ff5c72' : v.cls === 'warn' ? '#f5b942' : '#2fe0a0';
    x.fillStyle = gcol;
    roundRect(x, W - 84 - 152, 82, 152, 152, 36); x.fill();
    x.fillStyle = '#04121f';
    x.font = '800 104px ' + FONT;
    x.textAlign = 'center'; x.textBaseline = 'middle';
    x.fillText(v.letter, W - 84 - 76, 82 + 80);
    x.textAlign = 'left'; x.textBaseline = 'alphabetic';

    var dl = fmtSpeed(r.download), ul = fmtSpeed(r.upload);
    x.fillStyle = '#8ea5c4'; x.font = '700 30px ' + FONT;
    x.fillText('ЗАГРУЗКА', 84, 330);
    x.fillStyle = '#2fe0a0'; x.font = '800 188px ' + FONT;
    x.fillText(dl, 80, 500);
    var dlW = x.measureText(dl).width;
    x.fillStyle = '#8ea5c4'; x.font = '600 38px ' + FONT;
    x.fillText('Мбит/с', 80 + dlW + 26, 500);

    x.fillStyle = '#8ea5c4'; x.font = '700 30px ' + FONT;
    x.fillText('ОТДАЧА', 84, 610);
    x.fillStyle = '#b07bff'; x.font = '800 148px ' + FONT;
    x.fillText(ul, 80, 752);
    var ulW = x.measureText(ul).width;
    x.fillStyle = '#8ea5c4'; x.font = '600 36px ' + FONT;
    x.fillText('Мбит/с', 80 + ulW + 22, 752);

    x.strokeStyle = 'rgba(142,165,196,.28)'; x.lineWidth = 2;
    x.beginPath(); x.moveTo(84, 820); x.lineTo(W - 84, 820); x.stroke();

    var loaded = Math.max(r.dlPing || 0, r.ulPing || 0);
    var cols = [
      ['ПИНГ', fmtMs(r.ping), 'мс'],
      ['ДЖИТТЕР', fmtMs(r.jitter), 'мс'],
      ['ПОД НАГРУЗКОЙ', fmtMs(loaded), 'мс']
    ];
    cols.forEach(function (col, i) {
      var cx = 84 + i * 316;
      x.fillStyle = '#8ea5c4'; x.font = '700 24px ' + FONT;
      x.fillText(col[0], cx, 884);
      x.fillStyle = '#eaf2ff'; x.font = '800 62px ' + FONT;
      x.fillText(col[1], cx, 952);
      var wv = x.measureText(col[1]).width;
      x.fillStyle = '#8ea5c4'; x.font = '600 26px ' + FONT;
      x.fillText(col[2], cx + wv + 10, 952);
    });

    x.fillStyle = gcol; x.font = '800 40px ' + FONT;
    x.fillText('Оценка ' + v.letter + ' — ' + v.word, 84, 1062);

    var prov = [ip.isp || ip.org || '', ip.cityRu || ip.city || ''].filter(Boolean).join(' · ');
    x.fillStyle = '#eaf2ff'; x.font = '600 32px ' + FONT;
    x.fillText(fitText(x, prov || 'ANWSC(A)', W - 168), 84, 1138);
    x.fillStyle = '#8ea5c4'; x.font = '500 28px ' + FONT;
    var when;
    try { when = new Date(time).toLocaleString('ru-RU', { day: '2-digit', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' }); }
    catch (e) { when = new Date(time).toLocaleString(); }
    x.fillText(when, 84, 1190);

    x.strokeStyle = 'rgba(142,165,196,.2)'; x.lineWidth = 2;
    x.beginPath(); x.moveTo(84, 1252); x.lineTo(W - 84, 1252); x.stroke();
    x.fillStyle = '#8ea5c4'; x.font = '600 26px ' + FONT;
    x.fillText('speedtest-ru.ru · ANWSC(A)', 84, 1308);
    return c;
  }

  $('#shareCardBtn').addEventListener('click', function () {
    if (!lastSpeed) { toast('Сначала выполните тест скорости'); return; }
    var c = drawShareCard(lastSpeed.result, lastSpeed.verdict, lastSpeed.ip || {}, lastSpeed.server || null, lastSpeed.time);
    if (!c) { toast('Не удалось нарисовать карточку'); return; }
    c.toBlob(function (blob) {
      if (!blob) { toast('Не удалось нарисовать карточку'); return; }
      var name = 'nettools-speed-' + fileStamp(new Date()) + '.png';
      if (!IS_ANDROID && navigator.canShare && typeof File === 'function') {
        try {
          var file = new File([blob], name, { type: 'image/png' });
          if (navigator.canShare({ files: [file] })) {
            navigator.share({ files: [file], title: 'Скорость интернета', text: 'Замер ANWSC(A)' }).catch(function () {
              saveBlob(blob, name).then(function (res) { toast(res === 'ok' ? 'Карточка сохранена' : 'Карточка скачивается…'); });
            });
            return;
          }
        } catch (e) {}
      }
      saveBlob(blob, name).then(function (res) {
        toast(res === 'ok' ? 'Карточка сохранена в «Загрузки»' : res === 'error' ? 'Не удалось сохранить карточку' : 'Карточка скачивается…');
      });
    }, 'image/png');
  });

  $('#rateToggle').addEventListener('click', function () {
    var box = $('#rateBox');
    box.hidden = !box.hidden;
    $('#rateToggle').textContent = box.hidden ? 'Оценить провайдера' : 'Скрыть оценку';
  });
  $$('#rateStars button').forEach(function (b) {
    b.addEventListener('click', function () {
      rateState.stars = Number(b.dataset.star) || 0;
      $$('#rateStars button').forEach(function (x) {
        x.classList.toggle('on', Number(x.dataset.star) <= rateState.stars);
      });
    });
  });
  $('#rateSend').addEventListener('click', async function () {
    if (rateState.sent) { toast('Оценка уже отправлена'); return; }
    if (rateState.stars < 1) { toast('Выберите оценку от 1 до 5'); return; }
    var btn = $('#rateSend');
    var st = $('#rateStatus');
    btn.disabled = true;
    st.textContent = 'Отправляем…';
    try {
      var resp = await speedPost('/backend/rate', {
        clientId: getClientId(), stars: rateState.stars, comment: $('#rateComment').value.trim().slice(0, 300)
      }, 12000);
      if (resp && resp.ok) {
        rateState.sent = true;
        st.textContent = 'Спасибо! Оценка отправлена.';
        st.className = 'small tone-ok';
        $('#rateToggle').textContent = 'Оценка отправлена';
      } else {
        st.textContent = 'Сервис не принял оценку. Попробуйте позже.';
      }
    } catch (e) {
      st.textContent = 'Не удалось отправить оценку — проверьте интернет.';
    }
    btn.disabled = false;
  });

  // ---------------- check-host ----------------
  var CHECK = {
    type: 'ping', count: 5, running: false, gen: 0, reqId: '', link: '', raw: '', query: '', port: '80',
    nodeList: [], selected: [], nodesAll: null, nodesLoaded: false, nodesLoading: false, preset: 'auto',
    resultsParsed: {}, answered: 0
  };

  function syncCheckPills() {
    $$('#typePills .pill').forEach(function (b) { b.classList.toggle('active', b.dataset.type === CHECK.type); });
    $$('#nodePills .pill').forEach(function (b) { b.classList.toggle('active', Number(b.dataset.nodes) === CHECK.count); });
  }
  $$('#typePills .pill').forEach(function (b) {
    b.addEventListener('click', function () {
      if (CHECK.running) return;
      CHECK.type = b.dataset.type;
      syncCheckPills();
      $('#portRow').hidden = !(CHECK.type === 'tcp' || CHECK.type === 'udp');
    });
  });
  $$('#nodePills .pill').forEach(function (b) {
    b.addEventListener('click', function () {
      if (CHECK.running) return;
      CHECK.count = Number(b.dataset.nodes);
      syncCheckPills();
      updateNodesSummary();
    });
  });

  // ---------------- node picker ----------------
  var NODE_REGIONS = [
    ['auto', 'Авто', null],
    ['ru', 'Россия и СНГ', ['ru', 'by', 'kz', 'ua', 'md', 'am', 'az', 'ge', 'uz', 'kg', 'tj', 'tm']],
    ['eu', 'Европа', ['gb', 'de', 'fr', 'nl', 'se', 'fi', 'no', 'dk', 'pl', 'cz', 'sk', 'hu', 'at', 'ch', 'be', 'lu', 'ie', 'pt', 'es', 'it', 'gr', 'ro', 'bg', 'rs', 'hr', 'si', 'ee', 'lv', 'lt', 'is', 'cy', 'mt', 'al', 'ba', 'mk', 'me', 'tr']],
    ['asia', 'Азия', ['cn', 'jp', 'kr', 'in', 'sg', 'hk', 'tw', 'th', 'vn', 'my', 'id', 'ph', 'pk', 'bd', 'lk', 'mn', 'ae', 'il', 'sa', 'qa', 'kw', 'om', 'bh', 'jo', 'lb', 'iq', 'ir']],
    ['na', 'Америка', ['us', 'ca', 'mx', 'br', 'ar', 'cl', 'co', 'pe', 've', 'ec', 'uy', 'py', 'bo', 'cr', 'pa', 'gt', 'do', 'pr', 'cu', 'jm', 'tt', 'hn', 'sv', 'ni']]
  ];

  function findNode(key) {
    var arr = CHECK.nodesAll || [];
    for (var i = 0; i < arr.length; i++) if (arr[i].key === key) return arr[i];
    return null;
  }

  function updateNodesSummary() {
    var sum = $('#nodesSummary');
    if (!sum) return;
    var sel = CHECK.selected;
    if (!sel.length) {
      sum.textContent = 'Автоматически: любые узлы check-host.net (' + CHECK.count + ')';
    } else {
      var names = sel.map(function (k) {
        var n = findNode(k);
        return n ? (n.city || n.cc.toUpperCase()) : '';
      }).filter(Boolean);
      var shown = names.slice(0, 4).join(', ') + (names.length > 4 ? ' и ещё ' + (names.length - 4) : '');
      sum.textContent = 'Выбрано ' + sel.length + ': ' + shown;
    }
    $$('#nodePresets .pill').forEach(function (b) {
      b.classList.toggle('active', b.dataset.preset === CHECK.preset);
    });
  }

  function renderPresets() {
    var box = $('#nodePresets');
    if (!box) return;
    box.innerHTML = NODE_REGIONS.map(function (r) {
      return '<button class="pill" type="button" data-preset="' + r[0] + '">' + esc(r[1]) + '</button>';
    }).join('');
    $$('#nodePresets .pill').forEach(function (b) {
      b.addEventListener('click', function () {
        if (CHECK.running) return;
        var id = b.dataset.preset;
        CHECK.preset = id;
        if (id === 'auto') {
          CHECK.selected = [];
        } else {
          var reg = null;
          for (var i = 0; i < NODE_REGIONS.length; i++) if (NODE_REGIONS[i][0] === id) reg = NODE_REGIONS[i];
          if (!reg || !reg[2]) return;
          var list = (CHECK.nodesAll || []).filter(function (n) { return reg[2].indexOf(n.cc) >= 0; });
          if (!list.length) { toast('В этом регионе нет узлов проверки'); return; }
          CHECK.selected = list.slice(0, 20).map(function (n) { return n.key; });
          if (list.length > 20) toast('Выбрано 20 из ' + list.length + ' узлов региона');
        }
        renderNodes();
        updateNodesSummary();
      });
    });
  }

  function renderNodes() {
    var box = $('#nodeList');
    if (!box) return;
    var all = CHECK.nodesAll || [];
    if (!all.length) { box.innerHTML = '<div class="muted small" style="padding:12px">Список узлов пуст</div>'; return; }
    var sel = CHECK.selected;
    var html = '';
    var lastCountry = null;
    all.forEach(function (n) {
      if (n.country !== lastCountry) {
        html += '<div class="node-group-title">' + esc(n.country) + ' · ' + esc((n.cc || '').toUpperCase()) + '</div>';
        lastCountry = n.country;
      }
      var idx = sel.indexOf(n.key);
      html += '<label class="node-row' + (idx >= 0 ? ' checked' : '') + '"><input type="checkbox" data-key="' + esc(n.key) + '"' + (idx >= 0 ? ' checked' : '') + '>' +
        '<b>' + esc(n.city || n.key.split('.')[0]) + '</b><span class="node-asn">' + esc(n.asn || '') + '</span></label>';
    });
    box.innerHTML = html;
  }

  function loadNodes() {
    if (CHECK.nodesLoaded || CHECK.nodesLoading) return;
    CHECK.nodesLoading = true;
    apiGetCheck(CHECK_BASE + '/nodes/hosts').then(function (j) {
      CHECK.nodesLoading = false;
      var raw = j && j.nodes ? j.nodes : null;
      if (!raw || typeof raw !== 'object') throw new Error('bad');
      var arr = Object.keys(raw).map(function (k) {
        var n = raw[k] || {};
        var loc = Array.isArray(n.location) ? n.location : [];
        return { key: k, cc: String(loc[0] || '').toLowerCase(), country: String(loc[1] || ''), city: String(loc[2] || ''), ip: n.ip || '', asn: n.asn || '' };
      }).filter(function (n) { return n.country; });
      arr.sort(function (a, b) { return a.country.localeCompare(b.country, 'ru') || a.city.localeCompare(b.city, 'ru'); });
      if (!arr.length) throw new Error('empty');
      CHECK.nodesAll = arr;
      CHECK.nodesLoaded = true;
      renderNodes();
      updateNodesSummary();
    }).catch(function () {
      CHECK.nodesLoading = false;
      $('#nodeList').innerHTML = '<div class="muted small" style="padding:12px">Не удалось загрузить список узлов — будет использован автоматический выбор.</div>';
    });
  }

  (function initNodes() {
    var toggle = $('#nodesToggle');
    if (!toggle) return;
    renderPresets();
    updateNodesSummary();
    toggle.addEventListener('click', function () {
      var panel = $('#nodesPanel');
      panel.hidden = !panel.hidden;
      toggle.textContent = panel.hidden ? 'выбрать узлы ▾' : 'скрыть узлы ▴';
      if (!panel.hidden) loadNodes();
    });
    $('#nodeList').addEventListener('change', function (e) {
      var cb = e.target;
      if (!cb || cb.type !== 'checkbox') return;
      if (CHECK.running) { cb.checked = !cb.checked; return; }
      var key = cb.dataset.key;
      var i = CHECK.selected.indexOf(key);
      if (cb.checked) {
        if (CHECK.selected.length >= 20) { cb.checked = false; toast('Можно выбрать не больше 20 узлов'); return; }
        if (i < 0) CHECK.selected.push(key);
      } else if (i >= 0) {
        CHECK.selected.splice(i, 1);
      }
      CHECK.preset = '';
      cb.parentNode.classList.toggle('checked', cb.checked);
      updateNodesSummary();
    });
  })();

  function hasPort(s) {
    if (s.charAt(0) === '[') return /^\[.*\]:\d{1,5}$/.test(s);
    var first = s.indexOf(':');
    var last = s.lastIndexOf(':');
    if (first < 0 || first !== last) return false;
    return /^\d{1,5}$/.test(s.slice(last + 1));
  }
  function stripScheme(s) { return s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ''); }
  function queryHost(raw, type, port) {
    var s = String(raw || '').trim();
    if (!s) return '';
    if (type === 'tcp' || type === 'udp') {
      s = stripScheme(s);
      var slash = s.indexOf('/'); if (slash >= 0) s = s.slice(0, slash);
      var q = s.indexOf('?'); if (q >= 0) s = s.slice(0, q);
      if (!hasPort(s)) s = s + ':' + port;
      return s;
    }
    if (type === 'http') {
      if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
      return s;
    }
    s = stripScheme(s);
    var sl = s.indexOf('/'); if (sl >= 0) s = s.slice(0, sl);
    var qq = s.indexOf('?'); if (qq >= 0) s = s.slice(0, qq);
    var h = s.indexOf('#'); if (h >= 0) s = s.slice(0, h);
    return s;
  }

  function checkErrorText(code) {
    var c = String(code || '').toLowerCase();
    if (c === 'limit_exceeded') return 'Сервис ограничил частоту запросов. Подождите минуту и повторите.';
    if (c === 'invalid_host') return 'Некорректный хост или URL. Проверьте адрес.';
    if (c === 'invalid_port') return 'Некорректный порт. Укажите число от 1 до 65535.';
    if (c === 'blacklisted') return 'Этот адрес запрещён для проверки сервисом.';
    if (c === 'no_proxy' || (c === 'network' && !IS_ANDROID)) {
      return 'В браузере проверки check-host.net идут через локальный сервер: запустите «./nettools-server» (Rust) и откройте http://localhost:8080. В Android-приложении работает напрямую.';
    }
    if (c === 'network') return 'Нет связи с check-host.net. Проверьте интернет и повторите.';
    if (c === 'bad_response') return 'Сервис вернул неожиданный ответ. Попробуйте ещё раз.';
    return 'Ошибка сервиса: ' + code;
  }

  function apiGetCheck(url) {
    if (IS_ANDROID) {
      try {
        var raw = window.NetKit.request('GET', url, '', '');
        var r = JSON.parse(raw);
        if (r.error) return Promise.reject(new Error(r.error));
        var body = String(r.body || '').trim();
        if (body.charAt(0) !== '{') return Promise.reject(new Error('bad_response'));
        return Promise.resolve(JSON.parse(body));
      } catch (e) {
        return Promise.reject(e);
      }
    }
    return fetch('/proxy?url=' + encodeURIComponent(url), { cache: 'no-store' }).then(function (resp) {
      if (!resp.ok) throw new Error('no_proxy');
      return resp.json();
    }).catch(function (err) {
      if (err && err.message === 'no_proxy') throw err;
      return fetch(url, { cache: 'no-store' }).then(function (resp) {
        if (!resp.ok) throw new Error('network');
        return resp.json();
      }).catch(function () { throw new Error('no_proxy'); });
    });
  }

  function pendingCheck() {
    return { pending: true, status: 'info', headline: 'ожидание ответа…', lines: [] };
  }
  function checkBad(headline) {
    return { pending: false, status: 'bad', headline: headline, lines: [] };
  }
  function firstArray(arr) {
    if (!Array.isArray(arr) || !arr.length) return null;
    return Array.isArray(arr[0]) ? arr[0] : null;
  }

  function parsePing(root, key) {
    var arr = root[key];
    if (!Array.isArray(arr) || !arr.length) return pendingCheck();
    var pings = firstArray(arr);
    if (!pings) {
      if (arr[0] === null || arr[0] === undefined) return checkBad('не удалось разрешить имя');
      return pendingCheck();
    }
    if (!pings.length) return pendingCheck();
    if (pings.length === 1 && pings[0] === null) return checkBad('не удалось разрешить имя');
    var ok = 0, timeout = 0, malformed = 0, min = Infinity, max = 0, sum = 0, ip = '';
    var lines = [];
    pings.forEach(function (p, i) {
      if (!Array.isArray(p)) return;
      var st = String(p[0] == null ? '' : p[0]);
      if (st.toUpperCase() === 'OK') {
        var t = Number(p[1]);
        if (!isFinite(t)) { malformed++; lines.push('№' + (i + 1) + ': некорректный ответ'); return; }
        var ms = t * 1000;
        ok++; sum += ms; min = Math.min(min, ms); max = Math.max(max, ms);
        var rowIp = p.length > 2 && p[2] ? String(p[2]) : '';
        if (!ip && rowIp) ip = rowIp;
        lines.push('№' + (i + 1) + ': ' + fmtMs(ms) + ' мс' + (rowIp ? ' · ' + rowIp : ''));
      } else if (st.toUpperCase() === 'TIMEOUT') {
        timeout++;
        lines.push('№' + (i + 1) + ': таймаут');
      } else {
        malformed++;
        lines.push('№' + (i + 1) + ': ' + (st || 'нет ответа'));
      }
    });
    var total = ok + timeout + malformed;
    if (!total) return pendingCheck();
    if (!ok) return { pending: false, status: 'bad', headline: 'нет ответа: ' + total + ' из ' + total, lines: lines };
    var bad = timeout + malformed;
    var status = bad === 0 ? 'ok' : (ok >= 2 && bad <= 2 ? 'warn' : 'bad');
    var out = ['минимум ' + fmtMs(min) + ' мс · максимум ' + fmtMs(max) + ' мс'].concat(lines);
    if (ip && !out.some(function (x) { return x.indexOf(ip) >= 0; })) out.push('адрес: ' + ip);
    return { pending: false, status: status, headline: 'средний ' + fmtMs(sum / ok) + ' мс · потери ' + bad + ' из ' + total, lines: out };
  }

  function parseHttp(root, key) {
    var arr = root[key];
    if (!Array.isArray(arr) || !arr.length) return pendingCheck();
    var d = firstArray(arr);
    if (!d) {
      if (arr[0] === null || arr[0] === undefined) return checkBad('нет данных от узла');
      return pendingCheck();
    }
    if (!d.length) return pendingCheck();
    var ok = Number(d[0]) || 0;
    var t = Number(d[1]);
    var msg = d[2] == null ? '' : String(d[2]);
    var code = d[3] == null ? '' : String(d[3]);
    var ip = d[4] == null ? '' : String(d[4]);
    var hasT = isFinite(t);
    if (!code && !msg && !hasT && !ok) return pendingCheck();
    var lines = [];
    if (msg) lines.push('ответ: ' + msg);
    if (ip) lines.push('адрес: ' + ip);
    if (hasT) lines.push('время: ' + fmtSec(t) + ' мс');
    if (code) return { pending: false, status: ok === 1 ? 'ok' : 'bad', headline: 'код ' + code + (hasT ? ' · ' + fmtSec(t) + ' мс' : ''), lines: lines };
    return { pending: false, status: 'bad', headline: 'ошибка: ' + (msg || 'нет ответа'), lines: lines };
  }

  function objectAt(arr) {
    var first = arr[0];
    if (Array.isArray(first)) first = first[0];
    if (first && typeof first === 'object') return first;
    return null;
  }
  function parseTcp(root, key) {
    var arr = root[key];
    if (!Array.isArray(arr) || !arr.length) return pendingCheck();
    var o = objectAt(arr);
    if (!o) return pendingCheck();
    if (o.error) return checkBad('ошибка: ' + String(o.error));
    var t = Number(o.time);
    var addr = o.address ? String(o.address) : '';
    if (!isFinite(t) && !addr) return pendingCheck();
    return { pending: false, status: 'ok', headline: 'подключение за ' + fmtSec(t) + ' мс', lines: addr ? ['адрес: ' + addr] : [] };
  }
  function parseUdp(root, key) {
    var arr = root[key];
    if (!Array.isArray(arr) || !arr.length) return pendingCheck();
    var o = objectAt(arr);
    if (!o) return pendingCheck();
    if (o.error) return checkBad('ошибка: ' + String(o.error));
    var addr = o.address ? String(o.address) : '';
    var t = Number(o.time);
    var timeout = (Number(o.timeout) === 1) || (o.timeout != null && o.timeout !== false && (o.time == null && !isFinite(t)));
    if (timeout) return { pending: false, status: 'warn', headline: 'ответа нет (UDP не гарантирует ответ)', lines: addr ? ['адрес: ' + addr] : [] };
    if (!isFinite(t) && !addr) return pendingCheck();
    return { pending: false, status: 'ok', headline: 'датаграмма отправлена · ' + fmtSec(t) + ' мс', lines: addr ? ['адрес: ' + addr] : [] };
  }
  function parseDns(root, key) {
    var arr = root[key];
    if (!Array.isArray(arr) || !arr.length) return pendingCheck();
    var o = objectAt(arr);
    if (!o) return pendingCheck();
    if (o.error) return checkBad('ошибка: ' + String(o.error));
    var a = Array.isArray(o.A) ? o.A : [];
    var aaaa = Array.isArray(o.AAAA) ? o.AAAA : [];
    var ttl = o.TTL == null ? '—' : String(o.TTL);
    if (!a.length && !aaaa.length) {
      if (!('A' in o) && !('AAAA' in o) && !('TTL' in o)) return pendingCheck();
      return { pending: false, status: 'warn', headline: 'домен не разрешается на этом узле', lines: [] };
    }
    var lines = [];
    if (a.length) lines.push('IPv4: ' + a.slice(0, 4).join(', ') + (a.length > 4 ? ' и ещё ' + (a.length - 4) : ''));
    if (aaaa.length) lines.push('IPv6: ' + aaaa.slice(0, 3).join(', ') + (aaaa.length > 3 ? ' и ещё ' + (aaaa.length - 3) : ''));
    lines.push('TTL: ' + ttl);
    return { pending: false, status: 'ok', headline: 'A: ' + a.length + ' · AAAA: ' + aaaa.length + ' · TTL: ' + ttl, lines: lines };
  }
  function parseCheck(type, root, key) {
    try {
      if (type === 'ping') return parsePing(root, key);
      if (type === 'http') return parseHttp(root, key);
      if (type === 'tcp') return parseTcp(root, key);
      if (type === 'udp') return parseUdp(root, key);
      if (type === 'dns') return parseDns(root, key);
    } catch (e) {}
    return checkBad('не удалось разобрать ответ');
  }

  function statusVar(st) {
    if (st === 'ok') return 'var(--ok)';
    if (st === 'warn') return 'var(--warn)';
    if (st === 'bad') return 'var(--bad)';
    return 'var(--ping)';
  }
  function statusName(st) {
    if (st === 'ok') return 'ok';
    if (st === 'warn') return 'warn';
    if (st === 'bad') return 'bad';
    return '';
  }

  function renderCheckResults(list, parsed) {
    $('#results').innerHTML = list.map(function (n) {
      var r = parsed[n.key] || pendingCheck();
      var st = r.pending ? 'pending' : statusClass(r.status);
      var title = n.key.split('.')[0].toUpperCase() + ' · ' + (n.cc || '').toUpperCase() +
        (n.country ? ' · ' + n.country : '') + (n.city ? ', ' + n.city : '') +
        (n.asn ? ' · ' + n.asn : '');
      return '<div class="result ' + st + '"><div class="result-head"><span class="dot" style="background:' + statusVar(r.pending ? 'pending' : r.status) +
        '"></span><div class="result-name">' + esc(title) + '</div><span class="result-badge">' + statusLabel(st) + '</span></div><div class="result-main">' + esc(r.headline) + '</div>' +
        (r.lines && r.lines.length ? '<div class="result-lines">' + r.lines.map(esc).join('<br>') + '</div>' : '') + '</div>';
    }).join('');
  }

  function renderCheckStats(list, parsed) {
    var ok = 0, warn = 0, bad = 0, pending = 0, answered = 0;
    list.forEach(function (n) {
      var r = parsed[n.key];
      if (!r || r.pending) { pending++; return; }
      answered++;
      if (r.status === 'ok') ok++;
      else if (r.status === 'warn') warn++;
      else if (r.status === 'bad') bad++;
    });
    var box = $('#checkStats');
    box.hidden = false;
    box.innerHTML = statHtml('Всего', list.length, 'info') + statHtml('Ответили', answered, '') +
      statHtml('Без замечаний', ok, 'ok') + statHtml('Внимание', warn, 'warn') + statHtml('Ошибки', bad, 'bad') +
      (pending ? statHtml('Ожидают', pending, 'info') : '');
  }

  function buildCheckReport() {
    var lines = [];
    lines.push('ANWSC(A) — отчёт проверки ' + typeTitle(CHECK.type));
    lines.push('Запрос: ' + CHECK.query);
    lines.push('Узлов запрошено: ' + (CHECK.nodeList.length || CHECK.count));
    if (CHECK.link) lines.push('Ссылка: ' + CHECK.link);
    lines.push('Дата: ' + fmtTime(Date.now()));
    lines.push('');
    var parsed = CHECK.resultsParsed || {};
    var list = CHECK.nodeList || [];
    var ok = 0, warn = 0, bad = 0, pending = 0;
    list.forEach(function (n) {
      var r = parsed[n.key];
      if (!r || r.pending) { pending++; return; }
      if (r.status === 'ok') ok++;
      else if (r.status === 'warn') warn++;
      else if (r.status === 'bad') bad++;
    });
    lines.push('Итог: ответили ' + (ok + warn + bad) + ' из ' + list.length + ' · без замечаний: ' + ok +
      ' · внимание: ' + warn + ' · ошибки: ' + bad + (pending ? ' · ожидают: ' + pending : ''));
    lines.push('');
    list.forEach(function (n, i) {
      var r = parsed[n.key] || { pending: true, status: 'pending', headline: 'нет ответа (ожидание)', lines: [] };
      var name = n.key.split('.')[0].toUpperCase() + ' · ' + [n.country, n.city].filter(Boolean).join(', ') + (n.cc ? ' (' + n.cc.toUpperCase() + ')' : '') +
        (n.ip ? ' · ' + n.ip : '') + (n.asn ? ' · ' + n.asn : '');
      lines.push('[' + (i + 1) + '/' + list.length + '] ' + name);
      lines.push('  ' + statusWord(r.pending ? 'pending' : r.status) + ': ' + r.headline);
      (r.lines || []).forEach(function (l) { lines.push('    ' + l); });
      lines.push('');
    });
    return lines.join('\n').trim() + '\n';
  }

  function setCheckSummary(text, cls) {
    var el = $('#checkSummary');
    el.textContent = text;
    el.className = 'status' + (cls ? ' ' + cls : '');
  }

  function finishCheckUi() {
    CHECK.running = false;
    $('#checkBtn').textContent = 'ПРОВЕРИТЬ';
    $('#checkBtn').classList.remove('stop');
    $('#checkSpinner').hidden = true;
  }

  function stopCheck() {
    if (!CHECK.running) return;
    CHECK.gen++;
    finishCheckUi();
    setCheckSummary('Остановлено.', '');
  }

  async function pollCheck(gen, list) {
    var deadline = Date.now() + 45000;
    while (gen === CHECK.gen) {
      var last = null;
      try { last = await apiGetCheck(CHECK_BASE + '/check-result/' + CHECK.reqId); } catch (e) {}
      if (gen !== CHECK.gen) return;
      var parsed = {}, answered = 0, ok = 0, warn = 0, bad = 0;
      list.forEach(function (n) {
        var nr = (last ? parseCheck(CHECK.type, last, n.key) : null) || pendingCheck();
        parsed[n.key] = nr;
        if (!nr.pending) {
          answered++;
          if (nr.status === 'ok') ok++;
          else if (nr.status === 'warn') warn++;
          else if (nr.status === 'bad') bad++;
        }
      });
      CHECK.resultsParsed = parsed;
      CHECK.answered = answered;
      renderCheckResults(list, parsed);
      renderCheckStats(list, parsed);
      if (answered >= list.length || Date.now() >= deadline) {
        finishCheckUi();
        var status = bad > 0 ? 'bad' : (warn > 0 ? 'warn' : (answered > 0 ? 'ok' : 'bad'));
        updateHistoryHost(CHECK.reqId, answered, list.length, status);
        if (answered < list.length) {
          setCheckSummary('Проверка завершена не по всем узлам: ответили ' + answered + ' из ' + list.length, answered === 0 ? 'bad' : 'warn');
        } else {
          var text = 'Готово: ответили ' + answered + ' из ' + list.length;
          if (bad > 0) text += ' · с ошибками: ' + bad;
          else if (warn > 0) text += ' · с замечаниями: ' + warn;
          setCheckSummary(text, statusName(status));
        }
        return;
      }
      setCheckSummary('Проверяем… ответили ' + answered + ' из ' + list.length + (bad > 0 ? ' · с ошибками: ' + bad : ''), '');
      await sleep(1500);
    }
  }

  async function startCheck() {
    if (CHECK.running) return;
    var raw = $('#hostInput').value.trim();
    if (!raw) { toast('Введите хост или URL'); return; }
    var portText = $('#portInput').value.trim() || '80';
    var cleaned = stripScheme(raw);
    var slash = cleaned.indexOf('/'); if (slash >= 0) cleaned = cleaned.slice(0, slash);
    var q = cleaned.indexOf('?'); if (q >= 0) cleaned = cleaned.slice(0, q);
    var explicitPort = hasPort(cleaned);
    if ((CHECK.type === 'tcp' || CHECK.type === 'udp') && !explicitPort) {
      var p = Number(portText);
      if (!/^\d+$/.test(portText) || p < 1 || p > 65535) { toast('Порт должен быть числом от 1 до 65535'); return; }
    }
    var query = queryHost(raw, CHECK.type, portText);
    if (!query) { toast('Введите хост или URL'); return; }
    var reqType = CHECK.type;
    var reqNodes = CHECK.count;
    var gen = ++CHECK.gen;
    CHECK.running = true;
    CHECK.reqId = ''; CHECK.link = '';
    CHECK.raw = raw; CHECK.query = query; CHECK.port = portText;
    $('#checkBtn').textContent = 'ОСТАНОВИТЬ';
    $('#checkBtn').classList.add('stop');
    $('#checkSpinner').hidden = false;
    setCheckSummary('Отправляем запрос на check-host.net…', '');
    $('#results').innerHTML = '';
    $('#reportCard').hidden = true;
    $('#checkStats').hidden = true;
    $('#checkStats').innerHTML = '';
    CHECK.resultsParsed = {};
    CHECK.answered = 0;
    CHECK.nodeList = [];
    try {
      var sel = CHECK.selected.slice(0, 20);
      var nodeParam = sel.map(function (k) { return '&node=' + encodeURIComponent(k); }).join('');
      var url = CHECK_BASE + '/check-' + reqType + '?host=' + encodeURIComponent(query) + '&max_nodes=' + (sel.length || reqNodes) + nodeParam;
      var j = await apiGetCheck(url);
      if (gen !== CHECK.gen) return;
      if (j.error) throw new Error(j.error);
      if (!j.ok || !j.request_id) throw new Error('bad_response');
      CHECK.reqId = j.request_id;
      CHECK.link = j.permanent_link || ('https://check-host.net/check-report/' + j.request_id);
      var nodesRaw = j.nodes || {};
      var list = Object.keys(nodesRaw).map(function (key) {
        var a = nodesRaw[key] || [];
        return { key: key, cc: a[0] || '', country: a[1] || '', city: a[2] || '', ip: a[3] || '', asn: a[4] || '' };
      }).sort(function (a, b) {
        return String(a.country).localeCompare(String(b.country)) || String(a.city).localeCompare(String(b.city));
      });
      CHECK.nodeList = list;
      addHistory({
        kind: 'host', time: Date.now(), type: reqType, input: raw, host: query, port: portText,
        nodes: String(sel.length || reqNodes), reqId: CHECK.reqId, link: CHECK.link, ok: 0, total: list.length, status: ''
      });
      $('#reportCard').hidden = false;
      $('#reportLink').textContent = CHECK.link;
      $('#reportOpen').href = CHECK.link;
      renderCheckResults(list, {});
      setCheckSummary('Проверяем… ответили 0 из ' + list.length, '');
      await pollCheck(gen, list);
    } catch (e) {
      if (gen !== CHECK.gen) return;
      finishCheckUi();
      setCheckSummary('Не удалось запустить проверку: ' + checkErrorText(e && e.message ? e.message : 'network'), 'bad');
      toast('Ошибка проверки');
    }
  }
  $('#checkBtn').addEventListener('click', function () {
    if (CHECK.running) stopCheck();
    else startCheck();
  });
  $('#hostInput').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); startCheck(); }
  });
  $('#portInput').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); startCheck(); }
  });

  $('#reportCopy').addEventListener('click', function () {
    if (!CHECK.link) return;
    copyText(CHECK.link).then(function (ok) { toast(ok ? 'Ссылка скопирована' : 'Не удалось скопировать'); });
  });
  $('#reportText').addEventListener('click', function () {
    if (!CHECK.link) { toast('Сначала выполните проверку'); return; }
    copyText(buildCheckReport()).then(function (ok) { toast(ok ? 'Полный отчёт скопирован' : 'Не удалось скопировать'); });
  });
  $('#reportShare').addEventListener('click', function () {
    if (!CHECK.link) return;
    var text = buildCheckReport();
    if (navigator.share) {
      navigator.share({ title: 'Отчёт проверки ' + typeTitle(CHECK.type) + ' ' + CHECK.query, text: text }).catch(function () {});
    } else {
      copyText(text).then(function (ok) { toast(ok ? 'Полный отчёт скопирован' : 'Не удалось скопировать'); });
    }
  });

  // ---------------- diagnostics tab ----------------
  var diagState = { running: false };
  function setDiagStatus(text, cls) {
    var el = $('#diagStatus');
    if (!el) return;
    el.textContent = text;
    el.className = 'status' + (cls ? ' ' + cls : '');
  }
  function renderDiag(items) {
    renderItemList('#diagList', items);
    var D = window.NetToolsDiag;
    if (!D) return;
    var s = D.summary(items);
    var done = s.total - s.pending;
    $('#diagProgress').style.width = Math.round(100 * done / Math.max(1, s.total)) + '%';
    var stats = $('#diagStats');
    stats.hidden = false;
    stats.innerHTML = statHtml('Проверок', s.total, 'info') + statHtml('Без замечаний', s.ok, 'ok') +
      statHtml('Внимание', s.warn, 'warn') + statHtml('Проблемы', s.bad, 'bad') + statHtml('Инфо', s.info, 'info');
  }
  function finishDiagUi() {
    var btn = $('#diagBtn');
    btn.textContent = 'ЗАПУСТИТЬ ДИАГНОСТИКУ';
    btn.classList.remove('stop');
    $('#diagSpinner').hidden = true;
  }
  async function runDiag() {
    if (diagState.running) return;
    var D = window.NetToolsDiag;
    if (!D) { toast('Модуль диагностики не загрузился'); return; }
    diagState.running = true;
    var btn = $('#diagBtn');
    btn.textContent = 'ОСТАНОВИТЬ';
    btn.classList.add('stop');
    $('#diagSpinner').hidden = false;
    $('#diagProgress').style.width = '0%';
    $('#diagStats').hidden = true;
    $('#diagList').innerHTML = '';
    setDiagStatus('Диагностика запущена: сначала быстрые проверки, затем нагрузочные тесты…', '');
    var items = [];
    try {
      items = await D.run(function (list) {
        items = list;
        if (!diagState.running) return;
        renderDiag(list);
        if (D.summary && window.NetToolsDiag) {
          var s = D.summary(list);
          setDiagStatus('Выполнено ' + (s.total - s.pending) + ' из ' + s.total + ' проверок…', '');
        }
      });
    } catch (e) {}
    if (!diagState.running) return;
    diagState.running = false;
    finishDiagUi();
    if (items && items.length) renderDiag(items);
    var sm = D.summary(items || []);
    if (sm.pending === sm.total) { setDiagStatus('Диагностика остановлена.', ''); return; }
    var text = 'Готово: проверок ' + sm.total + ' · без замечаний: ' + sm.ok + ' · внимание: ' + sm.warn +
      ' · проблемы: ' + sm.bad + ' · инфо: ' + sm.info;
    setDiagStatus(text, sm.bad ? 'bad' : sm.warn ? 'warn' : 'ok');
  }
  function stopDiag() {
    if (!diagState.running) return;
    diagState.running = false;
    try { window.NetToolsDiag.stop(); } catch (e) {}
    finishDiagUi();
    setDiagStatus('Диагностика остановлена.', '');
  }
  $('#diagBtn').addEventListener('click', function () {
    if (diagState.running) stopDiag();
    else runDiag();
  });

  // ---------------- site check tab ----------------
  var siteState = { running: false, gen: 0, state: null };
  function setSiteStatus(text, cls) {
    var el = $('#siteStatus');
    if (!el) return;
    el.textContent = text;
    el.className = 'status' + (cls ? ' ' + cls : '');
  }
  function finishSiteUi() {
    siteState.running = false;
    var btn = $('#siteBtn');
    btn.textContent = 'ПРОВЕРИТЬ';
    btn.classList.remove('stop');
    $('#siteSpinner').hidden = true;
  }
  function renderSite(st) {
    var D = window.NetToolsDiag;
    if (!D || !st) return;
    var items = st.items || [];
    var s = D.summary(items);
    var g = st.grade || D.inspectGrade(items);
    $('#siteSummary').hidden = false;
    var gr = $('#siteGrade');
    gr.textContent = g.letter;
    gr.className = 'grade' + (g.cls === 'warn' ? ' warn' : g.cls === 'bad' ? ' bad' : '');
    $('#siteGradeWord').textContent = g.word || '';
    $('#siteHost').textContent = (st.host || '') + (st.done ? '' : ' · проверка…');
    $('#siteCounts').innerHTML =
      (s.ok ? statHtml('ок', s.ok, 'ok') : '') + (s.warn ? statHtml('внимание', s.warn, 'warn') : '') +
      (s.bad ? statHtml('проблемы', s.bad, 'bad') : '') + (s.pending ? statHtml('ожидание', s.pending, 'info') : '');
    $('#siteActions').hidden = !st.done;
    if (st.host) $('#siteCheckHost').href = 'https://check-host.net/check-http?host=' + encodeURIComponent('https://' + st.host);
    renderItemList('#siteList', items);
  }
  function buildSiteReport() {
    var st = siteState.state;
    var D = window.NetToolsDiag;
    if (!st || !D) return '';
    var items = st.items || [];
    var g = st.grade || D.inspectGrade(items);
    var s = D.summary(items);
    var lines = [];
    lines.push('ANWSC(A) — отчёт проверки сайта');
    lines.push('Сайт: ' + st.host);
    lines.push('Дата: ' + fmtTime(st.startedAt || Date.now()));
    lines.push('Оценка: ' + g.letter + ' — ' + g.word + ' · без замечаний: ' + s.ok + ' · внимание: ' + s.warn + ' · проблемы: ' + s.bad);
    lines.push('');
    items.forEach(function (it, i) {
      lines.push((i + 1) + '. ' + (it.title || it.id) + ' — ' + statusWord(it.status));
      String(it.text || '').split('\n').forEach(function (l) { if (l) lines.push('   ' + l); });
      if (it.advice) lines.push('   Совет: ' + it.advice);
      lines.push('');
    });
    return lines.join('\n').trim() + '\n';
  }
  async function runSiteCheck() {
    if (siteState.running) return;
    var D = window.NetToolsDiag;
    if (!D) { toast('Модуль проверки сайта не загрузился'); return; }
    var raw = $('#siteInput').value.trim();
    if (!raw) { toast('Введите адрес сайта'); return; }
    var gen = ++siteState.gen;
    siteState.running = true;
    siteState.state = null;
    $('#siteBtn').textContent = 'ОСТАНОВИТЬ';
    $('#siteBtn').classList.add('stop');
    $('#siteSpinner').hidden = false;
    $('#siteSummary').hidden = true;
    $('#siteActions').hidden = true;
    $('#siteList').innerHTML = '';
    setSiteStatus('Проверяем ' + raw + '…', '');
    try {
      var st = await D.checkSite(raw, function (state) {
        if (gen !== siteState.gen || !siteState.running) return;
        siteState.state = state;
        renderSite(state);
        var s = D.summary(state.items || []);
        setSiteStatus('Проверяем ' + (state.host || raw) + '… готово ' + (s.total - s.pending) + ' из ' + s.total + ' шагов', '');
      });
      if (gen !== siteState.gen) return;
      siteState.state = st;
      renderSite(st);
      finishSiteUi();
      if (st && st.done) {
        var s = D.summary(st.items || []);
        var g = st.grade || D.inspectGrade(st.items || []);
        setSiteStatus('Готово: оценка ' + g.letter + ' (' + g.word + ') · без замечаний: ' + s.ok + ' · внимание: ' + s.warn + ' · проблемы: ' + s.bad,
          s.bad ? 'warn' : 'ok');
        addHistory({
          kind: 'site', time: Date.now(), host: st.host || raw, letter: g.letter, word: g.word,
          ok: s.ok, warn: s.warn, bad: s.bad, info: s.info,
          status: s.bad ? 'bad' : s.warn ? 'warn' : 'ok'
        });
        try {
          if (window.NetToolsOutage && st.host) {
            var oh = $('#outageHost');
            if (oh) oh.value = st.host;
            window.NetToolsOutage.check(st.host);
          }
        } catch (e) {}
      } else {
        setSiteStatus('Проверка остановлена.', '');
      }
    } catch (e) {
      if (gen !== siteState.gen) return;
      finishSiteUi();
      setSiteStatus('Не удалось проверить сайт: ' + (e && e.message ? e.message : 'ошибка сети'), 'bad');
    }
  }
  function stopSiteCheck() {
    if (!siteState.running) return;
    siteState.gen++;
    finishSiteUi();
    try { window.NetToolsDiag.stop(); } catch (e) {}
    setSiteStatus('Проверка остановлена.', '');
  }
  $('#siteBtn').addEventListener('click', function () {
    if (siteState.running) stopSiteCheck();
    else runSiteCheck();
  });
  $('#siteInput').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { e.preventDefault(); if (!siteState.running) runSiteCheck(); }
  });
  $('#siteCopy').addEventListener('click', function () {
    var text = buildSiteReport();
    if (!text) { toast('Сначала проверьте сайт'); return; }
    copyText(text).then(function (ok) { toast(ok ? 'Отчёт по сайту скопирован' : 'Не удалось скопировать'); });
  });

  // ---------------- наведение на графики (pointer + touch) ----------------
  function bindChartHover(cv, hover, redraw) {
    if (!cv || !cv.addEventListener) return;
    function at(ev) {
      var lay = hover.layout;
      if (!lay || lay.n < 2) return;
      var rect = cv.getBoundingClientRect ? cv.getBoundingClientRect() : null;
      var clientX = ev.clientX;
      if ((clientX == null || isNaN(clientX)) && ev.touches && ev.touches[0]) clientX = ev.touches[0].clientX;
      if (clientX == null) return;
      var left = rect ? rect.left : 0;
      var pos = clientX - left - lay.padL;
      var idx = Math.round(pos / (lay.plotW || 1) * (lay.n - 1));
      idx = Math.max(0, Math.min(lay.n - 1, idx));
      if (hover.idx !== idx) { hover.idx = idx; try { redraw(); } catch (e) {} }
    }
    function leave() {
      if (hover.idx !== -1) { hover.idx = -1; try { redraw(); } catch (e) {} }
    }
    cv.addEventListener('pointermove', at, { passive: true });
    cv.addEventListener('pointerdown', at, { passive: true });
    cv.addEventListener('pointerleave', leave, { passive: true });
    cv.addEventListener('pointercancel', leave, { passive: true });
    cv.addEventListener('touchstart', at, { passive: true });
    cv.addEventListener('touchmove', at, { passive: true });
    cv.addEventListener('touchend', leave, { passive: true });
  }
  bindChartHover($('#speedGraph'), speedHover, function () { drawGraph(graphState.series, graphState.avg, graphState.variable); });
  bindChartHover($('#historyGraph'), historyHover, function () { drawHistoryGraph(loadHistory()); });

  // ---------------- перерисовка графиков при resize / смене темы / акцента ----------------
  function redrawCharts() {
    try { drawGraph(graphState.series, graphState.avg, graphState.variable); } catch (e) {}
    try { drawHistoryGraph(loadHistory()); } catch (e) {}
    try { document.dispatchEvent(new CustomEvent('anwsc:redraw')); } catch (e) {}
  }
  var chartResizeTimer = 0;
  function queueChartRedraw() {
    if (chartResizeTimer) clearTimeout(chartResizeTimer);
    chartResizeTimer = setTimeout(function () { chartResizeTimer = 0; redrawCharts(); }, 140);
  }
  onWindow('resize', queueChartRedraw);
  onWindow('orientationchange', queueChartRedraw);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) {
      redrawCharts();
      updateAutoTestInfo();
      if (speedState.running) startGraphPulse();
    }
  });
  document.addEventListener('anwsc:theme', redrawCharts);
  document.addEventListener('anwsc:settings', function () { scheduleAutoTest(); redrawCharts(); });
  if (typeof MutationObserver === 'function' && document.documentElement) {
    try {
      new MutationObserver(function (muts) {
        for (var i = 0; i < muts.length; i++) {
          if (muts[i].attributeName === 'data-theme' || muts[i].attributeName === 'data-accent' || muts[i].attributeName === 'data-density') {
            queueChartRedraw();
            break;
          }
        }
      }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'data-accent', 'data-density'] });
    } catch (e) {}
  }

  // ---------------- горячие клавиши: 1–7 вкладки, S тест, T тема ----------------
  document.addEventListener('keydown', function (e) {
    if (!e || e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
    var modal = document.getElementById('protocolModal');
    if (modal && !modal.hidden) return;
    var map = { '1': 'speed', '2': 'check', '3': 'diag', '4': 'site', '5': 'net', '6': 'vpn', '7': 'history' };
    if (map[e.key]) { e.preventDefault(); showTab(map[e.key]); return; }
    var k = String(e.key || '').toLowerCase();
    if (k === 't' || k === 'е') { e.preventDefault(); if (themeBtn) themeBtn.click(); }
    else if (k === 's' || k === 'ы') {
      e.preventDefault();
      if (speedState.running) stopSpeedTest(); else runBothTests();
    }
  });

  // ---------------- сеть: online/offline и автообновление IP ----------------
  function updateOnlineBadge() {
    var el = $('#onlineBadge');
    if (!el) return;
    var on = navigator.onLine !== false;
    el.className = 'chip small online-badge ' + (on ? 'ok' : 'bad');
    el.innerHTML = '<i class="dot-live"></i><span>' + (on ? 'online' : 'offline') + '</span>';
  }
  onWindow('online', function () { updateOnlineBadge(); loadIpInfo(); loadServerInfo(); });
  onWindow('offline', function () {
    updateOnlineBadge();
    var ni = $('#netInfo');
    if (ni) ni.innerHTML = '<span class="dot bad"></span><span>Нет соединения с интернетом — проверьте Wi-Fi или мобильную сеть</span>';
  });
  setInterval(function () {
    if (document.hidden || navigator.onLine === false) return;
    if (Date.now() - lastIpAt > 300000) loadIpInfo();
  }, 60000);

  // ---------------- автотест скорости по расписанию ----------------
  var autoTestTimer = 0;
  var AUTO_KEY = 'nettools_auto_test_last';
  function autoTestMinutes() {
    try {
      var st = window.NetToolsSettings && window.NetToolsSettings.get ? window.NetToolsSettings.get() : null;
      var m = Number(st && st.autoTest);
      return (m > 0 && isFinite(m)) ? m : 0;
    } catch (e) { return 0; }
  }
  function autoTestLast() {
    try { return Number(localStorage.getItem(AUTO_KEY) || 0) || 0; } catch (e) { return 0; }
  }
  function updateAutoTestInfo() {
    var el = $('#autoTestInfo');
    if (!el) return;
    var m = autoTestMinutes();
    if (!m) { el.hidden = true; el.textContent = ''; return; }
    el.hidden = false;
    var last = autoTestLast();
    var label = m >= 60 ? (m % 60 === 0 ? (m / 60) + ' ч' : (m / 60).toFixed(1) + ' ч') : m + ' мин';
    var next = last ? last + m * 60000 : Date.now() + m * 60000;
    el.textContent = 'Автотест: каждые ' + label + ' · ' + (last ? 'последний ' + fmtTime(last) : 'ещё не запускался') +
      ' · следующий ' + fmtTime(next) + (speedState.running ? ' · идёт замер' : '');
  }
  function scheduleAutoTest() {
    if (autoTestTimer) { clearInterval(autoTestTimer); autoTestTimer = 0; }
    var m = autoTestMinutes();
    if (!m) { updateAutoTestInfo(); return; }
    if (!autoTestLast()) { try { localStorage.setItem(AUTO_KEY, String(Date.now())); } catch (e) {} }
    updateAutoTestInfo();
    autoTestTimer = setInterval(function () {
      var m2 = autoTestMinutes();
      if (!m2) return;
      if (document.hidden || speedState.running || navigator.onLine === false) return;
      var last = autoTestLast();
      if (Date.now() - last >= m2 * 60000) {
        try { localStorage.setItem(AUTO_KEY, String(Date.now())); } catch (e) {}
        updateAutoTestInfo();
        toast('Автозапуск теста скорости…');
        runBothTests().then(function () { updateAutoTestInfo(); });
      }
    }, 30000);
  }

  window.NetToolsApp = {
    showTab: showTab,
    redrawCharts: redrawCharts,
    scheduleAutoTest: scheduleAutoTest,
    renderHistory: renderHistory,
    historyKey: HKEY,
    runOoklaTest: runOoklaTest,
    runSpeedTest: runSpeedTest,
    runBothTests: runBothTests,
    setSpeedProfile: function (p) { speedState.profile = p || null; }
  };

  // ---------------- boot ----------------
  initSound();
  loadServerInfo();
  loadIpInfo();
  renderHistory();
  resetGauge();
  drawGraph([], 0, '--dl');
  updateOnlineBadge();
  scheduleAutoTest();
  try {
    var bootHash = String(location.hash || '').replace(/^#/, '');
    if (TAB_NAMES.indexOf(bootHash) >= 0) showTab(bootHash);
  } catch (e) {}
  if ('serviceWorker' in navigator && /^https?:$/.test(location.protocol)) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('./sw.js').catch(function () {});
    });
  }
})();
