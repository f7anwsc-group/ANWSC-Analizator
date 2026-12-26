(function () {
  'use strict';
  var Cap = window.NetToolsCap;
  if (!Cap) return;
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  var h = Cap.h;
  var esc = h.esc, fmtBytes = h.fmtBytes, fmtMs = h.fmtMs, clock = h.clock, statHtml = h.statHtml;
  var selectedId = 0;
  var filterText = '';
  var quickFilter = 'all';
  var renderQueued = false;

  function statusTone(f) {
    if (f.err) return 'bad';
    if (f.status >= 500) return 'bad';
    if (f.status >= 400) return 'warn';
    if (f.status >= 200 && f.status < 400) return 'ok';
    return 'info';
  }
  function statusTextOf(f) {
    if (f.err) return 'ERR';
    return String(f.status || '—');
  }
  function visibleFrames() {
    var frames = Cap.frames;
    var q = filterText.trim().toLowerCase();
    var out = [];
    for (var i = frames.length - 1; i >= 0; i--) {
      var f = frames[i];
      if (quickFilter === 'err' && !(f.err || !f.ok)) continue;
      if (quickFilter === 'slow' && !(f.dur >= 500)) continue;
      if (quickFilter === 'post' && f.method !== 'POST') continue;
      if (q) {
        var hay = (f.method + ' ' + f.host + ' ' + f.path + ' ' + f.status + ' ' + f.err + ' ' + f.via).toLowerCase();
        if (hay.indexOf(q) < 0) continue;
      }
      out.push(f);
    }
    return out;
  }
  function frameRowHtml(f) {
    var tone = statusTone(f);
    var hostPath = (f.host || '') + (f.path && f.path !== '/' ? f.path : '');
    if (hostPath.length > 64) hostPath = hostPath.slice(0, 61) + '…';
    var size = f.respBytes || f.reqBytes;
    return '<div class="cap-row' + (selectedId === f.id ? ' sel' : '') + '" data-id="' + f.id + '">' +
      '<div class="cap-line1">' +
      '<span class="cap-m mono' + (f.method === 'POST' ? ' post' : '') + '">' + esc(f.method) + '</span>' +
      '<span class="cap-hp mono">' + esc(hostPath || '/') + '</span>' +
      '<span class="chip ' + tone + '">' + esc(statusTextOf(f)) + '</span>' +
      '</div>' +
      '<div class="cap-line2 mono">' +
      '<span>' + clock(f.ts) + '</span>' +
      '<span>' + fmtMs(f.dur) + ' мс</span>' +
      '<span>' + fmtBytes(size) + '</span>' +
      '<span>' + (f.via === 'proxy' ? 'proxy' : (f.via === 'android' ? 'android' : (f.tls ? 'TLS' : 'HTTP'))) + '</span>' +
      (f.method === 'POST' && f.reqBytes ? '<span>отправлено ' + fmtBytes(f.reqBytes) + '</span>' : '') +
      '</div></div>';
  }
  function captureStats() {
    var frames = Cap.frames;
    var bytes = 0, errs = 0, durSum = 0, hosts = {};
    for (var i = 0; i < frames.length; i++) {
      var f = frames[i];
      bytes += (f.reqBytes || 0) + (f.respBytes || 0);
      if (f.err || !f.ok) errs++;
      durSum += f.dur || 0;
      if (f.host) hosts[f.host] = (hosts[f.host] || 0) + 1;
    }
    var topHost = '—', topN = 0;
    Object.keys(hosts).forEach(function (hn) {
      if (hosts[hn] > topN) { topN = hosts[hn]; topHost = hn; }
    });
    return {
      total: frames.length, bytes: bytes, errs: errs,
      avg: frames.length ? durSum / frames.length : 0, topHost: topHost, topN: topN
    };
  }
  function drawCaptureGraph() {
    var cv = $('#capGraph');
    if (!cv || !cv.parentNode) return;
    var cssW = Math.max(200, cv.parentNode.clientWidth || 320);
    var cssH = 72;
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = Math.round(cssW * dpr);
    cv.height = Math.round(cssH * dpr);
    cv.style.width = '100%';
    cv.style.height = cssH + 'px';
    var x = cv.getContext('2d');
    if (!x) return;
    x.setTransform(dpr, 0, 0, dpr, 0, 0);
    x.clearRect(0, 0, cssW, cssH);
    var cs = getComputedStyle(document.documentElement);
    var stroke = cs.getPropertyValue('--stroke').trim() || '#22344d';
    var muted = cs.getPropertyValue('--muted').trim() || '#8aa0b8';
    var accent = cs.getPropertyValue('--accent').trim() || '#2fe0a0';
    var warn = cs.getPropertyValue('--warn').trim() || '#f0b429';
    x.strokeStyle = stroke;
    x.lineWidth = 1;
    x.beginPath();
    x.moveTo(0, cssH - 14.5);
    x.lineTo(cssW, cssH - 14.5);
    x.stroke();
    var frames = Cap.frames;
    var now = Date.now();
    var span = 60000;
    var buckets = 30;
    var step = span / buckets;
    var vals = new Array(buckets).fill(0);
    var errsB = new Array(buckets).fill(0);
    for (var i = 0; i < frames.length; i++) {
      var f = frames[i];
      var age = now - f.ts;
      if (age < 0 || age > span) continue;
      var idx = buckets - 1 - Math.floor(age / step);
      if (idx < 0 || idx >= buckets) continue;
      vals[idx] += (f.reqBytes || 0) + (f.respBytes || 0);
      if (f.err || !f.ok) errsB[idx]++;
    }
    var max = 1;
    for (var k = 0; k < buckets; k++) if (vals[k] > max) max = vals[k];
    var bw = cssW / buckets;
    for (var b = 0; b < buckets; b++) {
      var v = vals[b];
      if (!v) continue;
      var bh = Math.max(2, Math.round((Math.log(1 + v) / Math.log(1 + max)) * (cssH - 22)));
      x.fillStyle = errsB[b] ? warn : accent;
      x.globalAlpha = 0.85;
      x.fillRect(b * bw + 1, cssH - 15 - bh, Math.max(1, bw - 2), bh);
    }
    x.globalAlpha = 1;
    x.fillStyle = muted;
    x.font = '10px ui-monospace, monospace';
    x.textBaseline = 'top';
    x.fillText('60 с назад', 2, cssH - 12);
    var lbl = 'сейчас';
    x.fillText(lbl, cssW - x.measureText(lbl).width - 2, cssH - 12);
    if (max > 1) {
      var ml = 'макс ' + fmtBytes(max) + ' / 2 с';
      x.fillText(ml, Math.max(2, (cssW - x.measureText(ml).width) / 2), 2);
    }
  }

  function renderCapture() {
    var list = $('#capList');
    if (!list) return;
    var st = captureStats();
    var cnt = $('#capCount');
    if (cnt) cnt.textContent = st.total + ' кадров · ' + fmtBytes(st.bytes) + (st.errs ? ' · ошибок ' + st.errs : '');
    var tab = $('#tab-net');
    if (tab && tab.hidden) return;
    var stats = $('#capStats');
    if (stats) {
      stats.innerHTML = statHtml('кадров', st.total) + statHtml('трафик', fmtBytes(st.bytes)) +
        statHtml('среднее', fmtMs(st.avg) + ' мс') + statHtml('ошибок', st.errs) +
        statHtml('топ-хост', st.topHost + (st.topN ? ' ×' + st.topN : ''));
    }
    drawCaptureGraph();
    var vis = visibleFrames();
    if (!Cap.frames.length) {
      list.innerHTML = '<div class="empty"><div class="empty-title">Захват пуст</div><div class="muted small">Сделайте любой запрос в приложении — проверку, замер или открытие раздела — и кадр появится здесь.</div></div>';
    } else if (!vis.length) {
      list.innerHTML = '<div class="empty"><div class="muted small">Под фильтр не попал ни один кадр.</div></div>';
    } else {
      var shown = vis.slice(0, 120);
      list.innerHTML = shown.map(frameRowHtml).join('') +
        (vis.length > shown.length ? '<div class="muted small cap-more">Показаны последние ' + shown.length + ' из ' + vis.length + '</div>' : '');
    }
    renderFrameCard();
  }

  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(function () {
      renderQueued = false;
      renderCapture();
    });
  }

  function reqText(f) {
    var lines = [(f.method || 'GET') + ' ' + (f.path || '/') + ' ' + (f.tls ? 'HTTPS/1.1' : 'HTTP/1.1')];
    lines.push('Host: ' + (f.host || '') + ((f.port && f.port !== 443 && f.port !== 80) ? ':' + f.port : ''));
    var hs = f.reqHeaders || {};
    Object.keys(hs).forEach(function (k) { lines.push(k + ': ' + hs[k]); });
    if (f.reqBody && f.reqBody.charAt(0) !== '[') {
      if (!hs['content-length']) lines.push('Content-Length: ' + f.reqBytes);
      return lines.join('\r\n') + '\r\n\r\n' + f.reqBody;
    }
    return lines.join('\r\n');
  }

  function respText(f) {
    if (!f.status) return '';
    var body = f.respBody && f.respBody.charAt(0) !== '[' ? f.respBody : '';
    var lines = ['HTTP/1.1 ' + f.status + ' ' + (f.statusText || '')];
    var hs = f.respHeaders || {};
    Object.keys(hs).forEach(function (k) { lines.push(k + ': ' + hs[k]); });
    return lines.join('\r\n') + (body ? '\r\n\r\n' + body : '');
  }

  function hexdump(str) {
    var enc = new TextEncoder().encode(String(str || ''));
    var n = Math.min(enc.length, 128);
    var out = [];
    for (var i = 0; i < n; i += 16) {
      var hex = [], asc = '';
      for (var j = 0; j < 16; j++) {
        if (i + j < n) {
          var b = enc[i + j];
          hex.push((b < 16 ? '0' : '') + b.toString(16));
          asc += (b >= 32 && b < 127) ? String.fromCharCode(b) : '.';
        } else {
          hex.push('  ');
        }
      }
      out.push(('0000' + i.toString(16)).slice(-4) + '  ' + hex.join(' ') + '  ' + asc);
    }
    return out.join('\n') + (enc.length > n ? '\n… ещё ' + (enc.length - n) + ' байт' : '');
  }

  function curlOf(f) {
    var parts = ['curl -i'];
    if (f.method && f.method !== 'GET') parts.push('-X ' + f.method);
    var hs = f.reqHeaders || {};
    Object.keys(hs).forEach(function (k) {
      parts.push("-H '" + k + ': ' + String(hs[k]).replace(/'/g, "'\\''") + "'");
    });
    if (f.reqBody && f.reqBody.charAt(0) !== '[') {
      parts.push("--data-raw '" + f.reqBody.replace(/'/g, "'\\''") + "'");
    }
    parts.push("'" + (f.proxyTo || f.url) + "'");
    return parts.join(' ');
  }

  function renderFrameCard() {
    var card = $('#frameCard');
    if (!card) return;
    var f = null;
    if (selectedId) {
      for (var i = 0; i < Cap.frames.length; i++) {
        if (Cap.frames[i].id === selectedId) { f = Cap.frames[i]; break; }
      }
    }
    if (!f) { card.hidden = true; card.innerHTML = ''; return; }
    card.hidden = false;
    var tone = statusTone(f);
    var req = reqText(f);
    var resp = respText(f);
    var layerNote = f.via === 'proxy' ? 'через локальный /proxy сервера NetTools' :
      (f.via === 'android' ? 'нативный HTTP-мост NetKit (Android)' : 'напрямую из браузера/WebView');
    var statusLine = f.err ? '<div class="diag-advice">Ошибка: ' + esc(f.err) + '</div>' : '';
    var frameLayer = '<details open class="frame-layer"><summary>Кадр (Frame)</summary><div class="frame-body mono">' +
      '№ ' + f.id + ' · время ' + clock(f.ts) + ' · захват: fetch/NetKit · путь: ' + layerNote +
      '<br>Протокол: ' + (f.tls ? 'TLS 1.2/1.3 поверх TCP' : 'HTTP поверх TCP') + ' · порт ' + f.port +
      '<br>TLS-параметры (версия, шифр, сертификат) недоступны из WebView: используется штатный стек ОС.' +
      '</div></details>';
    var reqLayer = '<details open class="frame-layer"><summary>HTTP-запрос</summary><div class="frame-body mono">' +
      esc(req) + (f.reqBody && f.reqBody.charAt(0) === '[' ? '\n' + esc(f.reqBody) : '') + '</div></details>';
    var respLayer = '<details' + (f.status ? ' open' : '') + ' class="frame-layer"><summary>HTTP-ответ</summary><div class="frame-body mono">' +
      (resp ? esc(resp) + (f.respTrunc ? '\n… ответ обрезан для показа' : '') : '<span class="muted">нет ответа</span>') + '</div></details>';
    var hexLayer = '<details class="frame-layer"><summary>Данные: hex-дамп (Wireshark-стиль)</summary><div class="frame-body mono hexdump">' +
      esc(hexdump(resp || req)) + '</div></details>';
    var title = 'Кадр #' + f.id + ' <span class="chip ' + tone + '">' + esc(statusTextOf(f)) + ' ' + esc(f.method) + '</span>';
    var meta1 = clock(f.ts) + ' · ' + fmtMs(f.dur) + ' мс (TTFB ' + fmtMs(f.ttfb) + ' мс) · запрос ' +
      fmtBytes(f.reqBytes) + ' · ответ ' + fmtBytes(f.respBytes);
    var meta2 = (f.method || '') + ' ' + (f.tls ? 'https://' : 'http://') + (f.host || '') +
      (f.port && f.port !== 443 && f.port !== 80 ? ':' + f.port : '') + (f.path || '/');
    var btns = '<div class="btn-row"><button id="frameCopy" class="pill small" type="button">Копировать кадр</button>' +
      '<button id="frameCurl" class="pill small" type="button">Копировать как cURL</button>' +
      '<button id="frameClose" class="pill small" type="button">Закрыть</button></div>';
    card.innerHTML = '<div class="card-title">' + title + '</div>' +
      '<div class="frame-meta mono">' + esc(meta1) + '</div>' +
      '<div class="frame-meta">' + esc(meta2) + '</div>' + statusLine +
      frameLayer + reqLayer + respLayer + hexLayer + btns;
    bindFrameButtons(f, req, resp);
  }

  function bindFrameButtons(f, req, resp) {
    var closeBtn = $('#frameClose');
    if (closeBtn) closeBtn.addEventListener('click', function () { selectedId = 0; renderCapture(); });
    var copyBtn = $('#frameCopy');
    if (copyBtn) copyBtn.addEventListener('click', function () {
      var text = '=== Кадр #' + f.id + ' ===\n' + clock(f.ts) + '  ' + f.method + ' ' + f.url + '\n' +
        (f.err ? 'ОШИБКА: ' + f.err + '\n' : '') +
        'статус: ' + statusTextOf(f) + ', ' + fmtMs(f.dur) + ' мс, TTFB ' + fmtMs(f.ttfb) + ' мс\n' +
        '--- запрос (' + f.reqBytes + ' Б) ---\n' + req + '\n--- ответ (' + f.respBytes + ' Б) ---\n' + (resp || 'нет');
      h.copyText(text).then(function (ok) { h.toast(ok ? 'Кадр скопирован' : 'Не удалось скопировать'); });
    });
    var curlBtn = $('#frameCurl');
    if (curlBtn) curlBtn.addEventListener('click', function () {
      h.copyText(curlOf(f)).then(function (ok) { h.toast(ok ? 'cURL скопирован' : 'Не удалось скопировать'); });
    });
  }

  function renderCaptureMeta() {
    var btn = $('#capToggle');
    if (!btn) return;
    btn.textContent = Cap.isOn() ? '● ЗАПИСЬ: ВКЛ' : '○ ЗАПИСЬ: ВЫКЛ';
    btn.classList.toggle('primary-small', Cap.isOn());
  }

  function initCapUi() {
    if (!$('#capList')) return;
    renderCaptureMeta();
    Cap.onChange(function () { renderCaptureMeta(); scheduleRender(); });
    $('#capToggle').addEventListener('click', function () { Cap.setOn(!Cap.isOn()); });
    $('#capClear').addEventListener('click', function () { selectedId = 0; Cap.clear(); });
    var pcapBtn = $('#capPcap');
    if (pcapBtn) pcapBtn.addEventListener('click', function () { Cap.exportPcap(); });
    var jsonBtn = $('#capJson');
    if (jsonBtn) jsonBtn.addEventListener('click', function () { Cap.exportJson(); });
    var filter = $('#capFilter');
    if (filter) filter.addEventListener('input', function (e) { filterText = e.target.value || ''; scheduleRender(); });
    var quick = $('#capQuick');
    if (quick) quick.addEventListener('click', function (e) {
      var b = e.target && e.target.closest ? e.target.closest('button[data-f]') : null;
      if (!b) return;
      quickFilter = b.dataset.f || 'all';
      $$('#capQuick button').forEach(function (x) { x.classList.toggle('active', x === b); });
      scheduleRender();
    });
    $('#capList').addEventListener('click', function (e) {
      var row = e.target && e.target.closest ? e.target.closest('.cap-row') : null;
      if (!row) return;
      selectedId = parseInt(row.dataset.id, 10) || 0;
      renderCapture();
      var card = $('#frameCard');
      if (card && !card.hidden && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
    window.addEventListener('resize', function () {
      var tab = $('#tab-net');
      if (tab && !tab.hidden) drawCaptureGraph();
    });
    setInterval(function () {
      var tab = $('#tab-net');
      if (tab && !tab.hidden) drawCaptureGraph();
    }, 1000);
  }
  window.NetToolsCap.refresh = function () { renderCapture(); };
  initCapUi();
  renderCapture();
})();
