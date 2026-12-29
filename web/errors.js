/* Анализатор ошибок ANWSC(Analizator): перехват ошибок JS, промисов, сети и HTTP 5xx,
   классификация причин, рекомендации, график по времени и экспорт отчёта. */
(function () {
  'use strict';
  var KEY = 'anwsc.errors.v1';
  var MAX = 80;
  var entries = [];
  var seq = 0;
  var renderTimer = 0;
  var startedAt = Date.now();

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function fmtTime(ts) {
    var d = new Date(ts);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }
  function fmtDate(ts) {
    var d = new Date(ts);
    return pad2(d.getDate()) + '.' + pad2(d.getMonth() + 1) + ' ' + fmtTime(ts);
  }
  function toast(msg) {
    var h = window.NetToolsCap && window.NetToolsCap.h;
    if (h && h.toast) h.toast(msg);
  }
  function captureEnabled() {
    try {
      var s = JSON.parse(localStorage.getItem('anwsc.settings.v1') || '{}');
      return s.errorCapture !== false;
    } catch (e) { return true; }
  }
  function load() {
    try {
      var a = JSON.parse(localStorage.getItem(KEY) || '[]');
      entries = Array.isArray(a) ? a.filter(function (e) { return e && e.message; }).slice(-MAX) : [];
    } catch (e) { entries = []; }
  }
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(entries.slice(-MAX))); } catch (e) {}
  }
  function shortUrl(u) {
    u = String(u || '');
    try { var x = new URL(u, location.href); return x.pathname + (x.search ? '?' + x.search.slice(0, 80) : ''); } catch (e) { return u.slice(0, 140); }
  }
  function scheduleRender() {
    if (renderTimer) return;
    renderTimer = setTimeout(function () { renderTimer = 0; render(); }, 120);
  }
  function log(level, kind, message, detail) {
    try {
      if (!captureEnabled()) return null;
      detail = detail || {};
      var now = Date.now();
      var e = {
        id: (++seq) + '-' + now,
        t: now, last: now, count: 1,
        level: level === 'warn' || level === 'info' ? level : 'error',
        kind: kind || 'unknown',
        message: String(message == null ? 'Неизвестная ошибка' : message).slice(0, 900)
      };
      if (detail.source) e.source = String(detail.source).slice(0, 260);
      if (detail.line != null) e.line = Number(detail.line);
      if (detail.col != null) e.col = Number(detail.col);
      if (detail.stack) e.stack = String(detail.stack).slice(0, 1800);
      if (detail.context) e.context = String(detail.context).slice(0, 300);
      if (detail.code != null) e.code = detail.code;
      var last = entries[entries.length - 1];
      if (last && last.level === e.level && last.kind === e.kind && last.message === e.message && now - (last.last || last.t) < 5000) {
        last.count = (last.count || 1) + 1;
        last.last = now;
      } else {
        entries.push(e);
        if (entries.length > MAX) entries = entries.slice(-MAX);
      }
      save();
      scheduleRender();
      return e;
    } catch (_) { return null; }
  }

  // ---- классификация и рекомендации ----
  var RULES = [
    { id: 'network', re: /Failed to fetch|NetworkError|Load failed|ERR_INTERNET|ERR_CONNECTION|ERR_NAME|net::ERR|сетев|network/i, kind: 'network',
      cause: 'Нет связи с сервером или внешним ресурсом', rec: 'Проверьте интернет и адрес сервера ANWSC(A) во вкладке «Настройки» или «Сеть», затем нажмите «Проверить связь».' },
    { id: 'timeout', re: /AbortError|timeout|timed out|таймаут|превышен/i, kind: 'timeout',
      cause: 'Запрос не успел завершиться за отведённое время', rec: 'Повторите операцию; если повторяется — проверьте канал, VPN и доступность внешнего сервиса.' },
    { id: 'storage', re: /QuotaExceeded|localStorage|sessionStorage|storage|хранилищ/i, kind: 'storage',
      cause: 'Ошибка локального хранилища (переполнение или запрет)', rec: 'Очистите историю и журнал ошибок в настройках; в приватном режиме браузера хранилище может быть недоступно.' },
    { id: 'syntax', re: /SyntaxError|Unexpected token|JSON|invalid json/i, kind: 'parse',
      cause: 'Некорректный ответ или синтаксическая ошибка', rec: 'Обновите страницу (кэш Service Worker) и проверьте, что сервер ANWSC(A) той же версии, что и интерфейс.' },
    { id: 'reference', re: /ReferenceError|is not defined|undefined is not/i, kind: 'js',
      cause: 'Обращение к несуществующему элементу или модулю', rec: 'Перезагрузите приложение; если ошибка остаётся — сообщите текст ошибки разработчику.' },
    { id: 'type', re: /TypeError|Cannot read propert|Cannot set propert|null is not|of undefined/i, kind: 'js',
      cause: 'Неожиданный тип данных или отсутствующий элемент интерфейса', rec: 'Обновите страницу и повторите действие; проверьте, что все скрипты загрузились (самодиагностика ниже).' },
    { id: 'security', re: /SecurityError|CORS|blocked by|Cross-Origin|Mixed Content/i, kind: 'security',
      cause: 'Запрос заблокирован политикой безопасности браузера', rec: 'Используйте серверный адрес ANWSC(A) (HTTPS или localhost) и не открывайте страницу со стороннего домена.' },
    { id: 'http5xx', re: /\b5\d\d\b|Internal Server Error|Bad Gateway|Service Unavailable/i, kind: 'http',
      cause: 'Ошибка на стороне сервера или внешнего API', rec: 'Повторите позже; проверьте журнал сервера ANWSC(A) и доступность внешнего сервиса.' },
    { id: 'http4xx', re: /\b4\d\d\b|Not Found|Forbidden|Unauthorized/i, kind: 'http',
      cause: 'Сервер или API отклонил запрос', rec: 'Проверьте введённые данные, адрес и API-ключи (VirusTotal, AI); для 401/403 обновите ключ.' },
    { id: 'ui', re: /element|DOM|querySelector|addEventListener/i, kind: 'ui',
      cause: 'Сбой при работе с элементом интерфейса', rec: 'Обновите страницу; если проблема повторяется — очистите кэш приложения.' }
  ];
  function classify(e) {
    var text = [e.message, e.context, e.source, e.code].filter(Boolean).join(' ');
    var i, r;
    if (e.kind === 'server') return { id: 'server', kind: 'server', cause: 'Сервер ANWSC(A) или внешний API недоступен', rec: 'Проверьте адрес сервера во вкладке «Настройки» → «Адрес сервера» и запустите ./nettools-server; затем повторите самодиагностику.' };
    if (e.kind === 'scan') return { id: 'scan', kind: 'scan', cause: 'Ошибка сканирования портов', rec: 'Проверьте корректность хоста/порта, доступность сервера ANWSC(A) и сузьте диапазон портов.' };
    if (e.kind === 'network' || e.kind === 'timeout' || e.kind === 'storage' || e.kind === 'security') {
      for (i = 0; i < RULES.length; i++) { r = RULES[i]; if (r.kind === e.kind) return r; }
    }
    for (i = 0; i < RULES.length; i++) { r = RULES[i]; if (r.re.test(text)) return r; }
    if (e.kind === 'http') {
      for (i = 0; i < RULES.length; i++) { r = RULES[i]; if (r.kind === 'http') return r; }
    }
    return { id: 'unknown', kind: e.kind || 'unknown', cause: 'Неизвестная ошибка приложения', rec: 'Скопируйте отчёт и приложите его к обращению; укажите последовательность действий.' };
  }
  function normSig(s) {
    return String(s || '').replace(/https?:\/\/\S+/g, '<url>').replace(/\b\d{4,}\b/g, '<n>').replace(/\s+/g, ' ').trim().slice(0, 180).toLowerCase();
  }
  function analyze() {
    var groups = {};
    var summary = { total: 0, errors: 0, warnings: 0, infos: 0, repeats: 0, unique: 0 };
    entries.forEach(function (e) {
      var n = e.count || 1;
      var c = classify(e);
      summary.total += n;
      if (e.level === 'warn') summary.warnings += n;
      else if (e.level === 'info') summary.infos += n;
      else summary.errors += n;
      if (n > 1) summary.repeats += n - 1;
      var sig = e.kind + '|' + c.id + '|' + normSig(e.message);
      var g = groups[sig];
      if (!g) {
        g = groups[sig] = { sig: sig, id: c.id, kind: e.kind || c.kind, cause: c.cause, rec: c.rec, count: 0, first: e.t, last: e.last || e.t, level: e.level, sample: e.message, context: e.context || e.source || '' };
      }
      g.count += n;
      g.first = Math.min(g.first, e.t);
      g.last = Math.max(g.last, e.last || e.t);
      if (e.level === 'error') g.level = 'error';
      else if (e.level === 'warn' && g.level !== 'error') g.level = 'warn';
    });
    var list = Object.keys(groups).map(function (k) { return groups[k]; });
    list.sort(function (a, b) {
      var w = { error: 3, warn: 2, info: 1 };
      return (w[b.level] || 0) - (w[a.level] || 0) || b.count - a.count || b.last - a.last;
    });
    summary.unique = list.length;
    return { summary: summary, groups: list, generatedAt: Date.now(), startedAt: startedAt, entries: entries.slice() };
  }

  // ---- график событий по времени ----
  function drawGraph(list) {
    var cv = document.getElementById('errorGraph');
    if (!cv || !cv.getContext) return;
    var cssW = cv.clientWidth || 360;
    var cssH = 140;
    var dpr = window.devicePixelRatio || 1;
    if (cv.width !== Math.round(cssW * dpr) || cv.height !== Math.round(cssH * dpr)) {
      cv.width = Math.round(cssW * dpr);
      cv.height = Math.round(cssH * dpr);
    }
    var ctx = cv.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);
    var padL = 26, padR = 8, padT = 10, padB = 22;
    var plotW = cssW - padL - padR, plotH = cssH - padT - padB;
    function cssVar(name, fb) {
      try { var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim(); return v || fb; } catch (e) { return fb; }
    }
    var stroke = cssVar('--stroke', '#1f3a60');
    var muted = cssVar('--muted', '#8ea5c4');
    var cols = { error: cssVar('--bad', '#ff5c72'), warn: cssVar('--warn', '#f5b942'), info: cssVar('--info', '#6ea8ff') };
    ctx.strokeStyle = stroke; ctx.lineWidth = 1; ctx.fillStyle = muted; ctx.font = '10px sans-serif';
    var i;
    for (i = 0; i <= 3; i++) {
      var gy = padT + plotH * i / 3;
      ctx.beginPath(); ctx.moveTo(padL, gy); ctx.lineTo(cssW - padR, gy); ctx.stroke();
    }
    if (!list.length) {
      ctx.textAlign = 'center';
      ctx.fillText('Событий пока нет — журнал ошибок пуст', cssW / 2, padT + plotH / 2);
      return;
    }
    var tMax = 0, tMin = Infinity;
    list.forEach(function (e) { tMin = Math.min(tMin, e.t); tMax = Math.max(tMax, e.last || e.t); });
    if (!isFinite(tMin)) tMin = tMax = Date.now();
    if (tMax - tMin < 60000) { tMax = Math.max(tMax, Date.now()); tMin = tMax - 60000; }
    var buckets = Math.min(12, Math.max(6, Math.floor(plotW / 34)));
    var span = Math.max(1000, tMax - tMin);
    var bins = [];
    for (i = 0; i < buckets; i++) bins.push({ error: 0, warn: 0, info: 0, t: tMin + span * i / buckets });
    list.forEach(function (e) {
      var n = e.count || 1;
      var idx = Math.floor(((e.last || e.t) - tMin) / span * buckets);
      idx = Math.min(buckets - 1, Math.max(0, idx));
      bins[idx][e.level] = (bins[idx][e.level] || 0) + n;
    });
    var max = 1;
    bins.forEach(function (b) { max = Math.max(max, b.error + b.warn + b.info); });
    ctx.textAlign = 'right';
    ctx.fillText(String(max), padL - 4, padT + 9);
    ctx.fillText('0', padL - 4, padT + plotH + 3);
    var bw = plotW / buckets;
    var levels = ['error', 'warn', 'info'];
    for (i = 0; i < buckets; i++) {
      var x = padL + i * bw + Math.min(3, bw * 0.18);
      var w = Math.max(2, bw - Math.min(6, bw * 0.36));
      var yBottom = padT + plotH;
      levels.forEach(function (lv) {
        var v = bins[i][lv] || 0;
        if (!v) return;
        var bh = Math.max(2, plotH * v / max);
        ctx.fillStyle = cols[lv];
        ctx.fillRect(x, yBottom - bh, w, bh);
        yBottom -= bh;
      });
    }
    ctx.textAlign = 'center';
    var labels = Math.min(6, buckets);
    for (i = 0; i < labels; i++) {
      var bi = Math.round(i * (buckets - 1) / Math.max(1, labels - 1));
      var lx = padL + (bi + 0.5) * bw;
      ctx.fillText(fmtTime(bins[bi].t).slice(0, 5), lx, cssH - 6);
    }
  }

  function statHtml(label, value, cls) {
    return '<div class="stat' + (cls ? ' ' + cls : '') + '"><b>' + esc(value) + '</b>' + esc(label) + '</div>';
  }
  function reportText(a) {
    var lines = ['ANWSC(Analizator) — отчёт анализатора ошибок', 'Сформирован: ' + fmtDate(a.generatedAt),
      'Всего событий: ' + a.summary.total + ' (ошибок ' + a.summary.errors + ', предупреждений ' + a.summary.warnings + ', инфо ' + a.summary.infos + '), уникальных проблем: ' + a.summary.unique + ', повторов: ' + a.summary.repeats, ''];
    if (!a.groups.length) lines.push('Ошибок и предупреждений не зарегистрировано.');
    a.groups.forEach(function (g, i) {
      lines.push((i + 1) + '. [' + g.level + '] ' + g.cause + ' — ' + g.count + ' раз(а)');
      lines.push('   Пример: ' + g.sample);
      if (g.context) lines.push('   Контекст: ' + g.context);
      lines.push('   Рекомендация: ' + g.rec);
      lines.push('   Первое: ' + fmtDate(g.first) + ', последнее: ' + fmtDate(g.last));
    });
    return lines.join('\n');
  }
  function render() {
    var card = document.getElementById('errorCard');
    if (!card) return;
    var a = analyze();
    var s = a.summary;
    var chip = document.getElementById('errorChip');
    if (chip) {
      chip.textContent = !s.total ? 'чисто' : (s.errors ? 'ошибок: ' + s.errors : 'предупреждений: ' + s.warnings);
      chip.className = 'chip ' + (!s.total ? 'ok' : (s.errors ? 'bad' : 'warn'));
    }
    var stats = document.getElementById('errorStats');
    if (stats) {
      stats.innerHTML = statHtml('всего событий', s.total) + statHtml('ошибок', s.errors, s.errors ? 'bad' : '') +
        statHtml('предупреждений', s.warnings, s.warnings ? 'warn' : '') + statHtml('уникальных проблем', s.unique) +
        statHtml('повторов', s.repeats, s.repeats ? 'warn' : '');
    }
    var upd = document.getElementById('errorUpdated');
    if (upd) upd.textContent = 'Обновлено ' + fmtTime(a.generatedAt) + ' · хранение до ' + MAX + ' событий на устройстве';
    drawGraph(a.entries);
    var groups = document.getElementById('errorGroups');
    if (groups) {
      if (!a.groups.length) {
        groups.innerHTML = '<div class="muted small">Проблем не обнаружено. Журнал заполняется автоматически при ошибках JS, необработанных промисах, сетевых сбоях и ответах 5xx.</div>';
      } else {
        groups.innerHTML = a.groups.slice(0, 10).map(function (g) {
          var tone = g.level === 'error' ? 'bad' : (g.level === 'warn' ? 'warn' : 'info');
          return '<details class="err-group" open><summary><span class="chip ' + tone + '">' + esc(g.level === 'error' ? 'ошибка' : g.level === 'warn' ? 'предупреждение' : 'инфо') + '</span> ' +
            '<b>' + esc(g.cause) + '</b> <span class="muted small">×' + g.count + '</span></summary>' +
            '<div class="err-rec">Рекомендация: ' + esc(g.rec) + '</div>' +
            '<div class="err-sample mono">' + esc(g.sample) + '</div>' +
            (g.context ? '<div class="muted small err-ctx">' + esc(g.context) + '</div>' : '') +
            '<div class="muted small">Первое: ' + esc(fmtDate(g.first)) + ' · последнее: ' + esc(fmtDate(g.last)) + '</div></details>';
        }).join('');
      }
    }
    var logBox = document.getElementById('errorLog');
    if (logBox) {
      var recent = a.entries.slice(-15).reverse();
      if (!recent.length) {
        logBox.innerHTML = '<div class="muted small">Журнал пуст.</div>';
      } else {
        logBox.innerHTML = recent.map(function (e) {
          var tone = e.level === 'error' ? 'bad' : (e.level === 'warn' ? 'warn' : 'info');
          var where = [];
          if (e.source) where.push(shortUrl(e.source) + (e.line ? ':' + e.line : ''));
          if (e.context) where.push(e.context);
          return '<div class="err-row"><span class="chip ' + tone + '">' + esc(e.kind) + '</span> ' +
            '<span class="muted small mono">' + esc(fmtTime(e.t)) + '</span>' +
            (e.count > 1 ? ' <span class="chip warn">×' + e.count + '</span>' : '') +
            '<div class="err-msg">' + esc(e.message) + '</div>' +
            (where.length ? '<div class="muted small mono err-where">' + esc(where.join(' · ')) + '</div>' : '') +
            (e.stack ? '<details class="err-stack"><summary>Стек</summary><pre>' + esc(e.stack) + '</pre></details>' : '') +
            '</div>';
        }).join('');
      }
    }
  }

  // ---- перехват ошибок ----
  window.addEventListener('error', function (ev) {
    try {
      if (!ev) return;
      var tgt = ev.target;
      if (tgt && tgt !== window && tgt !== document && tgt.tagName) {
        var src = tgt.src || tgt.href || '';
        if (!src) return;
        log('warn', 'resource', 'Не загрузился ресурс: ' + shortUrl(src), { context: tgt.tagName.toLowerCase(), source: src });
        return;
      }
      if (!ev.message && !ev.error) return;
      log('error', 'js', ev.message || (ev.error && ev.error.message) || 'Ошибка скрипта', {
        source: ev.filename, line: ev.lineno, col: ev.colno,
        stack: ev.error && ev.error.stack, context: 'window.onerror'
      });
    } catch (_) {}
  }, true);
  window.addEventListener('unhandledrejection', function (ev) {
    try {
      var r = ev && ev.reason;
      if (r && r.name === 'AbortError') return;
      var msg = r && r.message ? r.message : String(r || 'Необработанный промис');
      log('error', 'promise', msg, { stack: r && r.stack, context: 'unhandledrejection' });
    } catch (_) {}
  });

  // ---- перехват сетевых сбоев и 5xx ----
  var origFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : ((input && input.url) || '');
      var method = (init && init.method) || 'GET';
      return origFetch(input, init).then(function (res) {
        if (res && res.status >= 500) {
          log('error', 'http', 'HTTP ' + res.status + ' ' + (res.statusText || '') + ' · ' + method + ' ' + shortUrl(url), { code: res.status, context: method + ' ' + shortUrl(url) });
        }
        return res;
      }, function (err) {
        if (err && err.name === 'AbortError') throw err;
        log('error', 'network', 'Сетевая ошибка: ' + ((err && err.message) || String(err)), { context: method + ' ' + shortUrl(url), code: err && err.code });
        throw err;
      });
    };
  }

  function download(format) {
    var a = analyze();
    var stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15);
    if (format === 'json') {
      var data = JSON.stringify({ app: 'ANWSC(Analizator)', exportedAt: new Date().toISOString(), analysis: a }, null, 2);
      var h = window.NetToolsCap && window.NetToolsCap.h;
      if (h && h.saveBlob) {
        h.saveBlob(new Blob([data], { type: 'application/json' }), 'anwsc-errors-' + stamp + '.json').then(function () { toast('Отчёт сохранён'); });
      } else {
        toast('Сохранение недоступно');
      }
    } else if (format === 'copy') {
      var text = reportText(a);
      var hh = window.NetToolsCap && window.NetToolsCap.h;
      function done(ok) { toast(ok ? 'Отчёт скопирован' : 'Не удалось скопировать'); }
      if (hh && hh.copyText) hh.copyText(text).then(done);
      else if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
      else done(false);
    }
  }
  function clear() {
    entries = [];
    save();
    render();
    toast('Журнал ошибок очищен');
  }
  function initUi() {
    if (!document.getElementById('errorCard')) return;
    var b;
    if ((b = document.getElementById('errorRefresh'))) b.addEventListener('click', function () { render(); toast('Анализ обновлён'); });
    if ((b = document.getElementById('errorCopy'))) b.addEventListener('click', function () { download('copy'); });
    if ((b = document.getElementById('errorExport'))) b.addEventListener('click', function () { download('json'); });
    if ((b = document.getElementById('errorClear'))) b.addEventListener('click', function () { if (confirm('Очистить журнал ошибок?')) clear(); });
    render();
    window.addEventListener('resize', function () { clearTimeout(window.__errGraphT); window.__errGraphT = setTimeout(function () { drawGraph(entries); }, 150); });
    document.addEventListener('anwsc:redraw', function () { drawGraph(entries); });
  }

  load();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initUi);
  else initUi();

  window.NetToolsErrors = {
    log: log,
    entries: function () { return entries.slice(); },
    analyze: analyze,
    render: render,
    clear: clear,
    report: function () { return reportText(analyze()); },
    exportJson: function () { download('json'); },
    copyReport: function () { download('copy'); },
    classify: classify
  };
})();
