(function () {
  'use strict';
  var Cap = window.NetToolsCap;
  var h = Cap ? Cap.h : null;
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };

  var PRESETS = {
    top: [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 27017],
    web: [80, 443, 3000, 4443, 5000, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443, 10000],
    db: [1433, 1521, 2181, 2375, 2376, 3306, 5432, 5672, 5984, 6379, 7000, 7001, 9042, 9092, 9200, 9300, 11211, 15672, 27017]
  };
  function range(a, b) {
    var out = [];
    for (var p = a; p <= b; p++) out.push(p);
    return out;
  }

  var state = { preset: 'top', running: false, abort: null, last: null, showClosed: false };

  function parsePorts(text) {
    var raw = String(text || '').trim();
    if (!raw) return { error: 'Укажите порты, например: 22,80,443,8000-8100' };
    var parts = raw.split(/[\s,;]+/).filter(Boolean);
    var set = {};
    for (var i = 0; i < parts.length; i++) {
      var tok = parts[i];
      var m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(tok);
      if (!m) return { error: 'Некорректный элемент: ' + tok };
      var a = parseInt(m[1], 10);
      var b = m[2] ? parseInt(m[2], 10) : a;
      if (a < 1 || b > 65535 || a > b) return { error: 'Порт вне диапазона 1–65535: ' + tok };
      if (b - a > 1500) return { error: 'Слишком большой диапазон: ' + tok };
      for (var p = a; p <= b; p++) set[p] = 1;
    }
    var ports = Object.keys(set).map(Number).sort(function (x, y) { return x - y; });
    if (!ports.length) return { error: 'Не указано ни одного порта' };
    if (ports.length > 1500) return { error: 'Не больше 1500 портов за один скан' };
    return { ports: ports };
  }

  function collectPorts() {
    if (state.preset === 'custom') return parsePorts($('#scanPorts').value);
    if (state.preset === 'common') return { ports: range(1, 1024) };
    var p = PRESETS[state.preset] || PRESETS.top;
    return { ports: p.slice() };
  }

  function setPresetUi() {
    $$('#scanPresets .pill').forEach(function (b) {
      b.classList.toggle('active', b.dataset.preset === state.preset);
    });
    var row = $('#scanPortsRow');
    if (row) row.hidden = state.preset !== 'custom';
  }

  function errorText(code) {
    return ({
      bad_host: 'Некорректный хост или IP.',
      bad_ports: 'Не выбраны порты.',
      too_many_ports: 'Слишком много портов за один скан (максимум 1500).',
      dns_failed: 'Не удалось разрешить имя — проверьте адрес или DNS.',
      scan_timeout: 'Скан занял слишком много времени. Сузьте диапазон портов.',
      bad_request: 'Сервер не понял запрос.',
      network: 'Нет связи с сервером ANWSC(A).'
    })[code] || ('Ошибка: ' + code);
  }

  function setScanning(on) {
    state.running = on;
    var btn = $('#scanBtn');
    if (btn) {
      btn.disabled = on;
      btn.textContent = on ? 'СКАНИРУЕМ…' : 'СКАНИРОВАТЬ ПОРТЫ';
    }
    var sp = $('#scanSpinner');
    if (sp) sp.hidden = !on;
  }

  function statHtml(label, value, cls) {
    return '<div class="stat' + (cls ? ' ' + cls : '') + '"><b>' + h.esc(String(value)) + '</b>' + h.esc(label) + '</div>';
  }

  function portRowHtml(r) {
    var isOpen = r.state === 'open';
    var tone = isOpen ? 'ok' : (r.state === 'filtered' ? 'warn' : 'info');
    var label = isOpen ? 'открыт' : (r.state === 'filtered' ? 'фильтр' : 'закрыт');
    var svc = r.service || (isOpen ? 'служба не определена' : '');
    var extra = '';
    if (r.web) {
      var w = r.web, wb = ['HTTP ' + w.status + (w.server ? ' · ' + w.server : '')];
      if (w.powered) wb.push(w.powered);
      wb.push('HSTS ' + (w.hsts ? 'да' : 'нет') + ' · CSP ' + (w.csp ? 'да' : 'нет') + ' · X-Frame ' + (w.xfo ? 'да' : 'нет'));
      extra += '<div class="scan-banner mono">' + h.esc(wb.join(' · ')) + '</div>';
    }
    if (r.tls) {
      var t = r.tls, tb = [];
      if (t.handshake_failed) tb.push('TLS-рукопожатие не удалось');
      else {
        tb.push(t.protocol || 'TLS');
        if (t.subject) tb.push('CN: ' + t.subject);
        if (t.issuer) tb.push('CA: ' + t.issuer);
        if (t.days_left != null) tb.push(t.days_left < 0 ? 'срок истёк ' + (-t.days_left) + ' дн. назад' : 'действует ещё ' + t.days_left + ' дн.');
        if (t.self_signed) tb.push('самоподписанный');
      }
      extra += '<div class="scan-banner mono">' + h.esc(tb.join(' · ')) + '</div>';
    }
    if (r.probe && r.probe.info) {
      extra += '<div class="scan-banner mono">' + (r.probe.ok ? 'проба: ' : 'проба (защищено): ') + h.esc(r.probe.info) + '</div>';
    }
    return '<div class="scan-item' + (isOpen ? ' open' : '') + '">' +
      '<span class="scan-port mono">' + r.port + '</span>' +
      '<span class="scan-svc">' + h.esc(svc) + '</span>' +
      '<span class="chip ' + tone + '">' + label + '</span>' +
      '<span class="scan-ms mono">' + (r.ms != null ? r.ms + ' мс' : '') + '</span>' +
      (r.banner ? '<div class="scan-banner mono">' + h.esc(r.banner) + '</div>' : '') + extra +
      '</div>';
  }

  var SEV_LABEL = { critical: 'критично', high: 'высокий', medium: 'средний', low: 'низкий', info: 'инфо', unknown: 'неизвестно' };
  var SEV_TONE = { critical: 'bad', high: 'bad', medium: 'warn', low: 'info', info: 'info', unknown: 'info' };
  function vulnHtml(v) {
    if (!v) return '';
    if (!v.total) {
      return '<div class="vuln-box"><div class="vuln-head"><b>Уязвимости открытых портов</b> <span class="chip ok">не обнаружено</span></div>' +
        '<div class="muted small">Проверены баннеры и версии ПО, TLS-сертификаты, HTTP-заголовки и активные пробы Redis/Memcached/Docker/Elasticsearch. Это эвристика, а не полный пентест.</div></div>';
    }
    var findings = v.findings || [];
    var items = findings.map(function (f) {
      var cves = (f.cves && f.cves.length) ? '<span class="mono">' + h.esc(f.cves.join(', ')) + '</span>' : '';
      var btn = f.cveQuery ? ' <button class="pill small" type="button" data-cve-query="' + h.esc(f.cveQuery) + '">CVE онлайн</button>' : '';
      return '<div class="vuln-item sev-' + h.esc(f.severity) + '">' +
        '<div class="vuln-head"><span class="chip ' + (SEV_TONE[f.severity] || 'info') + '">' + h.esc(SEV_LABEL[f.severity] || f.severity) + '</span> ' +
        '<b>' + h.esc(f.title) + '</b> <span class="mono muted">порт ' + f.port + '</span></div>' +
        '<div class="vuln-detail">' + h.esc(f.detail) + '</div>' +
        (f.fix ? '<div class="vuln-fix">Исправление: ' + h.esc(f.fix) + '</div>' : '') +
        ((cves || btn) ? '<div class="vuln-cves">' + cves + btn + '</div>' : '') +
        '<div class="vuln-cve-out" hidden></div>' +
        '</div>';
    }).join('');
    return '<div class="vuln-box"><div class="vuln-head"><b>Уязвимости открытых портов</b> ' +
      '<span class="chip ' + (SEV_TONE[v.level] || 'info') + '">риск: ' + h.esc(SEV_LABEL[v.level] || v.level) + ' (' + (v.score || 0) + ')</span> ' +
      '<span class="muted small">найдено: ' + v.total + '</span></div>' +
      '<div class="muted small">Оценка по баннерам/версиям, TLS, HTTP-заголовкам и активным пробам. «CVE онлайн» ищет известные CVE продукта в базах CIRCL/NVD, todayscves.com, secure.com/cve и cve.org (может быть много записей — сверяйте версию). <button class="pill small" type="button" data-ai-scan="1">AI-анализ</button></div>' +
      items + '</div>';
  }

  var cveCache = {};
  var CVE_CACHE_MS = 10 * 60 * 1000;
  function renderCves(q, d, cached) {
    var items = d && d.items || [];
    var srcs = (d.sources || []).map(function (s) { return s.name + (s.ok ? ' (' + (s.count || 0) + ')' : ' — недоступен'); }).join(', ') || d.source || 'CIRCL/NVD, todayscves.com, secure.com/cve, cve.org';
    var errs = (d.errors || []);
    var head = '<div class="muted small">Базы: ' + h.esc(srcs) + (cached ? ' · из кэша' : '') + '</div>' +
      (errs.length ? '<div class="muted small">Ошибки источников: ' + h.esc(errs.join('; ')) + '</div>' : '');
    if (!items.length) return head + '<div class="muted small">CVE для «' + h.esc(q) + '» не найдено.</div>';
    return head + '<div class="muted small">Найдено CVE: ' + items.length + ' (топ по CVSS)</div>' + items.map(function (c) {
      return '<div class="cve-row"><span class="chip ' + (SEV_TONE[c.severity] || 'info') + '">' + h.esc(c.score != null ? c.score : '—') + '</span> ' +
        '<a href="' + h.esc(c.url) + '" target="_blank" rel="noopener" class="mono">' + h.esc(c.id) + '</a> ' +
        '<span class="muted small">' + h.esc(c.published || '') + (c.source ? ' · ' + h.esc(c.source) : '') + '</span><div class="cve-sum">' + h.esc(c.summary || '') + '</div></div>';
    }).join('');
  }
  function loadCves(btn) {
    if (btn.dataset.busy) return;
    var q = btn.getAttribute('data-cve-query');
    var out = btn.closest('.vuln-item').querySelector('.vuln-cve-out');
    out.hidden = false;
    var hit = cveCache[q];
    if (hit && Date.now() - hit.t < CVE_CACHE_MS) {
      out.innerHTML = renderCves(q, hit.d, true);
      return;
    }
    if (hit) delete cveCache[q];
    btn.dataset.busy = '1';
    out.innerHTML = '<div class="muted small">Запрос CVE для ' + h.esc(q) + '…</div>';
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctrl) ctrl.abort(); }, 25000);
    var init = { cache: 'no-store' };
    if (ctrl) init.signal = ctrl.signal;
    fetch('/cve?product=' + encodeURIComponent(q), init).then(function (r) { return r.json().then(function (d) { return { ok: r.ok, status: r.status, d: d }; }); }).then(function (res) {
      var d = res.d || {};
      if (!res.ok || d.error) {
        var em = d.message || d.error || ('HTTP ' + res.status);
        if (em === 'bad_product') em = 'некорректный продукт для поиска CVE';
        else if (em === 'network') em = 'сервер ANWSC(A) не смог связаться с базами CVE — проверьте интернет на сервере';
        else if (em === 'all_sources_failed') em = 'все базы CVE недоступны, повторите позже';
        out.innerHTML = '<div class="muted small">Не удалось получить CVE: ' + h.esc(em) + '</div>';
        return;
      }
      cveCache[q] = { t: Date.now(), d: d };
      out.innerHTML = renderCves(q, d, false);
    }).catch(function (e) {
      out.innerHTML = '<div class="muted small">' + (e && e.name === 'AbortError' ? 'CVE: превышен таймаут запроса. Проверьте соединение с сервером ANWSC(A) и повторите.' : 'Нет связи с сервером ANWSC(A). Проверьте адрес сервера в настройках.') + '</div>';
    }).then(function () {
      clearTimeout(timer);
      delete btn.dataset.busy;
    });
  }
  var SCAN_STORE = 'anwsc.scan.last';
  function saveScan(d) {
    try { localStorage.setItem(SCAN_STORE, JSON.stringify(d)); } catch (e) {}
  }
  function loadScan() {
    try {
      var raw = localStorage.getItem(SCAN_STORE);
      if (!raw) return null;
      var d = JSON.parse(raw);
      return d && typeof d === 'object' && Array.isArray(d.results) ? d : null;
    } catch (e) { return null; }
  }

  function cssVar(name, fb) {
    try { var v = getComputedStyle(document.documentElement).getPropertyValue(name).trim(); return v || fb; } catch (e) { return fb; }
  }
  function drawScanChart(open, filt, closed, scanned) {
    var wrap = $('#scanChart'), cv = $('#scanGraph'), legend = $('#scanChartLegend');
    if (!wrap || !cv || !cv.getContext) return;
    wrap.hidden = false;
    var parts = [
      { n: open, label: 'открытые', color: cssVar('--ok', '#2fe0a0') },
      { n: filt, label: 'фильтруются', color: cssVar('--warn', '#f5b942') },
      { n: closed, label: 'закрытые', color: cssVar('--muted', '#8ea5c4') }
    ];
    var total = open + filt + closed || scanned || 1;
    if (legend) {
      legend.innerHTML = parts.map(function (p) {
        return '<span><i style="background:' + p.color + '"></i>' + p.label + ': <b>' + p.n + '</b></span>';
      }).join('') + '<span class="muted">всего: ' + total + '</span>';
    }
    var cssW = cv.clientWidth || 360, cssH = 96, dpr = window.devicePixelRatio || 1;
    if (cv.width !== Math.round(cssW * dpr) || cv.height !== Math.round(cssH * dpr)) {
      cv.width = Math.round(cssW * dpr); cv.height = Math.round(cssH * dpr);
    }
    var ctx = cv.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);
    var cx = cssW / 2, cy = cssH / 2, r = 31, lw = 13;
    var start = -Math.PI / 2, gap = parts.filter(function (p) { return p.n > 0; }).length > 1 ? 0.035 : 0;
    ctx.lineCap = 'butt';
    parts.forEach(function (p) {
      if (!p.n) return;
      var ang = Math.PI * 2 * p.n / total;
      if (ang <= gap * 2) gap = 0;
      ctx.beginPath();
      ctx.arc(cx, cy, r, start + gap, start + ang - gap);
      ctx.strokeStyle = p.color;
      ctx.lineWidth = lw;
      ctx.stroke();
      start += ang;
    });
    ctx.fillStyle = cssVar('--text', '#eaf2ff');
    ctx.textAlign = 'center';
    ctx.font = '700 16px sans-serif';
    ctx.fillText(String(scanned || total), cx, cy + 2);
    ctx.font = '9px sans-serif';
    ctx.fillStyle = cssVar('--muted', '#8ea5c4');
    ctx.fillText('портов проверено', cx, cy + 14);
  }
  function renderScanResults() {
    var d = state.last;
    var box = $('#scanResults');
    var sum = $('#scanSummary');
    if (!box || !sum) return;
    if (!d) {
      box.innerHTML = '';
      sum.hidden = true;
      var sc = $('#scanChart');
      if (sc) sc.hidden = true;
      return;
    }
    sum.hidden = false;
    var res = d.results || [];
    var open = res.filter(function (r) { return r.state === 'open'; });
    var filt = res.filter(function (r) { return r.state === 'filtered'; });
    var closed = res.filter(function (r) { return r.state === 'closed'; });
    var ips = (d.ips && d.ips.length) ? d.ips.join(', ') : d.ip;
    sum.innerHTML = statHtml('хост', d.host) + statHtml('IP', ips) + statHtml('DNS', d.dns_ms + ' мс') +
      statHtml('просканировано', d.scanned) + statHtml('открыто', open.length, open.length ? 'good' : '') +
      statHtml('время', Math.round((d.elapsed_ms || 0)) + ' мс');
    drawScanChart(open.length, filt.length, closed.length, d.scanned || res.length);
    var html = '';
    if (open.length) {
      html += '<div class="scan-group-title open">Открытые порты <span class="muted small">' + open.length + '</span></div>' +
        open.map(portRowHtml).join('');
    } else {
      html += '<div class="scan-group-title open">Открытых портов не найдено</div>';
    }
    if (filt.length) {
      html += '<div class="scan-group-title">Отфильтрованы (не отвечают) <span class="muted small">' + filt.length + '</span></div>' +
        filt.slice(0, 200).map(portRowHtml).join('') +
        (filt.length > 200 ? '<div class="muted small scan-more">Показаны первые 200 из ' + filt.length + '</div>' : '');
    }
    if (state.showClosed && closed.length) {
      html += '<div class="scan-group-title">Закрытые <span class="muted small">' + closed.length + '</span></div>' +
        closed.slice(0, 300).map(portRowHtml).join('') +
        (closed.length > 300 ? '<div class="muted small scan-more">Показаны первые 300 из ' + closed.length + '</div>' : '');
    }
    if (closed.length) {
      html += '<div class="btn-row"><button id="scanToggleClosed" class="pill small" type="button">' +
        (state.showClosed ? 'Скрыть закрытые' : 'Показать закрытые') + ' (' + closed.length + ')</button></div>';
    }
    html += vulnHtml(d.vulns);
    box.innerHTML = html;
    var tc = $('#scanToggleClosed');
    if (tc) tc.addEventListener('click', function () { state.showClosed = !state.showClosed; renderScanResults(); });
    $$('#scanResults [data-ai-scan]').forEach(function (b) {
      b.addEventListener('click', function () {
        var api = window.NetToolsApi;
        if (api && api.askAi) api.askAi(true, '');
        else h.toast('Модуль API не загрузился');
      });
    });
    $$('#scanResults [data-cve-query]').forEach(function (b) {
      if (b.dataset.bound) return;
      b.dataset.bound = '1';
      b.addEventListener('click', function () { loadCves(b); });
    });
  }

  async function runScan() {
    if (state.running) return;
    var hostInput = $('#scanHost');
    var host = String(hostInput ? hostInput.value : '').trim();
    if (!host) {
      h.toast('Введите сайт или IP');
      if (hostInput) hostInput.focus();
      return;
    }
    var picked = collectPorts();
    if (picked.error) { h.toast(picked.error); return; }
    state.last = null;
    state.showClosed = false;
    renderScanResults();
    var status = $('#scanStatus');
    setScanning(true);
    if (status) status.textContent = 'Сканируем ' + host + ': ' + picked.ports.length + ' портов TCP…';
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctrl) ctrl.abort(); }, 55000);
    var t0 = performance.now();
    try {
      var init = {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: host, ports: picked.ports }),
        cache: 'no-store'
      };
      if (ctrl) init.signal = ctrl.signal;
      var resp = await fetch('/scan', init);
      var data = await resp.json();
      if (!resp.ok || data.error) {
        var code = data && data.error ? data.error : 'network';
        if (status) status.textContent = errorText(code);
        h.toast(errorText(code));
        if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'scan', 'Скан портов: ' + errorText(code), { context: host, code: code });
        return;
      }
      state.last = data;
      saveScan(data);
      renderScanResults();
      if (status) {
        status.textContent = data.host + ' (' + data.ip + '): открыто ' + data.open + ' из ' +
          data.scanned + ' портов за ' + Math.round(performance.now() - t0) + ' мс.';
      }
      if (data.open === 0) h.toast('Открытых портов не найдено');
    } catch (e) {
      var aborted = e && e.name === 'AbortError';
      var msg = aborted ? 'Скан прерван по таймауту.' : 'Нет связи с сервером ANWSC(A).';
      if (status) status.textContent = msg;
      h.toast(msg);
      if (window.NetToolsErrors) window.NetToolsErrors.log(aborted ? 'warn' : 'error', aborted ? 'timeout' : 'network', 'Скан портов: ' + msg, { context: host });
    } finally {
      clearTimeout(timer);
      setScanning(false);
    }
  }

  function initNetUi() {
    if (!$('#scanBtn')) return;
    setPresetUi();
    var restored = loadScan();
    if (restored) {
      state.last = restored;
      renderScanResults();
      var hn = $('#scanHost');
      if (hn && !hn.value) hn.value = restored.host || '';
      var statusEl = $('#scanStatus');
      if (statusEl) statusEl.textContent = 'Показан последний скан: ' + restored.host + ' (' + restored.ip + '), открыто ' + restored.open + ' из ' + restored.scanned + '.';
    }
    var presets = $('#scanPresets');
    if (presets) presets.addEventListener('click', function (e) {
      var b = e.target && e.target.closest ? e.target.closest('button[data-preset]') : null;
      if (!b || state.running) return;
      state.preset = b.dataset.preset || 'top';
      setPresetUi();
    });
    $('#scanBtn').addEventListener('click', runScan);
    var hostInput = $('#scanHost');
    if (hostInput) hostInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') runScan(); });
    var portsInput = $('#scanPorts');
    if (portsInput) portsInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') runScan(); });
  }

  window.NetToolsNet = {
    refresh: function () { if (state.last) renderScanResults(); },
    last: function () { return state.last; },
    clearSaved: function () {
      state.last = null;
      try { localStorage.removeItem(SCAN_STORE); } catch (e) {}
      renderScanResults();
      var st = $('#scanStatus');
      if (st) st.textContent = 'Сохранённый скан удалён. Укажите сайт или IP и запустите новый скан.';
    }
  };
  initNetUi();
})();
