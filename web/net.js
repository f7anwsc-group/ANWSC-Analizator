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
    return '<div class="scan-item' + (isOpen ? ' open' : '') + '">' +
      '<span class="scan-port mono">' + r.port + '</span>' +
      '<span class="scan-svc">' + h.esc(svc) + '</span>' +
      '<span class="chip ' + tone + '">' + label + '</span>' +
      '<span class="scan-ms mono">' + (r.ms != null ? r.ms + ' мс' : '') + '</span>' +
      (r.banner ? '<div class="scan-banner mono">' + h.esc(r.banner) + '</div>' : '') +
      '</div>';
  }

  function renderScanResults() {
    var d = state.last;
    var box = $('#scanResults');
    var sum = $('#scanSummary');
    if (!box || !sum) return;
    if (!d) { box.innerHTML = ''; sum.hidden = true; return; }
    sum.hidden = false;
    var res = d.results || [];
    var open = res.filter(function (r) { return r.state === 'open'; });
    var filt = res.filter(function (r) { return r.state === 'filtered'; });
    var closed = res.filter(function (r) { return r.state === 'closed'; });
    var ips = (d.ips && d.ips.length) ? d.ips.join(', ') : d.ip;
    sum.innerHTML = statHtml('хост', d.host) + statHtml('IP', ips) + statHtml('DNS', d.dns_ms + ' мс') +
      statHtml('просканировано', d.scanned) + statHtml('открыто', open.length, open.length ? 'good' : '') +
      statHtml('время', Math.round((d.elapsed_ms || 0)) + ' мс');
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
    box.innerHTML = html;
    var tc = $('#scanToggleClosed');
    if (tc) tc.addEventListener('click', function () { state.showClosed = !state.showClosed; renderScanResults(); });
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
        return;
      }
      state.last = data;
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
    } finally {
      clearTimeout(timer);
      setScanning(false);
    }
  }

  function initNetUi() {
    if (!$('#scanBtn')) return;
    setPresetUi();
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
    refresh: function () { if (state.last) renderScanResults(); }
  };
  initNetUi();
})();
