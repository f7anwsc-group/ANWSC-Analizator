/* Проверка сбоев сервиса по данным Detector404 и Downdetector (через сервер ANWSC(A)). */
(function () {
  'use strict';
  var $ = function (s) { return document.querySelector(s); };
  var els = { host: $('#outageHost'), btn: $('#outageBtn'), status: $('#outageStatus'), res: $('#outageResult'), quick: $('#outageQuick'), spinner: $('#outageSpinner') };
  if (!els.btn) return;
  var state = { busy: false, gen: 0 };
  var LEVEL = {
    good: ['ok', 'работает'],
    warn: ['warn', 'возможны сбои'],
    bad: ['bad', 'сбой'],
    unknown: ['info', 'нет данных']
  };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }
  function toast(msg) {
    var h = window.NetToolsCap && window.NetToolsCap.h;
    if (h && h.toast) h.toast(msg);
  }
  function setStatus(text, cls) {
    els.status.textContent = text;
    els.status.className = 'status' + (cls ? ' ' + cls : '');
  }
  function cleanHost(raw) {
    var s = String(raw || '').trim();
    if (!s) return '';
    if (s.indexOf('://') < 0) s = 'https://' + s;
    try {
      var u = new URL(s);
      return (u.hostname || '').replace(/^www\./i, '').toLowerCase();
    } catch (e) {
      return '';
    }
  }
  function chip(level, label) {
    var lv = LEVEL[level] || LEVEL.unknown;
    return '<span class="chip ' + lv[0] + '">' + esc(label || lv[1]) + '</span>';
  }
  function d404Html(d) {
    if (!d) return '';
    if (d.ok) {
      var parts = [];
      parts.push('<div class="outage-line">' + chip(d.level, d.summary ? null : null) + ' <b>' + esc(d.summary || (LEVEL[d.level] || LEVEL.unknown)[1]) + '</b></div>');
      if (d.detail) parts.push('<div class="outage-text">' + esc(d.detail) + '</div>');
      if (d.extra) parts.push('<div class="outage-text muted">' + esc(d.extra) + '</div>');
      if (d.down_cities != null) parts.push('<div class="muted small">Городов с проблемами доступа: ' + esc(d.down_cities) + (d.many_complaints ? ' · много жалоб' : '') + '</div>');
      parts.push('<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="' + esc(d.url) + '">Открыть на Detector404</a></div>');
      return parts.join('');
    }
    var msg = d.error === 'network' ? 'Detector404 не отвечает (сеть или таймаут).' : (d.error === 'not_found' ? 'Сервис не найден в базе Detector404 по этому домену — проверьте название вручную.' : (d.error === 'ip_not_supported' ? 'Detector404 отслеживает сервисы по доменным именам, а не по IP-адресам.' : 'Нет данных Detector404 (' + esc(d.error || 'ошибка') + ').'));
    return '<div class="outage-text muted">' + msg + '</div>' +
      '<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="' + esc(d.url || 'https://detector404.ru/') + '">Открыть Detector404</a>' +
      ' <a class="pill small" target="_blank" rel="noopener" href="https://detector404.ru/">Поиск сервиса</a></div>';
  }
  function ddHtml(d) {
    if (!d) return '';
    if (d.ok) {
      var lv = LEVEL[d.level] || LEVEL.unknown;
      return '<div class="outage-line">' + chip(d.level) + ' <b>' + esc(d.status || lv[1]) + '</b></div>' +
        '<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="' + esc(d.url) + '">Открыть на Downdetector</a></div>';
    }
    var msg = d.error === 'blocked'
      ? 'Страница Downdetector закрыта антибот-проверкой Cloudflare для запросов с сервера. Откройте ссылку в браузере — если сервис открывается, там виден статус и график жалоб.'
      : (d.error === 'network' ? 'Downdetector не отвечает (сеть или таймаут).' : (d.error === 'not_found' ? 'Страница сервиса на Downdetector не найдена по этому домену — попробуйте найти вручную на downdetector.com.' : (d.error === 'ip_not_supported' ? 'Downdetector отслеживает сервисы по доменным именам, а не по IP-адресам.' : 'Нет данных Downdetector (' + esc(d.error || 'ошибка') + ').')));
    return '<div class="outage-text muted">' + msg + '</div>' +
      '<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="' + esc(d.url || 'https://downdetector.com/') + '">Открыть Downdetector</a>' +
      ' <a class="pill small" target="_blank" rel="noopener" href="https://downdetector.com/">Поиск сервиса</a></div>';
  }
  function render(data, host) {
    var d404 = data.detector404 || {}, dd = data.downdetector || {};
    var lv = d404.ok ? (LEVEL[d404.level] || LEVEL.unknown) : ['info', 'нет данных'];
    var html = '<div class="outage-box">' +
      '<div class="outage-head"><span class="muted small">Сервис</span> <b>' + esc(host) + '</b> ' + (d404.ok ? '<span class="chip ' + lv[0] + '">' + esc(lv[1]) + '</span>' : '') + '</div>' +
      '<div class="outage-src"><div class="outage-src-title">Detector404</div>' + d404Html(d404) + '</div>' +
      '<div class="outage-src"><div class="outage-src-title">Downdetector</div>' + ddHtml(dd) + '</div>' +
      '</div>';
    els.res.innerHTML = html;
  }
  function check(rawHost) {
    var host = cleanHost(rawHost != null ? rawHost : els.host.value);
    if (!host) { toast('Укажите домен, например google.com'); return; }
    if (els.host && els.host.value.trim() !== host) els.host.value = host;
    var gen = ++state.gen;
    state.busy = true;
    els.btn.disabled = true;
    els.btn.textContent = 'ПРОВЕРЯЕМ…';
    if (els.spinner) els.spinner.hidden = false;
    els.res.innerHTML = '';
    setStatus('Запрашиваем Detector404 и Downdetector для ' + host + '…', '');
    fetch('/outage?host=' + encodeURIComponent(host), { cache: 'no-store' }).then(function (r) {
      return r.json().then(function (d) { return { ok: r.ok, d: d }; });
    }).then(function (res) {
      if (gen !== state.gen) return;
      var d = res.d || {};
      if (!res.ok || d.error) {
        var msg = d.error === 'bad_host' ? 'Некорректный домен.' : ('Ошибка: ' + (d.error || ('http ' + res.status)));
        setStatus(msg, 'bad');
        return;
      }
      render(d, d.host || host);
      var a = d.detector404 || {}, b = d.downdetector || {};
      var parts = [];
      if (a.ok) parts.push('Detector404: ' + (a.summary || a.level));
      else parts.push('Detector404: ' + (a.error === 'not_found' ? 'сервис не найден' : (a.error || 'нет данных')));
      parts.push('Downdetector: ' + (b.ok ? (b.status || b.level) : (b.error === 'blocked' ? 'закрыт Cloudflare (ссылка ниже)' : (b.error || 'нет данных'))));
      setStatus(parts.join(' · '), a.ok && (a.level === 'bad' || a.level === 'warn') ? 'warn' : '');
    }).catch(function (e) {
      if (gen !== state.gen) return;
      setStatus('Нет связи с сервером ANWSC(A): ' + (e && e.message ? e.message : 'ошибка сети'), 'bad');
    }).then(function () {
      if (gen !== state.gen) return;
      state.busy = false;
      els.btn.disabled = false;
      els.btn.textContent = 'ПРОВЕРИТЬ СБОИ';
      if (els.spinner) els.spinner.hidden = true;
    });
  }

  els.btn.addEventListener('click', function () { if (!state.busy) check(); });
  els.host.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); if (!state.busy) check(); } });
  if (els.quick) {
    Array.prototype.forEach.call(els.quick.querySelectorAll('[data-host]'), function (b) {
      b.addEventListener('click', function () {
        els.host.value = b.getAttribute('data-host');
        if (!state.busy) check();
      });
    });
  }
  window.NetToolsOutage = {
    check: check,
    refresh: function () { if (els.host && els.host.value && !els.res.innerHTML) check(els.host.value); }
  };
})();
