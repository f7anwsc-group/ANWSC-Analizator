/* Вкладка «Настройки» ANWSC(Analizator): тема, акцент, компактный режим,
   вкладка по умолчанию, захват ошибок, экспорт/сброс и самодиагностика. */
(function () {
  'use strict';
  var KEY = 'anwsc.settings.v1';
  var DEFAULTS = { theme: 'auto', accent: 'emerald', compact: false, motion: true, defaultTab: 'speed', errorCapture: true, autoTest: 'off' };
  var TABS = { speed: 'Скорость', check: 'Хост', diag: 'Диагностика', site: 'Сайт', net: 'Сеть', vpn: 'VPN', history: 'История' };
  var AUTO_TESTS = { off: 'выключен', '30': 'каждые 30 минут', '60': 'каждый час', '180': 'каждые 3 часа', '360': 'каждые 6 часов', '1440': 'раз в сутки' };
  var ACCENTS = { emerald: 'Изумрудный', cyan: 'Лазурный', violet: 'Фиолетовый', amber: 'Янтарный', rose: 'Розовый' };
  var settings = {};
  var lastCheck = null;

  function $(s) { return document.getElementById(s); }
  function $$(s) { return Array.prototype.slice.call(document.querySelectorAll(s)); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function toast(msg) {
    var h = window.NetToolsCap && window.NetToolsCap.h;
    if (h && h.toast) h.toast(msg);
  }
  function load() {
    var out = {};
    Object.keys(DEFAULTS).forEach(function (k) { out[k] = DEFAULTS[k]; });
    try {
      var stored = localStorage.getItem(KEY);
      var raw = JSON.parse(stored || '{}');
      if (!stored) {
        var legacy = localStorage.getItem('nettools_theme');
        if (legacy === 'light' || legacy === 'dark') out.theme = legacy;
      }
      if (raw && typeof raw === 'object') {
        if (raw.theme === 'dark' || raw.theme === 'light' || raw.theme === 'auto') out.theme = raw.theme;
        if (raw.accent && ACCENTS[raw.accent]) out.accent = raw.accent;
        if (typeof raw.compact === 'boolean') out.compact = raw.compact;
        if (typeof raw.motion === 'boolean') out.motion = raw.motion;
        if (typeof raw.errorCapture === 'boolean') out.errorCapture = raw.errorCapture;
        if (raw.autoTest != null && AUTO_TESTS[String(raw.autoTest)]) out.autoTest = String(raw.autoTest);
        if (typeof raw.defaultTab === 'string') {
          if (TABS[raw.defaultTab]) out.defaultTab = raw.defaultTab;
          else if (raw.defaultTab === 'integrations') out.defaultTab = 'speed';
        }
      }
    } catch (e) {}
    return out;
  }
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(settings)); } catch (e) {}
  }
  function resolveTheme() {
    if (settings.theme === 'auto') {
      try { return (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark'; } catch (e) { return 'dark'; }
    }
    return settings.theme;
  }
  function apply() {
    var root = document.documentElement;
    var theme = resolveTheme();
    root.dataset.theme = theme;
    root.dataset.accent = settings.accent;
    root.dataset.density = settings.compact ? 'compact' : 'comfortable';
    root.dataset.motion = settings.motion ? 'on' : 'off';
    try { localStorage.setItem('nettools_theme', theme); } catch (e) {}
    var btn = $('themeBtn');
    if (btn) {
      btn.textContent = theme === 'light' ? '☾' : '☀';
      btn.setAttribute('aria-label', theme === 'light' ? 'Включить тёмную тему' : 'Включить светлую тему');
      btn.setAttribute('title', theme === 'light' ? 'Тёмная тема' : 'Светлая тема');
    }
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#eef2f7' : '#071426');
  }
  function storageInfo() {
    try {
      var bytes = 0, keys = 0;
      for (var i = 0; i < localStorage.length; i++) {
        var k = localStorage.key(i);
        bytes += (String(k).length + String(localStorage.getItem(k) || '').length) * 2;
        keys++;
      }
      return keys + ' записей · ' + (bytes < 1024 ? bytes + ' Б' : (bytes / 1024).toFixed(1) + ' КБ');
    } catch (e) { return 'хранилище недоступно'; }
  }
  function setTabButtons() {
    $$('[data-theme-opt]').forEach(function (b) { b.classList.toggle('active', b.dataset.themeOpt === settings.theme); });
    $$('[data-accent-opt]').forEach(function (b) { b.classList.toggle('active', b.dataset.accentOpt === settings.accent); });
  }
  function render() {
    setTabButtons();
    var c = $('setCompact'); if (c) c.checked = !!settings.compact;
    var m = $('setMotion'); if (m) m.checked = !!settings.motion;
    var e = $('setErrorCapture'); if (e) e.checked = !!settings.errorCapture;
    var s = $('setDefaultTab'); if (s) s.value = TABS[settings.defaultTab] ? settings.defaultTab : 'speed';
    var at = $('setAutoTest'); if (at) at.value = AUTO_TESTS[settings.autoTest] ? settings.autoTest : 'off';
    var info = $('setStorage'); if (info) info.textContent = 'Использовано локальное хранилище: ' + storageInfo() + '.';
    var ver = $('setVersion');
    if (ver) ver.textContent = 'ANWSC(Analizator) · Rust-сервер + веб-интерфейс · ' + (location.host || 'локальный файл') + ' · ' + new Date().getFullYear();
  }
  function notifySettings() {
    try {
      var copy = {}; Object.keys(settings).forEach(function (k) { copy[k] = settings[k]; });
      if (typeof CustomEvent === 'function') document.dispatchEvent(new CustomEvent('anwsc:settings', { detail: { settings: copy } }));
    } catch (e) {}
  }
  function set(patch, silent) {
    Object.keys(patch).forEach(function (k) { if (k in DEFAULTS) settings[k] = patch[k]; });
    save(); apply(); render(); notifySettings();
    if (!silent) toast('Настройки сохранены');
  }
  function onThemeButton(theme) {
    if (theme !== 'dark' && theme !== 'light') return;
    settings.theme = theme;
    save(); apply(); render();
  }
  function exportSettings() {
    var data = {
      app: 'ANWSC(Analizator)', exportedAt: new Date().toISOString(), settings: settings,
      errors: window.NetToolsErrors ? window.NetToolsErrors.analyze() : null
    };
    var text = JSON.stringify(data, null, 2);
    var h = window.NetToolsCap && window.NetToolsCap.h;
    var stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15);
    if (h && h.saveBlob) {
      h.saveBlob(new Blob([text], { type: 'application/json' }), 'anwsc-settings-' + stamp + '.json').then(function () { toast('Настройки и отчёт сохранены'); });
    } else if (h && h.copyText) {
      h.copyText(text).then(function (ok) { toast(ok ? 'Настройки скопированы' : 'Не удалось скопировать'); });
    }
  }
  function reset() {
    if (!confirm('Сбросить все настройки ANWSC(Analizator)?')) return;
    settings = loadDefaults();
    try { localStorage.removeItem(KEY); } catch (e) {}
    apply(); render(); notifySettings(); toast('Настройки сброшены');
  }
  function loadDefaults() {
    var out = {};
    Object.keys(DEFAULTS).forEach(function (k) { out[k] = DEFAULTS[k]; });
    return out;
  }
  function clearHistory() {
    if (!confirm('Очистить историю проверок и тестов?')) return;
    try { localStorage.removeItem((window.NetToolsApp && window.NetToolsApp.historyKey) || 'nettools_history_v1'); } catch (e) {}
    if (window.NetToolsApp && window.NetToolsApp.renderHistory) window.NetToolsApp.renderHistory();
    render(); toast('История очищена');
  }
  function clearScan() {
    try { localStorage.removeItem('anwsc.scan.last'); } catch (e) {}
    if (window.NetToolsNet && window.NetToolsNet.clearSaved) window.NetToolsNet.clearSaved();
    toast('Сохранённый скан удалён');
  }
  function runSelfCheck() {
    var out = $('selfCheckOut');
    if (out) out.innerHTML = '<div class="muted small">Выполняем самодиагностику…</div>';
    var checks = [];
    function add(ok, title, detail, level) {
      checks.push({ ok: ok, title: title, detail: detail, level: level || (ok ? 'ok' : 'bad') });
    }
    try {
      localStorage.setItem('__anwsc_probe', '1');
      var v = localStorage.getItem('__anwsc_probe');
      localStorage.removeItem('__anwsc_probe');
      add(v === '1', 'Локальное хранилище', v === '1' ? 'запись и чтение работают' : 'данные не сохраняются');
    } catch (e) { add(false, 'Локальное хранилище', 'недоступно: ' + (e && e.message)); }
    add(typeof navigator.onLine === 'boolean' ? navigator.onLine : true, 'Сеть устройства', navigator.onLine === false ? 'браузер сообщает об отсутствии сети' : 'online');
    add(typeof window.fetch === 'function', 'Fetch API', typeof window.fetch === 'function' ? 'доступен' : 'не поддерживается');
    var swObj = navigator.serviceWorker;
    var sw = !!swObj;
    add(sw, 'Service Worker', sw ? (swObj.controller ? 'активен, офлайн-кэш работает' : 'поддерживается, ещё не активирован') : 'не поддерживается (в APK офлайн-режим недоступен)', sw ? 'ok' : 'warn');
    var cv = document.createElement('canvas');
    add(!!(cv && cv.getContext && cv.getContext('2d')), 'Графики Canvas', cv && cv.getContext && cv.getContext('2d') ? '2D-контекст доступен' : 'графики не будут отображаться');
    add(!!(window.crypto && window.crypto.subtle), 'WebCrypto', window.crypto && window.crypto.subtle ? 'доступен (Wi-Fi-подбор WPA2)' : 'недоступен в этом окружении', window.crypto && window.crypto.subtle ? 'ok' : 'warn');
    var mods = [['NetTools', 'ядро'], ['NetToolsCap', 'захват трафика'], ['NetToolsNet', 'сканер портов'], ['NetToolsApi', 'API и AI'], ['NetToolsErrors', 'анализатор ошибок'], ['NetToolsSettings', 'настройки'], ['NetToolsApp', 'интерфейс']];
    var missing = mods.filter(function (m) { return !window[m[0]]; }).map(function (m) { return m[1]; });
    add(missing.length === 0, 'Модули приложения', missing.length ? 'не загружены: ' + missing.join(', ') : 'все модули на месте (' + mods.length + ')');
    var errs = window.NetToolsErrors ? window.NetToolsErrors.analyze().summary : { errors: 0, warnings: 0 };
    add(errs.errors === 0, 'Журнал ошибок', errs.errors ? 'зафиксировано ошибок: ' + errs.errors + ', предупреждений: ' + errs.warnings : 'ошибок нет, предупреждений: ' + errs.warnings, errs.errors ? 'warn' : 'ok');
    function finish(details) {
      if (details) checks.push(details);
      lastCheck = { at: Date.now(), checks: checks };
      var passed = checks.filter(function (c) { return c.ok && c.level === 'ok'; }).length;
      var bad = checks.filter(function (c) { return c.level === 'bad'; }).length;
      var warn = checks.filter(function (c) { return c.level === 'warn'; }).length;
      if (out) {
        out.innerHTML = '<div class="selfcheck-head"><span class="chip ' + (bad ? 'bad' : (warn ? 'warn' : 'ok')) + '">' + (bad ? 'есть проблемы' : warn ? 'есть замечания' : 'всё в порядке') + '</span>' +
          '<span class="muted small">пройдено ' + passed + ', замечаний ' + warn + ', ошибок ' + bad + '</span></div>' +
          checks.map(function (c) {
            var tone = c.level === 'ok' ? 'ok' : (c.level === 'warn' ? 'warn' : 'bad');
            return '<div class="selfcheck-row"><span class="chip ' + tone + '">' + (tone === 'ok' ? 'ok' : tone === 'warn' ? '!' : '×') + '</span><div><b>' + esc(c.title) + '</b><div class="muted small">' + esc(c.detail) + '</div></div></div>';
          }).join('');
      }
      toast(bad ? 'Самодиагностика: найдены проблемы' : 'Самодиагностика завершена');
      return lastCheck;
    }
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctrl) ctrl.abort(); }, 6500);
    var init = { cache: 'no-store' };
    if (ctrl) init.signal = ctrl.signal;
    var t0 = (window.performance && performance.now) ? performance.now() : Date.now();
    return Promise.resolve().then(function () {
      return fetch('/health', init).then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); });
    }).then(function (res) {
      clearTimeout(timer);
      var ms = Math.round(((window.performance && performance.now) ? performance.now() : Date.now()) - t0);
      add(!!(res.ok && res.d && res.d.ok), 'Сервер ANWSC(A)', res.ok && res.d && res.d.ok ? 'отвечает за ' + ms + ' мс' : 'некорректный ответ /health');
      return finish();
    }).catch(function (e) {
      clearTimeout(timer);
      var aborted = e && e.name === 'AbortError';
      add(false, 'Сервер ANWSC(A)', aborted ? 'нет ответа за 6,5 с — проверьте адрес и запуск сервера' : 'недоступен: ' + (e && e.message ? e.message : 'сеть'));
      if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'server', 'Самодиагностика: сервер ANWSC(A) недоступен' + (aborted ? ' (таймаут)' : ''), { context: '/health' });
      return finish();
    });
  }
  function bind() {
    $$('[data-theme-opt]').forEach(function (b) {
      b.addEventListener('click', function () { set({ theme: b.dataset.themeOpt }); });
    });
    $$('[data-accent-opt]').forEach(function (b) {
      b.addEventListener('click', function () { set({ accent: b.dataset.accentOpt }); });
    });
    var c = $('setCompact'); if (c) c.addEventListener('change', function () { set({ compact: c.checked }, true); });
    var m = $('setMotion'); if (m) m.addEventListener('change', function () { set({ motion: m.checked }, true); });
    var e = $('setErrorCapture');
    if (e) e.addEventListener('change', function () {
      set({ errorCapture: e.checked }, true);
      toast(e.checked ? 'Захват ошибок включён' : 'Захват ошибок выключен');
    });
    var s = $('setDefaultTab');
    if (s) s.addEventListener('change', function () {
      if (TABS[s.value]) { set({ defaultTab: s.value }, true); toast('Вкладка при запуске: ' + TABS[s.value]); }
    });
    var at = $('setAutoTest');
    if (at) at.addEventListener('change', function () {
      var v = AUTO_TESTS[at.value] ? at.value : 'off';
      set({ autoTest: v }, true);
      toast(v === 'off' ? 'Автотест скорости выключен' : 'Автотест скорости: ' + AUTO_TESTS[v]);
    });
    var b;
    if ((b = $('setExport'))) b.addEventListener('click', exportSettings);
    if ((b = $('setReset'))) b.addEventListener('click', reset);
    if ((b = $('setClearHistory'))) b.addEventListener('click', clearHistory);
    if ((b = $('setClearScan'))) b.addEventListener('click', clearScan);
    if ((b = $('setOpenServer')) && window.NetToolsApp) b.addEventListener('click', function () { window.NetToolsApp.showTab('net'); });
    if ((b = $('selfCheckBtn'))) b.addEventListener('click', function () { runSelfCheck(); });
  }
  function refresh() {
    render();
    if (window.NetToolsErrors && window.NetToolsErrors.render) window.NetToolsErrors.render();
  }
  function updateOnlineBadge() {
    var el = $('onlineBadge');
    if (!el) return;
    var on = navigator.onLine !== false;
    el.className = 'chip small online-badge ' + (on ? 'ok' : 'bad');
    el.innerHTML = '<i class="dot-live"></i><span>' + (on ? 'online' : 'offline') + '</span>';
  }
  function init() {
    settings = load();
    updateOnlineBadge();
    apply();
    bind();
    render();
    var initTab = '';
    try { initTab = String(location.hash || '').replace(/^#/, ''); } catch (e) {}
    if (window.NetToolsApp && TABS[initTab]) {
      try { window.NetToolsApp.showTab(initTab); } catch (e) {}
    } else if (window.NetToolsApp && TABS[settings.defaultTab]) {
      try { window.NetToolsApp.showTab(settings.defaultTab); } catch (e) {}
    }
    document.addEventListener('anwsc:theme', function (ev) {
      if (ev && ev.detail && ev.detail.theme) onThemeButton(ev.detail.theme);
    });
    document.addEventListener('anwsc:tab', function (ev) {
      if (ev && ev.detail && ev.detail.name === 'settings') refresh();
    });
    try {
      var mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)');
      if (mq && mq.addEventListener) mq.addEventListener('change', function () { if (settings.theme === 'auto') { apply(); render(); if (window.NetToolsErrors) window.NetToolsErrors.render(); } });
    } catch (e) {}
    window.addEventListener('online', function () { updateOnlineBadge(); toast('Соединение восстановлено'); });
    window.addEventListener('offline', function () {
      updateOnlineBadge();
      toast('Нет соединения с интернетом');
      if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'network', 'Устройство перешло в офлайн-режим', { context: 'navigator.onLine=false' });
    });
    // app.js загружается раньше настроек, поэтому после инициализации сообщаем ему,
    // что можно планировать автотест и перерисовать графики под сохранённую тему/акцент.
    notifySettings();
  }
  window.NetToolsSettings = {
    get: function () { var o = {}; Object.keys(settings).forEach(function (k) { o[k] = settings[k]; }); return o; },
    set: set,
    refresh: refresh,
    runSelfCheck: runSelfCheck,
    lastCheck: function () { return lastCheck; },
    exportSettings: exportSettings,
    defaults: DEFAULTS,
    tabs: TABS,
    autoTests: AUTO_TESTS,
    accents: ACCENTS
  };

  // init() после экспорта API: notifySettings() из init() должен видеть window.NetToolsSettings
  // (иначе app.js не сможет запланировать автотест при загрузке страницы).
  init();
})();
