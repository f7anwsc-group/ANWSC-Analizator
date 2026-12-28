/* Адрес сервера ANWSC(A): в браузере по умолчанию тот же origin,
   в Android APK (file://) — настраиваемый адрес локального/сетевого сервера. */
(function () {
  'use strict';
  var KEY = 'anwsc.server';
  function norm(v) {
    v = String(v == null ? '' : v).trim().replace(/\/+$/, '');
    if (!v) return '';
    if (!/^https?:\/\//i.test(v)) v = 'http://' + v;
    return v;
  }
  function base() {
    try {
      var s = localStorage.getItem(KEY);
      if (s != null) return norm(s);
    } catch (e) {}
    return location.protocol === 'file:' ? 'http://127.0.0.1:8080' : '';
  }
  function set(v) {
    v = norm(v);
    try {
      if (v) localStorage.setItem(KEY, v);
      else localStorage.removeItem(KEY);
    } catch (e) {}
    return v;
  }
  function candidates() {
    var b = base();
    if (!b) return [];
    var explicit = false;
    try { explicit = localStorage.getItem(KEY) != null; } catch (e) {}
    var list = [b];
    if (!explicit && location.protocol === 'file:') {
      ['http://127.0.0.1:8080', 'http://127.0.0.1:8093'].forEach(function (c) { if (list.indexOf(c) < 0) list.push(c); });
    }
    return list;
  }
  if (typeof window.fetch === 'function' && !window.__anwscFetchWrapped) {
    var orig = window.fetch.bind(window);
    window.fetch = function (input, init) {
      var rel = typeof input === 'string' && input.charAt(0) === '/' && input.charAt(1) !== '/';
      var list = rel ? candidates() : [];
      if (!list.length) return orig(input, init);
      var i = 0;
      function attempt() {
        var b = list[i++];
        return orig(b + input, init).catch(function (err) {
          if (i < list.length) return attempt();
          throw err;
        });
      }
      return attempt().then(function (resp) {
        if (list.length > 1) {
          var used = list[i - 1];
          try { if (used && used !== base()) localStorage.setItem(KEY, used); } catch (e) {}
        }
        return resp;
      });
    };
    window.__anwscFetchWrapped = true;
  }
  function $id(s) { return document.getElementById(s); }
  function ping() {
    var out = $id('srvOut');
    if (out) out.textContent = 'Проверяем ' + (base() || location.origin) + ' …';
    var t0 = performance.now();
    return fetch('/health', { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }).then(function (d) {
      if (!d || !d.ok) throw new Error('некорректный ответ');
      if (out) out.textContent = 'Сервер доступен: ' + (base() || location.origin) + ' · ' + Math.round(performance.now() - t0) + ' мс';
      return true;
    }).catch(function (e) {
      if (out) out.textContent = 'Сервер недоступен: ' + (base() || location.origin) + '. Запустите ./nettools-server и проверьте адрес и порт (' + (e && e.message ? e.message : 'сеть') + ').';
      return false;
    });
  }
  function init() {
    var inp = $id('srvBase');
    if (!inp) return;
    inp.value = base();
    if ($id('srvSave')) $id('srvSave').addEventListener('click', function () {
      var v = set(inp.value);
      inp.value = v;
      var out = $id('srvOut');
      if (out) out.textContent = v ? 'Сохранено: ' + v : 'Используется адрес этой страницы (' + location.origin + ')';
      if (v) ping();
    });
    if ($id('srvPing')) $id('srvPing').addEventListener('click', ping);
    var out = $id('srvOut');
    if (out) {
      out.textContent = location.protocol === 'file:'
        ? 'В приложении укажите адрес сервера ANWSC(A), например http://192.168.1.5:8080 (или http://127.0.0.1:8080, если сервер запущен на этом же устройстве).'
        : 'Сейчас используется сервер ' + (base() || location.origin) + '.';
    }
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
  window.NetToolsServer = { base: base, set: set, ping: ping };
})();
