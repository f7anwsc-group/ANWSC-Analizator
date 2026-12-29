/* ANWSC(VPN) — интеграция с github.com/plevokvselennoy47/anwsc-vpn-:
   проверка VPN-конфигов, загрузка подписок, проверка сети и обновлений через сервер ANWSC(A). */
(function () {
  'use strict';
  function $(s) { return document.querySelector(s); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }
  var els = {
    card: $('#vpnCard'), status: $('#vpnStatus'), protocols: $('#vpnProtocols'), protocol: $('#vpnProtocol'),
    input: $('#vpnConfig'), analyze: $('#vpnAnalyze'), fetch: $('#vpnFetch'), network: $('#vpnNetwork'),
    updates: $('#vpnUpdates'), clear: $('#vpnClear'), out: $('#vpnOut'),
    files: $('#vpnFiles'), filesOut: $('#vpnFilesOut'), save: $('#vpnSave'),
    profiles: $('#vpnProfiles'), profilesRefresh: $('#vpnProfilesRefresh')
  };
  if (!els.card) return;
  var state = { statusLoaded: false, busy: false, fetched: '', status: null, files: [], profiles: [] };

  var RULES = {
    wireguard: '[Interface]\nPrivateKey = ...\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0',
    openvpn: 'client\ndev tun\nproto udp\nremote vpn.example.com 1194\n<ca>...</ca>',
    'vless-reality': 'vless://uuid@vpn.example.com:443?security=reality&sni=example.com&fp=chrome&pbk=...&sid=...&type=tcp#Мой узел',
    trojan: 'trojan://password@vpn.example.com:443?sni=example.com#Мой узел',
    shadowsocks: 'ss://BASE64(method:password)@vpn.example.com:8388#Мой узел',
    hysteria2: 'hysteria2://password@vpn.example.com:443?sni=example.com#Мой узел',
    amneziawg: '[Interface]\nPrivateKey = ...\nJc = 4\nJmin = 40\nJmax = 70\n[Peer]\nPublicKey = ...\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0',
    xray: '{ "outbounds": [ { "protocol": "vless", "settings": { "vnext": [ { "address": "vpn.example.com", "port": 443 } ] } } ] }'
  };
  var SUB_HINT = 'https://подписка.example.com/sub?token=...';

  function applyPlaceholder() {
    if (!els.protocol || !els.input) return;
    var p = els.protocol.value;
    els.input.placeholder = p === 'subscription' ? SUB_HINT : (p === 'auto' ? 'Вставьте конфиг WireGuard / OpenVPN / VLESS Reality / Trojan / Shadowsocks / Hysteria2 / Xray, ссылку vless://…, trojan://…, ss://…, hysteria2://… или HTTPS-ссылку на подписку' : (RULES[p] || RULES.wireguard));
  }

  function failText(e) {
    var m = e && e.message ? e.message : String(e || '');
    if (/Failed to fetch|NetworkError|Load failed|network/i.test(m)) return 'Нет связи с сервером ANWSC(A). Проверьте адрес сервера в настройках и повторите.';
    if (/HTTP 405/.test(m)) return 'Метод не поддерживается сервером ANWSC(A). Обновите сервер.';
    if (/HTTP 404/.test(m)) return 'Сервер ANWSC(A) не поддерживает VPN API — обновите сервер до актуальной версии.';
    return m || 'Неизвестная ошибка';
  }

  async function call(path, opts) {
    var res;
    try {
      res = await fetch(path, Object.assign({ cache: 'no-store' }, opts || {}));
    } catch (e) {
      throw new Error(failText(e));
    }
    var d = null;
    try { d = await res.json(); } catch (e) { d = null; }
    if (!res.ok || !d || d.ok === false) {
      var msg = d && (d.message || d.error) ? (d.message || d.error) : ('HTTP ' + res.status);
      if (d && d.error === 'bad_request' && !d.message) msg = 'Некорректный запрос к серверу ANWSC(A)';
      if (d && d.error === 'not_found') msg = 'VPN API не найден на сервере — обновите сервер ANWSC(A)';
      throw new Error(msg);
    }
    return d;
  }

  function logError(msg, ctx) {
    try { if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'network', 'ANWSC(VPN): ' + msg, { context: ctx || '' }); } catch (e) {}
  }

  function toolLine(name, t) {
    if (!t || !t.installed) return '<span class="chip info">' + esc(name) + ': не установлен</span>';
    var ok = t.compatible !== false;
    return '<span class="chip ' + (ok ? 'ok' : 'warn') + '">' + esc(name) + ': ' + esc(t.version || 'есть') + '</span>';
  }

  function renderStatus(d) {
    state.status = d;
    var t = d.tools || {};
    var html = '<div class="vpn-chips">' + toolLine('WireGuard', t.wireguard) + toolLine('AmneziaWG', t.amneziawg) +
      toolLine('OpenVPN', t.openvpn) + toolLine('sing-box', t.singbox) + '</div>';
    html += '<div class="muted small">ANWSC(VPN) ' + esc(d.version || '') + ' · платформа: ' + esc(d.runsOn || '') + '/' + esc(d.platform || '') + '. ' + esc(d.notes || '') + '</div>';
    els.status.innerHTML = html;
    if (els.protocols) {
      els.protocols.innerHTML = (d.protocols || []).map(function (p) {
        var tool = p.tool === 'wg' ? t.wireguard : p.tool === 'awg' ? t.amneziawg : p.tool === 'openvpn' ? t.openvpn : p.tool === 'sing-box' ? t.singbox : null;
        var st = tool && tool.installed ? (tool.compatible === false ? 'нужна версия 1.12+' : 'готов') : (tool ? 'не установлен' : 'анализ конфига');
        return '<div class="vpn-proto"><b>' + esc(p.title) + '</b> <span class="muted">· ' + esc(p.transport) + ' · ' + esc(st) + '</span></div>';
      }).join('');
    }
  }

  async function loadStatus(force) {
    if (state.statusLoaded && !force) return state.status;
    state.statusLoaded = true;
    if (els.status) els.status.innerHTML = '<span class="muted small">Проверяем инструменты ANWSC(VPN)…</span>';
    try {
      var d = await call('/vpn/status');
      renderStatus(d);
      return d;
    } catch (e) {
      state.statusLoaded = false;
      if (els.status) els.status.innerHTML = '<span class="muted small">Статус ANWSC(VPN) недоступен: ' + esc(failText(e)) + '</span>';
      logError('статус недоступен', failText(e));
      return null;
    }
  }

  function parseEndpoint(ep) {
    var m = /^\[([^\]]+)\]:(\d+)$/.exec(ep || '');
    if (m) return { host: m[1], port: Number(m[2]) };
    var i = String(ep || '').lastIndexOf(':');
    if (i <= 0) return null;
    var host = ep.slice(0, i), port = Number(ep.slice(i + 1));
    if (!host || !(port >= 1 && port <= 65535)) return null;
    return { host: host, port: port };
  }

  function bindEndpointButtons(root) {
    var scope = root || els.out;
    if (!scope || !scope.querySelectorAll) return;
    var btns = scope.querySelectorAll('.vpn-ep-btn');
    Array.prototype.forEach.call(btns, function (btn) {
      if (btn.__vpnBound) return;
      btn.__vpnBound = true;
      btn.addEventListener('click', function () {
        var host = btn.getAttribute('data-host') || '';
        var port = Number(btn.getAttribute('data-port') || 0);
        checkEndpoint(host, port, btn);
      });
    });
  }

  function epOutFor(btn) {
    var box = btn.closest ? btn.closest('.vpn-ep-box') : null;
    if (box) { var o = box.querySelector('.vpn-ep-out'); if (o) return o; }
    if (els.out) {
      var o2 = els.out.querySelector('.vpn-ep-out');
      if (o2) return o2;
    }
    return null;
  }

  async function checkEndpoint(host, port, btn) {
    var out = epOutFor(btn) || els.out;
    if (!host || !(port >= 1 && port <= 65535)) {
      out.innerHTML = '<div class="vpn-result bad">Не удалось определить адрес и порт VPN-сервера для проверки.</div>';
      return null;
    }
    if (btn) { btn.disabled = true; btn.textContent = 'ПРОВЕРЯЕМ…'; }
    out.innerHTML = '<div class="vpn-result"><span class="muted small">Проверяем доступность ' + esc(host) + ':' + esc(port) + ' по TCP…</span></div>';
    try {
      var d = await call('/vpn/endpoint', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ host: host, port: port }) });
      out.innerHTML = '<div class="vpn-result ok"><div class="vpn-result-title">VPN-сервер доступен</div>' +
        '<div class="vpn-kv"><span>Адрес</span><b class="mono">' + esc(host) + ':' + esc(port) + (d.address ? ' (' + esc(d.address) + ')' : '') + '</b></div>' +
        '<div class="vpn-kv"><span>Задержка TCP</span><b>' + esc(d.latency_ms || 0) + ' мс</b></div>' +
        '<div class="vpn-kv"><span>Результат</span><b>' + esc(d.message || 'соединение установлено') + '</b></div></div>';
      return d;
    } catch (e) {
      out.innerHTML = '<div class="vpn-result bad">VPN-сервер ' + esc(host) + ':' + esc(port) + ' недоступен: ' + esc(failText(e)) + '</div>';
      logError('VPN-сервер недоступен', host + ':' + port + ' — ' + failText(e));
      return null;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'ПРОВЕРИТЬ СЕРВЕР'; }
    }
  }

  function epButton(ep) {
    var p = parseEndpoint(ep);
    if (!p) return '';
    return ' <button class="pill small vpn-ep-btn" data-host="' + esc(p.host) + '" data-port="' + esc(p.port) + '" type="button">ПРОВЕРИТЬ СЕРВЕР</button>';
  }

  function renderAnalyze(d) {
    return '<div class="vpn-result ok"><div class="vpn-result-title">Конфиг корректен · ' + esc(d.protocolTitle || d.protocol) + '</div>' +
      '<div class="vpn-kv"><span>Имя</span><b>' + esc(d.name || '—') + '</b></div>' +
      '<div class="vpn-kv"><span>Сервер (endpoint)</span><b class="mono">' + esc(d.endpoint || '—') + '</b></div>' +
      '<div class="vpn-kv"><span>Записей в подписке</span><b>' + esc(d.entries || 1) + '</b></div>' +
      '<div class="vpn-kv"><span>Размер</span><b>' + esc(d.bytes || 0) + ' байт</b></div>' +
      '<div class="vpn-kv"><span>Секреты в профиле</span><b>' + (d.hasSecret ? 'есть (не сохраняются и не показываются)' : 'нет') + '</b></div>' +
      '<div class="vpn-kv"><span>Адаптер sing-box</span><b>' + (d.singboxCompatible ? 'поддерживается' : 'не требуется / системный клиент') + '</b></div>' +
      '<div class="vpn-actions vpn-ep-box">' + epButton(d.endpoint) + '</div><div class="vpn-ep-out"></div></div>';
  }

  async function analyze() {
    if (state.busy) return null;
    var input = (els.input.value || '').trim();
    if (!input) {
      els.out.innerHTML = '<div class="vpn-result bad">Вставьте конфиг ANWSC(VPN) или HTTPS-ссылку на подписку.</div>';
      return null;
    }
    state.busy = true;
    els.out.innerHTML = '<div class="vpn-result"><span class="muted small">Проверяем конфиг…</span></div>';
    try {
      var d = await call('/vpn/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ input: input }) });
      els.out.innerHTML = renderAnalyze(d);
      bindEndpointButtons();
      return d;
    } catch (e) {
      els.out.innerHTML = '<div class="vpn-result bad">Не удалось проверить конфиг: ' + esc(failText(e)) + '</div>';
      logError('конфиг не прошёл проверку', failText(e));
      return null;
    } finally {
      state.busy = false;
    }
  }

  function renderFetch(d) {
    var det = d.detected || {};
    var head = '<div class="vpn-result ok"><div class="vpn-result-title">Подписка загружена · ' + esc(d.bytes || 0) + ' байт</div>';
    if (det.kind === 'profile') {
      return head + renderAnalyze(det).replace(/^<div class="vpn-result ok">|<\/div>$/g, '') +
        '<div class="vpn-actions"><button class="pill small" id="vpnUseFetched" type="button">РАЗОБРАТЬ КАК КОНФИГ</button></div></div>';
    }
    if (det.kind === 'subscription') {
      var rows = (det.nodes || []).map(function (n, i) {
        return '<div class="vpn-node"><span class="chip info">' + esc(i + 1) + '</span> <b>' + esc(n.name || 'Узел') + '</b> <span class="muted small">· ' + esc(n.title || n.protocol) + ' · <span class="mono">' + esc(n.endpoint || '—') + '</span></span>' + epButton(n.endpoint) + '</div>';
      }).join('');
      return head + '<div class="vpn-kv"><span>Тип</span><b>подписка, узлов: ' + esc(det.count || 0) + '</b></div>' +
        (det.rejected ? '<div class="vpn-kv"><span>Пропущено записей</span><b>' + esc(det.rejected) + '</b></div>' : '') +
        '<div class="vpn-ep-out"></div>' + rows + '</div>';
    }
    return head + '<div class="vpn-kv"><span>Формат</span><b>не распознан автоматически</b></div></div>';
  }

  async function fetchSubscription() {
    if (state.busy) return null;
    var input = (els.input.value || '').trim();
    if (!/^https:\/\//i.test(input)) {
      els.out.innerHTML = '<div class="vpn-result bad">Укажите HTTPS-ссылку на подписку ANWSC(VPN) (начинается с https://).</div>';
      return null;
    }
    state.busy = true;
    els.out.innerHTML = '<div class="vpn-result"><span class="muted small">Загружаем подписку по HTTPS…</span></div>';
    try {
      var d = await call('/vpn/fetch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: input }) });
      state.fetched = d.content || '';
      els.out.innerHTML = renderFetch(d);
      bindEndpointButtons();
      var use = document.getElementById('vpnUseFetched');
      if (use) use.addEventListener('click', function () { if (state.fetched) { els.input.value = state.fetched; analyze(); } });
      return d;
    } catch (e) {
      els.out.innerHTML = '<div class="vpn-result bad">Не удалось загрузить подписку: ' + esc(failText(e)) + '</div>';
      logError('подписка не загружена', failText(e));
      return null;
    } finally {
      state.busy = false;
    }
  }

  function fmtSize(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' Б';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' КБ';
    return (n / 1024 / 1024).toFixed(2) + ' МБ';
  }
  function fmtDate(sec) {
    if (!sec) return '—';
    try { return new Date(sec * 1000).toLocaleString('ru-RU'); } catch (e) { return String(sec); }
  }
  function readFileText(file) {
    return new Promise(function (resolve, reject) {
      try {
        var reader = new FileReader();
        reader.onload = function () { resolve(String(reader.result || '')); };
        reader.onerror = function () { reject(new Error('Не удалось прочитать файл ' + (file && file.name ? file.name : ''))); };
        reader.readAsText(file);
      } catch (e) { reject(e); }
    });
  }

  function renderFiles() {
    if (!els.filesOut) return;
    if (!state.files.length) { els.filesOut.innerHTML = ''; return; }
    els.filesOut.innerHTML = state.files.map(function (f, i) {
      var d = f.data;
      var st = f.status === 'wait' ? '<span class="muted small">Проверяем…</span>'
        : f.status === 'ok' && d ? '<span class="chip ok">' + esc(d.protocolTitle || d.protocol) + '</span> <span class="muted small">' + esc(d.endpoint || '') + '</span>'
        : '<span class="chip bad">ошибка</span> <span class="muted small">' + esc(f.error || 'не распознан') + '</span>';
      var actions = '<div class="vpn-actions">' +
        '<button class="pill small" data-file-open="' + i + '" type="button">ОТКРЫТЬ В ПОЛЕ</button>' +
        (f.status === 'ok' ? '<button class="pill small" data-file-save="' + i + '" type="button">СОХРАНИТЬ В ПРОФИЛИ</button>' : '') +
        '<button class="pill small" data-file-remove="' + i + '" type="button">УБРАТЬ</button></div>';
      return '<div class="vpn-result ' + (f.status === 'ok' ? 'ok' : (f.status === 'bad' ? 'bad' : '')) + '">' +
        '<div class="vpn-result-title">' + esc(f.name) + ' <span class="muted small">· ' + fmtSize(f.size) + '</span></div>' +
        '<div class="vpn-kv"><span>Формат</span><b>' + st + '</b></div>' + actions + '</div>';
    }).join('');
    Array.prototype.forEach.call(els.filesOut.querySelectorAll('[data-file-open]'), function (btn) {
      btn.addEventListener('click', function () {
        var f = state.files[Number(btn.getAttribute('data-file-open'))];
        if (!f) return;
        els.input.value = f.content;
        els.input.scrollIntoView && els.input.scrollIntoView({ block: 'center' });
        analyze();
      });
    });
    Array.prototype.forEach.call(els.filesOut.querySelectorAll('[data-file-save]'), function (btn) {
      btn.addEventListener('click', function () {
        var f = state.files[Number(btn.getAttribute('data-file-save'))];
        if (f) saveProfileText(f.content, f.name);
      });
    });
    Array.prototype.forEach.call(els.filesOut.querySelectorAll('[data-file-remove]'), function (btn) {
      btn.addEventListener('click', function () {
        state.files.splice(Number(btn.getAttribute('data-file-remove')), 1);
        renderFiles();
      });
    });
  }

  async function handleFiles(fileList) {
    var list = Array.prototype.slice.call(fileList || []);
    if (!list.length) return;
    if (list.length > 20) {
      list = list.slice(0, 20);
      if (els.out) els.out.innerHTML = '<div class="vpn-result bad">За один раз можно добавить не более 20 файлов.</div>';
    }
    var startIndex = state.files.length;
    for (var i = 0; i < list.length; i++) {
      var file = list[i];
      var entry = { name: file.name || ('файл ' + (i + 1)), size: file.size || 0, content: '', status: 'wait', data: null, error: '' };
      if (entry.size > 1024 * 1024) {
        entry.status = 'bad'; entry.error = 'файл больше 1 МБ — уменьшите конфиг';
        state.files.push(entry);
        continue;
      }
      state.files.push(entry);
      try {
        entry.content = await readFileText(file);
        var d = await call('/vpn/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ input: entry.content }) });
        entry.data = d;
        entry.status = 'ok';
      } catch (e) {
        entry.status = 'bad';
        entry.error = failText(e);
        logError('файл ' + entry.name + ' не распознан', entry.error);
      }
      renderFiles();
    }
    if (els.files) { try { els.files.value = ''; } catch (e) {} }
    renderFiles();
  }

  async function saveProfileText(input, label) {
    var text = String(input == null ? '' : input).trim();
    if (!text) {
      if (els.filesOut) els.filesOut.innerHTML = '<div class="vpn-result bad">Добавьте файл протокола, вставьте конфиг или HTTPS-ссылку на подписку, затем повторите сохранение.</div>';
      return null;
    }
    if (els.out) els.out.innerHTML = '<div class="vpn-result"><span class="muted small">Сохраняем VPN-профиль' + (label ? ' (' + esc(label) + ')' : '') + '…</span></div>';
    try {
      var d = await call('/vpn/profiles', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ input: text }) });
      var saved = (d.saved || []).map(function (x) {
        return '<div class="vpn-kv"><span>' + esc(x.protocolTitle || x.protocol) + '</span><b>' + esc(x.name || '—') + ' · <span class="mono">' + esc(x.endpoint || '—') + '</span></b></div>';
      }).join('');
      if (els.out) els.out.innerHTML = '<div class="vpn-result ok"><div class="vpn-result-title">Сохранено профилей: ' + esc(d.count || 0) + '</div>' + saved + '</div>';
      await loadProfiles();
      return d;
    } catch (e) {
      if (els.out) els.out.innerHTML = '<div class="vpn-result bad">Не удалось сохранить профиль: ' + esc(failText(e)) + '</div>';
      logError('профиль не сохранён', failText(e));
      return null;
    }
  }

  async function saveProfile() {
    return saveProfileText(els.input ? els.input.value : '', '');
  }

  function renderProfiles() {
    if (!els.profiles) return;
    var items = state.profiles || [];
    if (!items.length) {
      els.profiles.innerHTML = '<span class="muted small">Профилей пока нет. Добавьте файл протокола (например, .ovpn или .conf), вставьте конфиг и нажмите «СОХРАНИТЬ ПРОФИЛЬ» — профиль появится здесь и будет доступен после перезапуска.</span>';
      return;
    }
    els.profiles.innerHTML = items.map(function (p) {
      var ep = p.endpoint ? '<div class="vpn-kv"><span>Сервер</span><b class="mono">' + esc(p.endpoint) + '</b></div>' : '';
      var btns = '<div class="vpn-actions">' +
        (p.endpoint ? epButton(p.endpoint) : '') +
        '<button class="pill small" data-profile-del="' + esc(p.id) + '" type="button">УДАЛИТЬ</button></div>';
      return '<div class="vpn-result ' + (p.valid === false ? 'bad' : 'ok') + '">' +
        '<div class="vpn-result-title">' + esc(p.protocolTitle || p.protocol) + (p.name ? ' · ' + esc(p.name) : '') + '</div>' +
        ep +
        '<div class="vpn-kv"><span>Сохранён</span><b>' + esc(fmtDate(p.savedAt)) + ' · ' + fmtSize(p.bytes) + '</b></div>' +
        (p.singboxCompatible ? '<div class="vpn-kv"><span>sing-box</span><b>профиль поддерживается</b></div>' : '') +
        '<div class="vpn-ep-box">' + btns + '<div class="vpn-ep-out"></div></div></div>';
    }).join('');
    bindEndpointButtons(els.profiles);
    Array.prototype.forEach.call(els.profiles.querySelectorAll('[data-profile-del]'), function (btn) {
      btn.addEventListener('click', function () {
        var id = btn.getAttribute('data-profile-del');
        btn.disabled = true;
        call('/vpn/profiles/delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: id }) })
          .then(function () { return loadProfiles(); })
          .catch(function (e) {
            btn.disabled = false;
            if (els.out) els.out.innerHTML = '<div class="vpn-result bad">Не удалось удалить профиль: ' + esc(failText(e)) + '</div>';
          });
      });
    });
  }

  async function loadProfiles() {
    if (!els.profiles) return null;
    try {
      var d = await call('/vpn/profiles');
      state.profiles = d.items || [];
      renderProfiles();
      return d;
    } catch (e) {
      els.profiles.innerHTML = '<span class="muted small">Список профилей недоступен: ' + esc(failText(e)) + '</span>';
      logError('список профилей недоступен', failText(e));
      return null;
    }
  }

  async function networkTest() {
    if (state.busy) return null;
    state.busy = true;
    els.out.innerHTML = '<div class="vpn-result"><span class="muted small">Проверяем сетевое соединение (1.1.1.1:53)…</span></div>';
    try {
      var d = await call('/vpn/network-test');
      var r = d.result || {};
      els.out.innerHTML = '<div class="vpn-result ' + (r.ok ? 'ok' : 'bad') + '"><div class="vpn-result-title">' + (r.ok ? 'Сеть доступна' : 'Сеть недоступна') + '</div>' +
        '<div class="vpn-kv"><span>Задержка</span><b>' + esc(r.latency_ms || 0) + ' мс</b></div>' +
        '<div class="vpn-kv"><span>Сообщение</span><b>' + esc(r.message || '') + '</b></div></div>';
      return d;
    } catch (e) {
      els.out.innerHTML = '<div class="vpn-result bad">Сетевой тест не выполнен: ' + esc(failText(e)) + '</div>';
      logError('сетевой тест не выполнен', failText(e));
      return null;
    } finally {
      state.busy = false;
    }
  }

  async function checkUpdates() {
    if (state.busy) return null;
    state.busy = true;
    els.out.innerHTML = '<div class="vpn-result"><span class="muted small">Проверяем обновления ANWSC(VPN)…</span></div>';
    try {
      var d = await call('/vpn/updates?current=1.0.0');
      var link = d.link ? '<div class="vpn-actions"><a class="pill small" href="' + esc(d.link) + '" target="_blank" rel="noopener">СКАЧАТЬ</a></div>' : '';
      els.out.innerHTML = '<div class="vpn-result ok"><div class="vpn-result-title">' + (d.available ? 'Доступна новая версия ANWSC(VPN) ' + esc(d.latest) : 'Установлена актуальная версия ANWSC(VPN) ' + esc(d.latest || d.current)) + '</div>' +
        '<div class="vpn-kv"><span>Текущая</span><b>' + esc(d.current || '') + '</b></div>' +
        '<div class="vpn-kv"><span>Последняя</span><b>' + esc(d.latest || '') + '</b></div>' +
        '<div class="vpn-kv"><span>Платформа / канал</span><b>' + esc(d.platform || '') + ' / ' + esc(d.channel || '') + '</b></div>' +
        (d.details ? '<div class="vpn-details">' + esc(d.details) + '</div>' : '') + link + '</div>';
      return d;
    } catch (e) {
      els.out.innerHTML = '<div class="vpn-result bad">Не удалось проверить обновления: ' + esc(failText(e)) + '</div>';
      logError('проверка обновлений не выполнена', failText(e));
      return null;
    } finally {
      state.busy = false;
    }
  }

  function clearAll() {
    if (els.input) els.input.value = '';
    if (els.out) els.out.innerHTML = '';
    state.fetched = '';
  }

  if (els.protocol) els.protocol.addEventListener('change', applyPlaceholder);
  if (els.files) els.files.addEventListener('change', function () { handleFiles(els.files.files); });
  if (els.save) els.save.addEventListener('click', saveProfile);
  if (els.profilesRefresh) els.profilesRefresh.addEventListener('click', function () { loadProfiles(); });
  if (els.analyze) els.analyze.addEventListener('click', analyze);
  if (els.fetch) els.fetch.addEventListener('click', fetchSubscription);
  if (els.network) els.network.addEventListener('click', networkTest);
  if (els.updates) els.updates.addEventListener('click', checkUpdates);
  if (els.clear) els.clear.addEventListener('click', clearAll);
  applyPlaceholder();

  window.NetToolsVpn = {
    refresh: function () { if (!state.statusLoaded) loadStatus(); loadProfiles(); },
    reloadStatus: function () { return loadStatus(true); },
    analyze: analyze,
    fetchSubscription: fetchSubscription,
    networkTest: networkTest,
    checkUpdates: checkUpdates,
    checkEndpoint: checkEndpoint,
    parseEndpoint: parseEndpoint,
    handleFiles: handleFiles,
    saveProfile: saveProfile,
    saveProfileText: saveProfileText,
    loadProfiles: loadProfiles,
    deleteProfile: function (id) { return call('/vpn/profiles/delete', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: id }) }).then(loadProfiles); },
    files: function () { return state.files; },
    profiles: function () { return state.profiles; },
    clear: clearAll,
    state: function () { return state; }
  };
  function boot() { loadStatus(); loadProfiles(); }
  if (typeof document !== 'undefined' && document.readyState !== 'loading') boot();
  else if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded', boot);
})();
