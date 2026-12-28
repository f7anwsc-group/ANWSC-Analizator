/* Интерфейс WiFi-аудита: WPS PIN, разбор .pcap, подбор пароля (WebCrypto), aircrack-ng и hc22000. */
(function () {
  'use strict';
  var W = window.NetToolsWifi;
  if (!W) return;
  function $(s) { return document.querySelector(s); }
  var fileEl = $('#wifiFile');
  if (!fileEl) return;
  var els = {
    status: $('#wifiStatus'), wpsBssid: $('#wpsBssid'), wpsSsid: $('#wpsSsid'), wpsBtn: $('#wpsBtn'), wpsOut: $('#wpsOut'),
    nets: $('#wifiNets'), box: $('#wifiCrackBox'), words: $('#wifiWords'), variants: $('#wifiVariants'), digits: $('#wifiDigits'),
    crack: $('#wifiCrack'), server: $('#wifiServerCrack'), hc: $('#wifiHc'), stop: $('#wifiStop'),
    progress: $('#wifiProgress'), result: $('#wifiResult'),
  };
  var state = { nets: [], pcap: null, pcapB64: '', dict: null, dictPromise: null, stop: false, busy: false, found: [], statusLoaded: false };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }
  function toast(msg) {
    var h = window.NetToolsCap && window.NetToolsCap.h;
    if (h && h.toast) h.toast(msg);
  }
  function copy(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { toast('Скопировано'); }, function () {});
    }
  }
  function toBase64(buf) {
    var u8 = new Uint8Array(buf), s = '', chunk = 0x8000;
    for (var i = 0; i < u8.length; i += chunk) s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
    return btoa(s);
  }
  function loadDict() {
    if (state.dictPromise) return state.dictPromise;
    state.dictPromise = fetch('wordlists/default.txt').then(function (r) { return r.ok ? r.text() : ''; }).then(function (t) {
      state.dict = t.split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean);
      return state.dict;
    }).catch(function () { state.dict = []; return []; });
    return state.dictPromise;
  }

  function loadStatus() {
    state.statusLoaded = true;
    fetch('/wifi/status', { cache: 'no-store' }).then(function (r) { return r.json(); }).then(function (d) {
      if (!d || !d.ok) throw new Error('bad');
      var t = d.tools || {};
      var ac = t.aircrack_ng ? ('aircrack-ng: ' + esc(t.aircrack_ng.version || 'есть')) : 'aircrack-ng: не установлен';
      var wf = t.wifit3 ? 'wifit3: ' + esc(t.wifit3) : (t.wifit3_repo ? 'wifit3: репозиторий подключён (scripts/install-wifit3.sh)' : 'wifit3: не установлен');
      var caps = 'root: ' + (d.root ? 'да' : 'нет') + ', CAP_NET_RAW: ' + (d.cap_net_raw ? 'да' : 'нет') + ', адаптеры: ' + ((d.wireless_interfaces || []).join(', ') || 'нет');
      els.status.innerHTML = '<b>' + ac + '</b> · ' + wf + ' · ' + caps + '<br><span class="muted">' + esc(d.note) + '</span>';
    }).catch(function () {
      els.status.textContent = 'Статус инструментов недоступен (сервер не запущен). Подбор в браузере работает и без него.';
    });
  }

  function renderWps() {
    var bssid = els.wpsBssid.value.trim();
    if (!/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/.test(bssid)) {
      els.wpsOut.innerHTML = '<div class="muted small">Укажите BSSID в формате 00:11:22:33:44:55</div>';
      return;
    }
    var pins = W.wpsPins(bssid, els.wpsSsid.value.trim());
    els.wpsOut.innerHTML = '<div class="muted small">Кандидаты WPS PIN (' + pins.length + '), нажмите для копирования. Алгоритмы: ComputePIN, D-Link, ASUS, Airocon, Trendnet, InvNIC, общие и по шаблону SSID.</div>' +
      '<div class="pills small-pills">' + pins.map(function (p, i) {
        var valid = W.wpsChecksumValid(p);
        return '<button class="pill wps-item mono' + (i < 8 ? ' primary-small' : '') + '" type="button" data-pin="' + esc(p) + '">' + esc(p) + (valid ? '' : ' *') + '</button>';
      }).join('') + '</div>';
    Array.prototype.forEach.call(els.wpsOut.querySelectorAll('.wps-item'), function (b) {
      b.addEventListener('click', function () { copy(b.getAttribute('data-pin')); });
    });
  }

  function badge(text, cls) { return '<span class="wifi-badge ' + (cls || '') + '">' + esc(text) + '</span>'; }
  function renderNets() {
    if (!state.nets.length) {
      els.nets.innerHTML = state.parsed ? '<div class="status">В файле нет сетей с рукопожатием или PMKID.</div>' : '';
      els.box.hidden = true;
      return;
    }
    els.nets.innerHTML = state.nets.map(function (n) {
      var b = [];
      if (n.wpa3) b.push(badge('WPA3', 'warn'));
      else if (n.crypto === 'wpa2' || n.crypto === 'wpa') b.push(badge(n.crypto.toUpperCase(), 'ok'));
      if (n.privacy && !n.crypto) b.push(badge('шифрование', ''));
      if (n.wps) b.push(badge('WPS', 'warn'));
      if (n.pmkid) b.push(badge('PMKID', 'ok'));
      if (n.handshake) b.push(badge('M1+M2', 'ok'));
      if (n.m1Only) b.push(badge('только M1', 'warn'));
      var hs = (n.hashes || []).map(function (h) {
        return badge(h.type === 'pmkid' ? 'PMKID' : ('рукопожатие ' + (h.label || '')),
          h.type === 'pmkid' || h.keyVer === 2 ? 'ok' : 'warn');
      }).join(' ');
      return '<div class="wifi-net">' +
        '<div class="wifi-net-head"><b>' + esc(n.ssid || '(скрыт)') + '</b> <span class="mono muted">' + esc(n.bssid) + '</span>' +
        (n.channel ? ' <span class="muted">канал ' + esc(n.channel) + '</span>' : '') + '</div>' +
        '<div class="pills small-pills">' + b.join(' ') + '</div>' +
        (hs ? '<div class="muted small">Хеши для подбора: ' + hs + '</div>' : '') +
        (n.notes && n.notes.length ? '<div class="muted small">' + esc(n.notes.join(' · ')) + '</div>' : '') +
        '</div>';
    }).join('');
    els.box.hidden = false;
  }

  function renderFound(extra) {
    var all = state.found.concat(extra || []);
    if (!all.length) { els.result.innerHTML = ''; return; }
    els.result.innerHTML = all.map(function (f) {
      return '<div class="wifi-found"><div><b>Найден пароль:</b> <span class="mono wifi-pass">' + esc(f.password) + '</span> ' +
        '<button class="pill small" type="button" data-copy="' + esc(f.password) + '">Копировать</button></div>' +
        '<div class="muted small">' + esc(f.ssid) + ' · ' + esc(f.bssid) + ' · ' + (f.type === 'pmkid' ? 'PMKID' : 'рукопожатие') + (f.via ? ' · ' + esc(f.via) : '') + '</div></div>';
    }).join('');
    Array.prototype.forEach.call(els.result.querySelectorAll('[data-copy]'), function (b) {
      b.addEventListener('click', function () { copy(b.getAttribute('data-copy')); });
    });
  }

  function gatherWords() {
    var extra = els.words.value.split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean);
    return loadDict().then(function (dict) {
      var out = [], seen = {};
      function push(arr) { arr.forEach(function (w) { if (!seen[w]) { seen[w] = true; out.push(w); } }); }
      push(extra);
      state.nets.forEach(function (n) {
        if (!n.hashes || !n.hashes.length) return;
        push(W.buildWordlist(n, [], dict, { ssidVariants: els.variants.checked, digits: els.digits.checked, wps: true }));
        push(W.buildWordlist(n, extra, [], { ssidVariants: els.variants.checked, digits: els.digits.checked, wps: true }));
      });
      return out;
    });
  }

  function crackBrowser() {
    if (state.busy) return;
    var targets = state.nets.filter(function (n) { return n.ssid && n.ssid !== '(скрыт)' && (n.hashes || []).some(function (h) { return h.type === 'pmkid' || (h.type === 'hs' && h.keyVer === 2); }); });
    if (!targets.length) { els.progress.textContent = 'Нет сетей с PMKID или полным рукопожатием WPA2 для подбора.'; return; }
    state.busy = true; state.stop = false;
    els.crack.disabled = true; els.server.disabled = true; els.stop.hidden = false;
    els.progress.textContent = 'Готовим словарь…';
    var mapResult = function (r) { return { password: r.password, type: r.type, ssid: r.ssid, bssid: r.bssid, via: 'браузер' }; };
    gatherWords().then(function (words) {
      els.progress.textContent = 'Подбор: 0 / ' + words.length;
      return W.crack(targets, words, {
        isStopped: function () { return state.stop; },
        onProgress: function (done, total) {
          els.progress.textContent = 'Подбор (WebCrypto): ' + done + ' / ' + total + ' (' + Math.round(done * 100 / total) + '%)';
        },
        onFound: function (r) {
          var f = mapResult(r);
          if (!state.found.some(function (x) { return x.password === f.password && x.ssid === f.ssid; })) state.found.push(f);
          renderFound();
        },
      });
    }).then(function (out) {
      els.progress.textContent = state.stop ? 'Остановлено пользователем. Проверено слов: ' + out.tried : 'Готово. Проверено слов: ' + out.tried + ', найдено совпадений: ' + out.found.length;
      if (!out.found.length && !state.stop) els.progress.textContent += ' Попробуйте добавить свои пароли или включить «Цифры 0–9999».';
    }).catch(function (e) {
      els.progress.textContent = 'Ошибка подбора: ' + (e && e.message ? e.message : e);
    }).then(function () {
      state.busy = false; els.crack.disabled = false; els.server.disabled = false; els.stop.hidden = true;
    });
  }

  function crackServer() {
    if (state.busy) return;
    var targets = state.nets.filter(function (n) { return n.hashes && n.hashes.length; });
    if (!targets.length) { els.progress.textContent = 'Нет сетей с рукопожатием для aircrack-ng.'; return; }
    if (!state.pcapB64) { els.progress.textContent = 'Сначала выберите .pcap.'; return; }
    state.busy = true; state.stop = false;
    els.crack.disabled = true; els.server.disabled = true; els.stop.hidden = false;
    var extra = els.words.value.split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean);
    var i = 0;
    var step = function () {
      if (i >= targets.length || state.stop) return Promise.resolve();
      var n = targets[i++];
      els.progress.textContent = 'aircrack-ng: ' + n.ssid + ' (' + n.bssid + '), сеть ' + i + ' из ' + targets.length + '…';
      return fetch('/wifi/crack', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pcap: state.pcapB64, bssid: n.bssid, extra_words: extra }),
      }).then(function (r) { return r.json().then(function (d) { return { status: r.status, d: d }; }); }).then(function (res) {
        var d = res.d || {};
        if (d.ok && (d.password || d.key)) {
          state.found.push({ password: d.password || d.key, type: 'hs', ssid: n.ssid, bssid: n.bssid, via: 'aircrack-ng' });
          renderFound();
          return; // нашли — дальше не идём
        }
        var err = d.error || ('http ' + res.status);
        if (err === 'not_installed') { els.progress.textContent = 'aircrack-ng не установлен: apk add aircrack-ng или scripts/install-wifit3.sh'; return; }
        if (err === 'no_handshake') { els.progress.textContent += ' — aircrack-ng не нашёл рукопожатие (PMKID он не поддерживает, используйте браузерный подбор).'; return step(); }
        if (err === 'need_bssid') { els.progress.textContent = 'aircrack-ng требует BSSID/ESSID — обновите страницу и повторите.'; return; }
        if (err === 'not_found') { els.progress.textContent = 'Пароль не найден в словаре для ' + n.ssid + '. Пробуем следующую сеть…'; return step(); }
        els.progress.textContent = 'Ошибка сервера: ' + err + (d.detail ? ' (' + d.detail + ')' : '');
      }).catch(function (e) {
        els.progress.textContent = 'Сервер недоступен: ' + (e && e.message ? e.message : e);
      });
    };
    step().then(function () {
      state.busy = false; els.crack.disabled = false; els.server.disabled = false; els.stop.hidden = true;
    });
  }

  function downloadHc() {
    var text = W.hc22000(state.nets);
    if (!text) { els.progress.textContent = 'Нет хешей для экспорта .hc22000 (нужны PMKID или полное рукопожатие WPA2).'; return; }
    var blob = new Blob([text], { type: 'text/plain' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'anwsc-wifi.hc22000';
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    els.progress.textContent = 'Экспортировано строк .hc22000: ' + text.trim().split('\n').length + ' — откройте hashcat -m 22000 anwsc-wifi.hc22000 словарь.txt';
  }

  function onFile() {
    var f = fileEl.files && fileEl.files[0];
    if (!f) return;
    state.found = [];
    renderFound();
    var reader = new FileReader();
    reader.onload = function () {
      var buf = reader.result;
      try {
        state.pcap = buf;
        state.pcapB64 = toBase64(buf);
        var res = W.analyzePcap(buf);
        state.parsed = res;
        state.nets = res.networks;
        renderNets();
        els.progress.textContent = 'Кадров: ' + res.frames + ', сетей: ' + res.networks.length + ', с хешами: ' + state.nets.filter(function (n) { return n.hashes && n.hashes.length; }).length;
      } catch (e) {
        state.parsed = null; state.nets = [];
        els.nets.innerHTML = '';
        els.box.hidden = true;
        els.progress.textContent = 'Ошибка разбора pcap: ' + (e && e.message ? e.message : e);
      }
    };
    reader.onerror = function () { els.progress.textContent = 'Не удалось прочитать файл.'; };
    reader.readAsArrayBuffer(f);
  }

  els.wpsBtn.addEventListener('click', renderWps);
  els.wpsBssid.addEventListener('keydown', function (e) { if (e.key === 'Enter') renderWps(); });
  fileEl.addEventListener('change', onFile);
  els.crack.addEventListener('click', crackBrowser);
  els.server.addEventListener('click', crackServer);
  els.hc.addEventListener('click', downloadHc);
  els.stop.addEventListener('click', function () { state.stop = true; els.progress.textContent = 'Останавливаем…'; });

  window.NetToolsWifiUi = {
    refresh: function () { if (!state.statusLoaded) loadStatus(); },
    analyzeBuffer: function (buf) { state.pcap = buf; state.pcapB64 = toBase64(buf); state.parsed = W.analyzePcap(buf); state.nets = state.parsed.networks; renderNets(); return state.parsed; },
  };
})();
