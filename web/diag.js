(function () {
  'use strict';

  var SPEED_BASE = 'https://speedtest-ru.ru';
  var CF_DOWN = 'https://speed.cloudflare.com/__down?bytes=50000000';
  var CF_TRACE = ['https://1.1.1.1/cdn-cgi/trace', 'https://cloudflare-dns.com/cdn-cgi/trace'];
  var IS_ANDROID = !!(window.NetKit && typeof window.NetKit.request === 'function');
  var RU_TZ = /^(Europe\/(Moscow|Kaliningrad|Samara|Volgograd|Saratov|Astrakhan|Ulyanovsk|Kirov)|Asia\/(Yekaterinburg|Omsk|Novosibirsk|Barnaul|Tomsk|Novokuznetsk|Krasnoyarsk|Irkutsk|Chita|Yakutsk|Vladivostok|Magadan|Sakhalin|Kamchatka|Chukotka|Anadyr|Srednekolymsk|Ust-Nera|Khandyga))$/;

  var SITES = [
    ['Google', 'https://www.google.com/'],
    ['YouTube', 'https://www.youtube.com/'],
    ['Telegram', 'https://web.telegram.org/'],
    ['WhatsApp', 'https://web.whatsapp.com/'],
    ['GitHub', 'https://github.com/'],
    ['Википедия', 'https://ru.wikipedia.org/'],
    ['Discord', 'https://discord.com/'],
    ['Cloudflare', 'https://www.cloudflare.com/'],
    ['Detector404', 'https://detector404.ru/'],
    ['Downdetector', 'https://downdetector.com/']
  ];

  var SERVICES = [
    { key: 'telegram', name: 'Telegram', hosts: [['web.telegram.org', 'сайт'], ['venus.web.telegram.org', 'серверы DC2'], ['vesta.web.telegram.org', 'серверы DC4'], ['flora.web.telegram.org', 'серверы DC5'], ['api.telegram.org', 'API ботов']] },
    { key: 'whatsapp', name: 'WhatsApp', hosts: [['web.whatsapp.com', 'сайт'], ['static.whatsapp.net', 'статика'], ['mmg.whatsapp.net', 'медиа']] },
    { key: 'youtube', name: 'YouTube', hosts: [['www.youtube.com', 'сайт'], ['i.ytimg.com', 'превью'], ['redirector.googlevideo.com', 'видео-серверы']] },
    { key: 'discord', name: 'Discord', hosts: [['discord.com', 'сайт'], ['gateway.discord.gg', 'серверы чата'], ['cdn.discordapp.com', 'медиа']] },
    { key: 'roblox', name: 'Roblox', hosts: [['www.roblox.com', 'сайт'], ['apis.roblox.com', 'API игры'], ['setup.rbxcdn.com', 'загрузка клиента']] },
    { key: 'viber', name: 'Viber', hosts: [['www.viber.com', 'сайт'], ['content.cdn.viber.com', 'медиа']] },
    { key: 'signal', name: 'Signal', hosts: [['signal.org', 'сайт'], ['updates.signal.org', 'обновления']] },
    { key: 'twitch', name: 'Twitch', hosts: [['www.twitch.tv', 'сайт'], ['gql.twitch.tv', 'API']] },
    { key: 'x', name: 'X (Twitter)', hosts: [['x.com', 'сайт'], ['api.x.com', 'API']] },
    { key: 'tiktok', name: 'TikTok', hosts: [['www.tiktok.com', 'сайт']] },
    { key: 'steam', name: 'Steam', hosts: [['store.steampowered.com', 'магазин'], ['steamcommunity.com', 'сообщество'], ['api.steampowered.com', 'API']] },
    { key: 'zoom', name: 'Zoom', hosts: [['zoom.us', 'сайт']] },
    { key: 'github', name: 'GitHub', hosts: [['github.com', 'сайт'], ['api.github.com', 'API']] },
    { key: 'google', name: 'Google', hosts: [['www.google.com', 'поиск']] },
    { key: 'wiki', name: 'Википедия', hosts: [['ru.wikipedia.org', 'сайт']] },
    { key: 'cloudflare', name: 'Cloudflare', hosts: [['www.cloudflare.com', 'сайт']] },
    { key: 'ookla', name: 'Speedtest Ookla', hosts: [['www.speedtest.net', 'сайт']] },
    { key: 'yandex', name: 'Яндекс', hosts: [['yandex.ru/favicon.ico', 'сайт'], ['ya.ru/favicon.ico', 'поиск']] },
    { key: 'vk', name: 'VK', hosts: [['vk.com', 'сайт']] }
  ];

  var PORTS = [[1194, 'OpenVPN'], [51820, 'WireGuard'], [8080, 'веб 8080'], [8443, 'веб 8443'], [3389, 'удалённый стол'], [27015, 'Steam / CS'], [25565, 'Minecraft'], [5223, 'пуши Apple']];
  var DOH = [['Google', 'https://dns.google/resolve?name=speedtest-ru.ru&type=A', {}], ['Cloudflare', 'https://cloudflare-dns.com/dns-query?name=speedtest-ru.ru&type=A', { headers: { accept: 'application/dns-json' } }]];
  var SITE_ERR = { dns: 'домен не найден (DNS)', not_public: 'адрес ведёт в частную сеть — не проверяем', timeout: 'не отвечает (таймаут)', refused: 'соединение отклонено', reset: 'соединение сброшено', tls: 'ошибка сертификата (TLS)', redirects: 'слишком много переадресаций', http5xx: 'сайт отвечает ошибкой сервера', stub: 'вместо сервиса — страница «временно недоступен»', other: 'не отвечает' };
  var SVC_STATE = { ok: 'Работает', slow: 'Медленно', part: 'Частично', down: 'Недоступен', pending: 'Проверяем' };
  var BB_ADVICE = 'Когда канал занят загрузкой, роутер копит очередь, и звонки с играми «рвутся» при нормальной скорости. Помогают роутеры с SQM/QoS или ограничение скорости торрентов.';

  var inflight = new Set();
  var aborted = false;
  var siteGate = null;

  function sleep(t) { return new Promise(function (r) { setTimeout(r, t); }); }
  function withTimeout(p, t) {
    return new Promise(function (res, rej) {
      var timer = setTimeout(function () { rej(new Error('timeout')); }, t);
      p.then(function (v) { clearTimeout(timer); res(v); }, function (e) { clearTimeout(timer); rej(e); });
    });
  }
  function fetchT(url, ms, opts) {
    opts = opts || {};
    var ctrl = new AbortController();
    inflight.add(ctrl);
    var timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, ms);
    var o = Object.assign({ cache: 'no-store' }, opts, { signal: ctrl.signal });
    return fetch(url, o).finally(function () { clearTimeout(timer); inflight.delete(ctrl); });
  }
  function abortAll() {
    aborted = true;
    inflight.forEach(function (c) { try { c.abort(); } catch (e) {} });
    inflight.clear();
  }
  function es(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function ms(v) { if (v == null || !isFinite(v)) return '—'; return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' мс'; }
  function mbps(v) { if (v == null || !isFinite(v)) return '—'; return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' Мбит/с'; }
  function median(arr) { if (!arr || !arr.length) return 0; var a = arr.slice().sort(function (x, y) { return x - y; }); return a[Math.floor(a.length / 2)]; }
  function pct(arr, p) { if (!arr || !arr.length) return 0; var a = arr.slice().sort(function (x, y) { return x - y; }); return a[Math.min(a.length - 1, Math.floor(a.length * p))]; }
  function plural(n, one, few, many) { var n10 = n % 10, n100 = n % 100; return n + ' ' + (n10 === 1 && n100 !== 11 ? one : n10 >= 2 && n10 <= 4 && (n100 < 10 || n100 >= 20) ? few : many); }
  function fmtDate(iso) { var d = new Date(iso); return isNaN(d) ? '' : d.toLocaleDateString('ru-RU'); }
  function pending(id, title, text) { return { id: id, status: 'pending', title: title, text: text }; }
  function cid() {
    try {
      var v = localStorage.getItem('nettools_client_id');
      if (!v) {
        v = Array.from(crypto.getRandomValues(new Uint8Array(12)), function (b) { return b.toString(16).padStart(2, '0'); }).join('');
        localStorage.setItem('nettools_client_id', v);
      }
      return v;
    } catch (e) { return ''; }
  }
  function proxyUrl(url) { return '/proxy?url=' + encodeURIComponent(url); }
  async function speedPost(path, bodyObj, tmo) {
    var body = JSON.stringify(bodyObj);
    var init = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body };
    try { return await fetchT(SPEED_BASE + path, tmo, init); }
    catch (e) {
      try { return await fetchT(proxyUrl(SPEED_BASE + path), tmo, init); }
      catch (e2) { return null; }
    }
  }
  async function checkIP() {
    try { return await (await fetchT(SPEED_BASE + '/backend/ip', 6000)).json(); } catch (e) { return null; }
  }
  var pingOnce = async function (timeout) {
    var t0 = performance.now();
    try { await fetchT(SPEED_BASE + '/backend/ping?d=' + Math.random(), timeout || 2000); return performance.now() - t0; } catch (e) { return null; }
  };

  function barsHtml(rows, unit) {
    var max = Math.max.apply(null, [1].concat(rows.map(function (r) { return r.v; })));
    return '<div class="dg-bars">' + rows.map(function (r) {
      return '<div class="dg-bar ' + (r.cls || '') + '"><span>' + es(r.label) + '</span><i style="width:' + Math.max(2, (r.v / max) * 100).toFixed(1) + '%"></i><b>' + es(unit(r.v)) + '</b></div>';
    }).join('') + '</div>';
  }
  function sparkHTML(samples, capLabel, endLabel) {
    var ok = samples.filter(function (v) { return v != null; });
    var med = median(ok), cap = Math.max(50, pct(ok, 0.95) * 1.6), W = 600, H = 56, bw = W / samples.length;
    var bars = samples.map(function (v, i) {
      if (v == null) return '<rect x="' + (i * bw).toFixed(1) + '" y="0" width="' + Math.max(1, bw - 0.6).toFixed(1) + '" height="' + H + '" class="lost"/>';
      var h = Math.min(H, (v / cap) * H);
      return '<rect x="' + (i * bw).toFixed(1) + '" y="' + (H - h).toFixed(1) + '" width="' + Math.max(1, bw - 0.6).toFixed(1) + '" height="' + Math.max(1.5, h).toFixed(1) + '" class="' + (v > Math.max(100, med * 2.5) ? 'spike' : '') + '"/>';
    }).join('');
    return '<div class="dg-spark"><svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" aria-hidden="true">' + bars + '</svg><div class="dg-spark-cap"><span>1</span><span>' + es(capLabel || 'шкала до ' + ms(cap)) + '</span><span>' + es(endLabel || String(samples.length)) + '</span></div></div>';
  }

  // ================= diagnostics: quick items =================
  function networkItem(g) {
    var conn = navigator.connection || {};
    var t = conn.type || '';
    var kind = g && g.mobile ? 'Мобильная сеть' : 'Домашняя сеть';
    if (t === 'wifi') kind += ', Wi-Fi';
    else if (t === 'ethernet') kind += ', кабель';
    else if (t === 'cellular') kind = 'Мобильная сеть';
    var where = g ? [g.isp, g.city].filter(Boolean).join(' · ') : 'не удалось определить';
    return {
      id: 'net', status: g ? 'ok' : 'warn', title: 'Подключение',
      text: g ? (kind + ' — ' + where + (g.ip ? ' · IP ' + g.ip : '') + (g.tls ? ' · ' + g.tls.replace(/^TLSv/i, 'TLS ') : '')) : 'не удалось определить — проверьте доступ в интернет',
      advice: t === 'wifi' ? 'По Wi-Fi скорость обычно ниже, чем по кабелю от того же роутера. Для точного замера тарифа подключитесь кабелем.' : ''
    };
  }
  function vpnItem(g) {
    if (!g) return { id: 'vpn', status: 'info', title: 'VPN / прокси', text: 'не удалось проверить' };
    var tz = '';
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}
    var ruTz = RU_TZ.test(tz);
    var ruLang = /^ru/i.test(navigator.language || '');
    var abroad = g.countryCode && g.countryCode !== 'RU';
    if (g.proxy || g.hosting) {
      return { id: 'vpn', status: 'warn', title: 'VPN / прокси', text: 'обнаружен: адрес принадлежит ' + (g.hosting ? 'хостингу' : 'прокси-сети') + (g.city ? ' (' + g.city + ')' : ''),
        advice: 'Замер показывает скорость VPN-сервера, а не вашего провайдера. Для проверки тарифа выключите VPN.' };
    }
    if (abroad && (ruTz || ruLang)) {
      return { id: 'vpn', status: 'warn', title: 'VPN / прокси', text: 'похоже, VPN: адрес за пределами вашего региона, а часовой пояс и язык российские',
        advice: 'Если VPN включён специально — всё в порядке. Для замера тарифа провайдера его лучше выключить.' };
    }
    return { id: 'vpn', status: 'ok', title: 'VPN / прокси', text: 'не обнаружен, адрес принадлежит ' + (g.isp || 'провайдеру') };
  }

  async function ipv6Item() {
    var urls = ['https://api6.ipify.org?format=json', 'https://v6.ident.me/.json'];
    for (var i = 0; i < urls.length; i++) {
      try {
        var j = await (await fetchT(urls[i], 5000)).json();
        var addr = j.ip || j.address || '';
        if (addr.indexOf(':') >= 0) return { id: 'v6', status: 'ok', title: 'IPv6', text: 'работает (' + addr.replace(/(:[0-9a-f]{0,4}){3}$/i, ':…') + ')' };
      } catch (e) {}
    }
    if (aborted) return pending('v6', 'IPv6', 'проверим после замера');
    return { id: 'v6', status: 'info', title: 'IPv6', text: 'нет — интернет идёт только по IPv4',
      advice: 'Это нормально, большинство сетей в России пока без IPv6. Если IPv6 включён в роутере, но не работает, некоторые сайты открываются с задержкой — выключите его в настройках роутера.' };
  }

  async function probeHost(host) {
    var t = [], fails = 0;
    var url = 'https://' + host + (host.indexOf('/') >= 0 ? '' : '/') + '?r=';
    for (var i = 0; i < 3 && !aborted; i++) {
      var t0 = performance.now();
      try { await fetchT(url + Math.random(), i === 0 ? 6000 : 9000, { mode: 'no-cors' }); t.push(performance.now() - t0); }
      catch (e) { fails++; continue; }
      if (t.length >= 2) break;
    }
    return { host: host, ok: t.length > 0, rtt: t.length ? Math.min.apply(null, t) : null, first: t[0] || null, unstable: t.length > 0 && fails > 0 };
  }
  async function probeService(svc) {
    var nodes = [];
    for (var i = 0; i < svc.hosts.length; i++) {
      if (aborted) break;
      var h = svc.hosts[i];
      var pr = await probeHost(h[0]);
      nodes.push({ label: h[1], host: h[0], ok: pr.ok, rtt: pr.rtt, first: pr.first, unstable: pr.unstable });
    }
    var up = nodes.filter(function (n) { return n.ok; });
    var down = nodes.filter(function (n) { return !n.ok; });
    var rtt = up.length ? Math.min.apply(null, up.map(function (n) { return n.rtt; })) : null;
    var state;
    if (aborted || !nodes.length) state = 'pending';
    else if (!up.length) state = 'down';
    else if (down.length) state = 'part';
    else if (rtt > 1500 || up.some(function (n) { return n.unstable || n.first > 4000; })) state = 'slow';
    else state = 'ok';
    var detail = '';
    var slow = up.filter(function (n) { return n.rtt > 1500 || n.unstable || n.first > 4000; });
    if (state === 'part') detail = 'не отвечают: ' + down.map(function (n) { return n.label + ' (' + n.host + ')'; }).join(', ');
    else if (state === 'slow') detail = 'медленно отвечают: ' + (slow.length ? slow : up).map(function (n) { return n.label + ' (' + ms(n.rtt) + ')'; }).join(', ');
    else if (state === 'down') detail = 'ни один сервер не отвечает';
    else if (state === 'ok') detail = 'лучший отклик ' + ms(rtt);
    return { key: svc.key, name: svc.name, state: state, rtt: rtt, detail: detail, nodes: nodes };
  }
  function reportChecks(tiles) {
    try {
      var id = cid();
      if (!id) return;
      var results = tiles.filter(function (t) { return t.state !== 'pending'; }).map(function (t) {
        return { key: t.key, state: t.state, rtt: t.rtt != null ? Math.round(t.rtt) : null, nodes: t.nodes.map(function (n) { return { h: n.host, ok: n.ok, rtt: n.rtt != null ? Math.round(n.rtt) : null }; }) };
      });
      if (!results.length) return;
      var tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}
      speedPost('/backend/checks', { clientId: id, src: 'check', tz: tz, results: results }, 8000).catch(function () {});
    } catch (e) {}
  }
  async function servicesItem(set) {
    var id = 'svc', title = 'Доступность сервисов';
    var tiles = new Array(SERVICES.length).fill(null);
    var idx = 0, doneN = 0;
    async function worker() {
      while (idx < SERVICES.length && !aborted) {
        var i = idx++;
        var tile = await probeService(SERVICES[i]);
        tiles[i] = tile;
        doneN++;
        set(pending(id, title, 'проверено ' + doneN + ' из ' + SERVICES.length + ' сервисов…'));
      }
    }
    var workers = [];
    for (var w = 0; w < 6; w++) workers.push(worker());
    await Promise.all(workers);
    if (aborted) return pending(id, title, 'проверим после замера');
    var ready = tiles.filter(Boolean);
    reportChecks(ready);
    var down = ready.filter(function (t) { return t.state === 'down'; });
    var part = ready.filter(function (t) { return t.state === 'part'; });
    var slow = ready.filter(function (t) { return t.state === 'slow'; });
    var html = '<div class="svc-list">' + ready.map(function (t) {
      var cls = t.state === 'ok' ? 'ok' : (t.state === 'down' ? 'bad' : 'warn');
      var nodesHtml = t.nodes.map(function (n) {
        return '<span class="svc-node ' + (n.ok ? 'ok' : 'bad') + '">' + es(n.label) + ' · ' + (n.ok ? ms(n.rtt) : 'нет ответа') + '</span>';
      }).join('');
      return '<details class="svc-row" ' + (t.state === 'ok' ? '' : 'open') + '><summary><b>' + es(t.name) + '</b><span class="chip ' + cls + '">' + SVC_STATE[t.state] + '</span></summary><div class="svc-detail">' + es(t.detail) + '</div><div class="svc-nodes">' + nodesHtml + '</div></details>';
    }).join('') + '</div>';
    var parts = [];
    if (down.length) parts.push('недоступны: ' + down.map(function (t) { return t.name; }).join(', '));
    if (part.length) parts.push('частично: ' + part.map(function (t) { return t.name; }).join(', '));
    if (slow.length) parts.push('медленно: ' + slow.map(function (t) { return t.name; }).join(', '));
    if (!parts.length) return { id: id, status: 'ok', title: title, text: 'работают все ' + SERVICES.length + ' проверенных сервисов', html: html };
    var status = (down.length || part.length >= 2) ? 'bad' : 'warn';
    return { id: id, status: status, title: title, text: parts.join('; '), html: html,
      advice: '«Частично» — сайт открывается, а серверы самого приложения нет: мессенджер или игра не будут работать, хотя страница грузится. «Недоступен» — сервис заблокирован у провайдера, ограничен в вашей стране или временно лежит. Проверьте с другого подключения: если там работает — дело в вашей сети.' };
  }

  async function protoItem(geoP) {
    var http = '', tls = '';
    for (var b = 0; b < CF_TRACE.length; b++) {
      for (var i = 0; i < 3 && !aborted; i++) {
        try {
          var txt = await (await fetchT(CF_TRACE[b] + '?r=' + Math.random(), 5000)).text();
          var m = /^http=(.+)$/m.exec(txt); if (m) http = m[1].trim();
          var t = /^tls=(.+)$/m.exec(txt); if (t) tls = t[1].trim();
          if (http === 'http/3') break;
          await sleep(250);
        } catch (e) { break; }
      }
      if (http) break;
    }
    var g = await geoP;
    if (!tls && g && g.tls) tls = g.tls;
    var tlsTxt = tls ? tls.replace(/^TLSv/i, 'TLS ') : '';
    if (aborted && !http) return pending('proto', 'Протокол', 'проверим после замера');
    if (!http) return { id: 'proto', status: 'info', title: 'Протокол', text: tlsTxt ? tlsTxt + '; HTTP/3 проверить не удалось (сервис недоступен из вашей сети)' : 'не удалось проверить' };
    var tail = tlsTxt ? ', шифрование ' + tlsTxt : '';
    if (http === 'http/3') return { id: 'proto', status: 'ok', title: 'Протокол', text: 'HTTP/3 (QUIC) работает' + tail };
    if (http === 'http/2') return { id: 'proto', status: 'info', title: 'Протокол', text: 'HTTP/2, HTTP/3 (QUIC) не используется' + tail,
      advice: 'QUIC работает поверх UDP на порту 443. Если он не проходит — либо выключен в браузере, либо оператор его режет (так бывает в мобильных и корпоративных сетях). Сайты открываются по HTTP/2, соединение устанавливается чуть дольше.' };
    return { id: 'proto', status: 'warn', title: 'Протокол', text: 'только HTTP/1.1' + tail + ' — похоже, трафик идёт через прокси',
      advice: 'Современные браузеры сами используют HTTP/2 и HTTP/3. Если остался только HTTP/1.1 — между вами и сайтами стоит прокси или антивирус с перехватом трафика.' };
  }

  async function webrtcItem(geoP) {
    if (!window.RTCPeerConnection) return { id: 'rtc', status: 'info', title: 'Звонки (WebRTC)', text: 'браузер не поддерживает WebRTC' };
    var pc;
    var srflx = [], host = 0;
    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478', 'stun:stun.nextcloud.com:443'] }] });
      var done = new Promise(function (res) {
        pc.onicecandidate = function (e) {
          if (!e.candidate) return res();
          var s = e.candidate.candidate || '';
          var m = /(\S+) (\d+) typ (\w+)(?: raddr (\S+) rport (\d+))?/.exec(s);
          if (!m) return;
          if (m[3] === 'srflx') srflx.push({ addr: m[1], port: +m[2], raddr: m[4] || '', rport: +(m[5] || 0), proto: m[0] });
          else if (m[3] === 'host') host++;
        };
        pc.onicegatheringstatechange = function () { if (pc.iceGatheringState === 'complete') res(); };
      });
      pc.createDataChannel('probe');
      await pc.setLocalDescription(await pc.createOffer());
      await withTimeout(done, 7000).catch(function () {});
    } catch (e) {}
    try { if (pc) pc.close(); } catch (e) {}
    if (aborted && !srflx.length) return pending('rtc', 'Звонки (WebRTC)', 'проверим после замера');
    if (!srflx.length && !host) return { id: 'rtc', status: 'warn', title: 'Звонки (WebRTC)', text: 'WebRTC отключён в браузере (расширение или настройка приватности)',
      advice: 'Без WebRTC не работают звонки в браузерных мессенджерах и видеоконференции. Приложения на телефоне это не затрагивает.' };
    if (!srflx.length) return { id: 'rtc', status: 'warn', title: 'Звонки (WebRTC)', text: 'UDP до STUN-серверов не проходит',
      advice: 'Голосовые и видеозвонки могут не соединяться или пойдут через ретранслятор с задержкой. Так бывает в корпоративных сетях, при части VPN и у некоторых операторов. Попробуйте другую сеть или выключите VPN.' };
    var groups = {};
    srflx.forEach(function (c) {
      if (!c.rport) return;
      var k = c.raddr + ':' + c.rport + ':' + (c.addr.indexOf(':') >= 0 ? 6 : 4);
      (groups[k] = groups[k] || new Set()).add(c.addr + ':' + c.port);
    });
    var symmetric = Object.keys(groups).some(function (k) { return groups[k].size > 1; });
    var g = await geoP;
    var v4 = srflx.filter(function (c) { return c.addr.indexOf(':') < 0; })[0];
    var natNote = g && g.ip && v4 && v4.addr !== g.ip && !g.mobile ? '; адрес из STUN отличается от адреса на сайте — двойной NAT или VPN' : '';
    if (symmetric) return { id: 'rtc', status: 'warn', title: 'Звонки (WebRTC)', text: 'UDP проходит, но NAT симметричный' + natNote,
      advice: 'Прямое соединение между собеседниками не установится — звонок пойдёт через сервер-ретранслятор. Работает, но с большей задержкой. Обычно так настроен NAT у мобильных операторов и в офисах.' };
    return { id: 'rtc', status: 'ok', title: 'Звонки (WebRTC)', text: 'UDP проходит, NAT обычный — звонки в мессенджерах пойдут напрямую' + natNote };
  }

  async function portsItem() {
    var id = 'ports', title = 'Нестандартные порты';
    var res = await Promise.all(PORTS.map(async function (p) {
      var port = p[0], label = p[1], ok = false;
      for (var i = 0; i < 2 && !ok && !aborted; i++) {
        try { await fetchT('https://speedtest-ru.ru:' + port + '/backend/ping?d=' + Math.random(), 5000, { mode: 'no-cors' }); ok = true; } catch (e) {}
      }
      return { port: port, label: label, ok: ok };
    }));
    if (aborted) return pending(id, title, 'проверим после замера');
    var closed = res.filter(function (r) { return !r.ok; });
    var html = '<div class="dg-sites">' + res.map(function (r) { return '<span class="' + (r.ok ? 'ok' : 'bad') + '">' + es(r.label) + ' ' + r.port + '</span>'; }).join('') + '</div>';
    if (!closed.length) return { id: id, status: 'ok', title: title, text: 'открыты все ' + PORTS.length + ' проверенных', html: html };
    if (closed.length === PORTS.length) return { id: id, status: 'bad', title: title, text: 'закрыты все — сеть пропускает только обычный веб (443)', html: html,
      advice: 'Так настроены многие офисные, гостиничные и часть мобильных сетей. VPN, игры, удалённый рабочий стол и почтовые программы работать не будут. Помогает другая сеть или VPN, замаскированный под обычный HTTPS.' };
    return { id: id, status: 'warn', title: title, text: 'закрыты: ' + closed.map(function (r) { return r.label + ' (' + r.port + ')'; }).join(', '), html: html,
      advice: 'Программы, которым нужны эти порты, в этой сети не подключатся. Это ограничение сети, а не вашего устройства.' };
  }

  async function dohItem() {
    var id = 'doh', title = 'DNS через HTTPS';
    var res = await Promise.all(DOH.map(async function (d) {
      var t0 = performance.now();
      try {
        var j = await (await fetchT(d[1] + '&r=' + Math.random(), 6000, d[2])).json();
        return { name: d[0], ok: Array.isArray(j.Answer) && j.Answer.length > 0, v: performance.now() - t0 };
      } catch (e) { return { name: d[0], ok: false, v: null }; }
    }));
    if (aborted) return pending(id, title, 'проверим после замера');
    var ok = res.filter(function (r) { return r.ok; });
    var html = '<div class="dg-sites">' + res.map(function (r) { return '<span class="' + (r.ok ? 'ok' : 'bad') + '">' + es(r.name) + ' ' + (r.ok ? ms(r.v) : '—') + '</span>'; }).join('') + '</div>';
    if (ok.length === res.length) return { id: id, status: 'ok', title: title, text: 'работает: ' + ok.map(function (r) { return r.name + ' ' + ms(r.v); }).join(', '), html: html };
    if (ok.length) return { id: id, status: 'info', title: title, text: 'отвечает только ' + ok[0].name + ' (' + ms(ok[0].v) + '), ' + res.filter(function (r) { return !r.ok; }).map(function (r) { return r.name; }).join(', ') + ' — нет', html: html };
    return { id: id, status: 'warn', title: title, text: 'публичные DoH-серверы недоступны', html: html,
      advice: 'Если в браузере или системе включён «безопасный DNS», сайты будут открываться с задержкой или не открываться вовсе — выключите его в настройках или выберите другой DNS-сервер.' };
  }

  async function stabilityItem() {
    var N = 20, times = [], lost = 0;
    for (var i = 0; i < N; i++) {
      if (aborted) return pending('loss', 'Стабильность', 'проверим после замера');
      var v = await pingOnce(2000);
      if (v == null) lost++; else times.push(v);
      if (i < N - 1) await sleep(70);
    }
    if (times.length < 3) return { id: 'loss', status: 'bad', title: 'Стабильность', text: 'сервер не отвечает: ' + lost + ' из ' + N + ' запросов потеряно',
      advice: 'Сеть почти не пропускает трафик к серверу. Проверьте подключение, VPN и настройки роутера.' };
    var med = median(times), p90 = pct(times, 0.9), jitter = p90 - med;
    var status = 'ok', txt = 'потерь нет, отклик ' + ms(med) + ', разброс ' + ms(jitter);
    if (lost > 0) { status = lost >= 3 ? 'bad' : 'warn'; txt = 'потеряно ' + lost + ' из ' + N + ' запросов, отклик ' + ms(med); }
    else if (jitter > 100) { status = 'warn'; txt = 'потерь нет, но отклик «прыгает»: ' + ms(med) + ' ± ' + ms(jitter); }
    return { id: 'loss', status: status, title: 'Стабильность', text: txt,
      advice: status === 'ok' ? '' : 'Потери и рваный отклик — признак перегруженного Wi-Fi или проблем на линии. Проверьте по кабелю; если повторяется — это повод для обращения к провайдеру.',
      data: { lost: lost, N: N, med: med, jitter: jitter } };
  }

  async function sitesItem() {
    var probe = function (url, msTmo) { return fetchT(url, msTmo, { mode: 'no-cors' }).then(function () { return true; }, function () { return false; }); };
    var results = await Promise.all(SITES.map(async function (s) {
      var ok = (await probe(s[1], 6000)) || (await probe(s[1] + '?r=' + Math.random(), 9000));
      return { name: s[0], ok: ok };
    }));
    if (aborted) return pending('sites', 'Доступность сайтов', 'проверим после замера');
    var html = '<div class="dg-sites">' + results.map(function (r) { return '<span class="' + (r.ok ? 'ok' : 'bad') + '">' + es(r.name) + '</span>'; }).join('') + '</div>';
    var down = results.filter(function (r) { return !r.ok; }).map(function (r) { return r.name; });
    if (!down.length) return { id: 'sites', status: 'ok', title: 'Доступность сайтов', text: 'открываются все ' + SITES.length + ' проверенных', html: html };
    return { id: 'sites', status: down.length >= 3 ? 'bad' : 'warn', title: 'Доступность сайтов', text: 'не отвечают из вашей сети: ' + down.join(', '), html: html,
      advice: 'Сайт может быть заблокирован у провайдера, ограничен в вашей стране или временно недоступен. Если он нужен для работы — проверьте с другого подключения.' };
  }

  async function connSetupItem(rtt) {
    var id = 'conn', title = 'Установка соединения';
    var pick = function (e) {
      if (e && e.connectEnd > e.connectStart) {
        return { total: e.connectEnd - e.connectStart, tcp: (e.secureConnectionStart || e.connectEnd) - e.connectStart, tls: e.secureConnectionStart ? e.connectEnd - e.secureConnectionStart : 0 };
      }
      return null;
    };
    var url = 'https://speedtest-ru.ru:8443/backend/ping?c=' + Math.random();
    try { await fetchT(url, 6000); } catch (e) {}
    var t = null;
    try {
      var entries = performance.getEntriesByName(url);
      for (var i = 0; i < entries.length; i++) {
        var p = pick(entries[i]);
        if (p && p.total > 0) { t = p; break; }
      }
    } catch (e) {}
    if (aborted) return pending(id, title, 'проверим после замера');
    if (!t) return { id: id, status: 'info', title: title, text: 'не удалось измерить (соединение уже было открыто)' };
    if (!rtt) return { id: id, status: 'info', title: title, text: 'TCP ' + ms(t.tcp) + ' + TLS ' + ms(t.tls) + ' = ' + ms(t.total) };
    var text = 'TCP ' + ms(t.tcp) + ' + TLS ' + ms(t.tls) + ' = ' + ms(t.total) + ' при отклике ' + ms(rtt);
    if (t.total > Math.max(rtt * 5, rtt + 200)) return { id: id, status: 'warn', title: title, text: text + ' — рукопожатие слишком долгое',
      advice: 'Нормальное соединение занимает два-три отклика. Если заметно больше — на пути стоит DPI или прокси, который разбирает каждое новое соединение. Проявляется как «сайт долго думает, а потом грузится мгновенно».' };
    return { id: id, status: 'ok', title: title, text: text };
  }

  async function wsJitterItem(set) {
    var id = 'ws', title = 'Джиттер для звонков';
    if (aborted) return pending(id, title, 'проверим после замера');
    var ws;
    try {
      ws = await new Promise(function (res, rej) {
        var s = new WebSocket('wss://speedtest-ru.ru/backend/ws');
        var t = setTimeout(function () { try { s.close(); } catch (e) {} rej(new Error('timeout')); }, 6000);
        s.onopen = function () { clearTimeout(t); res(s); };
        s.onerror = function () { clearTimeout(t); rej(new Error('error')); };
      });
    } catch (e) {
      if (aborted) return pending(id, title, 'проверим после замера');
      return { id: id, status: 'warn', title: title, text: 'WebSocket не проходит — соединение блокирует прокси или фильтр',
        advice: 'Без WebSocket не работают звонки в браузере, онлайн-игры и чаты в реальном времени. Обычно это корпоративный прокси или «детский» фильтр в роутере.' };
    }
    var N = 200, STEP = 50, sent = new Map(), rtts = [];
    var seq = 0;
    ws.onmessage = function (e) {
      var s = +e.data;
      var t0 = sent.get(s);
      if (t0 != null) { rtts.push({ s: s, v: performance.now() - t0 }); sent.delete(s); }
    };
    await new Promise(function (res) {
      var iv = setInterval(function () {
        if (seq >= N || aborted || ws.readyState !== 1) { clearInterval(iv); res(); return; }
        sent.set(seq, performance.now());
        try { ws.send(String(seq)); } catch (e) {}
        seq++;
        if (seq % 20 === 0) set(pending(id, title, Math.round((seq / N) * 100) + '% — отклик ' + (rtts.length ? ms(median(rtts.map(function (r) { return r.v; }))) : '…')));
      }, STEP);
    });
    await sleep(1500);
    try { ws.close(); } catch (e) {}
    if (aborted) return pending(id, title, 'проверим после замера');
    var lost = sent.size;
    if (rtts.length < 20) return { id: id, status: 'bad', title: title, text: 'сервер почти не отвечает: потеряно ' + lost + ' из ' + seq };
    rtts.sort(function (a, b) { return a.s - b.s; });
    var vals = rtts.map(function (r) { return r.v; });
    var jit = 0;
    for (var i = 1; i < vals.length; i++) jit += Math.abs(vals[i] - vals[i - 1]);
    jit /= vals.length - 1;
    var med = median(vals), p95 = pct(vals, 0.95), lossPct = (lost / seq) * 100;
    var grade, status, word;
    if (lost === 0 && jit < 10 && p95 < 100) { grade = 'A'; status = 'ok'; word = 'отличный'; }
    else if (lossPct < 1 && jit < 25 && p95 < 150) { grade = 'B'; status = 'ok'; word = 'хороший'; }
    else if (lossPct < 3 && jit < 50) { grade = 'C'; status = 'warn'; word = 'средний'; }
    else { grade = 'D'; status = 'bad'; word = 'плохой'; }
    var buckets = [['< 20 мс', 0, 20], ['20–50 мс', 20, 50], ['50–100 мс', 50, 100], ['100–200 мс', 100, 200], ['> 200 мс', 200, 1e9]].map(function (b) {
      return { label: b[0], v: vals.filter(function (x) { return x >= b[1] && x < b[2]; }).length, cls: b[2] <= 50 ? 'ok' : b[2] <= 200 ? 'warn' : 'bad' };
    });
    buckets.push({ label: 'потеряно', v: lost, cls: 'bad' });
    return { id: id, status: status, title: title,
      text: 'оценка ' + grade + ', ' + word + ': джиттер ' + ms(jit) + ', отклик ' + ms(med) + ', худшие 5% — ' + ms(p95) + ', потерь ' + lost + ' из ' + seq,
      html: barsHtml(buckets, function (x) { return x + ' шт.'; }),
      advice: status === 'ok' ? '' : 'Звонку важна не скорость, а ровный отклик. Джиттер выше 30 мс и потери дают «робота» в голосе и подтормаживания в играх. Причины те же, что у потерь: Wi-Fi, перегруз канала, слабый сигнал сотовой сети.',
      data: { grade: grade, jit: jit, med: med, p95: p95, lost: lost, n: seq } };
  }

  // ---- load helpers ----
  async function loadDown(url, durMs, streams, onProgress) {
    var bytes = 0;
    var t0 = performance.now();
    var one = async function () {
      while (performance.now() - t0 < durMs && !aborted) {
        var ctrl = new AbortController();
        inflight.add(ctrl);
        try {
          var r = await fetch(url + (url.indexOf('?') >= 0 ? '&' : '?') + 'r=' + Math.random(), { cache: 'no-store', signal: ctrl.signal });
          if (!r.ok || !r.body) break;
          var rd = r.body.getReader();
          for (;;) {
            var ch = await rd.read();
            if (ch.done) break;
            bytes += ch.value.length;
            if (onProgress) onProgress(performance.now() - t0, bytes);
            if (performance.now() - t0 >= durMs || aborted) { ctrl.abort(); break; }
          }
        } catch (e) {
          if (aborted || performance.now() - t0 >= durMs) break;
          await sleep(200);
        } finally { inflight.delete(ctrl); }
      }
    };
    var arr = [];
    for (var i = 0; i < streams; i++) arr.push(one());
    await Promise.all(arr);
    var sec = (performance.now() - t0) / 1000;
    return sec > 0.5 ? (bytes * 8) / sec / 1e6 : 0;
  }
  async function loadUp(durMs, streams) {
    var blob = new Blob([new Uint8Array(4 << 20)]);
    var bytes = 0;
    var t0 = performance.now();
    var one = async function () {
      while (performance.now() - t0 < durMs && !aborted) {
        var ctrl = new AbortController();
        inflight.add(ctrl);
        var tt = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, Math.max(500, durMs - (performance.now() - t0)));
        try { await fetch(SPEED_BASE + '/backend/upload', { method: 'POST', body: blob, cache: 'no-store', signal: ctrl.signal }); bytes += blob.size; }
        catch (e) {
          if (aborted || performance.now() - t0 >= durMs) break;
          await sleep(200);
        } finally { clearTimeout(tt); inflight.delete(ctrl); }
      }
    };
    var arr = [];
    for (var i = 0; i < streams; i++) arr.push(one());
    await Promise.all(arr);
    var sec = (performance.now() - t0) / 1000;
    return sec > 0.5 ? (bytes * 8) / sec / 1e6 : 0;
  }
  async function pingSeries(durMs, onTick) {
    var out = [];
    var t0 = performance.now();
    while (performance.now() - t0 < durMs && !aborted) {
      var v = await pingOnce(2000);
      if (v != null) out.push(v);
      if (onTick) onTick(performance.now() - t0, out);
      await sleep(200);
    }
    return out;
  }
  function gradeOf(rise) {
    if (rise < 30) return ['A', 'ok', 'отличный'];
    if (rise < 60) return ['B', 'ok', 'хороший'];
    if (rise < 120) return ['C', 'warn', 'средний'];
    if (rise < 250) return ['D', 'warn', 'плохой'];
    return ['F', 'bad', 'очень плохой'];
  }
  async function bufferbloatLive(set) {
    var id = 'bb', title = 'Отклик под нагрузкой';
    var prog = function (phase) {
      return function (t, arr) { set(pending(id, title, phase + ' — ' + Math.ceil(t / 1000) + ' с, пинг ' + (arr.length ? ms(median(arr)) : '…'))); };
    };
    set(pending(id, title, 'измеряем пинг в покое…'));
    var idle = await pingSeries(4000, prog('в покое'));
    if (aborted) return pending(id, title, 'проверим после замера');
    set(pending(id, title, 'теперь под скачиванием…'));
    var res = await Promise.all([pingSeries(8000, prog('под скачиванием')), loadDown(SPEED_BASE + '/backend/download?size=' + (64 << 20), 8000, 4)]);
    var dl = res[0];
    await sleep(1000);
    if (aborted) return pending(id, title, 'проверим после замера');
    set(pending(id, title, 'теперь под отдачей…'));
    res = await Promise.all([pingSeries(8000, prog('под отдачей')), loadUp(8000, 3)]);
    var ul = res[0];
    if (aborted) return pending(id, title, 'проверим после замера');
    if (idle.length < 3 || dl.length < 3 || ul.length < 3) return { id: id, status: 'warn', title: title, text: 'не удалось измерить: сервер не отвечал под нагрузкой — канал перегружен полностью', advice: BB_ADVICE };
    var mi = median(idle), md = median(dl), mu = median(ul);
    var rise = Math.max(md - mi, mu - mi, 0);
    var g = gradeOf(rise);
    return { id: id, status: g[1], title: title,
      text: 'оценка ' + g[0] + ', ' + g[2] + ': пинг ' + ms(mi) + ' в покое, ' + ms(md) + ' при скачивании, ' + ms(mu) + ' при отдаче',
      advice: g[1] === 'ok' ? '' : BB_ADVICE,
      html: barsHtml([{ label: 'В покое', v: mi, cls: 'ok' }, { label: 'Скачивание', v: md, cls: md - mi < 60 ? 'ok' : md - mi < 120 ? 'warn' : 'bad' }, { label: 'Отдача', v: mu, cls: mu - mi < 60 ? 'ok' : mu - mi < 120 ? 'warn' : 'bad' }], ms),
      data: { grade: g[0], rise: rise, idle: mi, dl: md, ul: mu } };
  }
  async function lossLongItem(set) {
    var id = 'loss30', title = 'Потери за 30 секунд', DUR = 30000, STEP = 250;
    var samples = [];
    var t0 = performance.now(), lastTick = 0;
    while (performance.now() - t0 < DUR && !aborted) {
      var ts = performance.now();
      samples.push(await pingOnce(2000));
      var el = performance.now() - t0;
      if (el - lastTick > 900) {
        lastTick = el;
        var lostNow = samples.filter(function (v) { return v == null; }).length;
        set(pending(id, title, 'идёт ' + Math.ceil(el / 1000) + ' с из 30 — потерь ' + lostNow + ', отклик ' + ms(median(samples.filter(function (v) { return v != null; })) || 0)));
      }
      var wait = STEP - (performance.now() - ts);
      if (wait > 0) await sleep(wait);
    }
    if (aborted) return pending(id, title, 'проверим после замера');
    var ok = samples.filter(function (v) { return v != null; });
    var lost = samples.length - ok.length;
    if (ok.length < 5) return { id: id, status: 'bad', title: title, text: 'сервер почти не отвечает: потеряно ' + lost + ' из ' + samples.length };
    var med = median(ok), p95 = pct(ok, 0.95);
    var gap = 0, cur = 0;
    samples.forEach(function (v) { if (v == null) { cur++; gap = Math.max(gap, cur); } else cur = 0; });
    var spikes = ok.filter(function (v) { return v > Math.max(100, med * 3); }).length;
    var lossPct = (lost / samples.length) * 100;
    var status = 'ok', text = 'потерь нет из ' + samples.length + ' запросов, отклик ' + ms(med) + ', худшие 5% — ' + ms(p95);
    if (lost) text = 'потеряно ' + lost + ' из ' + samples.length + ' (' + lossPct.toFixed(1) + '%), самый долгий провал ' + (gap * STEP / 1000).toFixed(1) + ' с, отклик ' + ms(med);
    if (lossPct > 2 || gap >= 3) status = 'bad';
    else if (lost || spikes >= 3 || p95 - med > 150) { status = 'warn'; if (!lost) text = 'потерь нет, но ' + (spikes ? 'всплесков отклика: ' + spikes : 'отклик прыгает') + ': обычно ' + ms(med) + ', худшие 5% — ' + ms(p95); }
    var W = 600, H = 56, cap = Math.max(50, p95 * 1.6), bw = W / samples.length;
    var bars = samples.map(function (v, i) {
      if (v == null) return '<rect x="' + (i * bw).toFixed(1) + '" y="0" width="' + Math.max(1, bw - 0.6).toFixed(1) + '" height="' + H + '" class="lost"/>';
      var h = Math.min(H, (v / cap) * H);
      return '<rect x="' + (i * bw).toFixed(1) + '" y="' + (H - h).toFixed(1) + '" width="' + Math.max(1, bw - 0.6).toFixed(1) + '" height="' + Math.max(1.5, h).toFixed(1) + '" class="' + (v > Math.max(100, med * 3) ? 'spike' : '') + '"/>';
    }).join('');
    var html = '<div class="dg-spark"><svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" aria-hidden="true">' + bars + '</svg><div class="dg-spark-cap"><span>0 с</span><span>шкала до ' + ms(cap) + '</span><span>30 с</span></div></div>';
    return { id: id, status: status, title: title, text: text, html: html,
      advice: status === 'ok' ? '' : 'Короткие провалы на несколько секунд — типичная картина перегруженного Wi-Fi (соседние сети, микроволновка, далеко от роутера) или мобильной сети на границе покрытия. Если по кабелю то же самое — проблема на линии провайдера.',
      data: { lost: lost, n: samples.length, med: med, p95: p95, gap: gap } };
  }
  async function cdnItem(set) {
    var id = 'cdn', title = 'Зарубежный канал';
    set(pending(id, title, 'скорость до нашего сервера…'));
    var local = await loadDown(SPEED_BASE + '/backend/download?size=' + (64 << 20), 5000, 4, function (t) { set(pending(id, title, 'скорость до нашего сервера… ' + Math.ceil(t / 1000) + ' с')); });
    await sleep(800);
    if (aborted) return pending(id, title, 'проверим после замера');
    set(pending(id, title, 'скорость до внешнего CDN…'));
    var ext = 0;
    try { ext = await loadDown(CF_DOWN, 5000, 4, function (t) { set(pending(id, title, 'скорость до внешнего CDN… ' + Math.ceil(t / 1000) + ' с')); }); } catch (e) {}
    if (aborted) return pending(id, title, 'проверим после замера');
    if (local < 0.5) return { id: id, status: 'info', title: title, text: 'не удалось измерить скорость до сервера' };
    if (ext < 0.1) return { id: id, status: 'info', title: title, text: 'до нашего сервера ' + mbps(local) + '; внешний CDN не ответил из вашей сети — сравнить не с чем' };
    var ratio = ext / local;
    var html = barsHtml([{ label: 'Наш сервер', v: local, cls: 'ok' }, { label: 'Внешний CDN', v: ext, cls: ratio >= 0.6 ? 'ok' : ratio >= 0.3 ? 'warn' : 'bad' }], mbps);
    var text = 'до нашего сервера ' + mbps(local) + ', до зарубежного CDN ' + mbps(ext) + ' (' + Math.round(ratio * 100) + '%)';
    if (ratio >= 0.6 || ext >= 100) return { id: id, status: 'ok', title: title, text: text, html: html, data: { local: local, ext: ext } };
    if (ratio >= 0.3) return { id: id, status: 'warn', title: title, text: text, html: html, data: { local: local, ext: ext },
      advice: 'Трафик за рубеж заметно медленнее, чем внутри страны. Так выглядит узкий внешний канал провайдера или замедление части зарубежного трафика. Российские сайты это не затрагивает.' };
    return { id: id, status: 'bad', title: title, text: text, html: html, data: { local: local, ext: ext },
      advice: 'Зарубежный трафик идёт в несколько раз медленнее российского. Видео и загрузки с иностранных сервисов будут тормозить при нормальной скорости на тесте. Проверьте в другое время суток; если постоянно — это особенность подключения, а не вашего оборудования.' };
  }
  async function streamsItem(set) {
    var id = 'streams', title = 'Один поток и восемь';
    set(pending(id, title, 'скачиваем одним соединением…'));
    var one = await loadDown(SPEED_BASE + '/backend/download?size=' + (64 << 20), 5000, 1, function (t) { set(pending(id, title, 'одним соединением… ' + Math.ceil(t / 1000) + ' с')); });
    await sleep(800);
    if (aborted) return pending(id, title, 'проверим после замера');
    set(pending(id, title, 'теперь восемью…'));
    var many = await loadDown(SPEED_BASE + '/backend/download?size=' + (64 << 20), 5000, 8, function (t) { set(pending(id, title, 'восемью соединениями… ' + Math.ceil(t / 1000) + ' с')); });
    if (aborted) return pending(id, title, 'проверим после замера');
    if (many < 1) return { id: id, status: 'info', title: title, text: 'не удалось измерить' };
    var ratio = one / many;
    var html = barsHtml([{ label: '1 поток', v: one, cls: ratio >= 0.5 ? 'ok' : ratio >= 0.35 ? 'warn' : 'bad' }, { label: '8 потоков', v: many, cls: 'ok' }], mbps);
    var text = 'одно соединение ' + mbps(one) + ', восемь — ' + mbps(many) + ' (' + Math.round(ratio * 100) + '%)';
    if (many < 5) return { id: id, status: 'info', title: title, text: text, html: html };
    if (ratio < 0.35) return { id: id, status: 'warn', title: title, text: text, html: html,
      advice: 'Одно соединение получает лишь малую часть общей скорости. Так выглядит ограничение скорости «на поток» у провайдера или большие потери на линии, из-за которых одно TCP-соединение не разгоняется. Загрузка одного файла, стриминг и обновления будут медленнее, чем показывает тест.' };
    return { id: id, status: 'ok', title: title, text: text, html: html };
  }
  async function speedStabilityItem(set) {
    var id = 'spd', title = 'Стабильность скорости', DUR = 12000;
    var pts = [];
    await loadDown(SPEED_BASE + '/backend/download?size=' + (64 << 20), DUR, 4, function (t, bytes) {
      pts.push([t, bytes]);
      if (pts.length % 40 === 0) set(pending(id, title, 'скачиваем… ' + Math.ceil(t / 1000) + ' с из ' + DUR / 1000));
    });
    if (aborted) return pending(id, title, 'проверим после замера');
    var secs = [];
    for (var s = 1; s <= DUR / 1000; s++) {
      var b0 = 0, b1 = 0;
      pts.forEach(function (p) { if (p[0] <= (s - 1) * 1000) b0 = p[1]; if (p[0] <= s * 1000) b1 = p[1]; });
      secs.push(((b1 - b0) * 8) / 1e6);
    }
    var body = secs.slice(1);
    var med = median(body), min = Math.min.apply(null, body), max = Math.max.apply(null, body);
    if (med < 0.5) return { id: id, status: 'info', title: title, text: 'не удалось измерить' };
    var dips = body.filter(function (x) { return x < med * 0.5; }).length;
    var status = 'ok', text = 'ровная: ' + mbps(min) + ' – ' + mbps(max) + ', обычно ' + mbps(med);
    if (dips >= 3 || min < med * 0.2) { status = 'bad'; text = 'сильно плавает: просадок ' + dips + ', от ' + mbps(min) + ' до ' + mbps(max); }
    else if (dips || min < med * 0.6) { status = 'warn'; text = 'неровная: от ' + mbps(min) + ' до ' + mbps(max) + ', обычно ' + mbps(med) + (dips ? ', просадок ' + dips : ''); }
    var W = 600, H = 56, bw = W / secs.length, cap = Math.max(max, 1);
    var bars = secs.map(function (x, i) {
      var h = Math.max(1.5, (x / cap) * H);
      return '<rect x="' + (i * bw + 1).toFixed(1) + '" y="' + (H - h).toFixed(1) + '" width="' + (bw - 2).toFixed(1) + '" height="' + h.toFixed(1) + '" class="' + (i && x < med * 0.5 ? 'lost' : i && x < med * 0.6 ? 'spike' : '') + '"/>';
    }).join('');
    var html = '<div class="dg-spark"><svg viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" aria-hidden="true">' + bars + '</svg><div class="dg-spark-cap"><span>0 с</span><span>по секундам, максимум ' + mbps(max) + '</span><span>' + (DUR / 1000) + ' с</span></div></div>';
    return { id: id, status: status, title: title, text: text, html: html,
      advice: status === 'ok' ? '' : 'Средняя скорость может быть нормальной, а провалы на секунду-две рвут видео и звонки. Типично для Wi-Fi с помехами (соседи, микроволновка, стена) и мобильной сети на слабом сигнале. По кабелю такого быть не должно — иначе это линия провайдера.',
      data: { med: med, min: min, max: max, dips: dips } };
  }

  function summary(items) {
    var s = { ok: 0, warn: 0, bad: 0, info: 0, pending: 0, total: items.length };
    items.forEach(function (i) {
      if (i.status === 'ok') s.ok++;
      else if (i.status === 'warn') s.warn++;
      else if (i.status === 'bad') s.bad++;
      else if (i.status === 'info') s.info++;
      else s.pending++;
    });
    return s;
  }

  async function run(onUpdate) {
    aborted = false;
    var items = [
      pending('net', 'Подключение', 'определяем…'),
      pending('vpn', 'VPN / прокси', 'проверяем…'),
      pending('v6', 'IPv6', 'проверяем…'),
      pending('loss', 'Стабильность', 'после проверки сервисов'),
      pending('svc', 'Доступность сервисов', 'проверяем ' + SERVICES.length + ' сервисов…'),
      pending('proto', 'Протокол', 'проверяем HTTP/3 и TLS…'),
      pending('rtc', 'Звонки (WebRTC)', 'проверяем UDP и NAT…'),
      pending('ports', 'Нестандартные порты', 'пробуем ' + PORTS.length + ' портов…'),
      pending('doh', 'DNS через HTTPS', 'проверяем…'),
      pending('conn', 'Установка соединения', 'после быстрых проверок'),
      pending('ws', 'Джиттер для звонков', 'после быстрых проверок'),
      pending('bb', 'Отклик под нагрузкой', 'в очереди'),
      pending('loss30', 'Потери за 30 секунд', 'в очереди'),
      pending('cdn', 'Зарубежный канал', 'в очереди'),
      pending('streams', 'Один поток и восемь', 'в очереди'),
      pending('spd', 'Стабильность скорости', 'в очереди'),
      pending('sites', 'Доступность сайтов', 'проверяем ' + SITES.length + ' сайтов…')
    ];
    function set(it) {
      for (var i = 0; i < items.length; i++) {
        if (items[i].id === it.id) { items[i] = it; break; }
      }
      if (onUpdate) onUpdate(items.slice());
    }
    if (onUpdate) onUpdate(items.slice());
    var geoP = checkIP().then(function (geo) { set(networkItem(geo)); set(vpnItem(geo)); return geo; });
    var fast = [geoP, ipv6Item().then(set)];
    fast.push(servicesItem(set).then(set).then(function () { return stabilityItem().then(set); }));
    fast.push(protoItem(geoP).then(set));
    fast.push(webrtcItem(geoP).then(set));
    fast.push(portsItem().then(set));
    fast.push(dohItem().then(set));
    await Promise.all(fast);
    if (aborted) return items;
    set(await sitesItem());
    await sleep(600);
    if (aborted) return items;
    var stab = items.find(function (x) { return x.id === 'loss'; });
    set(await connSetupItem(stab && stab.data ? stab.data.med : 0));
    await sleep(500);
    if (aborted) return items;
    set(await wsJitterItem(set));
    await sleep(800);
    if (aborted) return items;
    set(await bufferbloatLive(set));
    await sleep(1000);
    if (aborted) return items;
    set(await lossLongItem(set));
    await sleep(800);
    if (aborted) return items;
    set(await cdnItem(set));
    await sleep(800);
    if (aborted) return items;
    set(await streamsItem(set));
    await sleep(800);
    if (aborted) return items;
    set(await speedStabilityItem(set));
    return items;
  }

  // ================= site inspection =================
  var INSPECT_STEPS = [
    ['avail', 'Доступность из вашей сети'], ['resp', 'Отклик сайта'], ['dns', 'DNS-адреса сайта'],
    ['nodes', 'Узлы сайта'], ['v6', 'IPv6'], ['stab', 'Стабильность соединения'],
    ['chain', 'Переадресации'], ['tls', 'Сертификат HTTPS'], ['http', 'Протокол и сжатие'],
    ['hosting', 'Хостинг и защита'], ['dnsrec', 'DNS-записи домена'], ['whois', 'Домен']
  ];

  function inspectGrade(items) {
    var avail = items.find(function (i) { return i.id === 'avail'; });
    if (avail && avail.status === 'bad') return { letter: 'F', cls: 'bad', word: 'сайт недоступен' };
    var bad = items.filter(function (i) { return i.status === 'bad'; }).length;
    var warn = items.filter(function (i) { return i.status === 'warn'; }).length;
    var score = Math.max(0, 100 - bad * 14 - warn * 5);
    if (score >= 90) return { letter: 'A', cls: 'ok', word: 'отлично' };
    if (score >= 75) return { letter: 'B', cls: 'ok', word: 'хорошо' };
    if (score >= 60) return { letter: 'C', cls: 'warn', word: 'средне' };
    if (score >= 40) return { letter: 'D', cls: 'warn', word: 'плохо' };
    return { letter: 'F', cls: 'bad', word: 'очень плохо' };
  }

  async function checkSite(raw, onUpdate) {
    aborted = false;
    var host = String(raw || '').trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^www\./i, '');
    var slash = host.indexOf('/'); if (slash >= 0) host = host.slice(0, slash);
    var q = host.indexOf('?'); if (q >= 0) host = host.slice(0, q);
    host = host.toLowerCase();
    var items = INSPECT_STEPS.map(function (s) { return { id: s[0], status: 'pending', title: s[1], text: 'в очереди' }; });
    var state = { host: host, items: items, done: false, grade: null, startedAt: Date.now() };
    function emit() { if (onUpdate) onUpdate(Object.assign({}, state, { items: items.map(function (x) { return Object.assign({}, x); }) })); }
    function set(it) {
      for (var i = 0; i < items.length; i++) if (items[i].id === it.id) Object.assign(items[i], it);
      emit();
    }
    emit();
    var inspP = speedPost('/backend/site/inspect', { host: host }, 32000).then(function (r) { return r ? r.json().catch(function () { return null; }) : null; }).catch(function () { return null; });
    var probeP = speedPost('/backend/site', { host: host }, 16000).then(function (r) { return r ? r.json().catch(function () { return null; }) : null; }).catch(function () { return null; });
    var geoP = checkIP();

    set({ id: 'avail', status: 'pending', text: 'запрашиваем сайт из вашего браузера…' });
    var probe = await probeP;
    var srv = probe && probe.server ? probe.server : { ok: false, error: 'other' };
    if (probe && probe.error === 'rate') {
      set({ id: 'avail', status: 'warn', text: 'слишком много проверок подряд — подождите минуту', advice: 'Сервер проверки ограничил частоту запросов. Повторите через минуту.' });
      state.done = true; state.grade = inspectGrade(items); emit();
      return state;
    }
    var fh = (srv.final && srv.final.indexOf(' ') < 0) ? srv.final : host;
    var canBrowser = srv.ok ? (srv.scheme === 'https' || srv.tlsErr) : srv.error !== 'not_public';
    var browser = null;
    if (canBrowser) {
      var attempts = [['/favicon.ico', 8000], ['/', 8000], ['/favicon.ico', 10000]];
      for (var a = 0; a < attempts.length; a++) {
        if (aborted) break;
        if (a === 2) await sleep(1500);
        var t1 = performance.now();
        try {
          await fetchT('https://' + fh + attempts[a][0] + '?_=' + Math.random().toString(36).slice(2), attempts[a][1], { mode: 'no-cors', credentials: 'omit', redirect: 'follow' });
          browser = { ok: true, ms: performance.now() - t1 };
          break;
        } catch (e) {}
      }
      if (!browser) browser = { ok: false, ms: 0 };
    }
    var geo = await geoP;
    var vpn = !!(geo && (geo.proxy || geo.hosting));
    var isp = geo && geo.isp ? (vpn ? 'VPN ' + geo.isp : geo.isp) : 'вашей сети';
    var availOK = !!(browser && browser.ok);
    if (browser && browser.ok) set({ id: 'avail', status: 'ok', text: 'отвечает за ' + ms(browser.ms) + ' (' + isp + ')', advice: vpn ? 'Вы за VPN или прокси: проверка показывает доступность с сервера VPN, а не из домашней сети.' : '' });
    else if (browser && srv.ok) set({ id: 'avail', status: 'bad', text: 'не отвечает из вашей сети (' + isp + '), а с нашего сервера отвечает (код ' + srv.code + ')', advice: 'Так выглядит блокировка у провайдера, фильтр в роутере или корпоративной сети, подмена DNS. Попробуйте DNS 1.1.1.1 / 8.8.8.8 или мобильный интернет — ниже проверим адреса через независимые резолверы.' });
    else if (browser) set({ id: 'avail', status: 'bad', text: 'не отвечает ни у вас, ни с нашего сервера (' + (SITE_ERR[srv.error] || 'ошибка') + ')', advice: 'Либо сбой на стороне сайта, либо доступ к нему ограничен. Проверьте позже или через другую сеть.' });
    else set({ id: 'avail', status: srv.ok ? 'info' : 'bad', text: srv.ok ? 'сайт без HTTPS — из браузера проверить нельзя; с нашего сервера отвечает (код ' + srv.code + ')' : (SITE_ERR[srv.error] || 'не отвечает') });
    await sleep(400);
    if (aborted) { state.done = true; emit(); return state; }

    // 2. resp
    set({ id: 'resp', status: 'pending', text: 'замеряем отклик…' });
    var N_RESP = availOK ? 10 : 3, samples = [], cold = null, lostResp = 0;
    for (var r = 0; r < N_RESP; r++) {
      if (aborted) break;
      var t0 = performance.now();
      var val = null;
      try {
        await fetchT('https://' + fh + '/favicon.ico?_=' + Math.random().toString(36).slice(2), availOK ? 6000 : 3000, { mode: 'no-cors', credentials: 'omit', redirect: 'follow' });
        val = performance.now() - t0;
      } catch (e) {}
      if (val == null) lostResp++; else if (r === 0) cold = val; else samples.push(val);
      set({ id: 'resp', status: 'pending', text: 'замер ' + (r + 1) + ' из ' + N_RESP + '…' });
      await sleep(300);
    }
    var respOK = samples.filter(function (v) { return v != null; });
    if (!respOK.length && cold == null) set({ id: 'resp', status: 'bad', text: 'ни один из ' + N_RESP + ' запросов не получил ответа' });
    else {
      var base = respOK.length ? respOK : [cold];
      var med = median(base), mn = Math.min.apply(null, base), mx = Math.max.apply(null, base);
      var st = med < 200 ? 'ok' : med < 700 ? 'warn' : 'bad';
      set({ id: 'resp', status: st, text: 'медиана ' + ms(med) + ', разброс ' + ms(mn) + '–' + ms(mx) + (cold != null ? ', первый запрос с установкой соединения ' + ms(cold) : '') + (lostResp ? ', без ответа: ' + lostResp : ''),
        advice: st === 'ok' ? '' : st === 'warn' ? 'Отклик высокий: сайт далеко от вас или его сервер загружен. Страницы будут открываться с задержкой, но работать.' : 'Очень медленный отклик — страницы будут грузиться долго.',
        html: sparkHTML(base, null, (respOK.length || 1) + ' запросов') });
    }
    await sleep(400);
    if (aborted) { state.done = true; emit(); return state; }

    // 3. dns
    set({ id: 'dns', status: 'pending', text: 'спрашиваем Google и Cloudflare…' });
    var dohResolve = async function (name, url, headers) {
      try {
        var j = await (await fetchT(url, 5000, { headers: headers || {} })).json();
        var ans = j.Answer || [];
        return { ok: true, ips: ans.filter(function (x) { return x.type === 1; }).map(function (x) { return x.data; }) };
      } catch (e) { return { ok: false, ips: [] }; }
    };
    var dohRes = await Promise.all([
      dohResolve(host, 'https://dns.google/resolve?name=' + encodeURIComponent(host) + '&type=A'),
      dohResolve(host, 'https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(host) + '&type=A', { accept: 'application/dns-json' })
    ]);
    var insp = await inspP;
    state.insp = insp;
    var g = dohRes[0], cf = dohRes[1];
    var srvIPs = insp && insp.ips ? insp.ips.filter(function (ip) { return ip.indexOf(':') < 0; }) : [];
    var parts = [];
    if (g.ok) parts.push('Google: ' + (g.ips.length ? g.ips.slice(0, 3).join(', ') : 'адресов нет'));
    if (cf.ok) parts.push('Cloudflare: ' + (cf.ips.length ? cf.ips.slice(0, 3).join(', ') : 'адресов нет'));
    if (srvIPs.length) parts.push('наш сервер: ' + srvIPs.slice(0, 3).join(', '));
    var resolved = g.ips.concat(cf.ips);
    var same = resolved.length && srvIPs.length ? resolved.some(function (ip) { return srvIPs.indexOf(ip) >= 0; }) : null;
    var dnsStatus = 'info', dnsAdvice = '';
    if (!g.ok && !cf.ok) { dnsStatus = 'warn'; dnsAdvice = 'Резолверы Google и Cloudflare по DNS-over-HTTPS из вашей сети не отвечают. Если в браузере включён «безопасный DNS», сайты могут открываться с задержкой.'; }
    else if (!availOK && resolved.length && srv.ok) { dnsStatus = 'warn'; dnsAdvice = 'Адрес у сайта есть и он отвечает нашему серверу — раз у вас не открывается, провайдер мог подменить DNS-ответ или заблокировать адрес. Укажите DNS 1.1.1.1 или 8.8.8.8 в настройках сети.'; }
    else if (same === false) dnsAdvice = 'Адреса из разных резолверов не совпадают — у сайта CDN или геобалансировка, посетителям из разных регионов отдаются разные серверы. Это нормально.';
    else if (same) dnsStatus = 'ok';
    set({ id: 'dns', status: dnsStatus, text: parts.length ? parts.join(' · ') + (same === true ? ' — совпадают' : '') : 'ответов нет', advice: dnsAdvice });
    await sleep(400);
    if (aborted) { state.done = true; emit(); return state; }

    // 4. nodes
    set({ id: 'nodes', status: 'pending', text: 'проверяем узлы сайта…' });
    var nodes = insp && insp.nodes ? insp.nodes.slice(0, 6) : [];
    if (!nodes.length) set({ id: 'nodes', status: 'info', text: 'дополнительных узлов среди типичных (www, api, cdn, m, static) у сайта нет' });
    else {
      var nodeRes = await Promise.all(nodes.map(async function (n) {
        var tt = performance.now();
        try {
          await fetchT('https://' + n.host + '/favicon.ico?_=' + Math.random().toString(36).slice(2), 7000, { mode: 'no-cors', credentials: 'omit', redirect: 'follow' });
          return { n: n, ms: performance.now() - tt };
        } catch (e) { return { n: n, ms: null }; }
      }));
      var okN = nodeRes.filter(function (x) { return x.ms != null; }).length;
      var rows = nodeRes.map(function (x) {
        return '<div><span>' + es(x.n.name === 'root' ? 'корневой домен' : x.n.name) + '</span><span class="' + (x.ms != null ? 'ok' : 'bad') + '">' + (x.ms != null ? 'отвечает, ' + ms(x.ms) : 'не отвечает') + '</span><span class="' + (x.n.serverOk ? 'ok' : 'bad') + '">' + (x.n.serverOk ? 'отвечает' + (x.n.code ? ', код ' + x.n.code : '') : 'не отвечает') + '</span><i>' + es(x.n.host) + '</i></div>';
      }).join('');
      var nst = okN === nodeRes.length ? 'ok' : okN ? 'warn' : 'bad';
      set({ id: 'nodes', status: nst, text: okN + ' из ' + nodeRes.length + ' отвечают из вашей сети',
        html: '<div class="site-nodes"><div class="head"><span>Узел</span><span>У вас</span><span>С нашего сервера</span><i></i></div>' + rows + '</div>',
        advice: nst === 'warn' ? 'Часть узлов не отвечает только у вас — обычно это блокировка отдельных поддоменов или CDN у провайдера: страница открывается, а картинки/видео/вход — нет.' : '' });
    }
    await sleep(400);
    if (aborted) { state.done = true; emit(); return state; }

    // 5. v6
    set({ id: 'v6', status: 'pending', text: 'проверяем IPv6…' });
    var v6 = await ipv6Item();
    var siteV6 = !!(insp && insp.hasV6);
    set({ id: 'v6', status: 'info', text: (siteV6 ? 'у сайта есть IPv6-адрес' : 'у сайта нет IPv6-адреса') + '; у вас IPv6 ' + (v6.status === 'ok' ? 'работает' : 'не используется'),
      advice: siteV6 && v6.status === 'ok' ? 'Соединение может идти по IPv6 — если сайт открывается с задержкой, попробуйте отключить IPv6 в роутере.' : '' });
    await sleep(300);
    if (aborted) { state.done = true; emit(); return state; }

    // 6. stab
    set({ id: 'stab', status: 'pending', text: 'проверяем стабильность…' });
    if (!availOK) set({ id: 'stab', status: 'info', text: 'не проверяли: сайт не отвечает из вашей сети' });
    else {
      var N_STAB = 15, ser = [];
      for (var si = 0; si < N_STAB; si++) {
        if (aborted) break;
        var ts0 = performance.now();
        var vv = null;
        try {
          await fetchT('https://' + fh + '/favicon.ico?_=' + Math.random().toString(36).slice(2), 4000, { mode: 'no-cors', credentials: 'omit', redirect: 'follow' });
          vv = performance.now() - ts0;
        } catch (e) {}
        ser.push(vv);
        set({ id: 'stab', status: 'pending', text: 'запрос ' + (si + 1) + ' из ' + N_STAB + '…' });
        await sleep(360);
      }
      var okS = ser.filter(function (v) { return v != null; });
      var lostS = N_STAB - okS.length, medS = median(okS);
      var spikes = okS.filter(function (v) { return v > Math.max(100, medS * 2.5); }).length;
      var sst = lostS === 0 && spikes <= 2 ? 'ok' : lostS <= 2 ? 'warn' : 'bad';
      set({ id: 'stab', status: sst, text: lostS ? 'без ответа ' + lostS + ' из ' + N_STAB + ', всплесков ' + spikes + ', отклик ' + ms(medS) : 'потерь нет из ' + N_STAB + ', всплесков ' + spikes + ', отклик ' + ms(medS),
        advice: sst === 'ok' ? '' : 'Соединение с сайтом рвётся: так ведёт себя перегруженный Wi-Fi, мобильная сеть на слабом сигнале или фильтрация трафика. Видео и звонки на этом сайте будут рваться.',
        html: sparkHTML(ser, null, N_STAB + ' запросов') });
    }
    await sleep(300);
    if (aborted) { state.done = true; emit(); return state; }

    var f = insp && insp.final ? insp.final : null;

    // 7. chain
    set({ id: 'chain', status: 'pending', text: 'разбираем переадресации…' });
    await sleep(500);
    if (!insp || insp.error) set({ id: 'chain', status: 'bad', text: SITE_ERR[insp && insp.error] || 'сервер не смог опросить сайт' });
    else {
      var hops = insp.hops || [];
      var list = hops.map(function (h, i) { return '<li><b>' + h.code + '</b> ' + es(h.url) + ' <i>' + ms(h.ms) + '</i>' + (i < hops.length - 1 ? ' →' : '') + '</li>'; }).join('');
      var redirects = Math.max(0, hops.length - 1);
      var chainSt = f && f.https ? 'ok' : 'warn';
      set({ id: 'chain', status: chainSt, text: (redirects ? plural(redirects, 'переадресация', 'переадресации', 'переадресаций') + ', ' : 'без переадресаций, ') + 'конечный адрес ' + (f ? f.url : '—') + (f && f.code >= 400 ? ' (код ' + f.code + ' — антибот или закрытая страница)' : ''),
        html: hops.length > 1 ? '<ol class="dg-chain">' + list + '</ol>' : '',
        advice: chainSt === 'warn' ? 'Сайт работает без HTTPS: трафик не шифруется, браузеры помечают его как небезопасный.' : '' });
    }

    // 8. tls
    set({ id: 'tls', status: 'pending', text: 'смотрим сертификат…' });
    await sleep(450);
    var t = insp && insp.tls;
    if (t) {
      var tlsSt = t.daysLeft < 0 ? 'bad' : t.daysLeft <= 14 ? 'warn' : 'ok';
      set({ id: 'tls', status: tlsSt, text: 'выдан ' + (t.issuer || '—') + ', действует до ' + fmtDate(t.notAfter) + ' (' + (t.daysLeft < 0 ? 'истёк' : 'ещё ' + plural(t.daysLeft, 'день', 'дня', 'дней')) + '), ' + t.version + (t.russianCa ? ', российский удостоверяющий центр' : ''),
        advice: t.russianCa ? 'Сертификат российского ЦС: Chrome, Firefox и Safari без установленного корня Минцифры покажут предупреждение, Яндекс Браузер и Atom открывают без вопросов.' : tlsSt === 'warn' ? 'Сертификат скоро истечёт — если владелец не обновит его, браузеры начнут показывать ошибку.' : tlsSt === 'bad' ? 'Сертификат истёк: браузеры показывают ошибку безопасности.' : '' });
    } else set({ id: 'tls', status: insp && !insp.error ? 'warn' : 'info', text: insp && !insp.error ? 'HTTPS не используется' : 'нет данных' });

    // 9. http
    set({ id: 'http', status: 'pending', text: 'разбираем протокол и сжатие…' });
    await sleep(450);
    if (f && f.code) {
      var kb = f.bytes / 1024;
      var enc = f.encoding ? 'сжатие ' + f.encoding : 'без сжатия';
      var httpSt = (f.proto === 'HTTP/2.0' || f.h3) && f.encoding ? 'ok' : 'warn';
      set({ id: 'http', status: httpSt, text: f.proto.replace('HTTP/2.0', 'HTTP/2') + (f.h3 ? ' + объявляет HTTP/3' : '') + ', ' + enc + ', ответ за ' + ms(f.ttfb) + ', главная ' + (f.truncated ? 'больше 2 МБ' : kb >= 1024 ? (kb / 1024).toFixed(1) + ' МБ' : kb.toFixed(0) + ' КБ') + (f.hsts ? ', HSTS включён' : ''),
        advice: httpSt === 'warn' ? (f.proto === 'HTTP/1.1' ? 'Только HTTP/1.1: страницы грузятся медленнее, чем могли бы, особенно на мобильном интернете.' : 'Главная отдаётся без сжатия — лишний трафик и время загрузки.') : '' });
    } else set({ id: 'http', status: 'info', text: 'нет данных' });

    // 10. hosting
    set({ id: 'hosting', status: 'pending', text: 'определяем хостинг…' });
    await sleep(450);
    var hs = insp && insp.hosting ? insp.hosting : [];
    if (hs.length) {
      var h0 = hs[0];
      var where = [h0.country, h0.city].filter(Boolean).join(', ');
      set({ id: 'hosting', status: 'info', text: h0.ip + (hs.length > 1 ? ' и ещё ' + (hs.length - 1) : '') + ' · ' + (h0.isp || h0.org || h0.asName || 'провайдер неизвестен') + (where ? ' · ' + where : '') + (insp.cdn ? ' · защита/CDN: ' + insp.cdn : '') + (h0.ptr ? ' · ' + h0.ptr : ''),
        advice: insp.cdn ? 'Сайт стоит за CDN или анти-DDoS: адрес и страна — это точка входа сети защиты, а не сам сервер сайта.' : '' });
    } else set({ id: 'hosting', status: 'info', text: 'нет данных' });

    // 11. dnsrec
    set({ id: 'dnsrec', status: 'pending', text: 'смотрим DNS-записи…' });
    await sleep(450);
    var dnsr = insp && insp.dns ? insp.dns : null;
    if (dnsr && ((dnsr.ns && dnsr.ns.length) || (dnsr.mx && dnsr.mx.length) || dnsr.cname)) {
      var mailBy = function (mx) { return /yandex/i.test(mx) ? 'Яндекс' : /mail\.ru/i.test(mx) ? 'Mail.ru' : /google/i.test(mx) ? 'Google' : /outlook|microsoft/i.test(mx) ? 'Microsoft' : ''; };
      var mx0 = dnsr.mx && dnsr.mx[0] ? dnsr.mx[0] : '';
      var mailNote = dnsr.mx && dnsr.mx.length ? (mx0 && mailBy(mx0) ? 'почта на ' + mailBy(mx0) + ' (' + mx0 + ')' : 'почта: ' + dnsr.mx.slice(0, 2).join(', ')) : 'почтовых записей нет';
      set({ id: 'dnsrec', status: 'info', text: 'NS: ' + (dnsr.ns && dnsr.ns.length ? dnsr.ns.slice(0, 3).join(', ') : '—') + ' · ' + mailNote + (dnsr.cname ? ' · CNAME → ' + dnsr.cname : '') });
    } else set({ id: 'dnsrec', status: 'info', text: 'нет данных' });

    // 12. whois
    set({ id: 'whois', status: 'pending', text: 'смотрим данные о домене…' });
    await sleep(450);
    var w = insp && insp.whois;
    if (w && (w.created || w.expires)) {
      var years = w.ageDays ? Math.floor(w.ageDays / 365) : 0;
      var whoSt = w.expires && w.leftDays < 30 ? 'warn' : 'info';
      set({ id: 'whois', status: whoSt, text: (w.created ? 'зарегистрирован ' + fmtDate(w.created) + ' (' + (years ? plural(years, 'год', 'года', 'лет') : 'меньше года') + ')' : 'дата регистрации неизвестна') + (w.expires ? ' · оплачен до ' + fmtDate(w.expires) + (w.leftDays >= 0 ? ' (ещё ' + plural(w.leftDays, 'день', 'дня', 'дней') + ')' : '') : '') + (w.registrar ? ' · регистратор ' + w.registrar : ''),
        advice: whoSt === 'warn' ? 'Срок регистрации домена заканчивается меньше чем через месяц — если владелец не продлит, сайт перестанет открываться.' : years >= 5 ? '' : years < 1 ? 'Домену меньше года: для интернет-магазина или сервиса это повод присмотреться внимательнее.' : '' });
    } else set({ id: 'whois', status: 'info', text: 'данные WHOIS недоступны' });

    state.done = true;
    state.grade = inspectGrade(items);
    emit();
    return state;
  }

  window.NetToolsDiag = {
    run: run,
    stop: abortAll,
    checkSite: checkSite,
    summary: summary,
    inspectGrade: inspectGrade
  };
})();
