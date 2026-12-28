/* API-подключения: 2ip.io, VirusTotal (v3, ключ пользователя) и AI (OpenAI-совместимые API). */
(function () {
  'use strict';
  var $ = function (s) { return document.querySelector(s); };
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }
  function toast(msg) {
    var h = window.NetToolsCap && window.NetToolsCap.h;
    if (h && h.toast) h.toast(msg);
  }
  function store(key, val) {
    try { if (val == null || val === '') localStorage.removeItem(key); else localStorage.setItem(key, val); } catch (e) {}
  }
  function load(key, def) {
    try { var v = localStorage.getItem(key); return v == null ? (def || '') : v; } catch (e) { return def || ''; }
  }
  function getJson(url, opts, timeoutMs) {
    opts = opts || {};
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = 0;
    if (ctrl && timeoutMs) {
      opts = Object.assign({}, opts, { signal: ctrl.signal });
      timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, timeoutMs);
    }
    function done() { if (timer) { clearTimeout(timer); timer = 0; } }
    return fetch(url, opts).then(function (r) {
      return r.text().then(function (t) {
        done();
        var d = null;
        try { d = t ? JSON.parse(t) : {}; } catch (e) { d = { raw: t.slice(0, 500) }; }
        return { ok: r.ok, status: r.status, d: d || {} };
      });
    }).catch(function (e) {
      done();
      if (e && e.name === 'AbortError') { var te = new Error('timeout'); te.code = 'timeout'; throw te; }
      throw e;
    });
  }
  function reqError(e) {
    if (e && (e.code === 'timeout' || e.message === 'timeout')) return 'превышен таймаут запроса — сервер или провайдер не ответил вовремя';
    return 'Нет связи с сервером ANWSC(A): ' + (e && e.message ? e.message : 'сеть');
  }
  function errMsg(res, fallback) {
    var d = res && res.d || {};
    if (d.message) return d.message;
    if (d.error && typeof d.error === 'string') return d.error;
    if (d.error && d.error.message) return d.error.message;
    if (d.raw) return String(d.raw).slice(0, 160);
    return fallback || ('HTTP ' + (res && res.status));
  }

  // ---------------- 2ip.io ----------------
  function ip2Render(d) {
    var out = $('#ip2Out');
    if (!out) return;
    var rows = [
      ['IP', d.ip],
      ['Город', [d.city, d.region].filter(Boolean).join(', ')],
      ['Страна', [d.country, d.code].filter(Boolean).join(' · ')],
      ['Провайдер / ASN', d.asn ? [d.asn.name || d.asn.id, d.asn.hoster ? 'хостинг' : ''].filter(Boolean).join(' · ') : (d.isp || '')],
      ['Часовой пояс', d.timezone || ''],
      ['Координаты', (d.lat != null && d.lon != null) ? d.lat + ', ' + d.lon : '']
    ].filter(function (r) { return r[1]; });
    out.innerHTML = '<div class="api-kv">' + rows.map(function (r) {
      return '<div><span class="muted small">' + esc(r[0]) + '</span><b>' + esc(r[1]) + '</b></div>';
    }).join('') + '</div>' +
      '<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="https://2ip.io/">Открыть 2ip.io</a></div>';
  }
  function check2ip() {
    var btn = $('#ip2Btn'), out = $('#ip2Out');
    if (!btn || !out) return;
    btn.disabled = true;
    out.innerHTML = '<div class="muted small">Запрос к api.2ip.io…</div>';
    function via(proxy) {
      var url = proxy ? '/proxy?url=' + encodeURIComponent('https://api.2ip.io/') : 'https://api.2ip.io/';
      return getJson(url, { cache: 'no-store' }, 20000).then(function (res) {
        var d = res.d || {};
        if (!res.ok || d.error || !d.ip) {
          if (proxy) return via(false);
          out.innerHTML = '<div class="muted small">Не удалось получить данные 2ip.io: ' + esc(errMsg(res, 'сеть')) + '</div>';
          return;
        }
        ip2Render(d);
      }).catch(function (e) {
        if (proxy) return via(false);
        out.innerHTML = '<div class="muted small">' + esc(reqError(e)) + '</div>';
      });
    }
    via(true).then(function () { btn.disabled = false; });
  }

  // ---------------- VirusTotal ----------------
  function encodeUrlId(value) {
    var bytes = new TextEncoder().encode(value);
    var binary = '';
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function vtResolveKind(kind, value) {
    if (kind && kind !== 'auto') return kind;
    if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value)) return 'files';
    if (/^https?:\/\//i.test(value)) return 'url';
    if (value.indexOf('://') >= 0) return 'url';
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) || value.indexOf(':') >= 0) return 'ip_addresses';
    return 'domain';
  }
  function vtResource(kind, raw) {
    var value = String(raw || '').trim();
    if (!value || value.length > 2048) throw new Error('Введите значение не длиннее 2048 символов.');
    kind = vtResolveKind(kind, value);
    if (kind === 'url') {
      var url;
      try { url = new URL(value); } catch (e) { throw new Error('Введите полный корректный URL (с http:// или https://).'); }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('Поддерживаются только URL с http:// или https://.');
      if (url.username || url.password) throw new Error('Удалите имя пользователя и пароль из URL перед отправкой.');
      return { kind: 'url', path: 'urls/' + encodeUrlId(url.href), target: url.href };
    }
    if (kind === 'domain') {
      if (/[\/?#@:]/.test(value)) throw new Error('Введите только доменное имя без пути, порта и схемы (или выберите тип «URL»).');
      var domain;
      try { domain = new URL('https://' + value).hostname; } catch (e) { throw new Error('Некорректное доменное имя.'); }
      if (!domain || domain.indexOf('.') < 0 || domain.length > 253) throw new Error('Некорректное доменное имя.');
      domain = domain.replace(/\.$/, '').toLowerCase();
      return { kind: 'domain', path: 'domains/' + encodeURIComponent(domain), target: domain };
    }
    if (kind === 'ip_addresses') {
      if (/[\/?#@]/.test(value)) throw new Error('Введите только IPv4- или IPv6-адрес.');
      var ipUrl;
      try { ipUrl = new URL(value.indexOf(':') >= 0 ? 'http://[' + value + ']/' : 'http://' + value + '/'); } catch (e) { throw new Error('Введите корректный IPv4- или IPv6-адрес.'); }
      var ip = ipUrl.hostname.replace(/^\[|\]$/g, '');
      if (ipUrl.pathname !== '/' || ipUrl.search || ipUrl.hash || ipUrl.port ||
        (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip) && ip.indexOf(':') < 0)) {
        throw new Error('Введите только IPv4- или IPv6-адрес.');
      }
      if (ip.indexOf('.') >= 0 && ip.split('.').some(function (part) { return Number(part) > 255; })) {
        throw new Error('Некорректный IPv4-адрес.');
      }
      return { kind: 'ip_addresses', path: 'ip_addresses/' + encodeURIComponent(ip), target: ip };
    }
    if (kind === 'files') {
      if (!/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(value)) {
        throw new Error('Для поиска отчёта укажите MD5, SHA-1 или SHA-256 (32, 40 или 64 шестнадцатеричных символа).');
      }
      var hash = value.toLowerCase();
      return { kind: 'files', path: 'files/' + hash, target: hash };
    }
    throw new Error('Неизвестный тип объекта.');
  }
  function vtRender(res, d) {
    var target = res.target, kind = res.kind;
    var a = d && d.data && d.data.attributes || {};
    var s = a.last_analysis_stats || {};
    var stats = [
      ['malicious', 'вредоносных', 'bad'],
      ['suspicious', 'подозрительных', 'warn'],
      ['harmless', 'безопасных', 'ok'],
      ['undetected', 'не обнаружили', 'info'],
      ['timeout', 'таймаут', 'info']
    ].filter(function (x) { return s[x[0]] != null; });
    var cats = a.categories ? Object.keys(a.categories).map(function (k) { return a.categories[k]; }) : [];
    var link = 'https://www.virustotal.com/';
    if (d && d.data && d.data.id) {
      if (kind === 'url') link = 'https://www.virustotal.com/gui/url/' + encodeURIComponent(d.data.id);
      else if (kind === 'ip_addresses') link = 'https://www.virustotal.com/gui/ip-address/' + encodeURIComponent(target);
      else if (kind === 'files') link = 'https://www.virustotal.com/gui/file/' + encodeURIComponent(target) + '/details';
      else link = 'https://www.virustotal.com/gui/domain/' + encodeURIComponent(target);
    }
    var hasStats = stats.length > 0;
    var verdict = s.malicious ? 'вредоносный' : s.suspicious ? 'подозрительный' : (s.harmless || s.undetected) ? 'чисто' : 'нет данных';
    var html = '<div class="vt-head"><b>' + esc(target) + '</b> <span class="chip ' + (s.malicious ? 'bad' : s.suspicious ? 'warn' : 'ok') + '">' + verdict + '</span></div>' +
      (hasStats ? '<div class="check-stats mini vt-stats">' + stats.map(function (x) {
        return '<div class="stat ' + x[2] + '"><b>' + esc(s[x[0]]) + '</b>' + esc(x[1]) + '</div>';
      }).join('') + '</div>' : '<div class="muted small">В отчёте пока нет результатов анализа.</div>');
    var meta = [];
    if (a.reputation != null) meta.push('репутация: ' + a.reputation);
    if (a.last_analysis_date) meta.push('последний анализ: ' + new Date(a.last_analysis_date * 1000).toLocaleString('ru-RU'));
    if (a.total_votes) meta.push('голоса: ' + (a.total_votes.harmless || 0) + ' за / ' + (a.total_votes.malicious || 0) + ' против');
    if (cats.length) meta.push('категории: ' + cats.slice(0, 5).join(', '));
    if (a.registrar && a.registrar !== '') meta.push('регистратор: ' + a.registrar);
    if (a.owner && a.owner !== '') meta.push('владелец: ' + a.owner);
    if (a.network && a.network !== '') meta.push('сеть: ' + a.network);
    if (a.as_owner && a.as_owner !== '') meta.push('AS: ' + a.as_owner);
    if (a.meaningful_name) meta.push('имя: ' + a.meaningful_name);
    if (a.type_description) meta.push('тип: ' + a.type_description);
    if (a.size != null) meta.push('размер: ' + a.size + ' байт');
    if (meta.length) html += '<div class="muted small vt-meta">' + esc(meta.join(' · ')) + '</div>';
    html += '<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="' + esc(link) + '">Открыть отчёт VirusTotal</a></div>';
    return html;
  }
  var vtCache = {};
  var VT_CACHE_MS = 5 * 60 * 1000;
  function vtCacheGet(key) {
    var hit = vtCache[key];
    if (hit && Date.now() - hit.t < VT_CACHE_MS) return hit.d;
    if (hit) delete vtCache[key];
    return null;
  }
  function vtCachePut(key, d) {
    if (Object.keys(vtCache).length >= 20) vtCache = {};
    vtCache[key] = { t: Date.now(), d: d };
  }
  function vtCheck() {
    var out = $('#vtOut'), btn = $('#vtBtn'), keyEl = $('#vtKey'), tEl = $('#vtTarget'), kindEl = $('#vtKind');
    if (!out || !btn) return;
    var rememberEl = $('#vtRemember');
    var remember = !rememberEl || rememberEl.checked;
    var key = (keyEl && keyEl.value || '').trim();
    if (remember) store('anwsc.vt.key', key); else store('anwsc.vt.key', '');
    var res;
    try {
      res = vtResource(kindEl ? kindEl.value : 'auto', tEl && tEl.value);
      if (!key) throw new Error('Укажите API-ключ VirusTotal (бесплатный ключ выдаётся в личном кабинете virustotal.com).');
    } catch (e) {
      out.innerHTML = '<div class="muted small">VirusTotal: ' + esc(e.message) + '</div>';
      return;
    }
    var cacheKey = res.kind + ':' + res.target;
    var cached = vtCacheGet(cacheKey);
    if (cached) {
      out.innerHTML = vtRender(res, cached) + '<div class="muted small vt-meta">Из кэша (запрос к VirusTotal не отправлялся, кэш 5 минут).</div>';
      if (!remember && keyEl) keyEl.value = '';
      return;
    }
    btn.disabled = true;
    out.innerHTML = '<div class="muted small">Запрос к VirusTotal API v3 (' + esc(res.kind === 'ip_addresses' ? 'IP' : res.kind) + ')…</div>';
    getJson('/proxy?url=' + encodeURIComponent('https://www.virustotal.com/api/v3/' + res.path), { headers: { 'x-apikey': key }, cache: 'no-store' }, 45000).then(function (r) {
      var d = r.d || {};
      if (!r.ok || d.error) {
        var msg = errMsg(r, 'HTTP ' + r.status);
        if (r.status === 401) msg = 'ключ не принят (401): проверьте API-ключ VirusTotal';
        if (r.status === 404) msg = 'объект не найден в базе VirusTotal (404). Сначала проверьте его на сайте VirusTotal.';
        if (r.status === 429) msg = 'превышен лимит запросов бесплатного ключа (429), повторите позже';
        out.innerHTML = '<div class="muted small">VirusTotal: ' + esc(msg) + '</div>';
        return;
      }
      vtCachePut(cacheKey, d);
      out.innerHTML = vtRender(res, d);
    }).catch(function (e) {
      out.innerHTML = '<div class="muted small">' + esc(reqError(e)) + '</div>';
    }).then(function () {
      btn.disabled = false;
      if (!remember && keyEl) keyEl.value = '';
    });
  }

  // ---------------- AI (OpenAI-совместимые API) ----------------
  var lastAiAnswer = '';
  var PRESETS = {
    anthropic: { name: 'Claude Code (Anthropic)', base: 'https://api.anthropic.com', model: 'claude-sonnet-4-5', provider: 'anthropic' },
    openai: { name: 'OpenAI', base: 'https://api.openai.com/v1', model: 'gpt-4o-mini', provider: 'openai' },
    deepseek: { name: 'DeepSeek', base: 'https://api.deepseek.com/v1', model: 'deepseek-chat', provider: 'openai' },
    openrouter: { name: 'OpenRouter', base: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4o-mini', provider: 'openai' },
    groq: { name: 'Groq', base: 'https://api.groq.com/openai/v1', model: 'llama-3.3-70b-versatile', provider: 'openai' },
    mistral: { name: 'Mistral', base: 'https://api.mistral.ai/v1', model: 'mistral-small-latest', provider: 'openai' },
    xai: { name: 'xAI (Grok)', base: 'https://api.x.ai/v1', model: 'grok-2-latest', provider: 'openai' },
    together: { name: 'Together', base: 'https://api.together.xyz/v1', model: 'meta-llama/Llama-3.3-70B-Instruct-Turbo', provider: 'openai' },
    perplexity: { name: 'Perplexity', base: 'https://api.perplexity.ai', model: 'sonar', provider: 'openai' },
    gemini: { name: 'Google Gemini', base: 'https://generativelanguage.googleapis.com/v1beta/openai', model: 'gemini-2.0-flash', provider: 'openai' },
    lmstudio: { name: 'LM Studio (локально)', base: 'http://127.0.0.1:1234/v1', model: 'local-model', provider: 'lmstudio', local: true },
    ollama: { name: 'Ollama (локально)', base: 'http://127.0.0.1:11434', model: 'llama3.1', provider: 'ollama', local: true },
    custom: { name: 'Свой OpenAI-совместимый', base: '', model: '', provider: 'openai' }
  };
  function isLocalBase(base) {
    var m = /^https?:\/\/([^\/:?#]+)/i.exec(String(base || '').trim());
    if (!m) return false;
    var h = m[1].toLowerCase().replace(/^\[|\]$/g, '');
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '0.0.0.0' || h === 'host.docker.internal' ||
      /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^169\.254\./.test(h);
  }
  function aiProviderId() {
    var sel = $('#aiPreset');
    var id = sel && sel.value ? sel.value : 'openai';
    return PRESETS[id] ? id : 'openai';
  }
  function applyPreset(id, keepFields) {
    var p = PRESETS[id] || PRESETS.openai;
    var baseEl = $('#aiBase'), modelEl = $('#aiModel');
    if (baseEl && (!keepFields || !baseEl.value.trim())) baseEl.value = p.base;
    if (modelEl && (!keepFields || !modelEl.value.trim())) modelEl.value = p.model;
  }
  function aiRememberOn() {
    var el = $('#aiRemember');
    return !el || el.checked;
  }
  function saveAi() {
    if (aiRememberOn()) {
      store('anwsc.ai.remember', '1');
      store('anwsc.ai.provider', aiProviderId());
      store('anwsc.ai.base', $('#aiBase') ? $('#aiBase').value.trim() : '');
      store('anwsc.ai.model', $('#aiModel') ? $('#aiModel').value.trim() : '');
      store('anwsc.ai.key', $('#aiKey') ? $('#aiKey').value.trim() : '');
      toast('Настройки AI сохранены на устройстве');
    } else {
      store('anwsc.ai.remember', '0');
      store('anwsc.ai.provider', '');
      store('anwsc.ai.base', '');
      store('anwsc.ai.model', '');
      store('anwsc.ai.key', '');
      toast('Настройки AI не сохранены; ключ будет очищен после запроса');
    }
  }
  function aiConfig() {
    var prov = aiProviderId();
    var p = PRESETS[prov] || PRESETS.openai;
    return {
      providerId: prov,
      provider: p.provider || 'openai',
      name: p.name || prov,
      local: !!p.local,
      base: ($('#aiBase') && $('#aiBase').value.trim()) || '',
      model: ($('#aiModel') && $('#aiModel').value.trim()) || '',
      apiKey: ($('#aiKey') && $('#aiKey').value.trim()) || ''
    };
  }
  function aiKeyOptional(cfg) {
    return cfg.local || cfg.provider === 'ollama' || cfg.provider === 'lmstudio' || isLocalBase(cfg.base);
  }
  function aiConfigError(cfg) {
    if (!cfg.base) return 'Укажите базовый URL API (например, https://api.openai.com/v1 или https://api.anthropic.com).';
    var https = /^https:\/\//i.test(cfg.base);
    var httpLocal = /^http:\/\//i.test(cfg.base) && isLocalBase(cfg.base);
    if (!https && !httpLocal) return 'Базовый URL должен начинаться с https:// (http:// разрешён только для локальных адресов: localhost, 127.0.0.1, LM Studio, Ollama).';
    if (!cfg.model) return 'Укажите модель (например, gpt-4o-mini, claude-sonnet-4-5, llama3.1).';
    if (!cfg.apiKey && !aiKeyOptional(cfg)) return 'Укажите API-ключ или токен выбранного провайдера. Ключ передаётся только выбранному провайдеру через локальный сервер.';
    return '';
  }
  function aiErrorText(d, res) {
    var code = d && d.error;
    if (code && typeof code === 'object') code = code.message || '';
    var own = d && (d.message || (d.error && d.error.message));
    var map = {
      no_key: 'Нужен API-ключ или токен выбранного провайдера.',
      host_not_allowed: 'Этот API-хост не в списке разрешённых (OpenAI, Anthropic/Claude Code, DeepSeek, OpenRouter, Groq, Mistral, xAI, Together, Perplexity, Gemini, локальные LM Studio и Ollama; для других задайте ANWSC_AI_ALLOW_ANY=1 на сервере).',
      bad_base: 'Некорректный базовый URL API.',
      bad_model: 'Некорректное имя модели.',
      bad_messages: 'Некорректная история сообщений.',
      too_long: 'Сообщение слишком длинное.',
      timeout: 'AI-провайдер не ответил вовремя (таймаут). Попробуйте ещё раз.',
      network: 'Нет связи с AI-провайдером через сервер ANWSC(A).',
      bad_request: 'Некорректный запрос к AI-сервису.'
    };
    if (d && d.message_ru) return d.message_ru + (own && own !== d.message_ru ? ' (' + own + ')' : '');
    if (code && map[code]) return map[code] + (own && own !== map[code] ? ' Детали: ' + own : '');
    if (own) return own;
    if (code) return String(code);
    return 'HTTP ' + (res && res.status);
  }
  function extractAiContent(d) {
    var content = '';
    try {
      content = d.choices[0].message.content;
      if (Array.isArray(content)) content = content.map(function (p) { return p && (p.text || p.content) || ''; }).join('');
    } catch (e) {}
    if (!content && d && typeof d.content === 'string') content = d.content;
    if (!content && d && d.message && typeof d.message.content === 'string') content = d.message.content;
    return content;
  }
  function scanContext() {
    var N = window.NetToolsNet;
    var d = N && typeof N.last === 'function' ? N.last() : null;
    if (!d) return '';
    var open = (d.results || []).filter(function (r) { return r.state === 'open'; });
    var lines = [];
    lines.push('Хост: ' + d.host + ' (' + (d.ip || '') + '), открыто портов: ' + d.open + ' из ' + d.scanned + '.');
    open.forEach(function (r) {
      var b = r.banner ? ' | баннер: ' + String(r.banner).slice(0, 100) : '';
      lines.push('- ' + r.port + '/tcp ' + (r.service || '') + b);
    });
    var v = d.vulns || {};
    var f = v.findings || [];
    if (f.length) {
      lines.push('Найдено замечаний: ' + f.length + ', уровень риска: ' + (v.level || '') + '.');
      f.slice(0, 25).forEach(function (x) {
        lines.push('- [' + x.severity + '] порт ' + x.port + ': ' + x.title + (x.cves && x.cves.length ? ' (' + x.cves.join(', ') + ')' : ''));
      });
    } else {
      lines.push('Автоматический анализ уязвимостей замечаний не выявил.');
    }
    return lines.join('\n');
  }
  var AI_SYSTEM = 'Ты — эксперт по сетевой безопасности и администрированию. Отвечай кратко и по делу на русском языке, структурируй ответ списком. Помогай только с защитой и диагностикой собственных систем; отказывайся от инструкций по взлому чужих ресурсов.';
  function callAi(cfg, messages, timeoutMs) {
    return getJson('/ai', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, cache: 'no-store',
      body: JSON.stringify({ provider: cfg.provider, base: cfg.base, model: cfg.model, apiKey: cfg.apiKey, messages: messages })
    }, timeoutMs || 115000);
  }
  function askAi(useScanContext, questionOverride) {
    var out = $('#aiOut'), btn = $('#aiBtn'), sbtn = $('#aiScanBtn');
    if (!out) return;
    var cfg = aiConfig();
    if (!aiRememberOn()) store('anwsc.ai.key', '');
    var cfgErr = aiConfigError(cfg);
    if (cfgErr) { out.innerHTML = '<div class="muted small">' + esc(cfgErr) + '</div>'; return; }
    var q = questionOverride != null ? questionOverride : ($('#aiPrompt') ? $('#aiPrompt').value.trim() : '');
    var ctx = useScanContext || !q ? scanContext() : '';
    if (!q && !ctx) { out.innerHTML = '<div class="muted small">Сначала выполните сканирование портов или введите вопрос.</div>'; return; }
    var userText = '';
    if (ctx) userText += 'Результаты сканирования:\n' + ctx + '\n\n';
    if (q) userText += q;
    else userText += 'Проанализируй результаты: объясни риск простыми словами, укажи приоритет исправлений и конкретные шаги по защите. Не предлагай атаки на чужие системы.';
    var msgs = [
      { role: 'system', content: AI_SYSTEM },
      { role: 'user', content: userText }
    ];
    if (btn) btn.disabled = true;
    if (sbtn) sbtn.disabled = true;
    out.innerHTML = '<div class="muted small">Запрос к ' + esc(cfg.model) + ' (' + esc(cfg.name) + ')… ответ может занять до минуты.</div>';
    callAi(cfg, msgs, 115000).then(function (res) {
      var d = res.d || {};
      if (!res.ok || d.error) {
        out.innerHTML = '<div class="muted small">Ошибка AI: ' + esc(aiErrorText(d, res)) + '</div>';
        if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'server', 'Ошибка AI-запроса: ' + aiErrorText(d, res), { context: '/ai' });
        return;
      }
      var content = extractAiContent(d);
      if (!content) content = JSON.stringify(d).slice(0, 2000);
      lastAiAnswer = content;
      out.innerHTML = '<div class="ai-answer">' + esc(content) + '</div>' +
        '<div class="btn-row"><button class="pill small" type="button" data-copy-ai="1">Копировать ответ</button></div>' +
        '<div class="muted small ai-meta">Провайдер: ' + esc(cfg.name) + ' · модель: ' + esc(d.model || cfg.model) + (d.usage ? ' · токены: ' + (d.usage.total_tokens || '—') : '') + '</div>';
    }).catch(function (e) {
      out.innerHTML = '<div class="muted small">' + esc(reqError(e)) + '</div>';
    }).then(function () {
      if (btn) btn.disabled = false;
      if (sbtn) sbtn.disabled = false;
      if (!aiRememberOn() && $('#aiKey')) $('#aiKey').value = '';
    });
  }

  // ---------------- AI-чат ----------------
  var CHAT_KEY = 'anwsc.ai.chat.v1';
  var chatHistory = [];
  var chatBusy = false;
  function loadChat() {
    try {
      var a = JSON.parse(localStorage.getItem(CHAT_KEY) || '[]');
      chatHistory = Array.isArray(a) ? a.filter(function (m) { return m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string'; }).slice(-40) : [];
    } catch (e) { chatHistory = []; }
  }
  function saveChat() {
    try { localStorage.setItem(CHAT_KEY, JSON.stringify(chatHistory.slice(-40))); } catch (e) {}
  }
  function renderChat(pendingText) {
    var log = $('#aiChatLog');
    if (!log) return;
    var html = '';
    if (!chatHistory.length && !pendingText) {
      html = '<div class="muted small">Начните диалог: задайте вопрос о сети, безопасности, коде или попросите объяснить результат скана.</div>';
    } else {
      chatHistory.forEach(function (m) {
        html += '<div class="ai-msg ' + (m.role === 'user' ? 'user' : 'assistant') + '"><span class="ai-msg-role">' + (m.role === 'user' ? 'Вы' : 'AI') + '</span>' + esc(m.content) + '</div>';
      });
      if (pendingText) html += '<div class="ai-msg assistant pending"><span class="ai-msg-role">AI</span>' + esc(pendingText) + '</div>';
    }
    log.innerHTML = html;
    try { log.scrollTop = log.scrollHeight; } catch (e) {}
  }
  function setChatStatus(t) {
    var st = $('#aiChatStatus');
    if (st) st.textContent = t || '';
  }
  function clearChat() {
    chatHistory = [];
    saveChat();
    renderChat();
    setChatStatus('Чат очищен.');
    toast('Чат очищен');
  }
  function sendChat() {
    if (chatBusy) return Promise.resolve();
    var input = $('#aiChatInput');
    var text = input ? String(input.value || '').trim() : '';
    if (!text) { setChatStatus('Введите сообщение.'); return Promise.resolve(); }
    if (text.length > 8000) { setChatStatus('Сообщение слишком длинное (максимум 8000 символов).'); return Promise.resolve(); }
    var cfg = aiConfig();
    if (!aiRememberOn()) store('anwsc.ai.key', '');
    var cfgErr = aiConfigError(cfg);
    if (cfgErr) { setChatStatus(cfgErr); return Promise.resolve(); }
    chatBusy = true;
    var sendBtn = $('#aiChatSend');
    if (sendBtn) sendBtn.disabled = true;
    if (input) input.value = '';
    chatHistory.push({ role: 'user', content: text });
    if (chatHistory.length > 40) chatHistory = chatHistory.slice(-40);
    saveChat();
    renderChat('Думаю… (' + cfg.name + ' · ' + cfg.model + ')');
    setChatStatus('Запрос к ' + cfg.name + '…');
    var msgs = [{ role: 'system', content: AI_SYSTEM }].concat(chatHistory.slice(-20).map(function (m) { return { role: m.role, content: m.content.slice(0, 12000) }; }));
    var t0 = Date.now();
    return callAi(cfg, msgs, 115000).then(function (res) {
      var d = res.d || {};
      if (!res.ok || d.error) {
        var msg = aiErrorText(d, res);
        chatHistory.push({ role: 'assistant', content: 'Ошибка AI: ' + msg });
        saveChat();
        renderChat();
        setChatStatus('Ошибка: ' + msg);
        if (window.NetToolsErrors) window.NetToolsErrors.log('warn', 'server', 'Ошибка AI-чата: ' + msg, { context: '/ai' });
        return;
      }
      var content = extractAiContent(d) || 'Пустой ответ модели.';
      chatHistory.push({ role: 'assistant', content: content });
      if (chatHistory.length > 40) chatHistory = chatHistory.slice(-40);
      lastAiAnswer = content;
      saveChat();
      renderChat();
      setChatStatus('Ответ получен за ' + ((Date.now() - t0) / 1000).toFixed(1) + ' с · ' + cfg.name + ' · ' + (d.model || cfg.model) + (d.usage && d.usage.total_tokens ? ' · токенов: ' + d.usage.total_tokens : ''));
    }).catch(function (e) {
      var msg = reqError(e);
      chatHistory.push({ role: 'assistant', content: 'Ошибка: ' + msg });
      saveChat();
      renderChat();
      setChatStatus('Ошибка: ' + msg);
    }).then(function () {
      chatBusy = false;
      if (sendBtn) sendBtn.disabled = false;
      if (!aiRememberOn() && $('#aiKey')) $('#aiKey').value = '';
    });
  }

  function init() {
    if ($('#ip2Btn')) $('#ip2Btn').addEventListener('click', check2ip);
    if ($('#vtKey')) $('#vtKey').value = load('anwsc.vt.key', '');
    if ($('#vtRemember')) $('#vtRemember').checked = load('anwsc.vt.remember', '1') !== '0';
    if ($('#vtRemember')) $('#vtRemember').addEventListener('change', function () { store('anwsc.vt.remember', $('#vtRemember').checked ? '1' : '0'); if (!$('#vtRemember').checked) { store('anwsc.vt.key', ''); } });
    if ($('#vtKind')) $('#vtKind').addEventListener('change', function () {
      var t = $('#vtTarget'); if (!t) return;
      var k = $('#vtKind').value;
      if (k === 'url') t.placeholder = 'https://example.com/path';
      else if (k === 'domain') t.placeholder = 'example.com';
      else if (k === 'ip_addresses') t.placeholder = '1.1.1.1 или 2001:4860:4860::8888';
      else if (k === 'files') t.placeholder = 'MD5, SHA-1 или SHA-256 файла';
      else t.placeholder = 'https://example.com, example.com, 1.1.1.1 или хеш';
    });
    if ($('#vtBtn')) $('#vtBtn').addEventListener('click', vtCheck);
    var vtT = $('#vtTarget');
    if (vtT) vtT.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); vtCheck(); } });
    var $vtClear = $('#vtClear'); if ($vtClear) $vtClear.addEventListener('click', function () { store('anwsc.vt.key', ''); if ($('#vtKey')) $('#vtKey').value = ''; toast('Ключ VirusTotal удалён'); });
    var preset = $('#aiPreset');
    if (preset) {
      Object.keys(PRESETS).forEach(function (k) {
        var o = document.createElement('option'); o.value = k; o.textContent = PRESETS[k].name; preset.appendChild(o);
      });
      var aiRemember = load('anwsc.ai.remember', '1') !== '0';
      if ($('#aiRemember')) $('#aiRemember').checked = aiRemember;
      var savedProv = load('anwsc.ai.provider', 'openai');
      preset.value = PRESETS[savedProv] ? savedProv : 'openai';
      if ($('#aiBase')) $('#aiBase').value = load('anwsc.ai.base', PRESETS[preset.value].base);
      if ($('#aiModel')) $('#aiModel').value = load('anwsc.ai.model', PRESETS[preset.value].model);
      if ($('#aiKey')) $('#aiKey').value = aiRemember ? load('anwsc.ai.key', '') : '';
      preset.addEventListener('change', function () { applyPreset(preset.value, false); });
    }
    if ($('#aiRemember')) $('#aiRemember').addEventListener('change', function () { if (!$('#aiRemember').checked) { store('anwsc.ai.key', ''); store('anwsc.ai.remember', '0'); } else { store('anwsc.ai.remember', '1'); } });
    if ($('#aiSave')) $('#aiSave').addEventListener('click', saveAi);
    if ($('#aiBtn')) $('#aiBtn').addEventListener('click', function () { askAi(false); });
    if ($('#aiScanBtn')) $('#aiScanBtn').addEventListener('click', function () { askAi(true, ''); });
    var aiOut = $('#aiOut');
    if (aiOut) aiOut.addEventListener('click', function (ev) {
      var b = ev.target && ev.target.closest ? ev.target.closest('[data-copy-ai]') : null;
      if (!b) return;
      if (!lastAiAnswer) { toast('Нет ответа для копирования'); return; }
      var h = window.NetToolsCap && window.NetToolsCap.h;
      if (h && h.copyText) h.copyText(lastAiAnswer).then(function (ok) { toast(ok ? 'Ответ AI скопирован' : 'Не удалось скопировать'); });
      else if (navigator.clipboard) navigator.clipboard.writeText(lastAiAnswer).then(function () { toast('Ответ AI скопирован'); }, function () { toast('Не удалось скопировать'); });
    });
    // AI-чат
    loadChat();
    renderChat();
    if ($('#aiChatSend')) $('#aiChatSend').addEventListener('click', function () { sendChat(); });
    if ($('#aiChatClear')) $('#aiChatClear').addEventListener('click', clearChat);
    if ($('#aiChatScan')) $('#aiChatScan').addEventListener('click', function () {
      var ctx = scanContext();
      if (!ctx) { setChatStatus('Сначала выполните сканирование портов во вкладке «Сеть».'); return; }
      var inp = $('#aiChatInput');
      if (inp) inp.value = (inp.value ? inp.value + '\n\n' : '') + 'Результаты сканирования:\n' + ctx + '\n\nПроанализируй риск и дай шаги по защите.';
      setChatStatus('Контекст последнего скана добавлен в сообщение.');
    });
    if ($('#aiChatInput')) $('#aiChatInput').addEventListener('keydown', function (e) {
      if (e && e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); sendChat(); }
    });
  }
  init();
  window.NetToolsApi = {
    check2ip: check2ip,
    vtCheck: vtCheck,
    askAi: askAi,
    scanContext: scanContext,
    sendChat: sendChat,
    clearChat: clearChat,
    renderChat: renderChat,
    chatHistory: function () { return chatHistory.slice(); },
    aiConfig: aiConfig,
    presets: PRESETS
  };
})();
