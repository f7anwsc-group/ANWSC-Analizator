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
  function cleanHost(raw) {
    var s = String(raw || '').trim();
    if (!s) return '';
    if (s.indexOf('://') < 0) s = 'https://' + s;
    try { return (new URL(s).hostname || '').toLowerCase(); } catch (e) { return ''; }
  }
  function isIp(h) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(':') >= 0; }
  function getJson(url, opts) {
    return fetch(url, opts || {}).then(function (r) {
      return r.text().then(function (t) {
        var d = null;
        try { d = t ? JSON.parse(t) : {}; } catch (e) { d = { raw: t.slice(0, 500) }; }
        return { ok: r.ok, status: r.status, d: d || {} };
      });
    });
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
  function check2ip() {
    var btn = $('#ip2Btn'), out = $('#ip2Out');
    if (!btn || !out) return;
    btn.disabled = true;
    out.innerHTML = '<div class="muted small">Запрос к api.2ip.io…</div>';
    getJson('/proxy?url=' + encodeURIComponent('https://api.2ip.io/'), { cache: 'no-store' }).then(function (res) {
      var d = res.d || {};
      if (!res.ok || d.error || !d.ip) {
        out.innerHTML = '<div class="muted small">Не удалось получить данные 2ip.io: ' + esc(errMsg(res, 'сеть')) + '</div>';
        return;
      }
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
    }).catch(function (e) {
      out.innerHTML = '<div class="muted small">Нет связи с сервером ANWSC(A): ' + esc(e && e.message ? e.message : 'сеть') + '</div>';
    }).then(function () { btn.disabled = false; });
  }

  // ---------------- VirusTotal ----------------
  function b64url(s) {
    return btoa(unescape(encodeURIComponent(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function vtRender(target, d, raw, kind) {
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
      else if (kind === 'ip') link = 'https://www.virustotal.com/gui/ip-address/' + encodeURIComponent(target);
      else link = 'https://www.virustotal.com/gui/domain/' + encodeURIComponent(target);
    }
    var html = '<div class="vt-head"><b>' + esc(target) + '</b> <span class="chip ' + (s.malicious ? 'bad' : s.suspicious ? 'warn' : 'ok') + '">' +
      (s.malicious ? 'вредоносный' : s.suspicious ? 'подозрительный' : s.harmless || s.undetected ? 'чисто' : 'нет данных') + '</span></div>' +
      '<div class="check-stats mini vt-stats">' + stats.map(function (x) {
        return '<div class="stat ' + x[2] + '"><b>' + esc(s[x[0]]) + '</b>' + esc(x[1]) + '</div>';
      }).join('') + '</div>';
    var meta = [];
    if (a.reputation != null) meta.push('репутация: ' + a.reputation);
    if (a.last_analysis_date) meta.push('последний анализ: ' + new Date(a.last_analysis_date * 1000).toLocaleString('ru-RU'));
    if (a.total_votes) meta.push('голоса: ' + (a.total_votes.harmless || 0) + ' за / ' + (a.total_votes.malicious || 0) + ' против');
    if (cats.length) meta.push('категории: ' + cats.slice(0, 5).join(', '));
    if (a.registrar && a.registrar !== '') meta.push('регистратор: ' + a.registrar);
    if (a.owner && a.owner !== '') meta.push('владелец: ' + a.owner);
    if (a.network && a.network !== '') meta.push('сеть: ' + a.network);
    if (a.as_owner && a.as_owner !== '') meta.push('AS: ' + a.as_owner);
    if (meta.length) html += '<div class="muted small vt-meta">' + esc(meta.join(' · ')) + '</div>';
    html += '<div class="outage-links"><a class="pill small" target="_blank" rel="noopener" href="' + esc(link) + '">Открыть отчёт VirusTotal</a></div>';
    return html;
  }
  function vtCheck() {
    var out = $('#vtOut'), btn = $('#vtBtn'), keyEl = $('#vtKey'), tEl = $('#vtTarget');
    if (!out || !btn) return;
    var key = (keyEl && keyEl.value || '').trim();
    store('anwsc.vt.key', key);
    if (!key) { out.innerHTML = '<div class="muted small">Укажите API-ключ VirusTotal (бесплатный ключ выдаётся в личном кабинете virustotal.com).</div>'; return; }
    var raw = (tEl && tEl.value || '').trim();
    var host = cleanHost(raw);
    if (!host) { out.innerHTML = '<div class="muted small">Укажите домен, IP или URL.</div>'; return; }
    var path, kind;
    if (raw.indexOf('://') >= 0) { kind = 'url'; path = 'urls/' + b64url(raw); }
    else if (isIp(host)) { kind = 'ip'; path = 'ip_addresses/' + encodeURIComponent(host); }
    else { kind = 'domain'; path = 'domains/' + encodeURIComponent(host); }
    btn.disabled = true;
    out.innerHTML = '<div class="muted small">Запрос к VirusTotal API v3…</div>';
    getJson('/proxy?url=' + encodeURIComponent('https://www.virustotal.com/api/v3/' + path), { headers: { 'x-apikey': key }, cache: 'no-store' }).then(function (res) {
      var d = res.d || {};
      if (!res.ok || d.error) {
        var msg = errMsg(res, 'HTTP ' + res.status);
        if (res.status === 401) msg = 'ключ не принят (401): проверьте API-ключ VirusTotal';
        if (res.status === 404) msg = 'объект не найден в базе VirusTotal (404)';
        if (res.status === 429) msg = 'превышен лимит запросов бесплатного ключа (429), повторите позже';
        out.innerHTML = '<div class="muted small">VirusTotal: ' + esc(msg) + '</div>';
        return;
      }
      out.innerHTML = vtRender(host, d, raw, kind);
    }).catch(function (e) {
      out.innerHTML = '<div class="muted small">Нет связи с сервером ANWSC(A): ' + esc(e && e.message ? e.message : 'сеть') + '</div>';
    }).then(function () { btn.disabled = false; });
  }

  // ---------------- AI (OpenAI-совместимые API) ----------------
  var PRESETS = {
    openai: { name: 'OpenAI', base: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
    deepseek: { name: 'DeepSeek', base: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
    openrouter: { name: 'OpenRouter', base: 'https://openrouter.ai/api/v1', model: 'openai/gpt-4o-mini' },
    groq: { name: 'Groq', base: 'https://api.groq.com/openai/v1', model: 'llama-3.3-70b-versatile' },
    mistral: { name: 'Mistral', base: 'https://api.mistral.ai/v1', model: 'mistral-small-latest' },
    xai: { name: 'xAI (Grok)', base: 'https://api.x.ai/v1', model: 'grok-2-latest' },
    together: { name: 'Together', base: 'https://api.together.xyz/v1', model: 'meta-llama/Llama-3.3-70B-Instruct-Turbo' },
    perplexity: { name: 'Perplexity', base: 'https://api.perplexity.ai', model: 'sonar' },
    gemini: { name: 'Google Gemini', base: 'https://generativelanguage.googleapis.com/v1beta/openai', model: 'gemini-2.0-flash' },
    custom: { name: 'Свой OpenAI-совместимый', base: '', model: '' }
  };
  function applyPreset(id, keepFields) {
    var p = PRESETS[id] || PRESETS.openai;
    var baseEl = $('#aiBase'), modelEl = $('#aiModel');
    if (baseEl && (!keepFields || !baseEl.value.trim())) baseEl.value = p.base;
    if (modelEl && (!keepFields || !modelEl.value.trim())) modelEl.value = p.model;
  }
  function saveAi() {
    store('anwsc.ai.provider', $('#aiPreset') ? $('#aiPreset').value : '');
    store('anwsc.ai.base', $('#aiBase') ? $('#aiBase').value.trim() : '');
    store('anwsc.ai.model', $('#aiModel') ? $('#aiModel').value.trim() : '');
    store('anwsc.ai.key', $('#aiKey') ? $('#aiKey').value.trim() : '');
    toast('Настройки AI сохранены на устройстве');
  }
  function aiConfig() {
    return {
      base: ($('#aiBase') && $('#aiBase').value.trim()) || '',
      model: ($('#aiModel') && $('#aiModel').value.trim()) || '',
      apiKey: ($('#aiKey') && $('#aiKey').value.trim()) || ''
    };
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
  function askAi(useScanContext, questionOverride) {
    var out = $('#aiOut'), btn = $('#aiBtn'), sbtn = $('#aiScanBtn');
    if (!out) return;
    var cfg = aiConfig();
    if (!cfg.base) { out.innerHTML = '<div class="muted small">Укажите базовый URL API (например, https://api.openai.com/v1).</div>'; return; }
    if (!cfg.model) { out.innerHTML = '<div class="muted small">Укажите модель (например, gpt-4o-mini).</div>'; return; }
    if (!cfg.apiKey) { out.innerHTML = '<div class="muted small">Укажите API-ключ выбранного провайдера. Ключ хранится только на этом устройстве.</div>'; return; }
    if (!/^https:\/\//i.test(cfg.base)) { out.innerHTML = '<div class="muted small">Базовый URL должен начинаться с https://.</div>'; return; }
    var q = questionOverride != null ? questionOverride : ($('#aiPrompt') ? $('#aiPrompt').value.trim() : '');
    var ctx = useScanContext || !q ? scanContext() : '';
    if (!q && !ctx) { out.innerHTML = '<div class="muted small">Сначала выполните сканирование портов или введите вопрос.</div>'; return; }
    var userText = '';
    if (ctx) userText += 'Результаты сканирования:\n' + ctx + '\n\n';
    if (q) userText += q;
    else userText += 'Проанализируй результаты: объясни риск простыми словами, укажи приоритет исправлений и конкретные шаги по защите. Не предлагай атаки на чужие системы.';
    var msgs = [
      { role: 'system', content: 'Ты — эксперт по сетевой безопасности и администрированию. Отвечай кратко и по делу на русском языке, структурируй ответ списком. Помогай только с защитой и диагностикой собственных систем; отказывайся от инструкций по взлому чужих ресурсов.' },
      { role: 'user', content: userText }
    ];
    if (btn) btn.disabled = true;
    if (sbtn) sbtn.disabled = true;
    out.innerHTML = '<div class="muted small">Запрос к ' + esc(cfg.model) + '… ответ может занять до минуты.</div>';
    getJson('/ai', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, cache: 'no-store',
      body: JSON.stringify({ base: cfg.base, model: cfg.model, apiKey: cfg.apiKey, messages: msgs })
    }).then(function (res) {
      var d = res.d || {};
      if (!res.ok || d.error) {
        var msg = d.message || d.error || ('HTTP ' + res.status);
        if (msg === 'no_key') msg = 'нужен API-ключ';
        if (msg === 'host_not_allowed') msg = 'этот API-хост не в списке разрешённых (OpenAI, DeepSeek, OpenRouter, Groq, Mistral, xAI, Together, Perplexity, Gemini; для других задайте ANWSC_AI_ALLOW_ANY=1 на сервере)';
        if (msg === 'bad_base') msg = 'некорректный базовый URL';
        out.innerHTML = '<div class="muted small">Ошибка AI: ' + esc(msg) + '</div>';
        return;
      }
      var content = '';
      try {
        content = d.choices[0].message.content;
        if (Array.isArray(content)) content = content.map(function (p) { return p.text || ''; }).join('');
      } catch (e) {}
      if (!content) content = JSON.stringify(d).slice(0, 2000);
      out.innerHTML = '<div class="ai-answer">' + esc(content) + '</div>' +
        '<div class="muted small ai-meta">Модель: ' + esc(d.model || cfg.model) + (d.usage ? ' · токены: ' + (d.usage.total_tokens || '—') : '') + '</div>';
    }).catch(function (e) {
      out.innerHTML = '<div class="muted small">Нет связи с сервером ANWSC(A): ' + esc(e && e.message ? e.message : 'сеть') + '</div>';
    }).then(function () { if (btn) btn.disabled = false; if (sbtn) sbtn.disabled = false; });
  }

  function init() {
    if ($('#ip2Btn')) $('#ip2Btn').addEventListener('click', check2ip);
    if ($('#vtKey')) $('#vtKey').value = load('anwsc.vt.key', '');
    if ($('#vtBtn')) $('#vtBtn').addEventListener('click', vtCheck);
    var vtT = $('#vtTarget');
    if (vtT) vtT.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); vtCheck(); } });
    var $vtClear = $('#vtClear'); if ($vtClear) $vtClear.addEventListener('click', function () { store('anwsc.vt.key', ''); if ($('#vtKey')) $('#vtKey').value = ''; toast('Ключ VirusTotal удалён'); });
    var preset = $('#aiPreset');
    if (preset) {
      Object.keys(PRESETS).forEach(function (k) {
        var o = document.createElement('option'); o.value = k; o.textContent = PRESETS[k].name; preset.appendChild(o);
      });
      var savedProv = load('anwsc.ai.provider', 'openai');
      preset.value = PRESETS[savedProv] ? savedProv : 'openai';
      if ($('#aiBase')) $('#aiBase').value = load('anwsc.ai.base', PRESETS[preset.value].base);
      if ($('#aiModel')) $('#aiModel').value = load('anwsc.ai.model', PRESETS[preset.value].model);
      if ($('#aiKey')) $('#aiKey').value = load('anwsc.ai.key', '');
      preset.addEventListener('change', function () { applyPreset(preset.value, false); });
    }
    if ($('#aiSave')) $('#aiSave').addEventListener('click', saveAi);
    if ($('#aiBtn')) $('#aiBtn').addEventListener('click', function () { askAi(false); });
    if ($('#aiScanBtn')) $('#aiScanBtn').addEventListener('click', function () { askAi(true, ''); });
  }
  init();
  window.NetToolsApi = {
    check2ip: check2ip,
    vtCheck: vtCheck,
    askAi: askAi,
    scanContext: scanContext
  };
})();
