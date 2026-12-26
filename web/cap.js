(function () {
  'use strict';

  var $ = function (s, r) { return (r || document).querySelector(s); };
  var MAX_FRAMES = 400;
  var MAX_BODY = 4096;
  var SPEED_RE = /\/backend\/(download|upload|ping|ws)(\?|$)/;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' Б';
    if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 2 : 1) + ' КБ';
    return (n / 1024 / 1024).toFixed(2) + ' МБ';
  }
  function fmtMs(ms) {
    ms = Number(ms);
    if (!isFinite(ms)) return '—';
    if (ms < 10) return ms.toFixed(1);
    if (ms < 100) return ms.toFixed(0);
    return String(Math.round(ms));
  }
  function clock(ts) {
    var d = new Date(ts);
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds()) + '.' + String(d.getMilliseconds() + 1000).slice(1);
  }
  function fileStamp(d) {
    return d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate()) + '-' + pad2(d.getHours()) + pad2(d.getMinutes()) + pad2(d.getSeconds());
  }
  var toastTimer = 0;
  function toast(msg) {
    var t = $('#toast');
    if (!t) return;
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2600);
  }
  function legacyCopy(text) {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (e) { return false; }
  }
  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }
  function saveBlob(blob, name) {
    var mime = blob.type || 'application/octet-stream';
    if (window.NetKit && typeof window.NetKit.saveFile === 'function') {
      return new Promise(function (resolve) {
        var fr = new FileReader();
        fr.onload = function () {
          try {
            var b64 = String(fr.result || '').split(',')[1] || '';
            resolve(String(window.NetKit.saveFile(name, mime, b64) || 'ok'));
          } catch (e) { resolve('error'); }
        };
        fr.onerror = function () { resolve('error'); };
        fr.readAsDataURL(blob);
      });
    }
    try {
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url; a.download = name;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { document.body.removeChild(a); URL.revokeObjectURL(url); }, 1500);
      return Promise.resolve('download');
    } catch (e) { return Promise.resolve('error'); }
  }
  function statHtml(label, value, cls) {
    return '<div class="stat' + (cls ? ' ' + cls : '') + '"><b>' + esc(String(value)) + '</b>' + esc(label) + '</div>';
  }

  // ================= захват трафика =================
  var frames = [];
  var captureOn = true;
  var seqId = 0;
  var listeners = [];

  function emit() {
    for (var i = 0; i < listeners.length; i++) {
      try { listeners[i](); } catch (e) {}
    }
  }

  function headersToObj(h) {
    var out = {};
    if (!h) return out;
    try {
      if (typeof h.forEach === 'function' && typeof h.get === 'function') {
        h.forEach(function (v, k) { out[String(k).toLowerCase()] = String(v); });
        return out;
      }
      if (Array.isArray(h)) {
        h.forEach(function (p) { if (p && p.length === 2) out[String(p[0]).toLowerCase()] = String(p[1]); });
        return out;
      }
      Object.keys(h).forEach(function (k) { out[k.toLowerCase()] = String(h[k]); });
    } catch (e) {}
    return out;
  }

  function targetInfo(record, rawUrl) {
    var u;
    try { u = new URL(rawUrl, location.href); } catch (e) { u = null; }
    if (!u) {
      record.url = String(rawUrl);
      record.host = '';
      record.path = String(rawUrl);
      record.port = 80;
      record.tls = false;
      return;
    }
    record.url = u.href;
    record.host = u.hostname;
    record.port = u.port ? parseInt(u.port, 10) : (u.protocol === 'https:' ? 443 : 80);
    record.tls = u.protocol === 'https:';
    record.path = u.pathname + (u.search || '');
    record.scheme = u.protocol.replace(':', '');
  }

  function createRecord(input, init) {
    var rawUrl = '';
    var method = 'GET';
    var reqHeaders = {};
    var reqBody = '';
    var reqBytes = 0;
    if (typeof input === 'string') rawUrl = input;
    else if (input && input.url) {
      rawUrl = input.url;
      if (input.method) method = String(input.method).toUpperCase();
      reqHeaders = headersToObj(input.headers);
    }
    if (init) {
      if (init.method) method = String(init.method).toUpperCase();
      if (init.headers) {
        var ih = headersToObj(init.headers);
        Object.keys(ih).forEach(function (k) { reqHeaders[k] = ih[k]; });
      }
      var b = init.body;
      if (typeof b === 'string') {
        reqBytes = b.length;
        reqBody = b.slice(0, MAX_BODY);
      } else if (b && typeof b.size === 'number') {
        reqBytes = b.size;
        reqBody = '[двоичные данные, ' + fmtBytes(b.size) + ']';
      } else if (b) {
        reqBody = '[поток]';
      }
    }
    var rec = {
      id: ++seqId, ts: Date.now(), method: method, reqHeaders: reqHeaders,
      reqBytes: reqBytes, reqBody: reqBody, via: 'fetch', status: 0, statusText: '',
      ok: false, err: '', dur: 0, ttfb: 0, respBytes: 0, ctype: '', respHeaders: {},
      respBody: '', respTrunc: false
    };
    targetInfo(rec, rawUrl);
    if (location.origin && rec.url.indexOf(location.origin + '/proxy?') === 0) {
      try {
        var pu = new URLSearchParams(rec.url.split('?')[1] || '').get('url');
        if (pu) {
          rec.proxyTo = pu;
          targetInfo(rec, pu);
          rec.via = 'proxy';
        }
      } catch (e) {}
    }
    if (!rec.host && location.hostname) {
      rec.host = location.hostname;
      rec.port = parseInt(location.port || (location.protocol === 'https:' ? '443' : '80'), 10);
      rec.tls = location.protocol === 'https:';
    }
    return rec;
  }

  function shouldClone(rec, res) {
    if (SPEED_RE.test(rec.path || '')) return false;
    if (!res || !res.body) return false;
    var ctype = (res.headers.get('content-type') || '').toLowerCase();
    var cl = parseInt(res.headers.get('content-length') || '', 10);
    if (!isNaN(cl) && cl > 300 * 1024) return false;
    if (ctype && !/json|text|javascript|xml|x-www-form-urlencoded|html/.test(ctype)) return false;
    return true;
  }

  function publish(rec) {
    frames.push(rec);
    if (frames.length > MAX_FRAMES) frames.shift();
    emit();
  }

  var origFetch = window.fetch ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = function (input, init) {
      var rec = null;
      if (captureOn) {
        try { rec = createRecord(input, init); } catch (e) { rec = null; }
      }
      var t0 = performance.now();
      var p = origFetch(input, init);
      if (!rec) return p;
      return p.then(function (res) {
        var tH = performance.now();
        rec.status = res.status;
        rec.statusText = res.statusText || '';
        rec.ok = res.ok;
        rec.ttfb = Math.max(0, Math.round(tH - t0));
        rec.respHeaders = headersToObj(res.headers);
        rec.ctype = res.headers.get('content-type') || '';
        var cl = parseInt(res.headers.get('content-length') || '', 10);
        rec.respBytes = isNaN(cl) ? 0 : cl;
        var finished = false;
        function finish() {
          if (finished) return;
          finished = true;
          rec.dur = Math.max(0, Math.round(performance.now() - t0));
          publish(rec);
        }
        if (shouldClone(rec, res)) {
          try {
            res.clone().text().then(function (txt) {
              rec.respBody = txt.length > MAX_BODY ? txt.slice(0, MAX_BODY) : txt;
              rec.respTrunc = txt.length > MAX_BODY;
              if (!rec.respBytes || rec.respBytes < 0) rec.respBytes = txt.length;
              finish();
            }, finish);
          } catch (e) { finish(); }
        } else {
          if (!rec.respBytes) rec.respBody = '[поток, тело не буферизуется]';
          finish();
        }
        return res;
      }, function (err) {
        rec.status = 0;
        rec.ok = false;
        rec.err = String((err && err.message) || err || 'network');
        rec.dur = Math.max(0, Math.round(performance.now() - t0));
        publish(rec);
        throw err;
      });
    };
  }

  if (window.NetKit && typeof window.NetKit.request === 'function') {
    try {
      var origReq = window.NetKit.request.bind(window.NetKit);
      window.NetKit.request = function (method, url, body, contentType) {
        if (!captureOn) return origReq(method, url, body, contentType);
        var rec = null;
        try {
          rec = createRecord(url, {
            method: method || 'GET',
            body: body || undefined,
            headers: contentType ? { 'Content-Type': contentType } : {}
          });
          rec.via = 'android';
        } catch (e) { rec = null; }
        var t0 = performance.now();
        try {
          var raw = origReq(method, url, body, contentType);
          if (rec) {
            rec.dur = Math.max(0, Math.round(performance.now() - t0));
            rec.ttfb = rec.dur;
            try {
              var j = JSON.parse(raw);
              if (j && j.error) {
                rec.err = String(j.error); rec.status = 0; rec.ok = false;
              } else if (j && typeof j.status === 'number') {
                rec.status = j.status;
                rec.ok = j.status >= 200 && j.status < 400;
                rec.respBody = String(j.body || '').slice(0, MAX_BODY);
                rec.respBytes = String(j.body || '').length;
                rec.ctype = 'application/json';
              } else {
                rec.status = 200; rec.ok = true;
                rec.respBody = String(raw || '').slice(0, MAX_BODY);
                rec.respBytes = String(raw || '').length;
              }
            } catch (e2) {
              rec.status = 200; rec.ok = true;
              rec.respBody = String(raw || '').slice(0, MAX_BODY);
              rec.respBytes = String(raw || '').length;
            }
            publish(rec);
          }
          return raw;
        } catch (e) {
          if (rec) {
            rec.err = String((e && e.message) || e);
            rec.dur = Math.max(0, Math.round(performance.now() - t0));
            publish(rec);
          }
          throw e;
        }
      };
    } catch (e) {}
  }

  // ================= экспорт .pcap (синтетические TCP/IP-кадры, DLT_RAW) =================
  function ipv4Bytes(s) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || ''));
    if (!m) return [127, 0, 0, 1];
    for (var i = 1; i <= 4; i++) if (+m[i] > 255) return [127, 0, 0, 1];
    return [+m[1], +m[2], +m[3], +m[4]];
  }
  function checksum(bytes) {
    var sum = 0;
    for (var i = 0; i + 1 < bytes.length; i += 2) sum += (bytes[i] << 8) | bytes[i + 1];
    if (bytes.length & 1) sum += bytes[bytes.length - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (~sum) & 0xffff;
  }
  var pcapIpId = 1;
  function buildTcpPacket(src, dst, sport, dport, seq, ack, payload) {
    var plen = payload.length;
    var total = 20 + 20 + plen;
    var b = new Uint8Array(total);
    b[0] = 0x45; b[1] = 0;
    b[2] = (total >> 8) & 255; b[3] = total & 255;
    var id = pcapIpId++ & 0xffff;
    b[4] = (id >> 8) & 255; b[5] = id & 255;
    b[6] = 0x40; b[7] = 0;
    b[8] = 64; b[9] = 6;
    b[12] = src[0]; b[13] = src[1]; b[14] = src[2]; b[15] = src[3];
    b[16] = dst[0]; b[17] = dst[1]; b[18] = dst[2]; b[19] = dst[3];
    var ipc = checksum(b.subarray(0, 20));
    b[10] = (ipc >> 8) & 255; b[11] = ipc & 255;
    var t = 20;
    b[t] = (sport >> 8) & 255; b[t + 1] = sport & 255;
    b[t + 2] = (dport >> 8) & 255; b[t + 3] = dport & 255;
    b[t + 4] = (seq >>> 24) & 255; b[t + 5] = (seq >>> 16) & 255; b[t + 6] = (seq >>> 8) & 255; b[t + 7] = seq & 255;
    b[t + 8] = (ack >>> 24) & 255; b[t + 9] = (ack >>> 16) & 255; b[t + 10] = (ack >>> 8) & 255; b[t + 11] = ack & 255;
    b[t + 12] = 0x50; b[t + 13] = 0x18;
    b[t + 14] = 0xff; b[t + 15] = 0xff;
    b.set(payload, t + 20);
    var pseudo = new Uint8Array(12 + 20 + plen);
    pseudo[0] = src[0]; pseudo[1] = src[1]; pseudo[2] = src[2]; pseudo[3] = src[3];
    pseudo[4] = dst[0]; pseudo[5] = dst[1]; pseudo[6] = dst[2]; pseudo[7] = dst[3];
    pseudo[8] = 0; pseudo[9] = 6;
    pseudo[10] = ((20 + plen) >> 8) & 255; pseudo[11] = (20 + plen) & 255;
    pseudo.set(b.subarray(t, t + 20 + plen), 12);
    var tc = checksum(pseudo);
    b[t + 16] = (tc >> 8) & 255; b[t + 17] = tc & 255;
    return b;
  }
  function encodePayload(s) {
    var b = new TextEncoder().encode(s);
    if (b.length > 16384) b = b.subarray(0, 16384);
    return b;
  }
  function pcapReqPayload(f) {
    var hostHdr = (f.host || '') + ((f.port && f.port !== 443 && f.port !== 80) ? ':' + f.port : '');
    var lines = [(f.method || 'GET') + ' ' + (f.path || '/') + ' HTTP/1.1', 'Host: ' + hostHdr];
    var hs = f.reqHeaders || {};
    Object.keys(hs).forEach(function (k) { lines.push(k + ': ' + hs[k]); });
    var body = (f.reqBody && f.reqBody.charAt(0) !== '[') ? f.reqBody : '';
    if (body) {
      if (!hs['content-type']) lines.push('Content-Type: application/json');
      lines.push('Content-Length: ' + new TextEncoder().encode(body).length);
    }
    return encodePayload(lines.join('\r\n') + '\r\n\r\n' + body);
  }
  function pcapRespPayload(f) {
    if (!f.status) return new Uint8Array(0);
    var body = (f.respBody && f.respBody.charAt(0) !== '[') ? f.respBody : '';
    var lines = ['HTTP/1.1 ' + f.status + ' ' + (f.statusText || '')];
    var hs = f.respHeaders || {};
    Object.keys(hs).forEach(function (k) { lines.push(k + ': ' + hs[k]); });
    if (body) lines.push('Content-Length: ' + new TextEncoder().encode(body).length);
    return encodePayload(lines.join('\r\n') + (body ? '\r\n\r\n' + body : ''));
  }
  function addPcapRecord(out, ts, pkt) {
    var hdr = new Uint8Array(16);
    var dv = new DataView(hdr.buffer);
    dv.setUint32(0, Math.floor(ts / 1000), true);
    dv.setUint32(4, Math.floor((ts % 1000) * 1000), true);
    dv.setUint32(8, pkt.length, true);
    dv.setUint32(12, pkt.length, true);
    out.push(hdr, pkt);
  }

  function pcapGlobalHeader() {
    var b = new Uint8Array(24);
    var dv = new DataView(b.buffer);
    dv.setUint32(0, 0xa1b2c3d4, true);
    dv.setUint16(4, 2, true);
    dv.setUint16(6, 4, true);
    dv.setUint32(16, 65535, true);
    dv.setUint32(20, 101, true);
    return b;
  }
  function buildPcapRecords(ipMap) {
    var out = [pcapGlobalHeader()];
    var srcIp = [10, 0, 0, 2];
    var flows = {};
    var flowCount = 0;
    for (var i = 0; i < frames.length; i++) {
      var f = frames[i];
      var dstIp = ipv4Bytes(ipMap[f.host] || '127.0.0.1');
      var dport = f.port || 443;
      var key = (f.host || '') + ':' + dport;
      var flow = flows[key];
      if (!flow) {
        flowCount++;
        flow = flows[key] = { sport: 40000 + (flowCount % 20000), seq: 1000 + i * 1000, ack: 1 };
      }
      var reqP = pcapReqPayload(f);
      var pkt = buildTcpPacket(srcIp, dstIp, flow.sport, dport, flow.seq, flow.ack, reqP);
      addPcapRecord(out, f.ts, pkt);
      flow.seq = (flow.seq + reqP.length) >>> 0;
      flow.ack = 1;
      if (f.status) {
        var respP = pcapRespPayload(f);
        var pkt2 = buildTcpPacket(dstIp, srcIp, dport, flow.sport, flow.ack, flow.seq, respP);
        addPcapRecord(out, f.ts + Math.max(1, f.dur || 1), pkt2);
        flow.ack = (flow.ack + respP.length) >>> 0;
      }
    }
    return out;
  }

  async function exportPcap() {
    if (!frames.length) { toast('Нет записанных кадров'); return; }
    var wasOn = captureOn;
    captureOn = false;
    try {
      var hosts = {};
      frames.forEach(function (f) { if (f.host) hosts[f.host] = 1; });
      var hostList = Object.keys(hosts).slice(0, 20);
      var ipMap = {};
      if (origFetch) {
        await Promise.all(hostList.map(function (h) {
          return origFetch('/resolve?host=' + encodeURIComponent(h), { cache: 'no-store' })
            .then(function (r) { return r.json(); })
            .then(function (j) { if (j && j.ips && j.ips[0]) ipMap[h] = j.ips[0]; })
            .catch(function () {});
        }));
      }
      var parts = buildPcapRecords(ipMap);
      var blob = new Blob(parts, { type: 'application/vnd.tcpdump.pcap' });
      var name = 'nettools-' + fileStamp(new Date()) + '.pcap';
      var res = await saveBlob(blob, name);
      toast(res === 'error' ? 'Не удалось сохранить PCAP' : 'PCAP сохранён (' + frames.length + ' кадров)');
    } finally {
      captureOn = wasOn;
      emit();
    }
  }

  function exportJson() {
    if (!frames.length) { toast('Нет записанных кадров'); return; }
    var clean = frames.map(function (f) {
      var c = {};
      Object.keys(f).forEach(function (k) {
        var v = f[k];
        c[k] = (typeof v === 'string' && v.length > 8192) ? v.slice(0, 8192) : v;
      });
      return c;
    });
    var data = { tool: 'ANWSC(A)', version: 2, capturedAt: new Date().toISOString(), frames: clean };
    var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    var name = 'nettools-capture-' + fileStamp(new Date()) + '.json';
    saveBlob(blob, name).then(function (res) {
      toast(res === 'error' ? 'Не удалось сохранить JSON' : 'JSON сохранён');
    });
  }

  window.NetToolsCap = {
    frames: frames,
    h: {
      esc: esc, pad2: pad2, fmtBytes: fmtBytes, fmtMs: fmtMs, clock: clock,
      fileStamp: fileStamp, toast: toast, copyText: copyText, saveBlob: saveBlob, statHtml: statHtml
    },
    isOn: function () { return captureOn; },
    setOn: function (v) { captureOn = !!v; emit(); },
    clear: function () { frames.length = 0; emit(); },
    onChange: function (fn) { listeners.push(fn); },
    exportPcap: exportPcap,
    exportJson: exportJson,
    origFetch: origFetch,
    _buildPcap: buildPcapRecords
  };
})();
