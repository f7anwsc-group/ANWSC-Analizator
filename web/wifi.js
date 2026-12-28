/* WiFi-аудит: разбор .pcap (802.11), PMKID/рукопожатие WPA2, подбор пароля (WebCrypto),
   WPS PIN (адаптировано из wifit3, GPL-2.0, https://github.com/derv82/wifit3) и экспорт hc22000. */
(function (root, factory) {
  var api = factory(root);
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.NetToolsWifi = api;
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this), function (root) {
  'use strict';
  var TE = new TextEncoder();

  function hex(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return s;
  }
  function unhex(h) {
    h = String(h).replace(/[^0-9a-fA-F]/g, '');
    var out = new Uint8Array(h.length >> 1);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  function concat(a) {
    var parts = Array.prototype.slice.call(arguments), len = 0, i;
    for (i = 0; i < parts.length; i++) len += parts[i].length;
    var out = new Uint8Array(len), off = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], off); off += parts[i].length; }
    return out;
  }
  function cmpBytes(a, b) {
    for (var i = 0; i < Math.min(a.length, b.length); i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
  }
  function macBytes(b, off) {
    return [b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5]]
      .map(function (x) { return (x < 16 ? '0' : '') + x.toString(16); }).join(':').toUpperCase();
  }
  function u16be(b, o) { return (b[o] << 8) | b[o + 1]; }
  function u16le(b, o) { return b[o] | (b[o + 1] << 8); }
  function u32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

  function readPcap(buffer) {
    var u8 = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    if (u8.length < 24) throw new Error('Файл слишком короткий для pcap');
    var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    var m = dv.getUint32(0, false);
    var le, ns = false;
    if (m === 0xa1b2c3d4) le = false;
    else if (m === 0xd4c3b2a1) le = true;
    else if (m === 0xa1b23c4d) { le = false; ns = true; }
    else if (m === 0x4d3cb2a1) { le = true; ns = true; }
    else if (m === 0x0a0d0d0a) throw new Error('Формат pcapng не поддерживается: пересохраните как .pcap (tcpdump -r in.pcapng -w out.pcap)');
    else throw new Error('Неизвестный формат файла (ожидался .pcap)');
    var linktype = dv.getUint32(20, le);
    var off = 24, frames = [];
    while (off + 16 <= u8.length) {
      var incl = dv.getUint32(off + 8, le);
      if (off + 16 + incl > u8.length) break;
      frames.push(u8.subarray(off + 16, off + 16 + incl));
      off += 16 + incl;
    }
    return { linktype: linktype, frames: frames, ns: ns };
  }

  function dot11(frame, linktype) {
    var f = frame;
    if (linktype === 127) {
      if (f.length < 8) return null;
      var rl = u16le(f, 2);
      if (rl < 8 || rl >= f.length) return null;
      f = f.subarray(rl);
    } else if (linktype === 119) {
      if (f.length < 8) return null;
      var pl = u32le(f, 4);
      if (pl < 8 || pl >= f.length) return null;
      f = f.subarray(pl);
    } else if (linktype !== 105) {
      return null;
    }
    if (f.length < 24) return null;
    var fc = u16le(f, 0);
    if ((fc & 3) !== 0) return null;
    return { f: f, fc: fc, type: (fc >> 2) & 3, subtype: (fc >> 4) & 15, tods: (fc >> 8) & 1, fromds: (fc >> 9) & 1 };
  }

  function parseRsn(b, o, len) {
    // b[o..o+len] — RSN IE body
    var info = { rsn: true, psk: false, pskSha256: false, ft: false, sae: false, enterprise: false, mfp: false };
    if (len < 8) return info;
    var p = 2; // version
    p += 4; // group cipher
    var pc = u16le(b, o + p); p += 2 + pc * 4;
    if (p + 2 > len) return info;
    var ac = u16le(b, o + p); p += 2;
    for (var i = 0; i < ac && p + 4 <= len; i++, p += 4) {
      if (b[o + p] === 0x00 && b[o + p + 1] === 0x0f && b[o + p + 2] === 0xac) {
        var t = b[o + p + 3];
        if (t === 2) info.psk = true;
        else if (t === 4) { info.ft = true; info.psk = true; }
        else if (t === 6) { info.pskSha256 = true; info.psk = true; }
        else if (t === 8 || t === 9) info.sae = true;
        else if (t === 1 || t === 3 || t === 5) info.enterprise = true;
      }
    }
    if (p + 2 <= len) {
      var caps = u16le(b, o + p);
      if (caps & 0x0040) info.mfp = true;
    }
    return info;
  }

  function parseTags(b, start, end) {
    var out = { ssid: '', channel: 0, rsn: null, wps: false, wpsVersion: 0 };
    var i = start;
    while (i + 2 <= end) {
      var tag = b[i], len = b[i + 1];
      if (i + 2 + len > end) break;
      var d = b.subarray(i + 2, i + 2 + len);
      if (tag === 0 && len > 0 && len <= 32) {
        var s = '';
        for (var k = 0; k < len; k++) s += String.fromCharCode(d[k]);
        if (!/^\0+$/.test(s)) out.ssid = s;
      } else if (tag === 3 && len >= 1) {
        out.channel = d[0];
      } else if (tag === 48) {
        out.rsn = parseRsn(b, i + 2, len);
      } else if (tag === 221 && len >= 4 && d[0] === 0x00 && d[1] === 0x50 && d[2] === 0xf2 && d[3] === 0x04) {
        out.wps = true; out.wpsVersion = len >= 5 ? d[4] : 0;
      }
      i += 2 + len;
    }
    return out;
  }

  function parseEapol(p) {
    if (p.length < 4 + 95) return null;
    if (p[1] !== 3) return null; // EAPOL-Key
    var eapolLen = u16be(p, 2);
    if (eapolLen < 95) return null;
    var key = p.subarray(4, 4 + Math.min(eapolLen, p.length - 4));
    if (key[0] !== 2) return null; // RSN key descriptor
    var keyInfo = u16be(key, 1);
    var keyVer = keyInfo & 7;
    var ack = !!(keyInfo & 0x0080), mic = !!(keyInfo & 0x0100), secure = !!(keyInfo & 0x0200);
    var err = !!(keyInfo & 0x0400), req = !!(keyInfo & 0x0800);
    var nonce = key.subarray(13, 45);
    var micBytes = key.subarray(77, 93);
    var kdLen = u16be(key, 93);
    var kd = key.subarray(95, Math.min(key.length, 95 + kdLen));
    var pmkid = null, i = 0;
    while (i + 2 <= kd.length) {
      var t = kd[i], l = kd[i + 1];
      if (i + 2 + l > kd.length) break;
      var d = kd.subarray(i + 2, i + 2 + l);
      if (t === 0xdd && l >= 20 && d[0] === 0 && d[1] === 0x0f && d[2] === 0xac && d[3] === 4 && !pmkid) {
        pmkid = d.subarray(4, 20);
      }
      i += 2 + l;
    }
    var total = Math.min(4 + eapolLen, p.length);
    var zeroed = new Uint8Array(total);
    zeroed.set(p.subarray(0, total));
    if (zeroed.length >= 4 + 93) zeroed.fill(0, 4 + 77, 4 + 93);
    return {
      keyVer: keyVer, ack: ack, mic: mic, secure: secure, error: err, request: req,
      nonce: nonce, nonceHex: hex(nonce), micHex: hex(micBytes), pmkidHex: pmkid ? hex(pmkid) : '',
      eapolHex: hex(zeroed),
    };
  }

  function analyzePcap(buffer) {
    var pc = readPcap(buffer);
    var nets = {}, order = [];
    function getNet(bssid) {
      if (!nets[bssid]) {
        nets[bssid] = {
          bssid: bssid, ssid: '', channel: 0, privacy: false, rsn: null, wpa3: false,
          enterprise: false, wps: false, m1: [], m2: [], pmkids: [], frames: 0,
        };
        order.push(bssid);
      }
      return nets[bssid];
    }
    for (var fi = 0; fi < pc.frames.length; fi++) {
      var d = dot11(pc.frames[fi], pc.linktype);
      if (!d) continue;
      var f = d.f;
      if (d.type === 0) {
        if (d.subtype !== 5 && d.subtype !== 8) continue;
        if (f.length < 36) continue;
        var bssid = macBytes(f, 16);
        var cap = u16le(f, 34);
        var tags = parseTags(f, 36, f.length);
        var n = getNet(bssid);
        n.frames++;
        if (tags.ssid && !n.ssid) n.ssid = tags.ssid;
        if (tags.channel && !n.channel) n.channel = tags.channel;
        if (cap & 0x0010) n.privacy = true;
        if (tags.rsn) {
          n.rsn = tags.rsn;
          if (tags.rsn.sae) n.wpa3 = true;
          if (tags.rsn.enterprise && !tags.rsn.psk) n.enterprise = true;
        }
        if (tags.wps) n.wps = true;
      } else if (d.type === 2) {
        var hdr = 24;
        if (d.tods && d.fromds) hdr += 6;
        if (d.subtype & 8) hdr += 2;
        if (d.fc & 0x8000) hdr += 4;
        if (f.length < hdr + 8 + 95) continue;
        if (!(f[hdr] === 0xaa && f[hdr + 1] === 0xaa && f[hdr + 2] === 0x03 && f[hdr + 3] === 0 && f[hdr + 4] === 0 && f[hdr + 5] === 0)) continue;
        if (u16be(f, hdr + 6) !== 0x888e) continue;
        var bssid2, sta;
        if (d.tods && !d.fromds) { bssid2 = macBytes(f, 4); sta = macBytes(f, 10); }
        else if (!d.tods && d.fromds) { bssid2 = macBytes(f, 10); sta = macBytes(f, 4); }
        else continue;
        var e = parseEapol(f.subarray(hdr + 8));
        if (!e || e.keyVer === 0 || e.error) continue;
        var n2 = getNet(bssid2);
        n2.frames++;
        n2.privacy = true;
        if (e.ack && !e.mic && !e.request) {
          if (!n2.m1.some(function (x) { return x.sta === sta && x.nonceHex === e.nonceHex; })) {
            n2.m1.push({ sta: sta, nonceHex: e.nonceHex });
          }
          if (e.pmkidHex) {
            if (!n2.pmkids.some(function (x) { return x.pmkidHex === e.pmkidHex && x.sta === sta; })) {
              n2.pmkids.push({ bssid: bssid2, sta: sta, pmkidHex: e.pmkidHex });
            }
          }
        } else if (!e.ack && e.mic && !e.request) {
          if (!n2.m2.some(function (x) { return x.sta === sta && x.micHex === e.micHex && x.snonceHex === e.nonceHex; })) {
            n2.m2.push({ sta: sta, snonceHex: e.nonceHex, micHex: e.micHex, eapolHex: e.eapolHex, keyVer: e.keyVer });
          }
        }
      }
    }
    var list = order.map(function (b) {
      var n = nets[b];
      var hashes = [], notes = [];
      n.pmkids.forEach(function (p) {
        hashes.push({ type: 'pmkid', label: 'PMKID', bssid: p.bssid, sta: p.sta, pmkidHex: p.pmkidHex });
      });
      n.m2.forEach(function (m) {
        var m1 = n.m1.filter(function (x) { return x.sta === m.sta; })[0] || (n.m1.length === 1 ? n.m1[0] : null);
        if (!m1) { notes.push('Есть M2 без M1 — не хватает ANonce для проверки MIC.'); return; }
        if (m.keyVer !== 2) notes.push('Рукопожатие с Key Descriptor Version ' + m.keyVer + ' (AES-CMAC) — проверка в браузере не поддерживается, используйте экспорт hc22000.');
        hashes.push({
          type: 'hs', label: 'M1+M2 рукопожатие', bssid: n.bssid, sta: m.sta,
          anonceHex: m1.nonceHex, snonceHex: m.snonceHex, micHex: m.micHex,
          eapolHex: m.eapolHex, keyVer: m.keyVer,
        });
      });
      if (n.m1.length && !n.m2.length) notes.push('Есть M1, но нет M2 (ответа клиента) — рукопожатие неполное.');
      var crypto = n.rsn ? (n.rsn.sae && !n.rsn.psk ? 'WPA3' : (n.rsn.enterprise ? 'WPA2-Enterprise' : (n.rsn.pskSha256 ? 'WPA2-PSK-SHA256' : 'WPA2-PSK'))) : (n.privacy ? 'WEP/скрыто' : 'Открытая');
      return {
        bssid: n.bssid, ssid: n.ssid || '(скрыт)', ssidHex: n.ssid ? hex(TE.encode(n.ssid)) : '',
        channel: n.channel, privacy: n.privacy, wps: n.wps, wpa3: n.wpa3, crypto: crypto,
        pmkid: n.pmkids.length > 0, handshake: n.m2.length > 0, m1Only: n.m1.length > 0 && n.m2.length === 0,
        hashes: hashes, notes: notes, frames: n.frames,
      };
    });
    list.sort(function (a, b) { return (b.hashes.length - a.hashes.length) || a.bssid.localeCompare(b.bssid); });
    return { linktype: pc.linktype, frames: pc.frames.length, networks: list };
  }

  // ---------- WPS PIN (портировано из wifit3/campaigns/wps/wps_algos.py, GPL-2.0) ----------
  function pinChecksum(pin) {
    var accum = 0, p = pin;
    while (p > 0) {
      accum += 3 * (p % 10); p = Math.floor(p / 10);
      accum += p % 10; p = Math.floor(p / 10);
    }
    return (10 - accum % 10) % 10;
  }
  function finalizePin(raw) {
    var seven = ((raw % 10000000) + 10000000) % 10000000;
    var s = String(seven);
    while (s.length < 7) s = '0' + s;
    return s + pinChecksum(seven);
  }
  var WPS_COMMON = ['12345670', '00000000', '12345678', '11111111', '20172527', '28296607', '88888888', '10000005'];
  function wpsAlgos(b) {
    var out = [];
    var nic = (b[3] << 16) | (b[4] << 8) | b[5];
    out.push(finalizePin(nic)); // zhao (ComputePIN NIC)
    out.push(finalizePin(((b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5]) & 0x0fffffff)); // computepin_28
    out.push(finalizePin((b[2] << 24) | (b[3] << 16) | (b[4] << 8) | b[5])); // computepin_32
    var airo = ((b[0] + b[1]) % 10) + ((b[5] + b[0]) % 10) * 10 + ((b[4] + b[5]) % 10) * 100 +
      ((b[3] + b[4]) % 10) * 1000 + ((b[2] + b[3]) % 10) * 10000 + ((b[1] + b[2]) % 10) * 100000 +
      ((b[0] + b[1]) % 10) * 1000000;
    out.push(finalizePin(airo)); // airocon
    function dlinkRaw(v) {
      var pin = (v ^ 0x55aa55);
      pin ^= ((pin & 0x0f) << 4) + ((pin & 0x0f) << 8) + ((pin & 0x0f) << 12) + ((pin & 0x0f) << 16) + ((pin & 0x0f) << 20);
      pin = pin % 10000000;
      if (pin < 1000000) pin += (pin % 9) * 1000000 + 1000000;
      return pin;
    }
    out.push(finalizePin(dlinkRaw(nic))); // dlink
    out.push(finalizePin(dlinkRaw((nic + 1) & 0xffffff))); // dlink1
    var s = 0, i;
    for (i = 1; i < 6; i++) s += b[i];
    var digits = '';
    for (i = 0; i < 7; i++) digits += String((b[i % 6] + b[5]) % (10 - (i + s) % 7));
    out.push(finalizePin(parseInt(digits, 10))); // asus
    out.push(finalizePin(b[3] * 10000 + b[4] * 100 + b[5])); // trendnet
    out.push(finalizePin((~nic) & 0xffffff)); // invnic
    return out;
  }
  var WPS_SSID_PATTERNS = [
    [/^WLAN_[0-9A-Fa-f]{4}$/, ['12345670', '11866428', '18836486', '88478760']],
    [/^JAZZTEL_[0-9A-Fa-f]{2,4}$/i, ['20329761', '12345670']],
    [/^MOVISTAR_[0-9A-Fa-f]{4}$/i, ['12345670', '71537573']],
    [/^Dlink_[0-9A-Fa-f]{4}$/i, ['20172527', '21464065']],
    [/^Vodafone[0-9A-Fa-f]{4}$/i, ['71537573', '12345670']],
    [/^Orange-[0-9A-Fa-f]{4}$/i, ['12345670']],
  ];
  var WPS_VENDOR_PINS = [
    ['comtrend', ['18811728', '20172527', '18836486', '49385052', '12715657']],
    ['adb', ['16538061', '88202907', '13409708', '47148826', '77828491']],
    ['netgear', ['12345670', '37380342', '42375852', '30022645', '49945386']],
    ['d-link', ['46264848', '20172527', '21464065', '68175542', '76229909']],
    ['dlink', ['46264848', '20172527', '21464065', '68175542', '76229909']],
    ['belkin', ['12885381', '25751118', '14989346', '53704825', '40770765']],
    ['tp-link', ['12345678', '61116597', '11997870', '41236079', '54080812']],
    ['huawei', ['12345670', '25905892', '12345678', '85275560', '24684323']],
    ['zyxel', ['11866428', '38163289', '15843128', '66202240']],
    ['linksys', ['70066647', '66026402', '04387411', '13317249']],
    ['tenda', ['40881768', '28818885', '01756401']],
  ];
  function wpsChecksumValid(pin) {
    pin = String(pin || '').replace(/\D/g, '');
    if (pin.length !== 8) return false;
    return pinChecksum(parseInt(pin.slice(0, 7), 10)) === parseInt(pin.charAt(7), 10);
  }
  function wpsPins(bssid, ssid, vendor) {
    var b = unhex(bssid);
    if (b.length !== 6) return [];
    var out = WPS_COMMON.slice();
    out = out.concat(wpsAlgos(b));
    if (ssid) {
      WPS_SSID_PATTERNS.forEach(function (row) { if (row[0].test(ssid)) out = out.concat(row[1]); });
    }
    if (vendor) {
      var v = String(vendor).toLowerCase();
      WPS_VENDOR_PINS.forEach(function (row) { if (v.indexOf(row[0]) >= 0) out = out.concat(row[1]); });
    }
    var seen = {};
    return out.filter(function (p) { var k = String(p); if (seen[k]) return false; seen[k] = true; return true; });
  }

  // ---------- Криптография WPA2-PSK ----------
  function subtle() {
    var c = (root && root.crypto && root.crypto.subtle) || (typeof crypto !== 'undefined' && crypto.subtle);
    if (!c) throw new Error('WebCrypto недоступен (нужен HTTPS или localhost)');
    return c;
  }
  async function hmacSha1(keyBytes, msgBytes) {
    var k = await subtle().importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    return new Uint8Array(await subtle().sign('HMAC', k, msgBytes));
  }
  async function derivePmk(pass, ssidBytes) {
    var k = await subtle().importKey('raw', TE.encode(pass), 'PBKDF2', false, ['deriveBits']);
    var bits = await subtle().deriveBits({ name: 'PBKDF2', salt: ssidBytes, iterations: 4096, hash: 'SHA-1' }, k, 256);
    return new Uint8Array(bits);
  }
  async function pmkMatchesPmkid(pmk, hash) {
    var out = await hmacSha1(pmk, concat(TE.encode('PMK Name'), unhex(hash.bssid), unhex(hash.sta)));
    return hex(out.subarray(0, 16)) === hash.pmkidHex;
  }
  async function pmkMatchesHandshake(pmk, hash) {
    var aa = unhex(hash.bssid), spa = unhex(hash.sta);
    var an = unhex(hash.anonceHex), sn = unhex(hash.snonceHex);
    var macs = cmpBytes(aa, spa) <= 0 ? concat(aa, spa) : concat(spa, aa);
    var nonces = cmpBytes(an, sn) <= 0 ? concat(an, sn) : concat(sn, an);
    var msg = concat(TE.encode('Pairwise key expansion'), new Uint8Array([0]), macs, nonces);
    var kck = (await hmacSha1(pmk, msg)).subarray(0, 16);
    var mic = (await hmacSha1(kck, unhex(hash.eapolHex))).subarray(0, 16);
    return hex(mic) === hash.micHex;
  }
  async function verifyPmkid(pass, hash, ssid) {
    return pmkMatchesPmkid(await derivePmk(pass, TE.encode(ssid)), hash);
  }
  async function verifyHandshake(pass, hash, ssid) {
    return pmkMatchesHandshake(await derivePmk(pass, TE.encode(ssid)), hash);
  }

  // ---------- Кандидаты и подбор ----------
  function pskValid(s) {
    if (typeof s !== 'string' || s.length < 8 || s.length > 63) return false;
    var n = TE.encode(s).length;
    return n >= 8 && n <= 63;
  }
  function buildWordlist(net, extraWords, dictionary, opts) {
    opts = opts || {};
    var out = [], seen = {};
    function add(w) {
      if (!pskValid(w)) return;
      var k = String(w);
      if (seen[k]) return;
      seen[k] = true; out.push(k);
    }
    (extraWords || []).forEach(add);
    (dictionary || []).forEach(add);
    var compact = String(net.bssid || '').replace(/:/g, '');
    if (compact) {
      [compact, compact.slice(-10), compact.slice(-8)].forEach(function (t) {
        add(t.toLowerCase()); add(t.toUpperCase());
      });
    }
    if (opts.wps !== false) {
      wpsPins(net.bssid, net.ssid).forEach(add);
    }
    if (opts.ssidVariants !== false && net.ssid && net.ssid !== '(скрыт)') {
      var ssid = net.ssid;
      var bases = [];
      [ssid, ssid.toLowerCase(), ssid.toUpperCase()].forEach(function (b) { if (bases.indexOf(b) < 0) bases.push(b); });
      var suffixes = ['', '123', '1234', '12345678', '!'];
      bases.forEach(function (b) { suffixes.forEach(function (s) { add(b + s); }); });
      var leetMap = { a: '4', e: '3', i: '1', o: '0', s: '5' };
      bases.forEach(function (b) {
        var single = [];
        for (var i = 0; i < b.length; i++) {
          var r = leetMap[b.charAt(i).toLowerCase()];
          if (r) single.push(b.slice(0, i) + r + b.slice(i + 1));
        }
        if (single.length) add(single[0]);
        var all = b.replace(/[aeios]/gi, function (ch) { return leetMap[ch.toLowerCase()]; });
        if (all !== b) {
          add(all);
          ['1', '123', '1234', '!'].forEach(function (s) { add(all + s); });
        }
        (single.length ? single : []).forEach(function (lb) { ['1', '123', '1234', '!'].forEach(function (s) { add(lb + s); }); });
      });
      var common = ['1', '12', '12345', '123456', '1234567', '0', '00', '000', '0000', '1111', '111111', '11111111',
        '66666666', '88888888', 'password', 'wifi', 'admin', 'home', '@', '#', '!!', '!123', '@123', '2024', '2025', '2026'];
      common.forEach(function (s) { bases.forEach(function (b) { add(b + s); }); });
      ['_', '-', '@'].forEach(function (sep) {
        ['123', '1234', '12345678', '!', '2024', '2025', '2026'].forEach(function (s) {
          bases.forEach(function (b) { add(b + sep + s); });
        });
      });
      if (opts.digits) {
        for (var n = 0; n < 10000; n++) add(ssid.toLowerCase() + n);
      }
    }
    return out;
  }

  async function crack(networks, words, hooks) {
    hooks = hooks || {};
    var groups = [];
    networks.forEach(function (net) {
      if (!net.ssid || net.ssid === '(скрыт)' || !net.ssidHex) return;
      var list = net.hashes.filter(function (h) { return h.type === 'pmkid' || (h.type === 'hs' && h.keyVer === 2); }).map(function (h) {
        return { net: net, hash: h, done: false };
      });
      if (list.length) groups.push({ net: net, ssidBytes: TE.encode(net.ssid), items: list });
    });
    var total = words.length;
    var found = [];
    var active = groups.filter(function (g) { return g.items.length; });
    var step = 6;
    for (var start = 0; start < total && active.length; start += step) {
      if (hooks.isStopped && hooks.isStopped()) break;
      var batch = words.slice(start, start + step);
      await Promise.all(batch.map(async function (pass) {
        for (var gi = 0; gi < active.length; gi++) {
          var g = active[gi];
          var pending = g.items.filter(function (it) { return !it.done; });
          if (!pending.length) continue;
          var pmk;
          try { pmk = await derivePmk(pass, g.ssidBytes); } catch (e) { throw e; }
          for (var k = 0; k < pending.length; k++) {
            var it = pending[k];
            var ok = false;
            if (it.hash.type === 'pmkid') ok = await pmkMatchesPmkid(pmk, it.hash);
            else ok = await pmkMatchesHandshake(pmk, it.hash);
            if (ok) {
              it.done = true;
              var res = { password: pass, type: it.hash.type, label: it.hash.label, ssid: g.net.ssid, bssid: g.net.bssid };
              found.push(res);
              if (hooks.onFound) hooks.onFound(res);
            }
          }
        }
      }));
      active = active.filter(function (g) { return g.items.some(function (it) { return !it.done; }); });
      if (hooks.onProgress) hooks.onProgress(Math.min(start + step, total), total);
    }
    return { found: found, tried: Math.min(total, words.length) };
  }

  function hc22000(networks) {
    var lines = [];
    (networks || []).forEach(function (net) {
      if (!net.ssidHex) return;
      net.hashes.forEach(function (h) {
        var ap = String(h.bssid).replace(/:/g, '').toLowerCase();
        var sta = String(h.sta).replace(/:/g, '').toLowerCase();
        if (h.type === 'pmkid' && h.pmkidHex) {
          lines.push('WPA*01*' + h.pmkidHex + '*' + ap + '*' + sta + '*' + net.ssidHex + '***');
        } else if (h.type === 'hs' && h.keyVer === 2 && h.micHex && h.eapolHex) {
          lines.push('WPA*02*' + h.micHex + '*' + ap + '*' + sta + '*' + net.ssidHex + '*' + h.anonceHex + '*' + h.eapolHex + '*00');
        }
      });
    });
    return lines.join('\n') + (lines.length ? '\n' : '');
  }

  return {
    analyzePcap: analyzePcap, readPcap: readPcap, wpsPins: wpsPins, wpsChecksumValid: wpsChecksumValid,
    pinChecksum: pinChecksum, buildWordlist: buildWordlist, crack: crack, hc22000: hc22000,
    verifyPmkid: verifyPmkid, verifyHandshake: verifyHandshake, derivePmk: derivePmk,
    hex: hex, unhex: unhex,
  };
});
