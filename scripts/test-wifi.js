'use strict';
const fs = require('fs');
const path = require('path');
const W = require('../web/wifi.js');

const SSID = 'AnwscTestNet';
const PASS = 'CorrectHorse42';
const BSSID = '02:11:22:33:44:55';
const STA = '02:aa:bb:cc:dd:ee';
const ANONCE = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 1) & 255);
const SNONCE = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 3) & 255);

function le16(n) { return [n & 255, (n >> 8) & 255]; }
function le32(n) { return [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255]; }
function bytes(arr) { return Uint8Array.from(arr); }
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function mac(s) { return W.unhex(s); }
function radiotap(frame) { return concat(bytes([0, 0, 8, 0, 0, 0, 0, 0]), frame); }

function beacon() {
  const bssid = mac(BSSID);
  const ssid = new TextEncoder().encode(SSID);
  const rsn = bytes([1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0]);
  const tags = concat(
    bytes([0, ssid.length]), ssid,
    bytes([3, 1, 6]),
    bytes([48, rsn.length]), rsn,
    bytes([221, 8, 0x00, 0x50, 0xf2, 0x04, 0x10, 0x4a, 0x00, 0x01]),
  );
  const fixed = bytes([0, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0x11, 0x04]);
  const hdr = concat(
    bytes([0x80, 0x00, 0x00, 0x00]),
    bytes([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    bssid, bssid,
    bytes([0x10, 0x00]),
  );
  return radiotap(concat(hdr, fixed, tags));
}

function dataFrame(sta, bssid, payload) {
  const hdr = concat(
    bytes([0x08, 0x01]), // data, ToDS
    bytes([0x00, 0x00]),
    bssid, sta, bssid,
    bytes([0x20, 0x00]),
  );
  const llc = bytes([0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
  return radiotap(concat(hdr, llc, payload));
}

function keyDesc(keyInfo, nonce, mic, keyData) {
  const key = new Uint8Array(95 + keyData.length);
  key[0] = 2;
  key[1] = (keyInfo >> 8) & 255; key[2] = keyInfo & 255;
  key[3] = 0; key[4] = 16;
  key.fill(0, 5, 13); // replay
  key.set(nonce, 13);
  key.fill(0, 45, 77); // iv/rsc/keyid
  key.set(mic, 77);
  key[93] = (keyData.length >> 8) & 255; key[94] = keyData.length & 255;
  key.set(keyData, 95);
  return key;
}
function eapol(key) {
  return concat(bytes([2, 3]), le16(key.length), key);
}

async function build() {
  const ssidBytes = new TextEncoder().encode(SSID);
  const pmk = await W.derivePmk(PASS, ssidBytes);
  const subtle = globalThis.crypto.subtle;
  const hk = await subtle.importKey('raw', pmk, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const pmkid = new Uint8Array(await subtle.sign('HMAC', hk, concat(new TextEncoder().encode('PMK Name'), mac(BSSID), mac(STA)))).subarray(0, 16);
  const pmkidKde = concat(bytes([0xdd, 20, 0x00, 0x0f, 0xac, 0x04]), pmkid);
  const m1 = eapol(keyDesc(0x008a, ANONCE, new Uint8Array(16), pmkidKde));

  const m2KeyZero = keyDesc(0x010a, SNONCE, new Uint8Array(16), bytes([0xdd, 0x16, 0x00, 0x0f, 0xac, 0x04, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
  const m2Zero = eapol(m2KeyZero);
  const aa = mac(BSSID), spa = mac(STA);
  const cmp = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };
  const macs = cmp(aa, spa) <= 0 ? concat(aa, spa) : concat(spa, aa);
  const nonces = cmp(ANONCE, SNONCE) <= 0 ? concat(ANONCE, SNONCE) : concat(SNONCE, ANONCE);
  const msg = concat(new TextEncoder().encode('Pairwise key expansion'), new Uint8Array([0]), macs, nonces);
  const kck = new Uint8Array(await subtle.sign('HMAC', hk, msg)).subarray(0, 16);
  const kk = await subtle.importKey('raw', kck, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const mic = new Uint8Array(await subtle.sign('HMAC', kk, m2Zero)).subarray(0, 16);
  const m2 = new Uint8Array(m2Zero);
  m2.set(mic, 4 + 77);

  const frames = [beacon(), dataFrame(mac(STA), mac(BSSID), m1), dataFrame(mac(STA), mac(BSSID), m2)];
  const global = concat(bytes([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0]), bytes([127, 0, 0, 0]));
  const chunks = [global];
  frames.forEach((f, i) => {
    chunks.push(bytes(le32(1766700000 + i)), bytes(le32(0)), bytes(le32(f.length)), bytes(le32(f.length)), f);
  });
  return concat(...chunks);
}

(async () => {
  const pcap = await build();
  fs.writeFileSync('/tmp/wifi-test.pcap', pcap);
  const res = W.analyzePcap(pcap);
  if (res.networks.length !== 1) throw new Error('ожидалась 1 сеть, получено ' + res.networks.length);
  const net = res.networks[0];
  if (net.ssid !== SSID) throw new Error('SSID не распознан: ' + net.ssid);
  if (net.bssid !== BSSID) throw new Error('BSSID не распознан: ' + net.bssid);
  if (!net.pmkid || !net.handshake) throw new Error('не найдены PMKID/рукопожатие: ' + JSON.stringify({ pmkid: net.pmkid, hs: net.handshake, notes: net.notes }));
  if (net.hashes.length !== 2) throw new Error('ожидалось 2 хеша, получено ' + net.hashes.length);
  if (!net.wps) throw new Error('WPS не обнаружен');

  const bad = await W.verifyPmkid('WrongPassword1', net.hashes[0], SSID);
  if (bad) throw new Error('ложное совпадение PMKID');
  const hc = W.hc22000([net]);
  if (hc.split('\n').filter((l) => l.startsWith('WPA*01*')).length !== 1 || !hc.includes('WPA*02*')) throw new Error('hc22000 некорректен: ' + hc);

  const dict = ['12345678', 'password', 'qwerty12345'];
  const words = W.buildWordlist(net, ['SomeOtherPass1'], dict, { digits: false });
  if (!words.includes(PASS)) words.push(PASS);
  let found = null;
  const out = await W.crack([net], words, {
    onFound(r) { found = r; },
    onProgress(done, total) { process.stdout.write('\r  подбор: ' + done + '/' + total + '  '); },
  });
  process.stdout.write('\n');
  if (!found || found.password !== PASS) throw new Error('пароль не найден: ' + JSON.stringify(out));
  if (out.found.length !== 2) throw new Error('ожидалось совпадение и для PMKID, и для MIC, найдено ' + out.found.length);
  console.log('WIFI OK: сеть=' + net.ssid + ', хешей=' + net.hashes.length + ', пароль=' + found.password + ', слов=' + words.length);
})().catch((e) => { console.error('FAIL:', e.message); process.exit(1); });
