'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.join(__dirname, '..');
const locationStub = { href: 'http://127.0.0.1:8080/', origin: 'http://127.0.0.1:8080', hostname: '127.0.0.1', port: '8080', protocol: 'http:' };
const sandbox = {
  window: {}, document: { querySelector: () => null }, location: locationStub,
  performance: { now: () => 1000 }, navigator: {}, URL, URLSearchParams, TextEncoder, Blob,
  setTimeout, clearTimeout, console, Uint8Array, DataView, Promise, Date, Math, JSON,
  Object, Array, String, Number, RegExp, Error
};
sandbox.window.location = locationStub;
sandbox.window.URL = URL;
sandbox.window.fetch = function () { return Promise.reject(new Error('fetch not expected')); };
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(root, 'web/cap.js'), 'utf8'), sandbox);

const Cap = sandbox.window.NetToolsCap;
if (!Cap) throw new Error('NetToolsCap не определён');

Cap.frames.push(
  { id: 1, ts: 1766700000123, method: 'POST', host: 'speedtest-ru.ru', port: 443, tls: true, path: '/backend/site',
    url: 'https://speedtest-ru.ru/backend/site', reqHeaders: { 'content-type': 'application/json' },
    reqBody: '{"host":"example.com"}', reqBytes: 22, status: 200, statusText: 'OK', dur: 120, ttfb: 90,
    respHeaders: { 'content-type': 'application/json' }, respBody: '{"display":"example.com"}', respBytes: 25 },
  { id: 2, ts: 1766700000500, method: 'GET', host: 'check-host.net', port: 443, tls: true, path: '/nodes/hosts',
    url: 'https://check-host.net/nodes/hosts', reqHeaders: {}, reqBody: '', reqBytes: 0, status: 200, statusText: 'OK',
    dur: 60, ttfb: 50, respHeaders: { 'content-type': 'application/json' }, respBody: '{"nodes":{}}', respBytes: 12 },
  { id: 3, ts: 1766700001000, method: 'GET', host: 'down.example', port: 443, tls: true, path: '/',
    url: 'https://down.example/', reqHeaders: {}, reqBody: '', reqBytes: 0, status: 0, err: 'network',
    dur: 5, ttfb: 0, respHeaders: {}, respBody: '', respBytes: 0 }
);

const parts = Cap._buildPcap({ 'speedtest-ru.ru': '104.21.1.1', 'check-host.net': '172.67.2.2' });
const buf = Buffer.concat(parts.map((p) => Buffer.from(p)));

function assert(cond, msg) { if (!cond) throw new Error(msg); }
assert(buf.readUInt32LE(0) === 0xa1b2c3d4, 'неверный magic pcap');
assert(buf.readUInt32LE(20) === 101, 'неверный linktype (ожидался DLT_RAW=101)');
function csum(bytes) {
  let s = 0;
  for (let i = 0; i + 1 < bytes.length; i += 2) s += (bytes[i] << 8) | bytes[i + 1];
  if (bytes.length & 1) s += bytes[bytes.length - 1] << 8;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (~s) & 0xffff;
}
let off = 24, count = 0, reqs = 0, resps = 0;
while (off < buf.length) {
  assert(off + 16 <= buf.length, 'обрезанный заголовок записи');
  const incl = buf.readUInt32LE(off + 8);
  off += 16;
  const pkt = buf.subarray(off, off + incl);
  off += incl;
  assert(pkt.length === incl && incl >= 40, 'неверная длина пакета');
  const ihl = (pkt[0] & 0x0f) * 4;
  const total = (pkt[2] << 8) | pkt[3];
  assert(pkt[0] >> 4 === 4 && ihl === 20 && total === pkt.length, 'неверный IPv4-заголовок');
  assert(pkt[9] === 6, 'протокол не TCP');
  assert(csum(pkt.subarray(0, 20)) === 0, 'неверная контрольная сумма IPv4');
  const tcp = pkt.subarray(20);
  const doff = (tcp[12] >> 4) * 4;
  const pseudo = Buffer.concat([pkt.subarray(12, 20), Buffer.from([0, 6, (tcp.length >> 8) & 255, tcp.length & 255]), tcp]);
  assert(csum(pseudo) === 0, 'неверная контрольная сумма TCP');
  const payload = tcp.subarray(doff).toString('latin1');
  if (payload.startsWith('HTTP/1.1')) resps++; else if (/^(GET|POST|HEAD|PUT|DELETE) /.test(payload)) reqs++;
  count++;
}
assert(off === buf.length, 'хвост pcap не разобран');
assert(reqs === 3 && resps === 2, 'ожидалось 3 запроса и 2 ответа, получено ' + reqs + '/' + resps);
console.log('PCAP OK: ' + count + ' пакетов, ' + reqs + ' запросов, ' + resps + ' ответов, ' + buf.length + ' байт');
