const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const PORT = Number(process.env.PORT || 8080);
const ROOT = path.join(__dirname, 'web');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

const ALLOWED_HOSTS = ['check-host.net', 'speedtest-ru.ru'];

function hostAllowed(hostname) {
  const h = String(hostname || '').toLowerCase();
  return ALLOWED_HOSTS.some((d) => h === d || h.endsWith('.' + d));
}

function send(res, code, type, body) {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-cache' });
  res.end(body);
}

function sendJson(res, obj) {
  send(res, 200, 'application/json; charset=utf-8', JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 1024 * 1024) { resolve(Buffer.alloc(0)); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', () => resolve(Buffer.alloc(0)));
  });
}

async function proxy(target, req, res) {
  let t;
  try {
    t = new URL(target);
  } catch (e) {
    return sendJson(res, { error: 'bad_url' });
  }
  if (t.protocol !== 'https:' || !hostAllowed(t.hostname)) {
    return sendJson(res, { error: 'host_not_allowed' });
  }
  const method = req.method === 'POST' ? 'POST' : 'GET';
  const body = method === 'POST' ? await readBody(req) : null;
  const headers = {
    'Accept': 'application/json',
    'User-Agent': 'NetTools Web/1.0'
  };
  if (method === 'POST') {
    headers['Content-Type'] = req.headers['content-type'] || 'application/json';
    headers['Content-Length'] = body.length;
  }
  const upReq = https.request(t, { method, headers, timeout: 40000 }, (up) => {
    const chunks = [];
    up.on('data', (c) => chunks.push(c));
    up.on('end', () => {
      res.writeHead(200, {
        'Content-Type': up.headers['content-type'] || 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store'
      });
      res.end(Buffer.concat(chunks));
    });
  });
  upReq.on('timeout', () => upReq.destroy());
  upReq.on('error', () => {
    if (!res.headersSent) sendJson(res, { error: 'network' });
    else res.end();
  });
  if (body && body.length) upReq.write(body);
  upReq.end();
}

const server = http.createServer((req, res) => {
  let u;
  try {
    u = new URL(req.url, 'http://localhost');
  } catch (e) {
    return send(res, 400, 'text/plain', 'bad request');
  }
  if (u.pathname === '/proxy') {
    return proxy(u.searchParams.get('url') || '', req, res).catch(() => {
      if (!res.headersSent) sendJson(res, { error: 'network' });
    });
  }
  if (u.pathname === '/health') {
    return send(res, 200, 'application/json', '{"ok":true}');
  }
  let p;
  try {
    p = decodeURIComponent(u.pathname);
  } catch (e) {
    return send(res, 400, 'text/plain', 'bad request');
  }
  if (p === '/') p = '/index.html';
  const file = path.normalize(path.join(ROOT, p));
  if (!file.startsWith(ROOT + path.sep) && file !== ROOT) {
    return send(res, 403, 'text/plain', 'forbidden');
  }
  fs.readFile(file, (err, data) => {
    if (err) return send(res, 404, 'text/plain', 'not found');
    send(res, 200, MIME[path.extname(file)] || 'application/octet-stream', data);
  });
});

server.listen(PORT, () => {
  console.log('NetTools: http://localhost:' + PORT);
  console.log('API-прокси: /proxy?url=... (check-host.net, speedtest-ru.ru)');
});
