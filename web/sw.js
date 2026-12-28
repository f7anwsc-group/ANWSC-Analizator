const CACHE = 'nettools-v14';
const SHELL = ['./', './index.html', './styles.css', './errors.js', './sound.js', './diag.js', './cap.js', './capui.js', './net.js', './wifi.js', './wifiui.js', './vpn.js', './outage.js', './api.js', './server.js', './wordlists/default.txt', './app.js', './settings.js', './manifest.webmanifest', './icons/icon.svg', './icons/icon-192.png', './icons/icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.includes('/proxy') || url.pathname.includes('/scan') || url.pathname.includes('/resolve') || url.pathname.includes('/cve') || url.pathname.includes('/wifi/') || url.pathname.includes('/outage') || url.pathname.startsWith('/vpn') || url.pathname === '/ai' || url.pathname.startsWith('/ai/')) return;
  e.respondWith(
    fetch(req).then((res) => {
      if (res && res.status === 200 && res.type === 'basic') {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy));
      }
      return res;
    }).catch(() => caches.match(req).then((hit) => hit || caches.match('./index.html')))
  );
});
