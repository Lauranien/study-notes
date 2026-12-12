// Study Notes offline support: keeps the app and its PDF libraries on the device.
const V = 'sn-v1';
const SHELL = ['/', '/manifest.webmanifest', '/icon-v2-192.png', '/icon-v2-512.png', '/apple-touch-icon-v2.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET') return;
  if (url.origin === location.origin) {
    if (url.pathname.startsWith('/auth/')) return;           // sign-in: always live
    if (url.pathname === '/manifest.webmanifest') {           // app name/icon: newest when online
      e.respondWith(fetch(req).then(r => { const c = r.clone(); caches.open(V).then(x => x.put(req, c)); return r; }).catch(() => caches.match(req)));
      return;
    }
    if (req.mode === 'navigate' || url.pathname === '/' || url.pathname === '/index.html') {
      // App page: newest version when online, saved copy when offline.
      e.respondWith(fetch(req).then(r => { const c = r.clone(); caches.open(V).then(x => x.put('/', c)); return r; })
        .catch(() => caches.match('/')));
      return;
    }
    e.respondWith(caches.match(req).then(h => h || fetch(req).then(r => { if (r.ok) { const c = r.clone(); caches.open(V).then(x => x.put(req, c)); } return r; })));
    return;
  }
  // PDF libraries and fonts: keep a copy after the first download.
  if (url.hostname === 'cdnjs.cloudflare.com' || url.hostname === 'fonts.googleapis.com' || url.hostname === 'fonts.gstatic.com') {
    e.respondWith(caches.match(req).then(h => h || fetch(req).then(r => { if (r.ok || r.type === 'opaque') { const c = r.clone(); caches.open(V).then(x => x.put(req, c)); } return r; })));
  }
});
