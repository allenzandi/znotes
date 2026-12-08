/* zNOTES service worker: keeps the app working offline and serves photos/videos stored in OneDrive. */
const VERSION = 'znotes-app-v1';
const BLOBS = 'znotes-blobs';
const CDN = 'znotes-cdn';
const SHELL = ['./', './index.html', './cloud.js', './manifest.webmanifest', './icon-192.png', './icon-512.png', './apple-touch-icon.png', './favicon.png'];
const CDN_HOSTS = ['fonts.googleapis.com', 'fonts.gstatic.com', 'cdnjs.cloudflare.com', 'cdn.jsdelivr.net'];
const CDN_WARM = [
  'https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js',
  'https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js'
];

self.addEventListener('install', e => {
  e.waitUntil((async () => {
    const c = await caches.open(VERSION);
    await c.addAll(SHELL);
    try { const k = await caches.open(CDN); await Promise.all(CDN_WARM.map(u => fetch(u, { mode: 'cors' }).then(r => r.ok && k.put(u, r)).catch(() => {}))); } catch (er) {}
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (![VERSION, BLOBS, CDN].includes(k)) await caches.delete(k);
    await self.clients.claim();
  })());
});

function askPage(client, id) {
  return new Promise(res => {
    const ch = new MessageChannel();
    const t = setTimeout(() => res(false), 45000);
    ch.port1.onmessage = e => { clearTimeout(t); res(!!e.data); };
    try { client.postMessage({ t: 'blob', id }, [ch.port2]); } catch (er) { clearTimeout(t); res(false); }
  });
}

async function withRange(req, resp) {
  const h = req.headers.get('range');
  if (!h) return resp;
  const b = await resp.blob();
  const m = /bytes=(\d*)-(\d*)/.exec(h);
  let s = 0, e = b.size - 1;
  if (m) {
    if (m[1] === '' && m[2] !== '') { s = Math.max(0, b.size - +m[2]); }
    else { s = m[1] ? +m[1] : 0; if (m[2]) e = Math.min(+m[2], b.size - 1); }
  }
  return new Response(b.slice(s, e + 1), {
    status: 206,
    headers: { 'Content-Type': resp.headers.get('Content-Type') || b.type, 'Content-Range': `bytes ${s}-${e}/${b.size}`, 'Content-Length': String(e - s + 1), 'Accept-Ranges': 'bytes' }
  });
}

async function blobResponse(req, url) {
  const key = url.origin + url.pathname;
  const c = await caches.open(BLOBS);
  let r = await c.match(key);
  if (!r) {
    const id = decodeURIComponent(url.pathname.slice('/_blob/'.length));
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) { if (await askPage(w, id)) { r = await c.match(key); if (r) break; } }
  }
  if (!r) return new Response('', { status: 404 });
  return withRange(req, r);
}

self.addEventListener('fetch', e => {
  const req = e.request;
  const url = new URL(req.url);
  if (url.origin === self.location.origin && url.pathname.startsWith('/_blob/')) { e.respondWith(blobResponse(req, url)); return; }
  if (req.method !== 'GET') return;

  if (CDN_HOSTS.includes(url.hostname)) {
    e.respondWith((async () => {
      const c = await caches.open(CDN);
      const hit = await c.match(req);
      if (hit) return hit;
      const r = await fetch(req);
      if (r.ok || r.type === 'opaque') c.put(req, r.clone()).catch(() => {});
      return r;
    })());
    return;
  }

  const scope = new URL(self.registration.scope);
  if (url.origin === scope.origin && url.pathname.startsWith(scope.pathname)) {
    e.respondWith((async () => {
      const c = await caches.open(VERSION);
      const net = fetch(req).then(r => { if (r.ok) c.put(req.mode === 'navigate' ? './index.html' : req, r.clone()).catch(() => {}); return r; });
      const slow = new Promise(res => setTimeout(() => res(null), 4000));
      try {
        const r = await Promise.race([net, slow]);
        if (r) return r;
      } catch (er) {}
      const cached = req.mode === 'navigate' ? await c.match('./index.html') : await c.match(req, { ignoreSearch: true });
      if (cached) return cached;
      return net;
    })());
  }
});
