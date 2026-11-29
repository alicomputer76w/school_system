// Service worker: makes the site installable as an app.
// Network first: the app always loads the newest version when online.
// Cache is used only when there is no internet. Data from Supabase is never cached.
const CACHE = "sps-shell-v1";
self.addEventListener("install", e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(["./index.html", "./config.js", "./icon-192.png", "./icon-512.png", "./manifest.json"])).catch(() => {}));
});
self.addEventListener("activate", e => { e.waitUntil(self.clients.claim()); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== self.location.origin) return; // Supabase and CDN calls go straight to the network
  e.respondWith(
    fetch(e.request).then(r => { const copy = r.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); return r; })
      .catch(() => caches.match(e.request))
  );
});
