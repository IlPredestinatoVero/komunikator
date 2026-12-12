// Messaggio — service worker. Pozwala zainstalować stronę jako aplikację
// i pokazuje ostatnio zapisaną stronę, gdy nie ma internetu.
// Czatu (wiadomości, logowania) nie zapisuje: to zawsze idzie prosto do serwera.
const CACHE = "messaggio-v2";
const SHELL = ["/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", e => {
  const req = e.request;
  if (req.method !== "GET" || new URL(req.url).origin !== location.origin) return;
  if (req.mode === "navigate") {
    // najpierw sieć (zawsze najnowsza wersja), a bez internetu — zapisana kopia
    e.respondWith(fetch(req).then(res => {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put("/", copy));
      return res;
    }).catch(() => caches.match("/")));
    return;
  }
  if (SHELL.includes(new URL(req.url).pathname)) {
    e.respondWith(caches.match(req).then(hit => hit || fetch(req)));
  }
});

// kliknięcie w powiadomienie: pokaż Messaggio i otwórz właściwą rozmowę
self.addEventListener("notificationclick", e => {
  e.notification.close();
  const room = e.notification.data && e.notification.data.room;
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(list => {
    const client = list[0];
    if (client) { client.focus(); if (room) client.postMessage({ open: room }); return; }
    return self.clients.openWindow("/");
  }));
});
