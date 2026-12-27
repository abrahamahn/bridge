// Bridge G12 Mobile Approvals Service Worker
// - Privacy-first B4 empty wake push: push payloads carry zero amounts, URLs, or secrets.
// - Opens / focuses /mobile.html on notification tap so the operator reviews and signs with their P-256 key.
// - Never caches /api/* responses.

const CACHE_NAME = 'bridge-mobile-shell-v2';
const SHELL_ASSETS = ['/mobile.html', '/mobile.js', '/manifest.json', '/styles.css'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .catch(() => {})
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.pathname.startsWith('/api/')) {
    return;
  }
  event.respondWith(
    fetch(event.request)
      .then((resp) => {
        if (resp.ok && SHELL_ASSETS.includes(url.pathname)) {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then((c) => c.put(event.request, clone)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(event.request, { ignoreSearch: true })),
  );
});

self.addEventListener('push', (event) => {
  // B4: Empty wake notification only — never display untrusted push body text
  event.waitUntil(
    Promise.all([
      self.registration.showNotification('Bridge approval waiting', {
        body: 'Open Bridge to inspect and sign.',
        tag: 'bridge-approval-wake',
        renotify: true,
        requireInteraction: true,
        data: { url: '/mobile.html' },
      }),
      self.clients
        .matchAll({ type: 'window', includeUncontrolled: true })
        .then((clients) => {
          for (const client of clients) {
            if (client.url.includes('/mobile.html')) {
              client.postMessage({ type: 'bridge:refresh-approvals' });
            }
          }
        }),
    ]),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || '/mobile.html';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if (client.url.includes('/mobile.html') && 'focus' in client) {
          client.postMessage({ type: 'bridge:refresh-approvals' });
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    }),
  );
});
