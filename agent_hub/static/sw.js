// Agent Hub service worker: only lets the phone install the page as an app. No caching: every
// request goes to the hub (the data is live and access is checked on every request).
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});

// 12-19 Web Push: show the hub's notice; a tap opens (or focuses) the hub on that session.
self.addEventListener('push', (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) { d = { title: 'Agent Hub', body: e.data ? e.data.text() : '' }; }
  e.waitUntil(self.registration.showNotification(d.title || 'Agent Hub', {
    body: d.body || '', tag: d.tag || 'hub', renotify: true, icon: '/static/icon-192.png', badge: '/static/icon-192.png',
    data: { url: d.url || '/' } }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  const name = new URL(url, self.location.origin).searchParams.get('s');
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) {
      if (new URL(c.url).origin === self.location.origin) {
        await c.focus();
        if (name) c.postMessage({ open: name });
        return;
      }
    }
    await self.clients.openWindow(url);
  })());
});
