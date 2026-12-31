const CACHE_NAME = 'supporthub-v4';
// Relative to where this worker lives: / on support.kronara.app, /support/ on
// dashboard.kronara.app.
const SCOPE = self.registration.scope;
const IN_DASHBOARD = new URL(SCOPE).pathname.startsWith('/support');
const at = (p) => new URL(p, SCOPE).href;
const STATIC_ASSETS = [at('./'), at('index.html'), at('manifest.json')];

self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(STATIC_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    )
  );
  self.clients.claim();
});

// ── Push ─────────────────────────────────────────────────────────────
//
// Support is answered only in this dashboard now, so a missed notification is
// a support request nobody has seen. The payload is JSON from the server; a
// push with an unreadable body still shows something rather than nothing,
// because a silent failure here is indistinguishable from no tickets.
self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { d = { body: e.data && e.data.text ? e.data.text() : '' }; }
  const title = d.title || 'Support Dashboard';
  e.waitUntil(
    self.registration.showNotification(title, {
      body: d.body || 'You have a new support message.',
      icon: at('icon-192.png'),
      badge: at('icon-192.png'),
      data: { url: openUrl(d) },
      // Collapses repeats from a burst into one entry rather than a stack of
      // near-identical notifications.
      // Team chat: one entry per conversation.
      tag: d.category === 'chat' && d.tab ? 'team-' + d.tab + '-' + Date.now() : d.category === 'chat' && d.convo ? 'team-chat-' + d.convo : 'support-ticket',
      renotify: true,
    })
  );
});

// Where a tap should land. In the Kronara dashboard, the matching menu item.
function openUrl(d) {
  // Team chat lives on the Kronara dashboard only.
  // Team board and Ideas (Jud, 2026-12-30): open that page instead.
  // Reminders (Jud, 2026-12-31): the Reminders page.
  if (d.category === 'chat' && (d.tab === 'teamboard' || d.tab === 'ideas' || d.tab === 'reminders')) return new URL('/#' + d.tab, IN_DASHBOARD ? SCOPE : 'https://dashboard.kronara.app/').href;
  if (d.category === 'chat') return new URL('/#teamchat' + (d.convo ? '?c=' + d.convo : ''), IN_DASHBOARD ? SCOPE : 'https://dashboard.kronara.app/').href;
  if (!IN_DASHBOARD) return d.url || '/';
  const tab = d.category === 'feature_request' ? 'requests' : 'tickets';
  return new URL('/#' + tab, SCOPE).href;
}

// Focus an already-open dashboard rather than opening a second copy of it.
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/';
  e.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
      // Only a whole window, never the support frame inside the Kronara
      // dashboard: sending that frame to '/' loaded the dashboard inside
      // itself (Jud 2026-12-23).
      // Same origin as where the tap goes only: a dashboard link from
      // support.kronara.app opens the dashboard, it doesn't take over the
      // support window.
      const target = new URL(url, self.location.origin);
      const top = list.filter(c => c.frameType !== 'nested' && 'focus' in c && new URL(c.url).origin === target.origin);
      const c = top.find(x => new URL(x.url).pathname === target.pathname) || top[0];
      if (!c) return clients.openWindow(target.href);
      // The dashboard window belongs to the dashboard's own worker, so
      // navigate() from this one fails there (a tap did nothing, Jud
      // 2026-12-31). Tell the page to go there itself (the dashboard listens
      // for kronara-open), and navigate too where this worker controls it.
      try { c.postMessage({ type: 'kronara-open', url: target.href }); } catch (_) {}
      if ('navigate' in c) c.navigate(target.href).catch(() => {});
      return c.focus();
    })
  );
});

self.addEventListener('fetch', e => {
  // Network-first for API calls, cache-first for static assets
  if (e.request.url.includes('/api/')) {
    e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
  } else {
    e.respondWith(
      fetch(e.request)
        .then(res => {
          const clone = res.clone();
          caches.open(CACHE_NAME).then(cache => cache.put(e.request, clone));
          return res;
        })
        .catch(() => caches.match(e.request))
    );
  }
});
