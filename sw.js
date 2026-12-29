const MNFG_STATIC_CACHE = 'mnfg-static-v4';
const MNFG_APP_SHELL = [
  './', './index.html', './home.html', './audio.html', './settings.html', './profile.html',
  './home-contacts.html', './notifications.html', './saved-items.html',
  './gallery.html', './online-gallery.html', './tourist.html',
  './login.html', './account-complete.html', './mnfg-cache.js',
  './central-notifications.js', './presence-heartbeat.js', './i18n.js',
  './manifest.webmanifest'
];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(MNFG_STATIC_CACHE);
    await Promise.allSettled(MNFG_APP_SHELL.map(async path => {
      const response = await fetch(path, { credentials: 'same-origin', cache: 'reload' });
      if (response.ok && response.type === 'basic') await cache.put(path, response);
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter(key => key.startsWith('mnfg-static-') && key !== MNFG_STATIC_CACHE).map(key => caches.delete(key)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET' || request.mode !== 'navigate') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  event.respondWith((async () => {
    const cache = await caches.open(MNFG_STATIC_CACHE);
    const cacheKey = url.pathname === '/' ? './' : url.pathname.slice(url.pathname.lastIndexOf('/') + 1) || './';
    const cached = await cache.match(cacheKey) || await cache.match('./' + cacheKey);
    const update = fetch(request).then(response => {
      if (response.ok && response.type === 'basic') {
        cache.put(cacheKey, response.clone()).catch(() => {});
      }
      return response;
    });
    if (cached) {
      event.waitUntil(update.catch(() => {}));
      return cached;
    }
    try { return await update; }
    catch (_) { return new Response('Offline — এই পেজটি এখনো ক্যাশে নেই।', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } }); }
  })());
});

self.addEventListener('push', event => {
  let payload = {};
  try { payload = event.data ? event.data.json() : {}; } catch (_) {}
  const title = payload.title || 'MNFG One Line';
  const tag = String(payload.tag || 'mnfg-notification');
  const options = {
    body: payload.body || 'আপনার নতুন আপডেট এসেছে।',
    tag,
    data: { url: payload.url || 'audio.html' },
    renotify: true,
    vibrate: [220, 120, 220, 520],
    requireInteraction: true
  };
  event.waitUntil((async () => {
    const openClients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const isCall = tag.startsWith('mnfg-call-');
    if (isCall) {
      const callId = tag.slice('mnfg-call-'.length);
      const audioClient = openClients.find(client => {
        try {
          const path = new URL(client.url).pathname;
          return path.endsWith('/audio.html') &&
            client.visibilityState === 'visible' && client.focused;
        } catch (_) {
          return false;
        }
      });
      if (audioClient) {
        audioClient.postMessage({ type: 'mnfg-push', payload });
        return;
      }
      const target = new URL('audio.html', self.registration.scope);
      if (callId) target.searchParams.set('call_id', callId);
      options.data.url = target.href;
      await self.registration.showNotification(title, options);
      return;
    }
    const focused = openClients.find(client => client.focused);
    if (focused) {
      focused.postMessage({ type: 'mnfg-push', payload });
      return;
    }
    await self.registration.showNotification(title, options);
  })());
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || 'audio.html', self.registration.scope).href;
  event.waitUntil((async () => {
    const clientsList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const audioClient = clientsList.find(client => {
      try { return new URL(client.url).pathname.endsWith('/audio.html'); }
      catch (_) { return false; }
    });
    const client = audioClient || clientsList[0];
    if (client && 'focus' in client) {
      await client.focus();
      if ('navigate' in client) await client.navigate(target);
      return;
    }
    if (self.clients.openWindow) await self.clients.openWindow(target);
  })());
});
