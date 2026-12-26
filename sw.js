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
