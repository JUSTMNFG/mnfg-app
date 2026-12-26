(() => {
  'use strict';
  if (window.__MNFG_PRESENCE_HEARTBEAT__) return;
  window.__MNFG_PRESENCE_HEARTBEAT__ = true;

  const API = 'https://mnfg-app.onrender.com';
  let inFlight = false;
  let stopped = false;

  async function sendHeartbeat() {
    if (inFlight || stopped) return;
    inFlight = true;
    try {
      const response = await fetch(API + '/auth/heartbeat', {
        method: 'POST',
        credentials: 'include',
        cache: 'no-store',
        keepalive: true,
        headers: { Accept: 'application/json' }
      });
      if (response.status === 401 || response.status === 403) stopped = true;
    } catch (_) {
      // A missed heartbeat naturally makes this session appear offline
      // once its last successful heartbeat is older than 90 seconds.
    } finally {
      inFlight = false;
    }
  }

  sendHeartbeat();
  window.setInterval(sendHeartbeat, 30000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') sendHeartbeat();
  });
  window.addEventListener('pageshow', sendHeartbeat);
})();
