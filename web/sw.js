// Service worker for installability only — no caching and no fetch handler
// (a pass-through fetch handler would only add latency). Push notifications
// will go here later.

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});
