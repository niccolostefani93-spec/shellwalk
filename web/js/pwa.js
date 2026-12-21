// Register the root service worker when allowed by the browser.
// Lives in its own module because app.js declares `let navigator = null;`
// which shadows window.navigator inside that file. Over plain HTTP on the
// LAN `window.isSecureContext` is false, so this is a no-op there.

if ("serviceWorker" in window.navigator && window.isSecureContext) {
  window.navigator.serviceWorker.register("/sw.js").catch(() => {});
}
