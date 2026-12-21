// Service worker for installability and Android Web Share Target only.
// The fetch handler intercepts only POST /share-target and leaves every other
// request untouched so it adds no latency to normal browsing.

const SHARE_CACHE = "shellwalk-share";
const SHARE_INBOX = "/share-inbox/";

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "POST") return;
  if (new URL(request.url).pathname !== "/share-target") return;
  event.respondWith(handleShare(request));
});

async function handleShare(request) {
  const form = await request.formData();
  const files = form.getAll("files").filter((entry) => entry instanceof File);
  if (!files.length) return Response.redirect("/?share=empty", 303);

  // Drop anything left over from an earlier share that was never consumed.
  const cache = await caches.open(SHARE_CACHE);
  const oldKeys = await cache.keys();
  await Promise.all(oldKeys.map((key) => cache.delete(key)));
  await Promise.all(files.map((file, index) => cache.put(
    `${SHARE_INBOX}${index}`,
    new Response(file, {
      headers: {
        "Content-Type": file.type || "application/octet-stream",
        "X-Filename": encodeURIComponent(file.name),
      },
    }),
  )));
  return Response.redirect("/?share=1", 303);
}
