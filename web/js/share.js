// Read and clear files handed to the app by the service worker's share handler.

const SHARE_CACHE = "shellwalk-share";

function entryIndex(request) {
  const part = new URL(request.url).pathname.split("/").pop();
  const value = Number.parseInt(part, 10);
  return Number.isNaN(value) ? 0 : value;
}

export async function takeSharedFiles() {
  if (typeof caches === "undefined") return [];
  if (!await caches.has(SHARE_CACHE)) return [];

  const cache = await caches.open(SHARE_CACHE);
  const keys = (await cache.keys()).sort((a, b) => entryIndex(a) - entryIndex(b));
  const files = [];
  for (const key of keys) {
    const response = await cache.match(key);
    if (!response) continue;
    const blob = await response.blob();
    const rawName = response.headers.get("X-Filename") || "shared-file";
    let name;
    try {
      name = decodeURIComponent(rawName);
    } catch {
      name = rawName;
    }
    const type = response.headers.get("Content-Type") || blob.type || "application/octet-stream";
    files.push(new File([blob], name, { type }));
  }
  await caches.delete(SHARE_CACHE);
  return files;
}
