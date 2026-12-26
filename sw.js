// Shared view of Trading Home: every file on this site except this one, the password page and salt.json is
// encrypted (AES-GCM). This worker sits between the page and the site: it turns each request the app makes
// (api/graph, api/day?d=..., mod/whatif/...) into the name of its encrypted file, fetches it, decrypts it with the
// key made from the password (kept in this browser only), and hands the plain file to the app. Nothing is sent anywhere.
const PLAIN = new Set(["", "index.html", "sw.js", "salt.json", "404.html", "robots.txt", "favicon.png", "icon_180.png"]);
const DROP = new Set(["t", "v", "refresh", "_"]);
let KEYS = null;

function idb() {
  return new Promise((ok, bad) => {
    const r = indexedDB.open("ait-share-v1", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("k");
    r.onsuccess = () => ok(r.result); r.onerror = () => bad(r.error);
  });
}
async function keys() {
  if (KEYS) return KEYS;
  const db = await idb();
  const raw = await new Promise((ok) => {
    const q = db.transaction("k").objectStore("k").get("raw");
    q.onsuccess = () => ok(q.result || null); q.onerror = () => ok(null);
  });
  if (!raw || !raw.aes || !raw.name) return null;
  // raw bytes, not CryptoKey objects: Safari cannot read stored CryptoKeys back inside a service worker
  KEYS = {
    aes: await crypto.subtle.importKey("raw", raw.aes, "AES-GCM", false, ["decrypt"]),
    name: await crypto.subtle.importKey("raw", raw.name, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
  };
  return KEYS;
}
function norm(url) {
  const scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin || !url.pathname.startsWith(scope.pathname)) return null;
  let p = url.pathname.slice(scope.pathname.length);
  try { p = decodeURIComponent(p); } catch (e) {}
  const q = [...url.searchParams.entries()].filter(([k]) => !DROP.has(k)).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return p + (q.length ? "?" + q.map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&") : "");
}
async function nameOf(k, key) {
  const sig = await crypto.subtle.sign("HMAC", k.name, new TextEncoder().encode("name:" + key));
  return [...new Uint8Array(sig)].slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join("") + ".bin";
}
async function open(k, buf) {
  const iv = buf.slice(0, 12), ct = buf.slice(12);
  const gz = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, k.aes, ct);
  const plain = await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
  const u = new Uint8Array(plain); const nl = u.indexOf(10);
  return { type: new TextDecoder().decode(u.slice(0, nl)), body: u.slice(nl + 1) };
}
const json = (o, code) => new Response(JSON.stringify(o), { status: code || 200, headers: { "Content-Type": "application/json" } });

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("message", (e) => { if (e.data === "forget") KEYS = null; });
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  const key = norm(url);
  if (key === null || PLAIN.has(key.split("?")[0]) || key.startsWith("d/")) return; // the site's own plain files
  e.respondWith((async () => {
    if (e.request.method !== "GET" && e.request.method !== "HEAD")
      return json({ ok: false, msg: "This is a view-only shared copy: tools, bets and questions don't run here." });
    const k = await keys();
    if (!k) return Response.redirect(self.registration.scope + "?locked=1", 302);
    const base = new URL(self.registration.scope);
    const r = await fetch(new URL("d/" + (await nameOf(k, key)), base), { cache: "no-cache" });
    if (!r.ok) return new Response("Not in the shared copy.", { status: 404, headers: { "Content-Type": "text/plain" } });
    try {
      const f = await open(k, await r.arrayBuffer());
      return new Response(f.body, { status: 200, headers: { "Content-Type": f.type, "Cache-Control": "no-store" } });
    } catch (err) {
      return Response.redirect(self.registration.scope + "?locked=1", 302); // password changed since this browser unlocked
    }
  })());
});
