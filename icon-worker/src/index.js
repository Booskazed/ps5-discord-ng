// Game icon proxy for ps5-discord-ng Rich Presence.
//
// Consoles never call this Worker. The payload registers
// https://<worker>/icon/<TITLEID>.png with Discord's external-assets endpoint,
// and Discord's media proxy fetches it from here. The Worker looks the title up
// in the public PSN catalog and returns its square icon, so the console never
// contacts Sony. Responses are cached at the edge, so Sony is asked at most once
// per title per cache period.

const TITLE_RE = /^\/icon\/([A-Z]{4}\d{5})(?:\.png)?$/;
const CATALOG = "https://m.np.playstation.com/api/catalog/v2/titles/";
const IMAGE_HOST = "image.api.playstation.com";
const HIT_TTL = 30 * 24 * 3600; // 30 days
const MISS_TTL = 24 * 3600;     // retry unknown titles daily

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405 });
    }
    const url = new URL(request.url);
    const m = TITLE_RE.exec(url.pathname);
    if (!m) return new Response("Not found", { status: 404 });

    // Cache key ignores query strings so callers can't bypass the cache.
    const key = new Request(`${url.origin}/icon/${m[1]}.png`);
    const cache = caches.default;
    const cached = await cache.match(key);
    if (cached) return cached;

    const resp = await lookup(m[1]);
    ctx.waitUntil(cache.put(key, resp.clone()));
    return resp;
  },
};

async function lookup(tid) {
  const miss = () => new Response("No icon", {
    status: 404,
    headers: { "Cache-Control": `public, max-age=${MISS_TTL}` },
  });

  const cat = await fetch(`${CATALOG}${tid}_00/concepts/?age=99&country=US&language=en-US`);
  if (!cat.ok) return miss();
  let concepts;
  try { concepts = await cat.json(); } catch { return miss(); }
  const images = concepts?.[0]?.media?.images ?? [];
  const pick = images.find((i) => i.type === "MASTER") ??
               images.find((i) => i.type === "GAMEHUB_COVER_ART");
  if (!pick?.url) return miss();

  // Only ever proxy Sony's image CDN, never an arbitrary URL from the response.
  let img;
  try { img = new URL(pick.url); } catch { return miss(); }
  if (img.protocol !== "https:" || img.hostname !== IMAGE_HOST) return miss();
  img.search = "?w=512";

  const r = await fetch(img.toString());
  const type = r.headers.get("Content-Type") ?? "";
  if (!r.ok || !type.startsWith("image/")) return miss();
  return new Response(r.body, {
    headers: {
      "Content-Type": type,
      "Cache-Control": `public, max-age=${HIT_TTL}`,
    },
  });
}
