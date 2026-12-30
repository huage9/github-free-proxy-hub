// Cloudflare Worker: direct-access mirror for the GitHub Pages subscription.
// Deploy this file as a Worker, then use its workers.dev URL (or bind your own domain).
const ORIGIN = "https://huage9.github.io";
const PATH = "/github-free-proxy-hub/sing-box-china-mobile.json";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname !== "/" && url.pathname !== "/sing-box-china-mobile.json") {
      return new Response("Not found", { status: 404 });
    }
    const upstream = await fetch(ORIGIN + PATH, {
      headers: { "Accept": "application/json", "User-Agent": "proxy-subscription-mirror/1.0" },
      cf: { cacheTtl: 120, cacheEverything: true }
    });
    if (!upstream.ok) {
      return new Response("Upstream subscription temporarily unavailable", {
        status: 502, headers: { "Cache-Control": "no-store" }
      });
    }
    const body = await upstream.text();
    let parsed;
    try { parsed = JSON.parse(body); } catch {
      return new Response("Upstream returned invalid JSON", { status: 502 });
    }
    if (!parsed || !Array.isArray(parsed.outbounds)) {
      return new Response("Upstream JSON is not a sing-box subscription", { status: 502 });
    }
    return new Response(body, {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, max-age=120",
        "Access-Control-Allow-Origin": "*"
      }
    });
  }
};
