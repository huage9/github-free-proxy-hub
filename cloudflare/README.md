# Cloudflare direct subscription mirror

The Worker in `worker.js` fetches the public GitHub Pages JSON from Cloudflare's edge and serves it from a Cloudflare Worker URL. This can avoid requiring the client to connect to GitHub directly.

## Deploy
1. Sign in to Cloudflare Dashboard.
2. Open **Workers & Pages** → **Create** → **Create Worker**.
3. Paste the contents of `worker.js` into the editor and deploy.
4. In the Worker settings, enable its `workers.dev` route (or add a custom domain).
5. Use `https://YOUR-WORKER.YOUR-SUBDOMAIN.workers.dev/sing-box-china-mobile.json` as the subscription URL.

The actual Worker URL is assigned by Cloudflare and cannot be predicted from this repository. A custom domain is optional. Do not put Cloudflare API tokens in this repository.

The Worker is a cache/proxy for the subscription file, not a proxy node. It does not change node availability or guarantee that every node works on Guangzhou China Mobile.
