# Kresser and Mosson family atlas

Private family history site. Static files are in `public/`. `src/index.js` is a Cloudflare Worker that asks for the family password on every request and then serves the files.

Cloudflare (Workers, connected to this repository): build command empty, deploy command `npx wrangler deploy`. The Worker name is set in `wrangler.jsonc`.
Secrets (Settings, Variables and Secrets, type Secret): `SITE_PASSWORD` (required), `SESSION_SECRET` (optional). The password is never stored in this repository.
