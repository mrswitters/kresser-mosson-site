# Kresser and Mosson family atlas

Private family history site. Static files are in `public/`. `functions/_middleware.js` asks for the family password on every request.

Cloudflare Pages settings: framework preset None, build command empty, build output directory `public`.
Variables (Settings, Variables and Secrets, encrypted): `SITE_PASSWORD` (required), `SITE_NAME` (optional), `SESSION_SECRET` (optional).
