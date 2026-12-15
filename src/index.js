// Shared-password gate for the whole site.
// Cloudflare Worker with static assets. Set SITE_PASSWORD (and optionally SESSION_SECRET) as secrets in the Worker's settings.
const COOKIE = "fam_session";
const MAX_AGE = 60 * 60 * 24 * 180; // 180 days

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function page(siteName, wrong, notice) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${siteName}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#ecf0ea;color:#1b2a3a;font-family:Georgia,serif}
form{background:#f8f6f0;border:1px solid #1b2a3a;padding:32px 30px;width:min(88vw,360px);box-shadow:5px 5px 0 #c9d2cf}
h1{font-size:1.5rem;margin:0 0 .4em}p{margin:0 0 1.1em;line-height:1.45}label{display:block;font:600 .8rem sans-serif;margin-bottom:6px}
input{width:100%;box-sizing:border-box;padding:11px;font-size:1rem;border:1px solid #1b2a3a;background:#fff}
button{margin-top:14px;width:100%;padding:11px;font:600 1rem sans-serif;background:#1b2a3a;color:#fff;border:0;cursor:pointer}
.err{color:#a83a2e;font:600 .85rem/1.4 sans-serif;margin:10px 0 0}.err.top{margin:0 0 14px;padding:9px 10px;border:1px solid #a83a2e;background:#fbeeea}
label.show{display:flex;align-items:center;gap:8px;font:400 .85rem sans-serif;margin:10px 0 0}label.show input{width:auto;padding:0}</style></head><body>
<form method="post" action="/__login"><h1>${siteName}</h1><p>This site is private to the family. Enter the family password to continue.</p>
${wrong ? '<p class="err top">That password is not correct. Tick “Show password” to check what was typed.</p>' : ""}${notice ? '<p class="err top">' + notice + '</p>' : ""}<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" autocapitalize="none" autocorrect="off" spellcheck="false" autofocus required>
<label class="show"><input type="checkbox" onchange="document.getElementById('p').type=this.checked?'text':'password'"> Show password</label>
<button type="submit">Open the site</button></form></body></html>`;
}

export default { async fetch(request, env) {
  const password = env.SITE_PASSWORD;
  const siteName = env.SITE_NAME || "Family history";
  const html = (body, status) => new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex, nofollow" } });
  if (!password) return html("<p>The site password has not been set yet.</p>", 503);
  const secret = env.SESSION_SECRET || password;
  const token = await hmac(secret, "family-session-v1:" + password);
  const url = new URL(request.url);

  if (url.pathname === "/__login" && request.method === "POST") {
    const form = await request.formData();
    const given = String(form.get("password") || "").trim();
    if (same(await hmac(secret, given), await hmac(secret, password))) {
      // A normal page, not a redirect: some phone browsers drop a cookie that arrives on a redirect.
      return new Response(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="0;url=/__check"><title>${siteName}</title></head><body style="font-family:Georgia,serif;background:#ecf0ea;padding:2em"><p>Opening the site… <a href="/__check">Continue</a></p><script>location.replace("/__check")</script></body></html>`, { status: 200, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex, nofollow", "set-cookie": `${COOKIE}=${token}; Path=/; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Lax` } });
    }
    return html(page(siteName, true), 401);
  }
  const cookie = request.headers.get("cookie") || "";
  const m = cookie.match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([a-f0-9]+)"));
  const signedIn = !!(m && same(m[1], token));
  if (url.pathname === "/__check") {
    // Reached only straight after a correct password. No cookie here means the browser did not keep it.
    if (signedIn) return new Response(null, { status: 303, headers: { location: "/", "cache-control": "no-store" } });
    return html(page(siteName, false, "The password was correct, but this browser did not save the sign-in. If you opened the link inside another app (mail, messages), open it in Safari or Chrome instead. Also check that cookies are not blocked in the browser’s settings."), 401);
  }
  if (signedIn) {
    const res = await env.ASSETS.fetch(request);
    const out = new Response(res.body, res);
    out.headers.set("x-robots-tag", "noindex, nofollow");
    return out;
  }
  return html(page(siteName, false), 401);
} };
