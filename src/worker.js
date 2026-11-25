// opensheaf/gh-auth: GitHub sign-in for browser pages.
//
// A page cannot finish GitHub's sign-in by itself: turning the code into a
// token needs the application's client secret, and GitHub's token endpoint
// does not answer cross-origin requests. This Worker does that one step and
// nothing else. It keeps no state beyond a short-lived cookie during the
// sign-in, and it stores and logs no tokens.
//
//   GET  /login?origin=<page origin>   start the sign-in (opened in a popup)
//   GET  /callback                     GitHub returns here; the token is
//                                      posted to the page that opened the popup
//   POST /refresh                      renew an expiring token (GitHub Apps)
//   POST /revoke                       revoke the user's tokens (sign-out)
//
// Settings (see wrangler.toml and README.md):
//   GITHUB_CLIENT_ID      variable
//   GITHUB_CLIENT_SECRET  secret
//   ALLOWED_ORIGINS       variable: origins allowed to receive tokens,
//                         separated by commas or spaces
//   SCOPE                 variable, optional: OAuth App scopes; leave unset
//                         for a GitHub App, whose permissions are its own

const GITHUB = "https://github.com";
const GITHUB_API = "https://api.github.com";
const COOKIE = "__Host-gh-auth";
const FLOW_SECONDS = 600;
const MESSAGE_TYPE = "opensheaf-gh-auth";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/login" && request.method === "GET")
        return await login(request, url, env);
      if (url.pathname === "/callback" && request.method === "GET")
        return await callback(request, url, env);
      if (url.pathname === "/refresh")
        return await refresh(request, env);
      if (url.pathname === "/revoke")
        return await revoke(request, env);
      if (url.pathname === "/" && request.method === "GET")
        return text("opensheaf/gh-auth: GitHub sign-in for OpenSheaf pages.\n" +
                    "See https://github.com/opensheaf/gh-auth\n");
      return text("Not found\n", 404);
    } catch (e) {
      return text("Internal error\n", 500);
    }
  },
};

// --- settings --------------------------------------------------------------

function allowedOrigins(env) {
  return new Set((env.ALLOWED_ORIGINS || "").split(/[\s,]+/).filter(Boolean));
}

// The allowed origin equal to the one given, taken from the list, or null.
// Answers name only origins from the list, never the text of a request.
function allowedOrigin(origin, env) {
  if (typeof origin !== "string") return null;
  for (const o of allowedOrigins(env)) if (o === origin) return o;
  return null;
}

function configured(env) {
  return Boolean(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET);
}

// --- /login ----------------------------------------------------------------

async function login(request, url, env) {
  if (!configured(env)) return text("Service not configured\n", 500);
  if (!navigation(request))
    return text("Open this address in a window, not in a frame or a script.\n", 403);
  const origin = allowedOrigin(url.searchParams.get("origin"), env);
  if (!origin) return text("This page is not allowed to sign in here.\n", 403);

  const state = randomString(32);
  const verifier = randomString(48);
  const challenge = base64url(await sha256(verifier));

  const authorize = new URL(GITHUB + "/login/oauth/authorize");
  authorize.searchParams.set("client_id", env.GITHUB_CLIENT_ID);
  authorize.searchParams.set("redirect_uri", url.origin + "/callback");
  authorize.searchParams.set("state", state);
  authorize.searchParams.set("code_challenge", challenge);
  authorize.searchParams.set("code_challenge_method", "S256");
  authorize.searchParams.set("allow_signup", "true");
  if (env.SCOPE) authorize.searchParams.set("scope", env.SCOPE);

  const flow = await sealFlow(env, { state, verifier, origin,
                                     exp: now() + FLOW_SECONDS });
  return new Response(null, {
    status: 302,
    headers: {
      Location: authorize.toString(),
      "Set-Cookie": `${COOKIE}=${flow}; Path=/; Max-Age=${FLOW_SECONDS}; ` +
                    "HttpOnly; Secure; SameSite=Lax",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    },
  });
}

// --- /callback -------------------------------------------------------------

async function callback(request, url, env) {
  if (!configured(env)) return text("Service not configured\n", 500);
  const flow = await readFlow(request, env);
  // GitHub comes here after an installation of the app when the app asks
  // for authorisation during installation, or has this address as its
  // setup URL; no sign-in was started, so there is nothing to finish.
  if (!flow && url.searchParams.has("installation_id"))
    return text("The app is installed. Close this window and sign in " +
                "from the page you were using.\n");
  const origin = flow && allowedOrigin(flow.origin, env);
  if (!origin)
    return text("The sign-in expired or was started elsewhere. " +
                "Close this window and try again.\n", 400);

  // From here on the result goes back to the page, which may show it.
  const reply = (message) => resultPage(origin, message);

  const state = url.searchParams.get("state");
  if (!state || !timingSafeEqual(state, flow.state))
    return reply({ error: "state_mismatch",
                   error_description: "The sign-in could not be verified." });

  const error = url.searchParams.get("error");
  if (error)
    return reply({ error,
                   error_description: url.searchParams.get("error_description") || "" });

  const code = url.searchParams.get("code");
  if (!code)
    return reply({ error: "no_code", error_description: "GitHub returned no code." });

  const result = await tokenRequest(env, {
    code,
    redirect_uri: url.origin + "/callback",
    code_verifier: flow.verifier,
  });
  return reply(result);
}

// /login must be opened as a top-level window (the popup). Browsers say how
// a request was made in the Sec-Fetch-* headers; when they are present they
// must describe a navigation to a document, which refuses /login in a frame
// (Sec-Fetch-Dest: iframe) or from a script (Sec-Fetch-Mode: cors or
// no-cors). Browsers that send no such headers (Safari before 16.4, other
// old browsers) are let through: refusing them would lock their users out,
// and the other checks (the origin list, the cookie, state, PKCE, and
// postMessage restricted to the page's origin) do not depend on these
// headers. A client other than a browser can send any headers it likes, so
// they are no defence against it, and are not meant to be.
function navigation(request) {
  const mode = request.headers.get("Sec-Fetch-Mode");
  const dest = request.headers.get("Sec-Fetch-Dest");
  return (mode === null || mode === "navigate") &&
         (dest === null || dest === "document");
}

// The flow cookie holds state, the PKCE verifier, the page's origin and an
// expiry time, signed with HMAC-SHA256 under a key derived from the client
// secret (HKDF), so that the service reads back only cookies it wrote, and
// not after they expire, whatever the browser does with Max-Age. A change of
// the client secret ends the sign-ins in progress, which is harmless.
async function flowKey(env) {
  const secret = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(env.GITHUB_CLIENT_SECRET), "HKDF", false,
    ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
      info: new TextEncoder().encode("opensheaf-gh-auth flow cookie") },
    secret, { name: "HMAC", hash: "SHA-256", length: 256 }, false,
    ["sign", "verify"]);
}

async function sealFlow(env, flow) {
  const payload = base64url(new TextEncoder().encode(JSON.stringify(flow)));
  const mac = await crypto.subtle.sign("HMAC", await flowKey(env),
                                       new TextEncoder().encode(payload));
  return payload + "." + base64url(new Uint8Array(mac));
}

async function readFlow(request, env) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name !== COOKIE) continue;
    try {
      const [payload, mac, extra] = rest.join("=").split(".");
      if (!payload || !mac || extra !== undefined) continue;
      if (!await crypto.subtle.verify("HMAC", await flowKey(env), fromBase64url(mac),
                                      new TextEncoder().encode(payload)))
        continue;
      const flow = JSON.parse(new TextDecoder().decode(fromBase64url(payload)));
      if (typeof flow.state === "string" && typeof flow.verifier === "string" &&
          typeof flow.origin === "string" && typeof flow.exp === "number" &&
          flow.exp > now())
        return flow;
    } catch (e) { /* ignore a malformed cookie */ }
  }
  return null;
}

// The page posts the result to the window that opened it, but only if that
// window is at the origin named when the sign-in started: postMessage with a
// target origin drops the message otherwise.
function resultPage(origin, message) {
  const nonce = randomString(16);
  const data = JSON.stringify({ type: MESSAGE_TYPE, ...message })
    .replace(/</g, "\\u003c");
  const target = JSON.stringify(origin).replace(/</g, "\\u003c");
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GitHub sign-in</title></head>
<body><p id="m">Finishing the sign-in...</p>
<script nonce="${nonce}">
(function () {
  var data = ${data}, target = ${target};
  var m = document.getElementById("m");
  if (window.opener) {
    window.opener.postMessage(data, target);
    m.textContent = data.error ? "Sign-in failed: " + (data.error_description || data.error)
                               : "Signed in. You can close this window.";
    if (!data.error) window.close();
  } else {
    m.textContent = "The page that started the sign-in is no longer open. Close this window and try again.";
  }
})();
</script></body></html>
`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy":
        `default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; ` +
        "form-action 'none'; frame-ancestors 'none'",
      "Set-Cookie": `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

// --- /refresh --------------------------------------------------------------

// /refresh and /revoke take cross-origin POST requests from the pages of
// ALLOWED_ORIGINS. The check rests on the Origin header alone, which
// browsers set and pages cannot change; it keeps other pages from using the
// service, but not a program outside a browser, which can send any Origin.
// Returns { response } to send at once, or { cors, body } to go on with.
async function crossOrigin(request, env) {
  const origin = allowedOrigin(request.headers.get("Origin"), env);
  if (!origin) return { response: text("Origin not allowed\n", 403) };
  const cors = {
    "Access-Control-Allow-Origin": origin,
    "Vary": "Origin",
  };
  if (request.method === "OPTIONS")
    return { response: new Response(null, {
      status: 204,
      headers: { ...cors,
                 "Access-Control-Allow-Methods": "POST",
                 "Access-Control-Allow-Headers": "Content-Type",
                 "Access-Control-Max-Age": "86400" },
    }) };
  if (request.method !== "POST")
    return { response: text("Method not allowed\n", 405, cors) };
  if (!configured(env))
    return { response: json({ error: "not_configured" }, 500, cors) };
  let body;
  try { body = await request.json(); } catch (e) { body = null; }
  if (!body || typeof body !== "object" || Array.isArray(body))
    return { response: json({ error: "invalid_request",
                              error_description: "The body is not a JSON object." },
                            400, cors) };
  return { cors, body };
}

async function refresh(request, env) {
  const { response, cors, body } = await crossOrigin(request, env);
  if (response) return response;
  const token = body.refresh_token;
  if (typeof token !== "string" || !token)
    return json({ error: "invalid_request",
                  error_description: "refresh_token is missing." }, 400, cors);

  const result = await tokenRequest(env, {
    grant_type: "refresh_token",
    refresh_token: token,
  });
  return json(result, result.error ? 400 : 200, cors);
}

// --- /revoke ---------------------------------------------------------------

// Signs the user out at GitHub: body { access_token?, refresh_token? }, at
// least one of them. The service deletes the user's authorisation of the
// application (DELETE /applications/{client_id}/grant), which removes every
// token of the application for that user, refresh tokens included, and not
// only the one given (DELETE .../token removes the access token and is not
// documented to end its refresh token, and GitHub documents no way to
// revoke a refresh token by itself). The user
// is then signed out of the application everywhere, and GitHub asks for the
// authorisation again at the next sign-in; the installation of the app on
// their repositories stays. Both endpoints take an access token only, so a
// refresh token alone (or with an expired access token) is first exchanged
// for a fresh access token, which also ends the old pair.
//
// 204 once no token given is valid any longer, including when GitHub says
// they were invalid already; 400 for a malformed body; 403 for an origin
// not in the list; 502 with { error, error_description } when GitHub could
// not be reached or answered otherwise, in which case the tokens may still
// be valid.
async function revoke(request, env) {
  const { response, cors, body } = await crossOrigin(request, env);
  if (response) return response;
  const access = body.access_token, refreshToken = body.refresh_token;
  const given = (t) => typeof t === "string" && t !== "";
  const badType = (t) => t !== undefined && t !== null && !given(t);
  if ((!given(access) && !given(refreshToken)) || badType(access) ||
      badType(refreshToken))
    return json({ error: "invalid_request",
                  error_description: "access_token or refresh_token is missing." },
                400, cors);
  const done = () => new Response(null, { status: 204, headers: {
    ...cors, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
  const failed = (e) => json(e, 502, cors);

  if (given(access)) {
    const r = await deleteGrant(env, access);
    if (r.error) return failed(r);
    if (r.revoked || !given(refreshToken)) return done();
  }
  // The access token was missing or no longer valid: use the refresh token.
  const t = await tokenRequest(env, { grant_type: "refresh_token",
                                      refresh_token: refreshToken });
  if (t.error === "github_unreachable" || t.error === "github_error")
    return failed(t);
  if (t.error) return done();         // the refresh token is no longer valid
  const r = await deleteGrant(env, t.access_token);
  return r.error ? failed(r) : done();
}

// DELETE /applications/{client_id}/grant, with the client ID and secret.
// Returns { revoked: true } (204), { revoked: false } when GitHub does not
// know the token (404, 422), or { error, error_description }.
async function deleteGrant(env, accessToken) {
  let response;
  try {
    response = await fetch(GITHUB_API + "/applications/" +
                           encodeURIComponent(env.GITHUB_CLIENT_ID) + "/grant", {
      method: "DELETE",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: "Basic " + btoa(env.GITHUB_CLIENT_ID + ":" +
                                       env.GITHUB_CLIENT_SECRET),
        "Content-Type": "application/json",
        "User-Agent": "opensheaf-gh-auth",
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: JSON.stringify({ access_token: accessToken }),
    });
  } catch (e) {
    return { error: "github_unreachable", error_description: "GitHub could not be reached." };
  }
  if (response.status === 204) return { revoked: true };
  if (response.status === 404 || response.status === 422) return { revoked: false };
  return { error: "github_error",
           error_description: `GitHub answered with status ${response.status}.` };
}

// --- GitHub's token endpoint -----------------------------------------------

// Returns the fields a page needs, or { error, error_description }.
async function tokenRequest(env, params) {
  const body = new URLSearchParams({
    client_id: env.GITHUB_CLIENT_ID,
    client_secret: env.GITHUB_CLIENT_SECRET,
    ...params,
  });
  let response;
  try {
    response = await fetch(GITHUB + "/login/oauth/access_token", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "opensheaf-gh-auth",
      },
      body,
    });
  } catch (e) {
    return { error: "github_unreachable", error_description: "GitHub could not be reached." };
  }
  let data;
  try { data = await response.json(); } catch (e) { data = null; }
  if (!response.ok || !data)
    return { error: "github_error",
             error_description: `GitHub answered with status ${response.status}.` };
  if (data.error || !data.access_token)
    return { error: String(data.error || "no_token"),
             error_description: String(data.error_description || "") };

  const out = { access_token: data.access_token,
                token_type: data.token_type || "bearer" };
  for (const k of ["scope", "expires_in", "refresh_token",
                   "refresh_token_expires_in"])
    if (data[k] !== undefined && data[k] !== "") out[k] = data[k];
  for (const k of ["expires_in", "refresh_token_expires_in"])
    if (out[k] !== undefined) out[k] = Number(out[k]);
  return out;
}

// --- helpers ---------------------------------------------------------------

function text(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8",
               "Cache-Control": "no-store",
               "X-Content-Type-Options": "nosniff", ...headers },
  });
}

function json(value, status = 200, headers = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json",
               "Cache-Control": "no-store",
               "X-Content-Type-Options": "nosniff", ...headers },
  });
}

function now() {
  return Math.floor(Date.now() / 1000);
}

function randomString(bytes) {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function sha256(s) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256",
                                                   new TextEncoder().encode(s)));
}

function base64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
