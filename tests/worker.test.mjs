// Tests of the Worker, run by Node's own test runner: node --test tests/*.test.mjs
// GitHub is replaced by a stub of fetch.

import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import worker from "../src/worker.js";

const SERVICE = "https://gh-auth.example.workers.dev";
const PAGE = "https://opensheaf.org";
const env = {
  GITHUB_CLIENT_ID: "Iv1.client",
  GITHUB_CLIENT_SECRET: "secret",
  ALLOWED_ORIGINS: "https://opensheaf.org, http://localhost:8000",
};

let calls;
let githubAnswer;
beforeEach(() => {
  calls = [];
  githubAnswer = () => Response.json({
    access_token: "ghu_token", token_type: "bearer", scope: "",
    expires_in: 28800, refresh_token: "ghr_refresh",
    refresh_token_expires_in: 15897600,
  });
  globalThis.fetch = async (url, init) => {
    const json = init.headers["Content-Type"] === "application/json";
    calls.push({ url: String(url), init,
                 body: json ? JSON.parse(init.body)
                            : Object.fromEntries(new URLSearchParams(String(init.body))) });
    return githubAnswer(String(url), init);
  };
});

const get = (path, headers = {}) =>
  worker.fetch(new Request(SERVICE + path, { headers }), env);

async function startLogin(origin = PAGE) {
  const r = await get("/login?origin=" + encodeURIComponent(origin));
  assert.equal(r.status, 302);
  const location = new URL(r.headers.get("Location"));
  const cookie = r.headers.get("Set-Cookie").split(";")[0];
  return { location, cookie, setCookie: r.headers.get("Set-Cookie") };
}

function postedMessage(html) {
  const m = html.match(/var data = (.*), target = (.*);\n/);
  return { data: JSON.parse(m[1]), target: JSON.parse(m[2]) };
}

test("login redirects to GitHub with state and PKCE", async () => {
  const { location, setCookie } = await startLogin();
  assert.equal(location.origin + location.pathname,
               "https://github.com/login/oauth/authorize");
  const p = location.searchParams;
  assert.equal(p.get("client_id"), "Iv1.client");
  assert.equal(p.get("redirect_uri"), SERVICE + "/callback");
  assert.equal(p.get("code_challenge_method"), "S256");
  assert.ok(p.get("state").length >= 40);
  assert.equal(p.get("scope"), null);
  assert.match(setCookie, /^__Host-gh-auth=/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Lax/);
});

test("login passes SCOPE for an OAuth App", async () => {
  const r = await worker.fetch(
    new Request(SERVICE + "/login?origin=" + encodeURIComponent(PAGE)),
    { ...env, SCOPE: "public_repo" });
  assert.equal(new URL(r.headers.get("Location")).searchParams.get("scope"),
               "public_repo");
});

test("login refuses origins not in the list", async () => {
  for (const o of ["https://evil.example", "https://opensheaf.org.evil.example",
                   "https://opensheaf.org/", ""]) {
    const r = await get("/login?origin=" + encodeURIComponent(o));
    assert.equal(r.status, 403, o);
  }
  assert.equal((await get("/login")).status, 403);
});

test("a refusal does not repeat the origin asked for", async () => {
  const r = await get("/login?origin=" + encodeURIComponent("https://evil.example/<b>"));
  assert.equal(r.status, 403);
  assert.doesNotMatch(await r.text(), /evil/);
  assert.equal(r.headers.get("X-Content-Type-Options"), "nosniff");
});

test("callback exchanges the code and posts the token to the page", async () => {
  const { location, cookie } = await startLogin();
  const state = location.searchParams.get("state");
  const r = await get(`/callback?code=abc&state=${state}`, { Cookie: cookie });
  assert.equal(r.status, 200);
  assert.match(r.headers.get("Set-Cookie"), /Max-Age=0/);
  assert.match(r.headers.get("Content-Security-Policy"), /default-src 'none'/);
  assert.equal(r.headers.get("Cache-Control"), "no-store");

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://github.com/login/oauth/access_token");
  const b = calls[0].body;
  assert.equal(b.code, "abc");
  assert.equal(b.client_secret, "secret");
  assert.equal(b.redirect_uri, SERVICE + "/callback");
  const challenge = createHash("sha256").update(b.code_verifier).digest("base64url");
  assert.equal(challenge, location.searchParams.get("code_challenge"));

  const { data, target } = postedMessage(await r.text());
  assert.equal(target, PAGE);
  assert.equal(data.type, "opensheaf-gh-auth");
  assert.equal(data.access_token, "ghu_token");
  assert.equal(data.refresh_token, "ghr_refresh");
  assert.equal(data.expires_in, 28800);
  assert.equal(data.scope, undefined);
});

test("callback without the cookie does not call GitHub", async () => {
  const { location } = await startLogin();
  const state = location.searchParams.get("state");
  const r = await get(`/callback?code=abc&state=${state}`);
  assert.equal(r.status, 400);
  assert.equal(calls.length, 0);
});

test("callback after an installation says so and does not call GitHub", async () => {
  const r = await get("/callback?code=abc&installation_id=42&setup_action=install");
  assert.equal(r.status, 200);
  assert.match(await r.text(), /The app is installed/);
  assert.equal(calls.length, 0);
});

test("callback refuses a cookie not signed by the service", async () => {
  const { location, cookie } = await startLogin("http://localhost:8000");
  const state = location.searchParams.get("state");
  const [name, value] = cookie.split("=");
  const [payload, mac] = value.split(".");
  // The same flow with another origin from the list, and the old signature.
  const flow = JSON.parse(Buffer.from(payload, "base64url").toString());
  const forged = Buffer.from(JSON.stringify({ ...flow, origin: PAGE }))
    .toString("base64url");
  for (const c of [`${name}=${forged}.${mac}`, `${name}=${forged}`,
                   `${name}=${payload}`, `${name}=${payload}.${mac}x`,
                   `${name}=${payload}.${mac}.${mac}`]) {
    const r = await get(`/callback?code=abc&state=${state}`, { Cookie: c });
    assert.equal(r.status, 400, c);
  }
  // A cookie signed under another client secret.
  const other = await worker.fetch(new Request(SERVICE + "/login?origin=" +
    encodeURIComponent(PAGE)), { ...env, GITHUB_CLIENT_SECRET: "other" });
  const s2 = new URL(other.headers.get("Location")).searchParams.get("state");
  const c2 = other.headers.get("Set-Cookie").split(";")[0];
  assert.equal((await get(`/callback?code=abc&state=${s2}`, { Cookie: c2 })).status, 400);
  assert.equal(calls.length, 0);
});

test("callback refuses an expired flow cookie", async () => {
  const { location, cookie } = await startLogin();
  const state = location.searchParams.get("state");
  const realNow = Date.now;
  Date.now = () => realNow() + 601 * 1000;
  try {
    const r = await get(`/callback?code=abc&state=${state}`, { Cookie: cookie });
    assert.equal(r.status, 400);
  } finally { Date.now = realNow; }
  assert.equal(calls.length, 0);
});

test("login accepts a navigation and browsers without Sec-Fetch headers", async () => {
  const path = "/login?origin=" + encodeURIComponent(PAGE);
  assert.equal((await get(path, { "Sec-Fetch-Mode": "navigate",
                                  "Sec-Fetch-Dest": "document",
                                  "Sec-Fetch-Site": "cross-site" })).status, 302);
  assert.equal((await get(path)).status, 302);
});

test("login refuses frames and scripts", async () => {
  const path = "/login?origin=" + encodeURIComponent(PAGE);
  for (const h of [{ "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe" },
                   { "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty" },
                   { "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image" },
                   { "Sec-Fetch-Mode": "cors" },
                   { "Sec-Fetch-Dest": "iframe" }]) {
    const r = await get(path, h);
    assert.equal(r.status, 403, JSON.stringify(h));
    assert.equal(r.headers.get("Set-Cookie"), null);
  }
});

test("callback with a wrong state does not call GitHub", async () => {
  const { cookie } = await startLogin();
  const r = await get(`/callback?code=abc&state=wrong`, { Cookie: cookie });
  assert.equal(postedMessage(await r.text()).data.error, "state_mismatch");
  assert.equal(calls.length, 0);
});

test("callback reports a refusal by the user", async () => {
  const { location, cookie } = await startLogin();
  const state = location.searchParams.get("state");
  const r = await get(`/callback?error=access_denied&state=${state}`,
                      { Cookie: cookie });
  assert.equal(postedMessage(await r.text()).data.error, "access_denied");
  assert.equal(calls.length, 0);
});

test("callback reports GitHub's errors without a token", async () => {
  githubAnswer = () => Response.json({ error: "bad_verification_code",
                                       error_description: "The code is wrong." });
  const { location, cookie } = await startLogin();
  const state = location.searchParams.get("state");
  const { data } = postedMessage(await (await get(
    `/callback?code=abc&state=${state}`, { Cookie: cookie })).text());
  assert.equal(data.error, "bad_verification_code");
  assert.equal(data.access_token, undefined);
});

test("the result page cannot be broken out of by GitHub's text", async () => {
  githubAnswer = () => Response.json({ error: "x",
                                       error_description: "</script><script>alert(1)" });
  const { location, cookie } = await startLogin();
  const state = location.searchParams.get("state");
  const html = await (await get(`/callback?code=abc&state=${state}`,
                                { Cookie: cookie })).text();
  assert.equal(html.match(/<\/script>/g).length, 1);
});

const post = (body, origin = PAGE, method = "POST", path = "/refresh") =>
  worker.fetch(new Request(SERVICE + path, {
    method, headers: { Origin: origin, "Content-Type": "application/json" },
    body: method === "POST" ? JSON.stringify(body) : undefined,
  }), env);

test("refresh renews a token for an allowed origin", async () => {
  const r = await post({ refresh_token: "ghr_old" });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), PAGE);
  const data = await r.json();
  assert.equal(data.access_token, "ghu_token");
  assert.equal(calls[0].body.grant_type, "refresh_token");
  assert.equal(calls[0].body.refresh_token, "ghr_old");
  assert.equal(calls[0].body.client_secret, "secret");
});

test("refresh answers the preflight", async () => {
  const r = await post(null, PAGE, "OPTIONS");
  assert.equal(r.status, 204);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), PAGE);
  assert.equal(r.headers.get("Access-Control-Allow-Methods"), "POST");
});

test("plain and JSON answers are not sniffed", async () => {
  for (const r of [await get("/"), await get("/nowhere"),
                   await post({ refresh_token: "x" }), await post({})])
    assert.equal(r.headers.get("X-Content-Type-Options"), "nosniff");
});

test("refresh names only an origin from the list", async () => {
  const r = await post({ refresh_token: "x" }, "https://evil.example");
  assert.equal(r.status, 403);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), null);
  assert.equal((await post(null, "null", "OPTIONS")).headers
                 .get("Access-Control-Allow-Origin"), null);
});

test("refresh refuses other origins and bad requests", async () => {
  assert.equal((await post({ refresh_token: "x" }, "https://evil.example")).status, 403);
  assert.equal((await post({})).status, 400);
  assert.equal(calls.length, 0);
  githubAnswer = () => Response.json({ error: "bad_refresh_token" });
  const r = await post({ refresh_token: "x" });
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error, "bad_refresh_token");
});

test("unconfigured service refuses to start", async () => {
  const r = await worker.fetch(
    new Request(SERVICE + "/login?origin=" + encodeURIComponent(PAGE)),
    { ALLOWED_ORIGINS: PAGE });
  assert.equal(r.status, 500);
});

const GRANT = "https://api.github.com/applications/Iv1.client/grant";
const TOKEN = "https://github.com/login/oauth/access_token";
const revoke = (body, origin = PAGE, method = "POST") =>
  post(body, origin, method, "/revoke");

// GitHub as a stub: the grant endpoint answers grantStatus(token); the token
// endpoint renews any refresh token in `live`.
function stubRevocation(grantStatus, live = ["ghr_live"]) {
  githubAnswer = (url, init) => {
    if (url === GRANT) {
      const token = JSON.parse(init.body).access_token;
      return new Response(null, { status: grantStatus(token) });
    }
    const p = new URLSearchParams(String(init.body));
    return live.includes(p.get("refresh_token"))
      ? Response.json({ access_token: "ghu_fresh", refresh_token: "ghr_next" })
      : Response.json({ error: "bad_refresh_token" });
  };
}

test("revoke deletes the grant with the access token", async () => {
  stubRevocation(() => 204);
  const r = await revoke({ access_token: "ghu_a", refresh_token: "ghr_live" });
  assert.equal(r.status, 204);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), PAGE);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, GRANT);
  assert.equal(calls[0].init.method, "DELETE");
  assert.equal(calls[0].init.headers.Authorization,
               "Basic " + Buffer.from("Iv1.client:secret").toString("base64"));
  assert.deepEqual(calls[0].body, { access_token: "ghu_a" });
});

test("revoke with a refresh token alone renews it, then deletes the grant", async () => {
  stubRevocation((t) => t === "ghu_fresh" ? 204 : 404);
  const r = await revoke({ refresh_token: "ghr_live" });
  assert.equal(r.status, 204);
  assert.deepEqual(calls.map((c) => c.url), [TOKEN, GRANT]);
  assert.equal(calls[0].body.grant_type, "refresh_token");
  assert.equal(calls[0].body.refresh_token, "ghr_live");
  assert.deepEqual(calls[1].body, { access_token: "ghu_fresh" });
});

test("revoke falls back on the refresh token when the access token has expired", async () => {
  for (const status of [404, 422]) {
    calls = [];
    stubRevocation((t) => t === "ghu_fresh" ? 204 : status);
    const r = await revoke({ access_token: "ghu_old", refresh_token: "ghr_live" });
    assert.equal(r.status, 204);
    assert.deepEqual(calls.map((c) => c.url), [GRANT, TOKEN, GRANT]);
  }
});

test("revoke succeeds when the tokens are invalid already", async () => {
  stubRevocation(() => 404);
  assert.equal((await revoke({ access_token: "ghu_gone" })).status, 204);
  assert.equal((await revoke({ refresh_token: "ghr_gone" })).status, 204);
  assert.equal((await revoke({ access_token: "ghu_gone",
                               refresh_token: "ghr_gone" })).status, 204);
});

test("revoke reports GitHub's failures", async () => {
  stubRevocation(() => 500);
  let r = await revoke({ access_token: "ghu_a" });
  assert.equal(r.status, 502);
  assert.equal((await r.json()).error, "github_error");
  globalThis.fetch = async () => { throw new Error("down"); };
  r = await revoke({ refresh_token: "ghr_live" });
  assert.equal(r.status, 502);
  assert.equal((await r.json()).error, "github_unreachable");
});

test("revoke refuses other origins and malformed bodies", async () => {
  stubRevocation(() => 204);
  const evil = await revoke({ access_token: "ghu_a" }, "https://evil.example");
  assert.equal(evil.status, 403);
  assert.equal(evil.headers.get("Access-Control-Allow-Origin"), null);
  for (const b of [{}, { access_token: "" }, { access_token: 42 },
                   { access_token: "ghu_a", refresh_token: ["x"] }, [], "x", null]) {
    const r = await revoke(b);
    assert.equal(r.status, 400, JSON.stringify(b));
    assert.equal(r.headers.get("Access-Control-Allow-Origin"), PAGE);
  }
  const bad = await worker.fetch(new Request(SERVICE + "/revoke", {
    method: "POST", headers: { Origin: PAGE, "Content-Type": "application/json" },
    body: "{not json" }), env);
  assert.equal(bad.status, 400);
  assert.equal(calls.length, 0);
});

test("revoke answers the preflight and only POST", async () => {
  const r = await revoke(null, PAGE, "OPTIONS");
  assert.equal(r.status, 204);
  assert.equal(r.headers.get("Access-Control-Allow-Origin"), PAGE);
  assert.equal(r.headers.get("Access-Control-Allow-Methods"), "POST");
  assert.equal(r.headers.get("Access-Control-Allow-Headers"), "Content-Type");
  assert.equal((await revoke(null, PAGE, "GET")).status, 405);
});
