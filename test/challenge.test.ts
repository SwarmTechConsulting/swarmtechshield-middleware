import { test } from "node:test";
import assert from "node:assert/strict";
import { createClient, type ShieldOptions } from "../src/client.ts";
import { toResponse } from "../src/adapters/shared.ts";
import { CHALLENGE_PATH, PASS_COOKIE, safeReturnPath } from "../src/challenge.ts";
import { evaluate } from "../src/engine.ts";
import { startMock, type Mock } from "./mock-server.ts";

function clock(start = Date.parse("2026-12-09T12:00:00Z")) {
  let t = start;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

const challengeRule = {
  id: "c1",
  name: "Challenge hosting providers",
  type: "geo",
  action: "challenge",
  priority: 10,
  deployment_state: "enforced",
  criteria: { countries: ["ZZ"] },
};

/** A fetch that answers Turnstile's siteverify itself and passes everything else to the real fetch. */
function withTurnstile(success: (token: string) => boolean, calls: string[] = []): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.startsWith("https://challenges.cloudflare.com/")) {
      const form = new URLSearchParams(String(init?.body || ""));
      calls.push(form.get("response") || "");
      assert.equal(form.get("secret"), "secret-key");
      return new Response(JSON.stringify(success(form.get("response") || "") ? { success: true } : { success: false, "error-codes": ["invalid-input-response"] }), { status: 200 });
    }
    return fetch(input, init);
  }) as typeof fetch;
}

function opts(mock: Mock, c: ReturnType<typeof clock>, extra: Partial<ShieldOptions> = {}): ShieldOptions {
  return { connectionKey: mock.state.key, syncUrl: mock.syncUrl, logUrl: mock.logUrl, now: c.now, ...extra };
}

const page = { "accept": "text/html,application/xhtml+xml", "user-agent": "Mozilla/5.0" };

test("engine: a challenge rule gives the challenged verdict", () => {
  const d = evaluate({ source_ip: "203.0.113.5", method: "GET", path: "/", country: "ZZ", user_agent: "x" }, { rules: [challengeRule], blocklist: [], now: Date.now() });
  assert.equal(d.verdict, "challenged");
  assert.match(d.reason, /Challenged by rule/);
});

test("challenge flow: page, verify, pass cookie, then through", async (t) => {
  const mock = await startMock({ rules: [challengeRule] });
  t.after(() => mock.close());
  const c = clock();
  const calls: string[] = [];
  const client = createClient(opts(mock, c, { logUrl: undefined, fetch: withTurnstile((tok) => tok === "good", calls), challenge: { siteKey: "site-key", secretKey: "secret-key" } }));

  const first = await client.check({ ip: "203.0.113.5", path: "/pricing?x=1", country: "ZZ", userAgent: "Mozilla/5.0", headers: page });
  assert.equal(first.verdict, "challenged");
  assert.equal(first.allowed, false);
  const res = toResponse(first)!;
  assert.equal(res.status, 403);
  const html = await res.text();
  assert.match(html, /data-sitekey="site-key"/);
  assert.match(html, /name="r" value="\/pricing\?x=1"/);
  assert.ok(!html.includes("secret-key"), "secret never reaches the page");

  // An API call gets JSON, not a page.
  const api = await client.check({ ip: "203.0.113.5", method: "POST", path: "/api/orders", country: "ZZ", userAgent: "Mozilla/5.0", headers: { accept: "application/json" } });
  assert.equal(toResponse(api)!.headers.get("content-type"), "application/json");

  // A bad token shows the page again.
  const bad = await client.check({ ip: "203.0.113.5", path: `${CHALLENGE_PATH}?t=bad&r=%2Fpricing`, userAgent: "Mozilla/5.0", headers: page });
  assert.equal(bad.verdict, "challenged");
  assert.equal(toResponse(bad)!.status, 403);

  // A good token redirects back with a pass.
  const good = await client.check({ ip: "203.0.113.5", path: `${CHALLENGE_PATH}?t=good&r=%2Fpricing%3Fx%3D1`, userAgent: "Mozilla/5.0", headers: page });
  const redirect = toResponse(good)!;
  assert.equal(redirect.status, 303);
  assert.equal(redirect.headers.get("location"), "/pricing?x=1");
  const setCookie = redirect.headers.get("set-cookie")!;
  assert.match(setCookie, new RegExp(`^${PASS_COOKIE}=\\d+\\.[0-9a-f]{64}; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax; Secure$`));
  assert.deepEqual(calls, ["bad", "good"]);

  const cookie = setCookie.split(";")[0];
  const after = await client.check({ ip: "203.0.113.5", path: "/pricing", country: "ZZ", userAgent: "Mozilla/5.0", headers: { ...page, cookie } });
  assert.equal(after.verdict, "allowed");

  // The pass is bound to the IP and user agent.
  const otherIp = await client.check({ ip: "198.51.100.7", path: "/pricing", country: "ZZ", userAgent: "Mozilla/5.0", headers: { ...page, cookie } });
  assert.equal(otherIp.verdict, "challenged");
  const otherUa = await client.check({ ip: "203.0.113.5", path: "/pricing", country: "ZZ", userAgent: "curl/8", headers: { ...page, cookie } });
  assert.equal(otherUa.verdict, "challenged");

  // ...and expires.
  c.advance(1801_000);
  await client.sync(true);
  const expired = await client.check({ ip: "203.0.113.5", path: "/pricing", country: "ZZ", userAgent: "Mozilla/5.0", headers: { ...page, cookie } });
  assert.equal(expired.verdict, "challenged");
});

test("a pass doesn't get past block rules", async (t) => {
  const block = { id: "b1", name: "Block one IP", type: "ip_block", action: "block", priority: 20, deployment_state: "enforced", criteria: { ips: ["203.0.113.5"] } };
  const mock = await startMock({ rules: [challengeRule, block] });
  t.after(() => mock.close());
  const c = clock();
  const client = createClient(opts(mock, c, { logUrl: undefined, fetch: withTurnstile(() => true), challenge: { siteKey: "site-key", secretKey: "secret-key" } }));
  const good = await client.check({ ip: "203.0.113.5", path: `${CHALLENGE_PATH}?t=ok&r=%2F`, userAgent: "UA", headers: page });
  const cookie = toResponse(good)!.headers.get("set-cookie")!.split(";")[0];
  const r = await client.check({ ip: "203.0.113.5", path: "/", country: "ZZ", userAgent: "UA", headers: { ...page, cookie } });
  assert.equal(r.verdict, "blocked");
});

test("forged or tampered passes are refused", async (t) => {
  const mock = await startMock({ rules: [challengeRule] });
  t.after(() => mock.close());
  const c = clock();
  const client = createClient(opts(mock, c, { logUrl: undefined, fetch: withTurnstile(() => true), challenge: { siteKey: "site-key", secretKey: "secret-key" } }));
  const exp = Math.floor(c.now() / 1000) + 3600;
  for (const v of [`${exp}.${"a".repeat(64)}`, "garbage", `${exp}.`, `x.${"0".repeat(64)}`]) {
    const r = await client.check({ ip: "203.0.113.5", path: "/", country: "ZZ", userAgent: "UA", headers: { ...page, cookie: `${PASS_COOKIE}=${v}` } });
    assert.equal(r.verdict, "challenged", v);
  }
});

test("without challenge keys, a challenge rule allows and flags the request", async (t) => {
  const mock = await startMock({ rules: [challengeRule] });
  t.after(() => mock.close());
  const c = clock();
  const errors: string[] = [];
  const client = createClient(opts(mock, c, { logUrl: undefined, onError: (e) => errors.push(e.message) }));
  const r = await client.check({ ip: "203.0.113.5", path: "/", country: "ZZ", headers: page });
  assert.equal(r.verdict, "allowed");
  assert.ok(r.challenge);
  assert.equal(toResponse(r), null);
  assert.equal(errors.filter((m) => /challenge keys/.test(m)).length, 1);
});

test("Turnstile unreachable: the page is shown again, nothing passes", async (t) => {
  const mock = await startMock({ rules: [challengeRule] });
  t.after(() => mock.close());
  const c = clock();
  const failing = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input).startsWith("https://challenges.cloudflare.com/")) throw new TypeError("network down");
    return fetch(input, init);
  }) as typeof fetch;
  const client = createClient(opts(mock, c, { logUrl: undefined, fetch: failing, challenge: { siteKey: "site-key", secretKey: "secret-key" } }));
  const r = await client.check({ ip: "203.0.113.5", path: `${CHALLENGE_PATH}?t=tok&r=%2F`, userAgent: "UA", headers: page });
  assert.equal(r.verdict, "challenged");
  assert.equal(toResponse(r)!.status, 403);
});

test("return paths can't redirect off-site", () => {
  for (const bad of ["https://evil.example", "//evil.example", "/\\evil.example", "evil", "/a\r\nSet-Cookie: x=1", `${CHALLENGE_PATH}?t=1`]) {
    assert.equal(safeReturnPath(bad), "/", bad);
  }
  assert.equal(safeReturnPath("/account?tab=2"), "/account?tab=2");
});

test("challenge outcomes are logged without the token", async (t) => {
  const mock = await startMock({ rules: [challengeRule] });
  t.after(() => mock.close());
  const c = clock();
  const client = createClient(opts(mock, c, { fetch: withTurnstile(() => true), challenge: { siteKey: "site-key", secretKey: "secret-key" } }));
  await client.check({ ip: "203.0.113.5", path: "/", country: "ZZ", userAgent: "UA", headers: page });
  await client.check({ ip: "203.0.113.5", path: `${CHALLENGE_PATH}?t=secret-token&r=%2F`, userAgent: "UA", headers: page });
  await client.flush();
  const logs = mock.state.logBatches.flat() as any[];
  assert.ok(logs.some((l) => l.verdict === "challenged" && l.path === "/"));
  const passed = logs.find((l) => l.details?.challenge === "passed");
  assert.ok(passed);
  assert.equal(passed.path, CHALLENGE_PATH);
  assert.ok(!JSON.stringify(logs).includes("secret-token"));
  assert.equal(mock.state.syncCalls[0].challenge_ready, true);
});

test("usage: screened requests are reported on sync, even when allowed logs are sampled out", async (t) => {
  const mock = await startMock({ logAllowedRate: 0 });
  t.after(() => mock.close());
  const c = clock();
  const client = createClient(opts(mock, c));
  for (let i = 0; i < 25; i++) await client.check({ ip: "198.51.100.1", path: `/p/${i}` });
  assert.equal(client.allowedLogRate(), 0, "server rate applied");
  await client.flush();
  assert.equal(mock.state.logBatches.length, 0, "no allowed logs sent at rate 0");
  c.advance(31_000);
  await client.sync();
  assert.equal(mock.state.syncCalls.at(-1)!.screened, 25);
  c.advance(31_000);
  await client.sync();
  assert.equal(mock.state.syncCalls.at(-1)!.screened, 0, "counted once");
});

test("usage: a failed sync keeps the count for the next one", async (t) => {
  const mock = await startMock();
  t.after(() => mock.close());
  const c = clock();
  const client = createClient(opts(mock, c, { logUrl: undefined }));
  for (let i = 0; i < 5; i++) await client.check({ ip: "198.51.100.1" });
  mock.state.down = true;
  c.advance(31_000);
  await client.sync();
  mock.state.down = false;
  c.advance(31_000);
  await client.sync();
  assert.equal(mock.state.syncCalls.at(-1)!.screened, 5);
});

test("log rate: the lower of the app's option and the server's rate wins", async (t) => {
  const mock = await startMock({ logAllowedRate: 0.5 });
  t.after(() => mock.close());
  const c = clock();
  const a = createClient(opts(mock, c, { logUrl: undefined }));
  await a.check({ ip: "198.51.100.1" });
  assert.equal(a.allowedLogRate(), 0.5);
  const b = createClient(opts(mock, c, { logUrl: undefined, connectionKey: mock.state.key, logAllowed: 0.1, syncUrl: mock.syncUrl + "?b" }));
  await b.check({ ip: "198.51.100.1" });
  assert.equal(b.allowedLogRate(), 0.1);
});
