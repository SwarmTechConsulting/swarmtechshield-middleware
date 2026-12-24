import { test } from "node:test";
import assert from "node:assert/strict";
import { createClient } from "../src/client.ts";
import { OutcomeTracker, DEFAULT_SPRAY } from "../src/defence.ts";
import { checkBreachedPassword, PasswordTagger, sipHash24 } from "../src/passwords.ts";
import { startMock } from "./mock-server.ts";

const T0 = Date.parse("2026-12-24T20:00:00Z");
const SPRAYED = "Summer2026!";

/** One failure per account and per IP, all with the same password, `gapMs` apart. */
function spray(report: (r: any) => void, n: number, step: () => void = () => {}, password = SPRAYED) {
  for (let i = 0; i < n; i++) {
    report({ type: "login", ip: `203.0.113.${i}`, user: `victim${i}@mail.test`, success: false, password });
    step();
  }
}

test("SipHash-2-4 matches the published test vectors", () => {
  const seq = (n: number) => Uint8Array.from({ length: n }, (_, i) => i);
  assert.equal(sipHash24(seq(16), seq(15)), 0xa129ca6149be45e5n);
  assert.equal(sipHash24(seq(16), seq(0)), 0x726fdb47dd0e0e31n);
});

test("tags differ between processes and between passwords and accounts", () => {
  const a = new PasswordTagger(), b = new PasswordTagger();
  assert.equal(a.tag("password", "x"), a.tag("password", "x"));
  assert.notEqual(a.tag("password", "x"), b.tag("password", "x"));
  assert.notEqual(a.tag("password", "x"), a.tag("user", "x"));
  assert.equal(a.tag("password", { $ne: null }), null);
});

test("a slow spray trips on the password, while every other limit stays quiet", () => {
  let now = T0;
  const t = new OutcomeTracker(undefined, () => now);
  // 9 accounts, 5 minutes apart: below the limit.
  spray((r) => t.report(r), 9, () => (now += 300_000));
  assert.equal(t.loginDefence("/login", "198.51.100.1"), null);
  t.report({ type: "login", ip: "203.0.113.99", user: "tenth@mail.test", success: false, password: SPRAYED });
  assert.equal(t.check("/login", "203.0.113.99", "tenth@mail.test"), null);
  const d = t.loginDefence("/login", "198.51.100.1")!;
  assert.equal(d.response, "challenge");
  assert.equal(d.throttle, false);
  assert.ok(d.reason.startsWith("Password spraying"));
  assert.equal(d.episode!.kind, "password_spray");
  assert.equal(d.episode!.users, 10);
  assert.ok(!t.loginDefence("/login", "198.51.100.1")!.episode, "reported once");
  assert.equal(t.loginDefence("/home", "198.51.100.1"), null);
  assert.equal(t.defenceState().spray!.users, 10);
  now += (DEFAULT_SPRAY.cooldownSeconds + 1) * 1000;
  assert.equal(t.loginDefence("/login", "198.51.100.1"), null, "ends after the cooldown");
  assert.equal(t.defenceState().active, false);
});

test("ordinary failures don't trip it", () => {
  let now = T0;
  const t = new OutcomeTracker({ login: { distributed: false } }, () => now);
  for (let i = 0; i < 25; i++) t.report({ type: "login", ip: `203.0.113.${i}`, user: `u${i}`, success: false, password: `own-${i}` });
  for (let i = 0; i < 25; i++) t.report({ type: "login", user: "one@mail.test", success: false, password: SPRAYED });
  spray((r) => t.report({ ...r, success: true }), 20);
  assert.equal(t.loginDefence("/login", "1.1.1.1"), null, "different passwords, one account, or successes");
  // Same password, but the failures are spread over more than the window.
  spray((r) => t.report(r), 20, () => (now += 600_000), "Password1");
  assert.equal(t.loginDefence("/login", "1.1.1.1"), null);
});

test("without a password, or with spray: false, nothing changes", () => {
  const none = new OutcomeTracker(undefined, () => T0);
  spray((r) => none.report({ ...r, password: undefined }), 20);
  assert.equal(none.loginDefence("/login", "1.1.1.1"), null);
  const off = new OutcomeTracker({ login: { spray: false } }, () => T0);
  spray((r) => off.report(r), 20);
  assert.equal(off.loginDefence("/login", "1.1.1.1"), null);
});

test("spray detection works with distributed: false, and honours its own response", () => {
  const t = new OutcomeTracker({ login: { distributed: false, spray: { minUsers: 5, response: "throttle-unknown" } } }, () => T0);
  t.report({ type: "login", ip: "198.51.100.10", user: "alice", success: true });
  spray((r) => t.report(r), 5);
  assert.equal(t.loginDefence("/login", "203.0.113.200")!.throttle, true);
  assert.equal(t.loginDefence("/login", "198.51.100.10")!.throttle, false);
});

test("stuffing and spraying at once: both episodes are reported, one per request", () => {
  const t = new OutcomeTracker(undefined, () => T0);
  spray((r) => t.report(r), 40);
  const kinds = [1, 2, 3].map(() => t.loginDefence("/login", "1.1.1.1")!.episode).map((e) => e && (e.kind ?? "stuffing"));
  assert.deepEqual(kinds, ["stuffing", "password_spray", undefined]);
});

test("a flood of random passwords can't push the sprayed one out of memory", () => {
  const t = new OutcomeTracker({ login: { distributed: false } }, () => T0);
  for (let i = 0; i < 10; i++) {
    t.report({ type: "login", user: `victim${i}`, success: false, password: SPRAYED });
    for (let j = 0; j < 2500; j++) t.report({ type: "login", user: "noise", success: false, password: `${i}-${j}` });
  }
  assert.ok(t.loginDefence("/login", "1.1.1.1"));
});

test("client: the password is in no log, status or stored state", async (t) => {
  const mock = await startMock({ rules: [] });
  t.after(() => mock.close());
  mock.state.key = "sts_conn_spray";
  const client = createClient({ connectionKey: mock.state.key, syncUrl: mock.syncUrl, logUrl: mock.logUrl, logAllowed: false });
  spray((r) => client.reportOutcome(r), 12);
  const r = await client.check({ ip: "198.51.100.5", method: "POST", path: "/login" });
  assert.equal(r.verdict, "allowed");
  assert.ok(r.challenge?.reason.includes("Password spraying"));
  await client.flush();
  const logs = mock.state.logBatches.flat() as any[];
  assert.equal(logs.length, 1);
  assert.equal(logs[0].is_incident, true);
  assert.equal(logs[0].details.stuffing_episode.kind, "password_spray");
  const { inspect } = await import("node:util");
  const everything = JSON.stringify(logs) + JSON.stringify(client.status()) + inspect(client, { depth: 12, maxArrayLength: null, showHidden: true });
  assert.ok(everything.includes("byPassword"), "the dump reaches the tracker");
  assert.ok(!everything.includes(SPRAYED));
  assert.ok(!JSON.stringify(logs).includes("victim"));
});

/* ---------------- breached passwords ---------------- */

/** SHA-1 of the passwords the stand-in knows (printf <password> | sha1sum). */
const SHA1: Record<string, string> = {
  password: "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
  padded: "35B1AC6F9CC1A7D2B46D057C6858B3AF47086AE9",
  rare: "D5E62FC1FC3B3A64EA4FC20D640432C8BD216663",
};
/** A stand-in for the range API holding one password. */
function rangeApi(password: string, count: number, calls: { url: string; init: any }[] = []) {
  return (async (url: string, init: any) => {
    calls.push({ url, init });
    const hit = url.endsWith(SHA1[password].slice(0, 5)) ? `\r\n${SHA1[password].slice(5)}:${count}` : "";
    return new Response(`0018A45C4D1DEF81644B54AB7F969B88D65:1${hit}\r\n${"F".repeat(35)}:0`);
  }) as unknown as typeof fetch;
}

test("a breached password is found, sending only a 5-character hash prefix", async () => {
  const calls: { url: string; init: any }[] = [];
  const r = await checkBreachedPassword("password", { fetch: rangeApi("password", 52256179, calls) });
  assert.deepEqual(r, { breached: true, count: 52256179, checked: true });
  assert.equal(calls[0].url, "https://api.pwnedpasswords.com/range/5BAA6");
  const sent = JSON.stringify(calls);
  assert.ok(!sent.includes(SHA1.password.slice(5)) && !sent.includes('"password"'));
  assert.equal(calls[0].init.headers["add-padding"], "true");
});

test("unknown passwords, padding entries and minCount", async () => {
  assert.deepEqual(await checkBreachedPassword("a fine long one", { fetch: rangeApi("password", 9) }), { breached: false, count: 0, checked: true });
  assert.equal((await checkBreachedPassword("padded", { fetch: rangeApi("padded", 0) })).breached, false);
  assert.deepEqual(await checkBreachedPassword("rare", { fetch: rangeApi("rare", 3), minCount: 10 }), { breached: false, count: 3, checked: true });
});

test("never throws or hangs: errors, timeouts and odd answers come back unchecked", async () => {
  const via = (f: () => Promise<Response>) => checkBreachedPassword("hunter2", { fetch: f as any, timeoutMs: 50 });
  const down = await via(async () => { throw new Error("hunter2 leaked in an error"); });
  assert.deepEqual(down, { breached: false, count: 0, checked: false, error: "breach list could not be reached" });
  assert.equal((await via(async () => new Response("busy", { status: 503 }))).error, "breach list answered 503");
  assert.equal((await via(async () => new Response("<html>sign in to wifi</html>"))).checked, false);
  assert.equal((await via(() => new Promise(() => {}))).error, "breach list timed out");
  assert.equal((await checkBreachedPassword("")).checked, false);
});
