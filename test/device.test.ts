import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createClient } from "../src/client.ts";
import { attestUrlFrom, deviceFromHeader, normalizeDeviceReport, rulesNeedAttestation, toShadowRule } from "../src/device.ts";
import { startMock } from "./mock-server.ts";

const deviceRule = (id: string, postures: string[], extra: Record<string, unknown> = {}) => ({
  id, name: `Device ${id}`, type: "device", action: "block", priority: 10, deployment_state: "enforced",
  criteria: { postures, ...extra },
});

test("reports are bounded: a stronger signal wins, junk is dropped, nothing is unknown", () => {
  assert.equal(normalizeDeviceReport({ posture: "clean", signals: ["root"] }).posture, "rooted");
  assert.equal(normalizeDeviceReport("emulator").posture, "emulator");
  assert.equal(normalizeDeviceReport({ posture: "superclean", signals: ["x"] }).posture, "unknown");
  const none = normalizeDeviceReport(undefined);
  assert.equal(none.posture, "unknown");
  assert.equal(none.reported, false);
  assert.equal(normalizeDeviceReport({ posture: "clean", attestation: { provider: "play_integrity", token: "has spaces" } }).attestation, null);
  assert.deepEqual(normalizeDeviceReport({ attestation: { provider: "play_integrity", token: "abc_-.=" } }).attestation, { provider: "play_integrity", token: "abc_-.=" });
  assert.equal(deviceFromHeader("{not json"), undefined);
  assert.equal(deviceFromHeader("x".repeat(20_000)), undefined);
  assert.equal(deviceFromHeader(" rooted "), "rooted");
});

test("shadow rules keep method and path and never match everything", () => {
  const s = toShadowRule(deviceRule("a", ["rooted", "bogus"], { method: "POST", path: "^/pay" }) as never);
  assert.equal(s.type, "reputation");
  assert.deepEqual(s.criteria?.lists, ["swarm-dev:rooted"]);
  assert.equal(s.criteria?.path, "^/pay");
  assert.deepEqual(toShadowRule(deviceRule("b", []) as never).criteria?.lists, ["swarm-dev:__none__"]);
  assert.ok(rulesNeedAttestation([deviceRule("c", ["unattested"])] as never));
  assert.ok(!rulesNeedAttestation([deviceRule("d", ["rooted"])] as never));
});

test("attestDevice URL is derived from syncUrl, never guessed", () => {
  assert.equal(attestUrlFrom("https://x.example/functions/syncRuleCache"), "https://x.example/functions/attestDevice");
  assert.equal(attestUrlFrom("https://x.example/sync"), "");
});

test("device rules block on the X-Shield-Device header and log what was reported", async (t) => {
  const mock = await startMock({ rules: [deviceRule("r1", ["rooted", "emulator"], { path: "^/api" })] });
  t.after(() => mock.close());
  mock.state.key = "sts_conn_device";
  const client = createClient({ connectionKey: mock.state.key, syncUrl: mock.syncUrl, logUrl: mock.logUrl, logFlushIntervalMs: 0 });
  const blocked = await client.check({ ip: "198.51.100.1", path: "/api/x", headers: { "X-Shield-Device": '{"posture":"clean","signals":["root"]}' } });
  assert.equal(blocked.verdict, "blocked");
  assert.equal(blocked.decision?.triggered?.type, "device", "the operator's rule is named, not its shadow");
  assert.equal(blocked.decision?.triggered?.name, "Device r1");
  assert.equal(blocked.device?.posture, "rooted");
  assert.equal((await client.check({ ip: "198.51.100.1", path: "/api/x", headers: { "x-shield-device": "clean" } })).verdict, "allowed");
  assert.equal((await client.check({ ip: "198.51.100.1", path: "/api/x" })).verdict, "allowed", "no header is unknown, not rooted");
  assert.equal((await client.check({ ip: "198.51.100.1", path: "/home", device: "rooted" })).verdict, "allowed", "path narrows the rule");
  await blocked.background;
  await client.flush();
  const logged = mock.state.logBatches.flat().find((e: { verdict: string }) => e.verdict === "blocked") as Record<string, unknown>;
  assert.equal(logged.device_posture, "rooted");
  assert.deepEqual(logged.device_signals, ["root"]);
  assert.equal(logged.rule_type, "device");
});

test("unattested rules verify through attestDevice, cache only what it allows, and fail closed for that rule", async (t) => {
  const mock = await startMock({ rules: [deviceRule("r2", ["unattested"], { path: "^/checkout" })] });
  t.after(() => mock.close());
  mock.state.key = "sts_conn_attest";
  const calls: Record<string, unknown>[] = [];
  let mode: "ok" | "bad" | "down" = "ok";
  const fetchImpl = (async (url: string | URL, init?: RequestInit) => {
    if (String(url).endsWith("/attestDevice")) {
      const body = JSON.parse(String(init?.body));
      calls.push(body);
      if (mode === "down") return new Response("{}", { status: 503 });
      const ok = mode === "ok" && body.attestation.token === "good";
      return Response.json({ state: ok ? "attested" : "unattested", reason: ok ? "" : "device verdict too weak", ttl_seconds: 300 });
    }
    return fetch(url, init);
  }) as typeof fetch;
  const client = createClient({ connectionKey: mock.state.key, syncUrl: mock.syncUrl, fetch: fetchImpl });
  const header = (token: string) => ({ "x-shield-device": JSON.stringify({ posture: "clean", attestation: { provider: "play_integrity", token } }) });

  assert.equal((await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout", headers: header("good") })).verdict, "allowed");
  assert.equal(calls[0].connection_key, mock.state.key);
  assert.equal(calls[0].method, "POST");
  assert.equal(calls[0].path, "/checkout");
  await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout?x=1", headers: header("good") });
  assert.equal(calls.length, 1, "same token, method and path: cached");

  const weak = await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout", headers: header("weak") });
  assert.equal(weak.verdict, "blocked");
  assert.equal(weak.device?.attestation, "unattested");
  assert.equal(weak.device?.attestationReason, "device verdict too weak");
  assert.equal((await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout" })).verdict, "blocked", "no token: unattested");
  assert.equal(calls.length, 2, "no token: no call");

  mode = "down";
  const down = await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout", headers: header("other") });
  assert.equal(down.verdict, "blocked");
  assert.match(down.device?.attestationReason || "", /unavailable/);
  assert.equal((await client.check({ ip: "198.51.100.2", method: "GET", path: "/", headers: header("other") })).verdict, "allowed", "other paths unaffected");

  // App Attest assertions are single-use: never cached, even if the server says so.
  mode = "ok";
  const aa = { "x-shield-device": JSON.stringify({ attestation: { provider: "app_attest", key_id: "k1", assertion: "YQ==", client_data: "{\"t\":1}" } }) };
  const before = calls.length;
  await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout", headers: aa });
  await client.check({ ip: "198.51.100.2", method: "POST", path: "/checkout", headers: aa });
  assert.equal(calls.length, before + 2);
});

test("no device rules: no verification call, posture still recorded", async (t) => {
  const mock = await startMock({ rules: [] });
  t.after(() => mock.close());
  mock.state.key = "sts_conn_nodev";
  let attestCalls = 0;
  const fetchImpl = (async (url: string | URL, init?: RequestInit) => {
    if (String(url).endsWith("/attestDevice")) attestCalls++;
    return fetch(url, init);
  }) as typeof fetch;
  const client = createClient({ connectionKey: mock.state.key, syncUrl: mock.syncUrl, fetch: fetchImpl });
  const r = await client.check({ ip: "198.51.100.3", headers: { "x-shield-device": JSON.stringify({ posture: "emulator", attestation: { provider: "play_integrity", token: "t" } }) } });
  assert.equal(r.verdict, "allowed");
  assert.equal(r.device?.posture, "emulator");
  assert.equal(r.device?.attestation, null);
  assert.equal(attestCalls, 0);
});

test("matches Shield's device posture module on the same inputs when both are checked out", async () => {
  const shield = new URL("../../swarmtech-shield/base44/shared/devicePosture.ts", import.meta.url);
  if (!existsSync(shield)) return;
  const app = await import(shield.href);
  for (const raw of [undefined, "rooted", { posture: "clean", signals: ["hook", "root"] }, { posture: "x" }, { attestation: { provider: "app_attest", key_id: "a", assertion: "b", client_data: "c" } }]) {
    const a = normalizeDeviceReport(raw);
    const b = app.normalizeDeviceReport(raw);
    assert.deepEqual({ ...a }, { ...b }, JSON.stringify(raw));
  }
});

test("attestDevice URL handles a trailing slash and query string", () => {
  assert.equal(attestUrlFrom("https://x.example/functions/syncRuleCache/?a=1"), "https://x.example/functions/attestDevice");
  assert.equal(attestUrlFrom("not a url"), "");
  assert.equal(attestUrlFrom("https://x.example/functions/syncRuleCacheX"), "");
});
