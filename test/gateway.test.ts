import { test } from "node:test";
import assert from "node:assert/strict";
import { createGatewayClient, loadSigningKey, signScreeningRequest, SCREENING_SIGNATURE_HEADER } from "../src/gateway.ts";

// A throwaway key pair made by SwarmTech Shield's own generateSigningKey (TEST ONLY,
// never used by an app), with the header the server's signBody made for this body
// and time. Ed25519 signatures are deterministic, so ours must match byte for byte.
const SERVER = {
  private_key: "sts_sign_MC4CAQAwBQYDK2VwBCIEIF3SqIUGOxVW9ltEBaP8FutLpxUldXuEN--8j35x9O6U",
  public_key: "BsvuRs_0yWM1Qurq9YgYL_h7X8qlzDFOIM9XCcqidSw",
  key_id: "LNf5NIye0yq7",
  body: '{"screening_key":"sts_test","source_ip":"203.0.113.7","method":"GET","path":"/login"}',
  t: 1796112000,
  header: "t=1796112000,kid=LNf5NIye0yq7,ed25519=q17soBLZRJr7Xn_M7ILpee1m7RogfzhwZaDB1EZ2RQxrtKAnxVCok3jOpRxQVrQ07XAN7Gok9Ao9X8oyavFBBw",
};

const b64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

async function verify(header: string, body: string): Promise<boolean> {
  const parts = Object.fromEntries(header.split(",").map((p) => p.split("=", 2) as [string, string]));
  const key = await crypto.subtle.importKey("raw", b64(SERVER.public_key), { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, b64(parts.ed25519), new TextEncoder().encode(`${parts.t}.${body}`));
}

test("the key id is derived from the private key, as the console shows it", async () => {
  assert.equal((await loadSigningKey(SERVER.private_key)).keyId, SERVER.key_id);
});

test("signatures match SwarmTech Shield's byte for byte", async () => {
  assert.equal(await signScreeningRequest(SERVER.private_key, SERVER.body, SERVER.t * 1000), SERVER.header);
});

test("a signature covers the exact body", async () => {
  const header = await signScreeningRequest(SERVER.private_key, SERVER.body, Date.now());
  assert.ok(await verify(header, SERVER.body));
  assert.ok(!(await verify(header, SERVER.body.replace("203.0.113.7", "198.51.100.9"))));
});

test("a malformed key is refused", async () => {
  await assert.rejects(loadSigningKey("not-a-key"));
  await assert.rejects(loadSigningKey("sts_sign_!!!"));
});

function fakeFetch(answer: (init: RequestInit) => Response | Promise<Response>, seen: RequestInit[] = []) {
  return (async (_url: string, init: RequestInit) => {
    seen.push(init);
    return answer(init);
  }) as unknown as typeof fetch;
}

test("gateway sends a signed request and returns the verdict", async () => {
  const seen: RequestInit[] = [];
  const client = createGatewayClient({
    screeningKey: "sts_test", url: "https://shield.test/functions/screenRequest", signingKey: SERVER.private_key,
    fetch: fakeFetch(() => Response.json({ verdict: "blocked", reason: "IP blocklisted" }), seen),
  });
  const r = await client.screen({ ip: "203.0.113.7", path: "/login" });
  assert.deepEqual(r, { allowed: false, verdict: "blocked", source: "gateway", reason: "IP blocklisted" });
  const headers = seen[0].headers as Record<string, string>;
  assert.ok(await verify(headers[SCREENING_SIGNATURE_HEADER], String(seen[0].body)));
});

test("a refused call applies the fail mode and reports the code", async () => {
  const errors: string[] = [];
  const client = createGatewayClient({
    screeningKey: "sts_test", url: "https://shield.test/x", failClosedPaths: ["/login"],
    onError: (e) => errors.push(e.message),
    fetch: fakeFetch(() => Response.json({ error: "signature_required" }, { status: 401 })),
  });
  const open = await client.screen({ ip: "203.0.113.7", path: "/" });
  assert.equal(open.source, "fail-open");
  assert.equal(open.error, "signature_required");
  const closed = await client.screen({ ip: "203.0.113.7", path: "/login" });
  assert.equal(closed.source, "fail-closed");
  assert.equal(closed.allowed, false);
  assert.match(errors[0], /signature_required/);
});

test("a slow Shield times out and fails open by default", async () => {
  const client = createGatewayClient({
    screeningKey: "sts_test", url: "https://shield.test/x", timeoutMs: 50,
    fetch: ((_u: string, init: RequestInit) => new Promise((_, reject) => {
      init.signal?.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
    })) as unknown as typeof fetch,
  });
  const started = Date.now();
  const r = await client.screen({ ip: "203.0.113.7" });
  assert.equal(r.source, "fail-open");
  assert.ok(Date.now() - started < 1000);
});

test("failMode closed refuses when Shield is unreachable", async () => {
  const client = createGatewayClient({
    screeningKey: "sts_test", url: "https://shield.test/x", failMode: "closed",
    fetch: fakeFetch(() => { throw new TypeError("network down"); }),
  });
  assert.equal((await client.screen({ ip: "203.0.113.7" })).source, "fail-closed");
});
