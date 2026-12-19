// A local stand-in for the two Base44 functions the middleware talks to.
// Request/response shapes mirror base44/functions/syncRuleCache and submitTrafficLog.

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createHash, createHmac } from "node:crypto";

export interface MockState {
  key: string;
  appStatus: "active" | "paused";
  failMode: "fail_open" | "fail_closed";
  version: number;
  rules: unknown[];
  blocklist: unknown[];
  down: boolean;
  syncCalls: { client_version: unknown; runtime?: unknown; ip_source?: unknown; threat_list_versions?: Record<string, string>; screened?: unknown; challenge_ready?: unknown }[];
  /** Allowed-request log sample rate the mock sends (plan-based on the real server). */
  logAllowedRate?: number;
  /** Newest middleware version the mock announces (latest_sdk). */
  latestSdk?: string;
  logBatches: unknown[][];
  logStatus: number | null;
  /** Force syncRuleCache to answer with this status (and Retry-After, if set). */
  syncStatus: number | null;
  syncRetryAfter: string | null;
  serviceIdentities: unknown[];
  failClosedPaths?: string[];
  /** Threat lists the mock serves, sent when the client's version differs. */
  threatLists?: Record<string, { version: string; cidrs: string[] }>;
  /** Verify x-shield-signature on log uploads the way SwarmTech Shield does. */
  requireSignature: boolean;
  /** Result of the signature check for each log upload. */
  signatureChecks: string[];
}

export interface Mock {
  state: MockState;
  syncUrl: string;
  logUrl: string;
  close(): Promise<void>;
}

export async function startMock(init: Partial<MockState> = {}): Promise<Mock> {
  const state: MockState = {
    key: "sts_conn_test",
    appStatus: "active",
    failMode: "fail_open",
    version: 1,
    rules: [],
    blocklist: [],
    down: false,
    syncCalls: [],
    logBatches: [],
    logStatus: null,
    syncStatus: null,
    syncRetryAfter: null,
    serviceIdentities: [],
    requireSignature: false,
    signatureChecks: [],
    ...init,
  };

  const seenNonces = new Set<string>();
  const server: Server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const send = (status: number, body: unknown, extra: Record<string, string> = {}) => {
        res.writeHead(status, { "content-type": "application/json", ...extra });
        res.end(JSON.stringify(body));
      };
      if (state.down) return send(503, { error: "unavailable" });
      let body: Record<string, unknown> = {};
      try {
        body = JSON.parse(raw);
      } catch {
        return send(400, { error: "Invalid request body" });
      }
      const authorised = body.connection_key === state.key && state.appStatus === "active";

      if (req.url === "/functions/syncRuleCache") {
        state.syncCalls.push({ client_version: body.client_version, runtime: body.runtime, ip_source: body.ip_source, threat_list_versions: body.threat_list_versions, screened: body.screened, challenge_ready: body.challenge_ready });
        if (state.syncStatus) {
          return send(state.syncStatus, { error: "forced" }, state.syncRetryAfter ? { "retry-after": state.syncRetryAfter } : {});
        }
        if (!body.connection_key) return send(401, { error: "Missing connection_key" });
        if (!authorised) return send(401, { error: "Invalid or inactive connection key" });
        if (body.client_version != null && body.client_version === state.version) {
          return send(200, { up_to_date: true, version: state.version, fail_mode: state.failMode, ...(state.logAllowedRate !== undefined ? { log_allowed_rate: state.logAllowedRate } : {}), ...(state.latestSdk ? { latest_sdk: state.latestSdk } : {}) });
        }
        return send(200, {
          up_to_date: false,
          version: state.version,
          fail_mode: state.failMode,
          app_name: "Test app",
          rules: state.rules,
          blocklist: state.blocklist,
          service_identities: state.serviceIdentities,
          ...(state.failClosedPaths ? { fail_closed_paths: state.failClosedPaths } : {}),
          ...(state.logAllowedRate !== undefined ? { log_allowed_rate: state.logAllowedRate } : {}),
          ...(state.latestSdk ? { latest_sdk: state.latestSdk } : {}),
          ...(state.threatLists
            ? { threat_lists: Object.fromEntries(Object.entries(state.threatLists).filter(([k, v]) => body.threat_list_versions?.[k] !== v.version)) }
            : {}),
          generated_at: new Date().toISOString(),
        });
      }
      if (req.url === "/functions/submitTrafficLog") {
        const check = verifySignature(String(req.headers["x-shield-signature"] || ""), raw, String(body.connection_key || ""), seenNonces);
        state.signatureChecks.push(check);
        if (state.requireSignature && check !== "ok") return send(401, { error: check });
        if (state.logStatus) return send(state.logStatus, { error: "forced" });
        if (!authorised) return send(401, { error: "Invalid or inactive connection key" });
        const logs = body.logs as unknown[];
        if (!Array.isArray(logs) || !logs.length) return send(400, { error: "Missing logs array" });
        const batch = logs.slice(0, 100);
        state.logBatches.push(batch);
        return send(200, { ok: true, accepted: batch.length });
      }
      send(404, { error: "not found" });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const base = `http://127.0.0.1:${port}/functions`;
  return {
    state,
    syncUrl: `${base}/syncRuleCache`,
    logUrl: `${base}/submitTrafficLog`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

/** Same check as SwarmTech Shield's submitTrafficLog. */
export function verifySignature(header: string, raw: string, connectionKey: string, seen: Set<string>, nowMs = Date.now()): string {
  const m = /^t=(\d+),n=([0-9a-f]{16,64}),v1=([0-9a-f]{64})$/.exec(header);
  if (!m) return "unsigned_batch";
  const [, t, n, sig] = m;
  if (Math.abs(nowMs / 1000 - Number(t)) > 300) return "stale_signature";
  const keyHash = "sha256:" + createHash("sha256").update(connectionKey).digest("hex");
  const expected = createHmac("sha256", keyHash).update(`${t}.${n}.${raw}`).digest("hex");
  if (expected !== sig) return "bad_signature";
  if (seen.has(n)) return "replayed_batch";
  seen.add(n);
  return "ok";
}
