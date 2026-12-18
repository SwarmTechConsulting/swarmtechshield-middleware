// Device posture and attestation for mobile clients.
//
// A phone app adds an X-Shield-Device header to the calls it makes to your
// backend: what it can read about its own runtime (rooted, emulator, tampered)
// and, optionally, a Google Play Integrity token or Apple App Attest assertion.
// The middleware reads that header, asks SwarmTech Shield to verify any
// attestation (the keys for that stay with Shield), and matches device rules.
//
// Posture is the app's own claim, so it is bounded and closed-set, and absence
// is "unknown", never "clean". Attestation is only ever "attested" after the
// server has verified it; anything else is "unattested".
//
// The published engine (./engine.ts) has no device rule type, so a device rule
// is matched as a reputation rule whose lists are the reported posture and
// attestation state ("swarm-dev:<state>"), added to the lists the request is on.
// This mirrors base44/shared/devicePosture.ts in the SwarmTech Shield app.

import type { Decision, Rule, TraceStep } from "./engine.ts";

export const DEVICE_HEADER = "x-shield-device";
export const DEVICE_POSTURES = ["clean", "rooted", "emulator", "tampered", "unknown"] as const;
export type DevicePosture = (typeof DEVICE_POSTURES)[number];
export const ATTESTATION_STATES = ["attested", "unattested"] as const;
export type AttestationState = (typeof ATTESTATION_STATES)[number];
export const DEVICE_MATCHES = [...DEVICE_POSTURES, ...ATTESTATION_STATES] as const;
export type DeviceMatch = (typeof DEVICE_MATCHES)[number];

export const DEVICE_SIGNALS = ["root", "jailbreak", "emulator", "debugger", "hook", "mock_location", "tampered"] as const;
export type DeviceSignal = (typeof DEVICE_SIGNALS)[number];

export type AttestationClaim =
  | { provider: "play_integrity"; token: string }
  | { provider: "app_attest"; key_id: string; assertion: string; client_data: string };

export interface DeviceReport {
  posture: DevicePosture;
  signals: DeviceSignal[];
  /** False when the client sent nothing at all. */
  reported: boolean;
  attestation: AttestationClaim | null;
}

const MAX_HEADER_REPORT = 16_384;
const MAX_TOKEN = 12_000;
const MAX_SMALL = 2_048;
const MAX_SIGNALS = 8;
/** Base64 / base64url characters plus "." (JWS separators), checked one character at a time. */
function isBase64ish(v: string): boolean {
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
      || c === 43 || c === 47 || c === 61 || c === 95 || c === 46 || c === 45; // + / = _ . -
    if (!ok) return false;
  }
  return true;
}

const SIGNAL_POSTURE: Record<DeviceSignal, DevicePosture> = {
  tampered: "tampered", hook: "tampered", debugger: "tampered", mock_location: "tampered",
  root: "rooted", jailbreak: "rooted", emulator: "emulator",
};
const RANK: Record<DevicePosture, number> = { unknown: 0, clean: 1, emulator: 2, rooted: 3, tampered: 4 };
const stronger = (a: DevicePosture, b: DevicePosture): DevicePosture => (RANK[b] > RANK[a] ? b : a);

function boundedToken(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  const v = value.trim();
  return v && v.length <= max && isBase64ish(v) ? v : "";
}

/** Bounds an untrusted attestation claim. Anything malformed is dropped (and so counts as unattested). */
export function parseAttestationClaim(raw: unknown): AttestationClaim | null {
  if (!raw || typeof raw !== "object") return null;
  const a = raw as Record<string, unknown>;
  const provider = String(a.provider || "").trim().toLowerCase();
  if (provider === "play_integrity") {
    const token = boundedToken(a.token, MAX_TOKEN);
    return token ? { provider, token } : null;
  }
  if (provider === "app_attest") {
    const key_id = boundedToken(a.key_id, 256);
    const assertion = boundedToken(a.assertion, MAX_SMALL);
    const client_data = typeof a.client_data === "string" && a.client_data.length <= MAX_SMALL ? a.client_data : "";
    return key_id && assertion && client_data ? { provider, key_id, assertion, client_data } : null;
  }
  return null;
}

function normalizeSignals(raw: unknown): DeviceSignal[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<DeviceSignal>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const key = item.trim().toLowerCase();
    if (!(DEVICE_SIGNALS as readonly string[]).includes(key)) continue;
    seen.add(key as DeviceSignal);
    if (seen.size >= MAX_SIGNALS) break;
  }
  return [...seen];
}

/** Bounds an untrusted report: `{ posture, signals, attestation }` or a bare posture string. */
export function normalizeDeviceReport(raw: unknown): DeviceReport {
  const source = typeof raw === "string" ? { posture: raw } : raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : null;
  if (!source) return { posture: "unknown", signals: [], reported: false, attestation: null };
  const claimed = typeof source.posture === "string" ? source.posture.trim().toLowerCase() : "";
  const signals = normalizeSignals(source.signals);
  let posture: DevicePosture = (DEVICE_POSTURES as readonly string[]).includes(claimed) ? claimed as DevicePosture : "unknown";
  // A stronger signal wins over a weaker label: "clean" plus a root signal is rooted.
  for (const s of signals) posture = stronger(posture, SIGNAL_POSTURE[s]);
  return { posture, signals, reported: true, attestation: parseAttestationClaim(source.attestation) };
}

/** The raw report from an X-Shield-Device header value (JSON or a bare posture), or undefined. */
export function deviceFromHeader(value: unknown): unknown {
  const raw = Array.isArray(value) ? value[0] : value;
  if (typeof raw !== "string") return undefined;
  const text = raw.trim();
  if (!text || text.length > MAX_HEADER_REPORT) return undefined;
  if (!text.startsWith("{")) return text;
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

/** The X-Shield-Device header from a headers object, matched case-insensitively. */
export function deviceHeaderOf(headers: Record<string, string | string[] | undefined> | undefined): unknown {
  if (!headers) return undefined;
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === DEVICE_HEADER) return deviceFromHeader(v);
  return undefined;
}

export function deviceToken(match: DeviceMatch): string {
  return `swarm-dev:${match}`;
}

/** The extra "lists" a request is on for device rules. */
export function deviceLists(posture: DevicePosture, attestation: AttestationState): string[] {
  return [deviceToken(posture), deviceToken(attestation)];
}

export function isDeviceRule(rule: Rule): boolean {
  return rule?.type === "device";
}

function rulePostures(rule: Rule): DeviceMatch[] {
  const raw = (rule?.criteria as Record<string, unknown> | undefined)?.postures;
  return Array.isArray(raw)
    ? raw.map((p) => String(p).trim().toLowerCase()).filter((p): p is DeviceMatch => (DEVICE_MATCHES as readonly string[]).includes(p))
    : [];
}

/** True when some active device rule depends on attestation, so a claim is worth verifying. */
export function rulesNeedAttestation(rules: Rule[]): boolean {
  return rules.some((r) => isDeviceRule(r) && rulePostures(r).some((p) => p === "attested" || p === "unattested"));
}

/** A device rule as the reputation rule the engine can evaluate. */
export function toShadowRule(rule: Rule): Rule {
  const postures = rulePostures(rule);
  return {
    ...rule,
    type: "reputation",
    // A rule with no usable posture would otherwise match everything.
    criteria: { ...(rule.criteria || {}), lists: postures.length ? postures.map(deviceToken) : ["swarm-dev:__none__"] },
  };
}

/** Rules with device rules translated, and the originals by id for restoring names afterwards. */
export function translateRules(rules: Rule[]): { rules: Rule[]; originals: Map<string, Rule> } {
  const originals = new Map<string, Rule>();
  if (!rules.some(isDeviceRule)) return { rules, originals };
  return {
    rules: rules.map((r) => {
      if (!isDeviceRule(r)) return r;
      if (r.id) originals.set(String(r.id), r);
      return toShadowRule(r);
    }),
    originals,
  };
}

/** Puts the operator's device rule back into a decision the engine made on its shadow. */
export function restoreDecision(d: Decision, originals: Map<string, Rule>): Decision {
  if (!originals.size) return d;
  const triggered = d.triggered && originals.has(String(d.triggered.id))
    ? { ...d.triggered, type: "device", name: String(originals.get(String(d.triggered.id))!.name || d.triggered.name) }
    : d.triggered;
  const names = new Set([...originals.values()].map((r) => String(r.name || "")));
  const trace = d.trace.map((step: TraceStep) => {
    const name = String(step.check || "").replace(/^(Allow rule: |Rule: )/, "").replace(/ \((?:observe-only|staged)\)$/, "");
    return names.has(name) && step.matched ? { ...step, reason: "Device posture or attestation matched" } : step;
  });
  return { ...d, triggered, trace };
}

/* ---------------- attestation verification ---------------- */

export interface AttestationVerdict {
  state: AttestationState;
  reason: string;
}

const CACHE_MAX = 5_000;

/**
 * Verifies attestation claims with SwarmTech Shield's attestDevice function and
 * caches answers it marks cacheable (Play Integrity, for up to 5 minutes; an
 * App Attest assertion is single-use and never cached). Never throws: any
 * failure is "unattested" with a reason, so a rule that blocks unattested
 * requests fails closed for that rule only.
 */
export class AttestationVerifier {
  private cache = new Map<string, { until: number; verdict: AttestationVerdict }>();
  private url: string;
  private connectionKey: string;
  private fetchImpl: typeof fetch;
  private clock: () => number;
  private timeoutMs: number;

  constructor(url: string, connectionKey: string, fetchImpl: typeof fetch, clock: () => number, timeoutMs = 1_500) {
    this.url = url;
    this.connectionKey = connectionKey;
    this.fetchImpl = fetchImpl;
    this.clock = clock;
    this.timeoutMs = timeoutMs;
  }

  async verify(claim: AttestationClaim | null, method: string, path: string): Promise<AttestationVerdict> {
    if (!claim) return { state: "unattested", reason: "no attestation sent" };
    const p = path.split("?")[0];
    const key = await cacheKey(claim, method, p);
    const now = this.clock();
    const hit = key ? this.cache.get(key) : undefined;
    if (hit && hit.until > now) return hit.verdict;

    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), this.timeoutMs) : undefined;
    try {
      const res = await this.fetchImpl(this.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ connection_key: this.connectionKey, action: "verify", attestation: claim, method, path: p }),
        signal: ctrl?.signal,
      });
      if (!res.ok) return { state: "unattested", reason: `verification unavailable (${res.status})` };
      const body = (await res.json().catch(() => null)) as { state?: string; reason?: string; ttl_seconds?: number } | null;
      const verdict: AttestationVerdict = {
        state: body?.state === "attested" ? "attested" : "unattested",
        reason: String(body?.reason || "").slice(0, 200),
      };
      const ttl = Math.min(300, Math.max(0, Number(body?.ttl_seconds) || 0));
      if (key && ttl > 0) {
        if (this.cache.size >= CACHE_MAX) this.cache.delete(this.cache.keys().next().value as string);
        this.cache.set(key, { until: now + ttl * 1000, verdict });
      }
      return verdict;
    } catch {
      return { state: "unattested", reason: "verification unavailable" };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}

async function cacheKey(claim: AttestationClaim, method: string, path: string): Promise<string | null> {
  if (claim.provider !== "play_integrity") return null;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  const digest = await subtle.digest("SHA-256", new TextEncoder().encode(`${claim.token}|${method} ${path}`));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** attestDevice's URL, next to the syncRuleCache URL the client already has ("" if it can't be derived). */
export function attestUrlFrom(syncUrl: string): string {
  let url: URL;
  try {
    url = new URL(syncUrl);
  } catch {
    return "";
  }
  const parts = url.pathname.split("/");
  if (parts[parts.length - 1] === "") parts.pop();
  if (parts[parts.length - 1] !== "syncRuleCache") return "";
  parts[parts.length - 1] = "attestDevice";
  url.pathname = parts.join("/");
  url.search = "";
  url.hash = "";
  return url.toString();
}
