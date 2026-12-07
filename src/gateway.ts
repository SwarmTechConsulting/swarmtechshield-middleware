// Gateway mode: asking SwarmTech Shield's screenRequest endpoint for a verdict on
// each request, with optional Ed25519 request signing.
//
// Most apps should use the middleware adapters instead: they screen against rules
// kept in memory, so no request waits on SwarmTech Shield. Gateway mode suits code
// that can't run the middleware (another language behind a proxy, a serverless
// function with no warm memory), and it puts Shield on every request's path, so it
// always has a deadline and a fail mode.
//
// Signing. A screening key travels in every request body, so it can leak through
// proxies and logs, and whoever holds it can make chosen IPs look abusive. When the
// app's owner turns on request signing (console → Protected apps → Caller security),
// each call must also carry
//   x-shield-signature: t=<unix seconds>,kid=<key id>,ed25519=<base64url signature>
// over "<t>.<exact request body>", made with the private signing key shown once in
// the console (sts_sign_…). The private key never leaves your server, so a leaked
// screening key alone is no longer enough. The key id is worked out from the key.

import { normaliseFailClosedPaths, pathFailsClosed } from "./failMode.ts";
import type { FailMode } from "./client.ts";

export const SCREENING_SIGNATURE_HEADER = "x-shield-signature";
const SIGNING_PREFIX = "sts_sign_";

function subtle(): SubtleCrypto | null {
  return (globalThis.crypto && globalThis.crypto.subtle) || null;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(text: string): Uint8Array<ArrayBuffer> | null {
  try {
    const norm = text.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(norm + "=".repeat((4 - (norm.length % 4)) % 4));
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export interface SigningKey {
  /** The key id SwarmTech Shield shows in the console. */
  keyId: string;
  key: CryptoKey;
}

const keyCache = new Map<string, Promise<SigningKey>>();

/**
 * Loads a private signing key (sts_sign_… from the console). Throws on a malformed
 * key, or where the runtime has no Ed25519 in WebCrypto (Node 18.4+, Deno, Bun and
 * Cloudflare Workers have it).
 */
export function loadSigningKey(privateKey: string): Promise<SigningKey> {
  const cached = keyCache.get(privateKey);
  if (cached) return cached;
  const loading = (async () => {
    const s = subtle();
    if (!s) throw new Error("WebCrypto is not available");
    const trimmed = String(privateKey || "").trim();
    if (!trimmed.startsWith(SIGNING_PREFIX)) throw new Error("signing key must start with sts_sign_");
    const der = fromB64url(trimmed.slice(SIGNING_PREFIX.length));
    if (!der) throw new Error("signing key is not valid base64url");
    // Extractable once, only to read the public half and derive the key id.
    const full = await s.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
    const jwk = await s.exportKey("jwk", full);
    const pub = jwk.x ? fromB64url(jwk.x) : null;
    if (!pub) throw new Error("could not read the public key");
    const keyId = b64url(new Uint8Array(await s.digest("SHA-256", pub))).slice(0, 12);
    const key = await s.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
    return { keyId, key };
  })();
  keyCache.set(privateKey, loading);
  loading.catch(() => keyCache.delete(privateKey));
  return loading;
}

/** The x-shield-signature value for one screening request body. */
export async function signScreeningRequest(privateKey: string, body: string, nowMs = Date.now()): Promise<string> {
  const { keyId, key } = await loadSigningKey(privateKey);
  const t = Math.floor(nowMs / 1000);
  const sig = new Uint8Array(await subtle()!.sign("Ed25519", key, new TextEncoder().encode(`${t}.${body}`)));
  return `t=${t},kid=${keyId},ed25519=${b64url(sig)}`;
}

/* ------------------------------------------------------------------ */
/* Gateway client                                                      */
/* ------------------------------------------------------------------ */

export interface GatewayOptions {
  /** The app's screening key (sts_…). Keep it in an environment variable. */
  screeningKey: string;
  /** Full URL of the screenRequest function, e.g. https://swarmtechshield.com/functions/screenRequest. */
  url: string;
  /** Private signing key (sts_sign_…) when the app requires or accepts signed requests. */
  signingKey?: string;
  /** Give up on SwarmTech Shield after this long and apply the fail mode. Default 1000 ms. */
  timeoutMs?: number;
  /** What to do when Shield can't answer in time or errors. Default "open". */
  failMode?: FailMode;
  /** Paths that fail closed even when the fail mode is open (login, payment, admin…). */
  failClosedPaths?: string[];
  /** Called on timeouts, errors and refused calls. Never throws into your app. */
  onError?: (error: Error, context: string) => void;
  fetch?: typeof fetch;
  now?: () => number;
}

export interface GatewayRequest {
  ip: string;
  method?: string;
  path?: string;
  userAgent?: string;
  country?: string;
  port?: number;
  bodySize?: number;
  headers?: Record<string, string>;
}

export interface GatewayResult {
  allowed: boolean;
  verdict: "allowed" | "blocked" | "throttled";
  /** "gateway": SwarmTech Shield answered. "fail-open" / "fail-closed": it didn't, and the fail mode decided. */
  source: "gateway" | "fail-open" | "fail-closed";
  reason: string;
  /** For a refused call (bad key, bad signature, caller not allowed): the server's error code. */
  error?: string;
}

/**
 * Screens each request by calling SwarmTech Shield. Never throws: a timeout, network
 * error, 5xx or refused call applies the fail mode and is reported through onError.
 */
export function createGatewayClient(options: GatewayOptions) {
  const doFetch = options.fetch || globalThis.fetch;
  const now = options.now || Date.now;
  const timeoutMs = options.timeoutMs ?? 1000;
  const failClosed = normaliseFailClosedPaths(options.failClosedPaths || []);
  const report = (error: Error, context: string) => {
    try {
      options.onError?.(error, context);
    } catch {
      /* never into the app */
    }
  };

  const fallback = (path: string, reason: string, error?: string): GatewayResult => {
    const closed = options.failMode === "closed" || pathFailsClosed(path, failClosed);
    return closed
      ? { allowed: false, verdict: "blocked", source: "fail-closed", reason, error }
      : { allowed: true, verdict: "allowed", source: "fail-open", reason, error };
  };

  async function screen(req: GatewayRequest): Promise<GatewayResult> {
    const path = req.path || "/";
    if (!options.screeningKey || !options.url) {
      report(new Error("screeningKey and url are required"), "config");
      return fallback(path, "Gateway not configured");
    }
    const body = JSON.stringify({
      screening_key: options.screeningKey,
      source_ip: req.ip,
      method: req.method || "GET",
      path,
      user_agent: req.userAgent || "",
      country: req.country || "",
      ...(req.port !== undefined ? { port: req.port } : {}),
      ...(req.bodySize !== undefined ? { body_size: req.bodySize } : {}),
      ...(req.headers ? { headers: req.headers } : {}),
    });
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (options.signingKey) {
      try {
        headers[SCREENING_SIGNATURE_HEADER] = await signScreeningRequest(options.signingKey, body, now());
      } catch (e) {
        // Unsigned is still sent: an app with signing "optional" accepts it, "required" refuses it.
        report(e instanceof Error ? e : new Error(String(e)), "signing");
      }
    }

    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      const res = await doFetch(options.url, { method: "POST", headers, body, signal: controller?.signal });
      const data: any = await res.json().catch(() => ({}));
      if (res.ok && (data.verdict === "allowed" || data.verdict === "blocked" || data.verdict === "throttled")) {
        return { allowed: data.verdict === "allowed", verdict: data.verdict, source: "gateway", reason: String(data.reason || "") };
      }
      const code = String(data.error || `http_${res.status}`);
      report(new Error(`screenRequest refused: ${code}`), "screen");
      return fallback(path, `SwarmTech Shield refused the call (${code})`, code);
    } catch (e) {
      const aborted = (e as any)?.name === "AbortError";
      report(aborted ? new Error(`screenRequest timed out after ${timeoutMs} ms`) : e instanceof Error ? e : new Error(String(e)), "screen");
      return fallback(path, aborted ? "SwarmTech Shield did not answer in time" : "SwarmTech Shield could not be reached");
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  return { screen };
}
