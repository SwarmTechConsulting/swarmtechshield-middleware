// Challenge rules: a rule with action "challenge" makes the visitor prove they are a
// real browser before the request reaches the app. The proof is a Cloudflare
// Turnstile widget (free, privacy-friendly, usually invisible). Once it passes, the
// visitor gets a signed pass cookie for `passSeconds` and is not asked again.
//
//   app.use(SwarmTechShield.express({
//     connectionKey, syncUrl, logUrl,
//     challenge: { siteKey: process.env.TURNSTILE_SITE_KEY, secretKey: process.env.TURNSTILE_SECRET_KEY },
//   }));
//
// Flow:
//  1. A request matches a challenge rule and carries no valid pass: a browser page
//     request (GET/HEAD asking for HTML) gets a small page with the widget; anything
//     else (API calls, form posts) gets 403 with {"error":"challenge_required"}.
//  2. The widget's token comes back to CHALLENGE_PATH as a GET with ?t=<token>&r=<path>.
//     The middleware checks it with Turnstile's siteverify (the only network call on
//     the request path, and only for this one request), sets the pass cookie and
//     redirects to the original path.
//  3. Later requests with the pass skip challenge rules (blocks still apply).
//
// The pass is an HMAC over its expiry, the client IP and the user agent, keyed from
// the connection key, so it can't be forged or moved to another visitor. Without a
// siteKey/secretKey, challenge rules let the request through with result.challenge
// set, so your own code can ask for a CAPTCHA or second factor instead.

import { hmacSha256Hex, sha256Hex, timingSafeEqualHex } from "./defence.ts";

export const CHALLENGE_PATH = "/.well-known/shield-challenge";
export const PASS_COOKIE = "__shield_pass";
const VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const MAX_TOKEN = 2048;

export interface ChallengeOptions {
  /** Turnstile site key (public; shown in the page). */
  siteKey: string;
  /** Turnstile secret key (server only). */
  secretKey: string;
  /** How long a passed challenge lasts. Default 1800 s (30 min). */
  passSeconds?: number;
  /** Mark the pass cookie Secure (HTTPS only). Default true; set false only for local http development. */
  secureCookie?: boolean;
  /** Timeout for the siteverify call. Default 3 s. */
  verifyTimeoutMs?: number;
  /** Page title shown to visitors. Default "Checking your browser". */
  title?: string;
}

/** What to send back for a challenge step (the page, a refusal, or the redirect after a pass). */
export interface ChallengeResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

function cookieValue(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}

/** Only same-site relative paths are followed after a pass (no open redirects). */
export function safeReturnPath(r: string | null | undefined): string {
  const p = String(r || "/");
  if (!p.startsWith("/") || p.startsWith("//") || p.startsWith("/\\") || /[\r\n\t]/.test(p) || p.length > 2000) return "/";
  if (p.startsWith(CHALLENGE_PATH)) return "/";
  return p;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

/** True when the request is a browser asking for a page (so a challenge page makes sense). */
export function wantsHtml(method: string, accept: string | undefined): boolean {
  const m = method.toUpperCase();
  if (m !== "GET" && m !== "HEAD") return false;
  return !!accept && accept.toLowerCase().includes("text/html");
}

export class Challenge {
  readonly opts: Required<ChallengeOptions>;
  private key: string;
  private fetchImpl: typeof fetch;
  private clock: () => number;

  constructor(connectionKey: string, opts: ChallengeOptions, fetchImpl: typeof fetch, clock: () => number) {
    this.fetchImpl = fetchImpl;
    this.clock = clock;
    this.opts = {
      passSeconds: 1800,
      secureCookie: true,
      verifyTimeoutMs: 3000,
      title: "Checking your browser",
      ...opts,
    };
    this.key = `shield-challenge-pass:${connectionKey}`;
  }

  /** Configured with both keys. */
  static usable(opts: ChallengeOptions | undefined | false): opts is ChallengeOptions {
    return !!opts && typeof opts.siteKey === "string" && !!opts.siteKey && typeof opts.secretKey === "string" && !!opts.secretKey;
  }

  private async sign(exp: number, ip: string, ua: string): Promise<string | null> {
    const uaHash = (await sha256Hex(ua || "")) || "";
    return hmacSha256Hex(this.key, `${exp}|${ip}|${uaHash}`);
  }

  /** Does the request carry a valid, unexpired pass for this IP and user agent? */
  async hasPass(cookieHeader: string | undefined, ip: string, ua: string): Promise<boolean> {
    const v = cookieValue(cookieHeader, PASS_COOKIE);
    if (!v) return false;
    const dot = v.indexOf(".");
    if (dot < 1) return false;
    const exp = Number(v.slice(0, dot));
    const sig = v.slice(dot + 1);
    if (!Number.isInteger(exp) || exp * 1000 <= this.clock() || !/^[0-9a-f]{64}$/.test(sig)) return false;
    const expected = await this.sign(exp, ip, ua);
    return !!expected && timingSafeEqualHex(expected, sig);
  }

  /** The Set-Cookie value for a new pass. */
  async passCookie(ip: string, ua: string): Promise<string | null> {
    const exp = Math.floor(this.clock() / 1000) + this.opts.passSeconds;
    const sig = await this.sign(exp, ip, ua);
    if (!sig) return null;
    return `${PASS_COOKIE}=${exp}.${sig}; Path=/; Max-Age=${this.opts.passSeconds}; HttpOnly; SameSite=Lax${this.opts.secureCookie ? "; Secure" : ""}`;
  }

  /** Check a widget token with Turnstile. Never throws. */
  async verify(token: string, ip: string): Promise<{ ok: boolean; error?: string }> {
    if (!token || token.length > MAX_TOKEN) return { ok: false, error: "invalid_token" };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.opts.verifyTimeoutMs);
    try {
      const body = new URLSearchParams({ secret: this.opts.secretKey, response: token, ...(ip ? { remoteip: ip } : {}) });
      const res = await this.fetchImpl(VERIFY_URL, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: body.toString(),
        signal: controller.signal,
      });
      if (!res.ok) return { ok: false, error: `siteverify_http_${res.status}` };
      const json = (await res.json()) as { success?: boolean; "error-codes"?: string[] };
      return json.success === true ? { ok: true } : { ok: false, error: (json["error-codes"] || []).join(",") || "failed" };
    } catch (err) {
      return { ok: false, error: (err as Error)?.name === "AbortError" ? "siteverify_timeout" : "siteverify_unreachable" };
    } finally {
      clearTimeout(timer);
    }
  }

  /** The page with the widget. On success it sends the token to CHALLENGE_PATH. */
  page(returnTo: string): ChallengeResponse {
    const r = safeReturnPath(returnTo);
    const title = escapeHtml(this.opts.title);
    const body = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>${title}</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f6f7f9;color:#1b1f24;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
main{background:#fff;border-radius:12px;padding:32px 28px;max-width:420px;box-shadow:0 1px 3px rgba(0,0,0,.08);text-align:center}
h1{font-size:20px;margin:0 0 8px}p{font-size:14px;color:#4a5361;margin:0 0 20px}.f{display:flex;justify-content:center;min-height:65px}</style>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head>
<body><main><h1>${title}</h1><p>This site is protected against automated traffic. This usually takes a second.</p>
<form class="f" method="get" action="${CHALLENGE_PATH}"><input type="hidden" name="r" value="${escapeHtml(r)}">
<div class="cf-turnstile" data-sitekey="${escapeHtml(this.opts.siteKey)}" data-response-field-name="t" data-callback="shieldPassed"></div>
<noscript><p>Please enable JavaScript to continue.</p></noscript></form></main>
<script>function shieldPassed(){document.querySelector("form").submit()}</script></body></html>`;
    return {
      status: 403,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy": "default-src 'none'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'",
        "x-shield-challenge": "1",
      },
      body,
    };
  }

  /** The refusal for non-page requests that need a challenge. */
  refusal(): ChallengeResponse {
    return {
      status: 403,
      headers: { "content-type": "application/json", "cache-control": "no-store", "x-shield-challenge": "1" },
      body: JSON.stringify({ error: "challenge_required", challenge_path: CHALLENGE_PATH }),
    };
  }

  /** Handle the token coming back from the page: set the pass and redirect, or show the page again. */
  async complete(query: URLSearchParams, ip: string, ua: string): Promise<{ passed: boolean; error?: string; response: ChallengeResponse }> {
    const r = safeReturnPath(query.get("r"));
    const check = await this.verify(query.get("t") || "", ip);
    if (!check.ok) return { passed: false, error: check.error, response: this.page(r) };
    const cookie = await this.passCookie(ip, ua);
    if (!cookie) return { passed: false, error: "no_crypto", response: this.page(r) };
    return {
      passed: true,
      response: { status: 303, headers: { location: r, "set-cookie": cookie, "cache-control": "no-store" }, body: "" },
    };
  }
}
