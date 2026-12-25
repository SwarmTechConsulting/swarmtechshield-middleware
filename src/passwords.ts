// Password checks that keep the password inside your app.
//
//  - PasswordTagger: turns a password into a 64-bit tag, so the middleware can notice the
//    same password being tried on many accounts (password spraying) without keeping it.
//    The tag is SipHash-2-4 under a random key that exists only in this process's memory:
//    tags are never logged or uploaded, and mean nothing outside the process.
//  - checkBreachedPassword(): asks the Pwned Passwords range API whether a new password is
//    in a known breach. Only the first 5 characters of its SHA-1 hash are sent (k-anonymity),
//    never the password, the full hash or the account.
//
// Runtime-agnostic (Node, Deno, Bun, Workers).

/* ------------------------------------------------------------------ */
/* Tags for spotting a repeated password                               */
/* ------------------------------------------------------------------ */

const MASK = 0xffffffffffffffffn;
const rotl = (x: bigint, b: bigint) => ((x << b) | (x >> (64n - b))) & MASK;

/** SipHash-2-4, a keyed hash made for short inputs under a secret 16-byte key. */
export function sipHash24(key: Uint8Array, data: Uint8Array): bigint {
  const word = (b: Uint8Array, at: number, n = 8) => {
    let w = 0n;
    for (let i = n - 1; i >= 0; i--) w = (w << 8n) | BigInt(b[at + i]);
    return w;
  };
  const k0 = word(key, 0), k1 = word(key, 8);
  let v0 = k0 ^ 0x736f6d6570736575n, v1 = k1 ^ 0x646f72616e646f6dn;
  let v2 = k0 ^ 0x6c7967656e657261n, v3 = k1 ^ 0x7465646279746573n;
  const rounds = (n: number) => {
    while (n-- > 0) {
      v0 = (v0 + v1) & MASK; v1 = rotl(v1, 13n) ^ v0; v0 = rotl(v0, 32n);
      v2 = (v2 + v3) & MASK; v3 = rotl(v3, 16n) ^ v2;
      v0 = (v0 + v3) & MASK; v3 = rotl(v3, 21n) ^ v0;
      v2 = (v2 + v1) & MASK; v1 = rotl(v1, 17n) ^ v2; v2 = rotl(v2, 32n);
    }
  };
  const full = data.length - (data.length % 8);
  for (let i = 0; i < full; i += 8) {
    const m = word(data, i);
    v3 ^= m; rounds(2); v0 ^= m;
  }
  const last = (BigInt(data.length & 255) << 56n) | word(data, full, data.length % 8);
  v3 ^= last; rounds(2); v0 ^= last;
  v2 ^= 255n; rounds(4);
  return v0 ^ v1 ^ v2 ^ v3;
}

const MAX_PASSWORD = 1024;

export class PasswordTagger {
  private key: Uint8Array | null = null;

  constructor() {
    // Without a secure random source there is no secret key, so nothing is tagged.
    const c = (globalThis as { crypto?: Crypto }).crypto;
    if (c && typeof c.getRandomValues === "function") this.key = c.getRandomValues(new Uint8Array(16));
  }

  /** A tag for this value, or null when it can't be tagged. `kind` keeps passwords and accounts apart. */
  tag(kind: "password" | "user", value: unknown): bigint | null {
    if (!this.key || typeof value !== "string" || !value) return null;
    return sipHash24(this.key, new TextEncoder().encode(`${kind}\0${value.slice(0, MAX_PASSWORD)}`));
  }
}

/* ------------------------------------------------------------------ */
/* Breached passwords                                                  */
/* ------------------------------------------------------------------ */

export interface BreachCheckOptions {
  /** Breach sightings before a password counts as breached. Default 1. */
  minCount?: number;
  /** Longest to wait for the answer. Default 2000 ms. */
  timeoutMs?: number;
  /** Range endpoint, for a mirror you host. The 5-character prefix is appended. */
  rangeUrl?: string;
  /** Custom fetch, e.g. for tests. */
  fetch?: typeof fetch;
}

export interface BreachCheckResult {
  /** True when the password is in a known breach at least `minCount` times. */
  breached: boolean;
  /** Times it was seen in known breaches. */
  count: number;
  /** False when the check couldn't be made (timeout, service down): `breached` is then false and unproven. */
  checked: boolean;
  /** Why it couldn't be made. Never contains the password or its hash. */
  error?: string;
}

const RANGE_URL = "https://api.pwnedpasswords.com/range/";

/**
 * Is this new password in a known breach? Call it at sign-up and when a password is changed
 * or reset. Never throws: if the service can't be reached the result has checked: false,
 * so sign-ups keep working.
 */
export async function checkBreachedPassword(password: string, options: BreachCheckOptions = {}): Promise<BreachCheckResult> {
  const failed = (error: string): BreachCheckResult => ({ breached: false, count: 0, checked: false, error });
  if (typeof password !== "string" || !password) return failed("no password given");
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (!subtle) return failed("WebCrypto is not available");
  const doFetch = options.fetch ?? (typeof fetch !== "undefined" ? fetch : undefined);
  if (!doFetch) return failed("fetch is not available");

  const abort = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    // SHA-1 is the index the breach list uses, not a way of protecting the password.
    const digest = await subtle.digest("SHA-1", new TextEncoder().encode(password));
    const hash = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    const suffix = hash.slice(5);
    const lookup = (async () => {
      const res = await doFetch(`${options.rangeUrl ?? RANGE_URL}${hash.slice(0, 5)}`, {
        // Padding hides from anyone watching the connection which range was asked for.
        headers: { "add-padding": "true", "user-agent": "swarmtechshield-middleware" },
        signal: abort.signal,
      });
      if (!res.ok) throw new Error(`breach list answered ${res.status}`);
      return await res.text();
    })();
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new Error("breach list timed out"));
        abort.abort();
      }, options.timeoutMs ?? 2_000);
    });
    const body = await Promise.race([lookup, timeout]);
    let count = 0;
    let lines = 0;
    for (const line of body.split("\n")) {
      const m = /^([0-9A-F]{35}):(\d+)\s*$/i.exec(line);
      if (!m) continue;
      lines++;
      if (m[1].toUpperCase() === suffix) count = Number(m[2]); // padding entries count 0
    }
    // Every range has entries, so none means something else answered (a proxy page, say).
    if (!lines) return failed("breach list sent an unexpected answer");
    return { breached: count >= Math.max(1, options.minCount ?? 1), count, checked: true };
  } catch (err) {
    const message = err instanceof Error && err.message.startsWith("breach list") ? err.message : "breach list could not be reached";
    return failed(message);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
