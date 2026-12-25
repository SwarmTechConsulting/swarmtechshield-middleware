# @swarmtechshield/middleware

Drop-in SwarmTech Shield request screening for Express, Next.js, Cloudflare Workers and Base44/Deno functions.

Your app keeps a local copy of its SwarmTech Shield rules and judges every request on the spot. There is no network call per request, so screening adds well under a millisecond. Traffic logs go to SwarmTech Shield in the background, and the console shows them as usual.

```
                 every 30 s (background)
  your app  ───────────────────────────────▶  syncRuleCache    (rules + blocklist)
     │
     │  each request: judged locally by the same engine SwarmTech Shield's server uses
     │
     └──── every 5 s or 100 events ───────▶  submitTrafficLog (traffic logs)
```

## Install

```bash
npm install @swarmtechshield/middleware
```

No runtime dependencies. Requires Node 18+, or any runtime with `fetch` (Deno, Bun, Cloudflare Workers, edge runtimes).

You need three values from the [SwarmTech Shield console](https://swarmtechshield.com) (**Admin Console → Connections** and the **Integration** page):

| Value | Where it goes |
|---|---|
| Connection key (`sts_conn_…`) | An environment variable, e.g. `SWARMTECH_SHIELD_KEY`. Never put it in browser code or commit it. |
| Sync URL (`…/functions/syncRuleCache`) | `syncUrl` |
| Log URL (`…/functions/submitTrafficLog`) | `logUrl` |

## Usage

### Express

```js
import express from "express";
import { SwarmTechShield } from "@swarmtechshield/middleware"; // or: const { SwarmTechShield } = require("@swarmtechshield/middleware");

const app = express();
app.set("trust proxy", 1); // one load balancer in front of the app; makes req.ip the real client

app.use(SwarmTechShield.express({
  connectionKey: process.env.SWARMTECH_SHIELD_KEY,
  syncUrl: process.env.SWARMTECH_SHIELD_SYNC_URL,
  logUrl: process.env.SWARMTECH_SHIELD_LOG_URL,
}));
```

Blocked requests get `403 Forbidden`, throttled ones `429` with `Retry-After`. The result is also on `req.swarmtechshield` if you want to inspect it.

### Next.js (`middleware.ts`)

```ts
import { SwarmTechShield } from "@swarmtechshield/middleware";

export const middleware = SwarmTechShield.nextjs({
  connectionKey: process.env.SWARMTECH_SHIELD_KEY!,
  syncUrl: process.env.SWARMTECH_SHIELD_SYNC_URL!,
  logUrl: process.env.SWARMTECH_SHIELD_LOG_URL,
});

export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
```

On Vercel the client IP comes from `x-real-ip` and the country from `x-vercel-ip-country`, both set by Vercel. **Anywhere else** (`next start` on your own server, Docker, another host) those headers could come from the visitor, so they aren't read: pass `trustedHeader` (the header your proxy overwrites), `trustedProxyCount` or `getClientIp`. Until you do, IP rules can't apply and `onError` says so once.

### Cloudflare Workers

```ts
import { SwarmTechShield } from "@swarmtechshield/middleware";

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const result = await SwarmTechShield.cloudflare(request, {
      connectionKey: env.SWARMTECH_SHIELD_KEY,
      syncUrl: env.SWARMTECH_SHIELD_SYNC_URL,
      logUrl: env.SWARMTECH_SHIELD_LOG_URL,
    }, ctx);
    if (!result.allowed) return SwarmTechShield.toResponse(result)!;
    return fetch(request);
  },
};
```

The client IP comes from `CF-Connecting-IP` and the country from `request.cf`.

### Base44 backend functions (Deno)

```ts
import { SwarmTechShield } from "npm:@swarmtechshield/middleware@0.18.0";

export default async function (req: Request): Promise<Response> {
  const result = await SwarmTechShield.base44(req, {
    connectionKey: Deno.env.get("SWARMTECH_SHIELD_KEY")!,
    syncUrl: Deno.env.get("SWARMTECH_SHIELD_SYNC_URL")!,
    logUrl: Deno.env.get("SWARMTECH_SHIELD_LOG_URL"),
  });
  if (!result.allowed) return SwarmTechShield.toResponse(result)!;

  // ... your handler
  return Response.json({ ok: true });
}
```

There is no `waitUntil` in this environment. So on the requests where a log flush is due, the function waits for it, for at most `backgroundWaitMs` (default 500 ms). The other requests don't wait at all.

### Edge gateway (Cloudflare Workers, no code changes in your app)

Put SwarmTech Shield in front of any site as a reverse proxy at Cloudflare's edge: requests are screened there and only allowed ones are forwarded to your origin.

```ts
import { edgeGateway } from "@swarmtechshield/middleware";
export default edgeGateway((env) => ({
  origin: env.ORIGIN_URL,                  // where your app really lives
  originSecret: env.SHIELD_ORIGIN_SECRET,  // sent as x-shield-edge so the origin can refuse bypass
  connectionKey: env.SHIELD_CONNECTION_KEY,
  syncUrl: env.SHIELD_SYNC_URL,
  logUrl: env.SHIELD_LOG_URL,
}));
```

Set `cacheStatic: true` to keep static files (images, fonts, scripts, styles) in Cloudflare's edge cache after screening, so repeat requests skip the origin. Only cookie-less GETs and cacheable 200 answers are stored. For a full CDN, run Cloudflare's own proxy in front of your site as well; Shield works behind it.

The [`edge-gateway/`](edge-gateway/) folder is a ready-to-deploy Worker (wrangler.toml, secrets, and how to lock the origin so traffic can't go around the gateway). The origin's status codes feed response signals; an unreachable origin answers 502 (504 after `originTimeoutMs`, default 30 s); redirects go back to the visitor; WebSockets pass through.

### Anything else (Deno.serve, Bun.serve, Hono, custom servers)

```ts
const result = await SwarmTechShield.screenRequest(request, { connectionKey, syncUrl, logUrl, trustedHeader: "x-real-ip" });
// Deno.serve: the real peer address is in the handler's second argument.
//   Deno.serve((request, info) => SwarmTechShield.screenRequest(request, { connectionKey, syncUrl, logUrl, getClientIp: () => info.remoteAddr.hostname }))
// or, with your own request parsing:
const client = SwarmTechShield.getClient({ connectionKey, syncUrl, logUrl });
const result = await client.check({ ip, method, path, userAgent, bodySize, country });
```

## The client IP: read this

Every IP-based feature depends on getting the real client IP. Requests can include their own `X-Forwarded-For`, so **the first value in that header can be faked**. If you used it, an attacker could pose as an allowlisted IP. Defaults per adapter:

| Adapter | Default source | Reported as | Override |
|---|---|---|---|
| Express | `req.ip`, which follows `app.set("trust proxy", …)`, else the socket address | `configured` / `socket` | `trustedHeader`, `trustedProxyCount`, `getClientIp` |
| Next.js on Vercel | `x-real-ip` | `platform` | same |
| Next.js elsewhere | **none**: the IP stays empty until you choose a source | `none` | same |
| Cloudflare | `CF-Connecting-IP` | `platform` | same |
| Base44 | `X-Forwarded-For` counted from the right (one proxy) | `assumed` | same |
| Generic `screenRequest` | **none**: a bare `Request` has no trustworthy source | `none` | same |

The adapter reports how it found the IP (`client.status().ipSource`) with each full sync, and the SwarmTech Shield console warns on any app whose IPs could be spoofed (`none` or `assumed`) or that looks to be behind an unconfigured proxy (Express seeing a private address with `X-Forwarded-For` set, which would make every visitor look like the proxy).

`trustedProxyCount` is the number of proxies **you** run that append to `X-Forwarded-For`. Only set `trustedHeader` to a header your own infrastructure writes and overwrites.

If no IP can be found, IP rules, the blocklist and rate limits are skipped for that request. Attack-pattern checks still run, and `onError` is called once with a warning.

## How a request is judged

The engine (`src/engine.ts`) runs these checks in order:

1. **Allow rules.** A matching allow rule ends evaluation; nothing later can block that request.
2. **Blocklist.** Expired entries are ignored. IPs caught by auto-detection are also blocked locally for `localBlockSeconds`.
3. **Block and throttle rules**, by priority. Observe-only rules are logged, never enforced. Rolled-back and inactive rules are skipped.
4. **Deep request inspection.** The path, query string, headers, cookies and body are scored for attack payloads (see below). A matching request is blocked when it is in block mode; in observe mode it is only recorded. When inspection is actively blocking, it supersedes the legacy path-signature scan.
5. **Scanner tools.** Dedicated attack tools (`sqlmap`, `nikto`, `nuclei`…) are blocked by user agent. General clients like `curl` and `python-requests` are **not**.
6. **Rate burst.** More than 120 requests from one IP in 60 s is blocked; configure with `burst`.

`result.decision.trace` lists every step with a plain-English reason, and the trace always ends on the actual verdict.

## Deep request inspection

Inspection looks inside the whole request, not just the URL, so an injection sent in a POST body or a cookie is caught. It covers SQL injection, cross-site scripting, path traversal and file inclusion, command injection, SSRF, template injection (SSTI), XXE, NoSQL injection, prototype pollution, Log4Shell-style `${jndi:}` lookups, and probes for sensitive files such as `.env` and `.git`. It also flags prompt injection aimed at AI features (category `llm`): chat-template control tokens such as `<|im_start|>` block on their own, while phrases like "ignore previous instructions" score below the threshold and show in findings, because pattern matching is a detection signal, not a defence. Treat anything you pass to a model as data either way.

Each finding adds to an anomaly score, the way the OWASP Core Rule Set works. One high-confidence finding (score 5) blocks on its own; weaker hints only block when several appear together. This keeps both evasion and false alarms low.

```js
app.use(SwarmTechShield.express({
  connectionKey: process.env.SWARMTECH_SHIELD_KEY,
  syncUrl: process.env.SWARMTECH_SHIELD_SYNC_URL,
  logUrl: process.env.SWARMTECH_SHIELD_LOG_URL,
  inspection: true, // block; omit for observe-only, the default
}));
```

**Roll it out in observe mode first.** By default (`inspection` left unset) it runs in observe mode: every would-be block is logged to the console as an incident, but nothing is blocked. Watch those for a week, add exclusions for any false positives, then switch to `inspection: true`.

`inspection` accepts a config object:

| Field | Default | What it does |
|---|---|---|
| `mode` | `"observe"` (`"block"` when you pass `inspection: true`) | `"block"`, `"observe"` or `"off"`. |
| `paranoia` | `1` | 1 to 4. Level 1 is high-confidence only. Higher levels catch more but flag more; raise per app after watching observe mode. |
| `threshold` | `5` | Block when the score reaches this. |
| `autoBlockScore` | `10` | Also blocklist the IP on this server (for `localBlockSeconds`) when a single request scores this high. `0` disables. |
| `exclusions` | none | Known false positives to ignore, by path, location, parameter name and/or rule. |
| `disabledRules` | none | Rule ids or categories (e.g. `"xss"`) switched off everywhere. |
| `maxBodyBytes` | `65536` | How much of the body to read for inspection (adapter option). `0` turns body reading off. |

An exclusion silences one known-good case without weakening the rest:

```js
inspection: {
  mode: "block",
  exclusions: [
    // A markdown editor whose "content" field legitimately contains HTML and code.
    { path: "^/posts/.*/edit", locations: ["body"], names: ["content"], rules: ["xss"] },
  ],
}
```

Call `SwarmTechShield.inspect(request, config)` directly if you want to score a request yourself. Findings redact values of sensitive fields (passwords, tokens, cards) before they reach logs.

## Active defences

These use what only middleware running inside your app can see.

### Decoys and canary credentials (on by default)

Requests for trap paths that real visitors never ask for (`/.env`, `/.git/config`, `/wp-admin`, `/phpmyadmin`, `/backup.sql` and others in `DEFAULT_DECOY_PATHS`) are blocked, and the IP is blocked on that server for `localBlockSeconds`. Bait paths such as `/.env` answer with a believable fake file carrying **canary credentials**. If anyone later presents one of those values anywhere in a request, they read the bait, and they are blocked.

Add a hidden field to your forms to catch bots that fill in every input:

```js
import { honeypotFieldHtml } from "@swarmtechshield/middleware";
// inside each <form>:  ${honeypotFieldHtml()}
```

Options: `decoys: { paths, bait, formField, blockIp }`, or `decoys: false`. Allow rules still win.

### Login, payment and sign-up protection

Tell the middleware how attempts went, and it stops abuse by account as well as by IP:

```js
const shield = { connectionKey: process.env.SWARMTECH_SHIELD_KEY, syncUrl: process.env.SWARMTECH_SHIELD_SYNC_URL };
app.use(SwarmTechShield.express({ ...shield, getUser: (req) => req.body?.email }));

app.post("/login", async (req, res) => {
  const ok = await signIn(req.body.email, req.body.password);
  SwarmTechShield.reportOutcome(shield, { type: "login", ip: req.ip, user: req.body.email, success: ok, password: req.body.password });
  // ...
});
```

| Type | Guarded paths (default) | Stops |
|---|---|---|
| `login` | `/login`, `/signin`, `/api/auth*`, `/auth*`… | 8 failures for one account, 20 failures or 10 accounts from one IP, per 15 min (throttle) |
| `payment` | `/checkout*`, `/pay*`, `/payment*`, `/orders*`… | 6 failures, or 4 different cards from one IP or account, per hour (block). Pass your payment provider's card `fingerprint`, never card numbers |
| `signup` | `/signup`, `/register`… | 5 sign-ups or 20 failures from one IP per hour (throttle) |

Override any of these with `outcomes: { login: { paths, maxFailuresPerUser, … } }`.

#### Credential stuffing spread across many IPs

Attackers using a proxy pool try each IP, and each account, only once or twice, so none of the limits above ever fires. Across the whole app it still stands out, so login protection also watches all login outcomes together. When, within 10 minutes, there are at least **30 failed logins from at least 10 IPs for at least 10 accounts, and at least 70% of attempts fail**, login defence switches on for login paths until 10 minutes after that stops being true.

What it does is set by `response`:

| `response` | During an episode |
|---|---|
| `"challenge"` (default) | Login requests are allowed with `result.challenge` set, so your handler can require a CAPTCHA or second factor. Nothing is blocked. |
| `"throttle-unknown"` | Login attempts from IPs that haven't signed in successfully in the last 7 days are throttled; returning users' IPs get through. |
| `"observe"` | Only reported. |

```js
app.post("/login", async (req, res) => {
  if (req.swarmtechshield?.challenge && !(await captchaPassed(req))) return res.status(401).json({ captcha: true });
  // ... sign in, then reportOutcome as above
});
```

Blocking IPs is pointless against a pool that uses each one once, so the defence never blocks addresses. Each episode is reported to SwarmTech Shield once (as an incident with counts only: failures, IPs, accounts, failure rate; usernames never leave your app), where it raises an alert and can run automations. Tune it with `outcomes: { login: { distributed: { minFailures, minIps, minUsers, minFailureRatio, windowSeconds, cooldownSeconds, response } } }`, or switch it off with `distributed: false`. `client.status().loginDefence` shows whether it's on.

#### One password tried on many accounts (password spraying)

Spraying tries a common password such as `Summer2026!` on account after account, so no account and no IP collects enough failures to stand out. Pass `password` in your login reports, as above, and the middleware notices the password instead: when the same one has **failed for 10 different accounts within an hour**, login defence switches on for login paths until 10 minutes after the last such failure. `response` works as in the table above, and the default is the same soft challenge.

The password never leaves your app and is never stored. `reportOutcome()` immediately turns it into a 64-bit tag (SipHash under a random key that exists only in that server's memory), keeps only the tag, and only for failed logins. Tags are never logged or uploaded: SwarmTech Shield receives the counts alone. Without `password` in the reports this check stays off and everything else works as before.

Tune it with `outcomes: { login: { spray: { minUsers, windowSeconds, cooldownSeconds, response } } }`, or switch it off with `spray: false`. `client.status().loginDefence.spray` shows a spray in progress. Counts are per server and are lost on a restart, so an app spread over many servers or short-lived functions sees only part of a slow spray on each; lower `minUsers` there. A large site where many people mistype the same very common password may want it higher.

#### Breached passwords at sign-up

Stuffing works because people reuse passwords that have already leaked. Refuse those when a password is chosen: at sign-up, and on password change and reset.

```js
import { checkBreachedPassword } from "@swarmtechshield/middleware";

app.post("/signup", async (req, res) => {
  const { breached } = await checkBreachedPassword(req.body.password);
  if (breached) return res.status(400).json({ error: "This password has appeared in a data breach. Please choose another." });
  // ... create the account
});
```

It asks the free [Pwned Passwords](https://haveibeenpwned.com/Passwords) service, sending only the first 5 characters of the password's SHA-1 hash; the password, the full hash and the account stay in your app, and nothing goes to SwarmTech Shield. The call is made only when you make it, never while requests are being screened. Your server must be able to reach `api.pwnedpasswords.com`.

It never throws. If the service can't be reached within 2 seconds the answer is `{ breached: false, checked: false, error }`, so sign-ups keep working; look at `checked` if you would rather refuse. Options: `{ minCount, timeoutMs, rangeUrl, fetch }`, where `minCount` ignores passwords seen fewer times and `rangeUrl` points at a mirror you host.

### Source reputation (threat lists)

SwarmTech Shield keeps platform threat lists, refreshed every 6 hours: **Spamhaus DROP** (networks run by criminals), **Tor exit relays**, and **cloud and hosting providers** (AWS, Google Cloud, Oracle, DigitalOcean). A *Source Reputation* rule in the console matches requests from addresses on one or more lists, optionally only for a method or path, for example "block Tor on `/admin`" or "throttle cloud traffic on `POST /login`".

The middleware receives only the lists your rules use, with the rule sync, and only when its copy is out of date; it checks each request in memory. `client.status().threatLists` shows what it holds. Rules of this type need 0.10.0 or later; older versions ignore them (an unknown rule type matches nothing).

### Mobile apps: device posture and attestation

A phone app can add an `X-Shield-Device` header to the calls it makes to your API: what it reads about its own runtime, and optionally proof from the platform.

```
X-Shield-Device: {"posture":"rooted","signals":["root"]}
X-Shield-Device: {"posture":"clean","attestation":{"provider":"play_integrity","token":"..."}}
X-Shield-Device: {"attestation":{"provider":"app_attest","key_id":"...","assertion":"...","client_data":"{\"t\":1734500000000,\"m\":\"POST\",\"p\":\"/checkout\"}"}}
```

The middleware reads it from the request headers (or from `device` on `RequestInfo`) and matches *Device posture* rules from the console. Posture is `clean`, `rooted`, `emulator`, `tampered` or `unknown` (nothing sent); signals are `root`, `jailbreak`, `emulator`, `debugger`, `hook`, `mock_location` and `tampered`, and a stronger signal wins over a weaker label.

Self-reported posture is easy to fake. For anything that matters, set up attestation for the app in the console (Apps → Mobile attestation) and write rules on `unattested`: the middleware sends the token to SwarmTech Shield's `attestDevice` function, which checks it with Google or Apple, and caches Play Integrity answers for up to 5 minutes. A check that fails or times out counts as unattested. Phone-side code for Kotlin, Swift and Expo is in the console's Integration guide under *Mobile apps*. Device rules need 0.16.0 or later; older versions ignore them.

### Response signals (on by default)

What your app answered says things the request alone can't. The middleware counts, per server:

- **Not-found floods from one IP** (forced browsing, enumeration): 40 responses of 404 in 60 s blocks the IP here for `localBlockSeconds`.
- **Auth-failure floods from one IP** (token guessing, access probing): 25 responses of 401 or 403 in 60 s throttles it.
- **Server-error spikes across the app**: 50 responses of 5xx in 60 s logs one incident. Nothing is blocked.

Each logs one incident, and SwarmTech Shield raises an alert (at most one per app and kind per hour). Static assets (images, fonts, scripts, styles, source maps, favicon) never count. The Express adapter reports statuses itself; with the other adapters, call `result.reportResponse(response.status)` after your handler answers (it is only set on allowed requests). Next.js middleware runs before your route, so it can't see the status. Tune or turn off with `responseSignals: { notFound: { count, windowSeconds, action }, authFailures: { ... }, serverErrors: { count, windowSeconds }, ignorePaths }`, `false` for one of them, or `responseSignals: false`. `client.status().responseSignals` shows the counts.

```ts
const result = await SwarmTechShield.base44(req, options);
if (!result.allowed) return SwarmTechShield.toResponse(result);
const response = await handle(req);
result.reportResponse?.(response.status);
return response;
```

### Virtual patches matched to your dependencies

```js
import { detectDependencies } from "@swarmtechshield/middleware/node";
const dependencies = await detectDependencies(); // { "some-package": "2.3.0", ... }
app.use(SwarmTechShield.express({ ...shield, dependencies }));
```

The dependency names and versions go to SwarmTech Shield with each full sync (turn off with `reportDependencies: false`). When a package you have installed has a known vulnerability, the server sends a virtual patch, and the middleware applies it only if your installed version is affected. The block reason names the advisory and the version to upgrade to.

### Verification probes

The SwarmTech Shield checker can prove each route is protected. Its probes are signed with your connection key, valid for 5 minutes and single-use; anything else is ignored. A `test-block` probe gets `403` with `x-shield-test: blocked` and is not logged as an attack. On Cloudflare Workers and Base44 functions, wrap allowed responses with `SwarmTechShield.decorate(response, result)` so status probes see the `x-shield-status` header (Express does this for you).

## Challenge rules (Cloudflare Turnstile)

A rule whose action is **challenge** (set in the console) makes a visitor prove they are a real browser before the request reaches your app. Shield uses [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/), which is free and usually invisible. Create a Turnstile widget for your domain, then pass its keys:

```js
app.use(SwarmTechShield.express({
  connectionKey: process.env.SWARMTECH_SHIELD_KEY,
  syncUrl: process.env.SWARMTECH_SHIELD_SYNC_URL,
  logUrl: process.env.SWARMTECH_SHIELD_LOG_URL,
  challenge: { siteKey: process.env.TURNSTILE_SITE_KEY, secretKey: process.env.TURNSTILE_SECRET_KEY },
}));
```

- A browser asking for a page gets a small challenge page (HTTP 403). Other requests (API calls, form posts) get 403 with `{"error":"challenge_required"}`.
- When the check passes, the page sends the token to `/.well-known/shield-challenge`; the middleware verifies it with Turnstile, sets a signed `__shield_pass` cookie (HttpOnly, 30 minutes, bound to the visitor's IP and user agent) and redirects back. Challenge rules then let that visitor through; block rules still apply.
- Options: `passSeconds` (default 1800), `secureCookie` (default `true`; set `false` only for local http), `verifyTimeoutMs` (default 3000), `title`.
- Without keys, a challenge rule lets requests through with `result.challenge` set, so your code can ask for a CAPTCHA or second factor itself. `onError` says so once.
- The edge gateway, Next.js, Cloudflare and Base44 adapters send the challenge responses through `toResponse(result)`; Express sends them itself.

## Service identities and synthetic traffic

Your own backend calls, scheduled jobs, webhooks and uptime monitors are not attackers, but they can look like them: a job that walks every record trips rate limits, and a monitor that hits `/health` every few seconds inflates your traffic. Give each one a **service identity** in the SwarmTech Shield console (**Settings → Service identities**) and send its token on every request:

```http
x-shield-service-token: sts_svc_…
```

There are two kinds:

- **Service.** The request skips screening entirely and is logged as service traffic. Use it for your own backends and jobs.
- **Synthetic.** The request is screened normally, so a self-test sees the real verdict. It is never counted towards rate limits or bursts, never gets its IP blocked, and never raises an incident. Use it for health checks, uptime monitors and test suites.

The console shows the token once. The middleware receives only its SHA-256 hash on sync, so there is no extra secret to configure. A request carrying an unknown token is screened as usual. Revoking an identity takes effect at the next rule refresh (every 30 seconds by default). Treat a service token like a password: anyone holding one bypasses screening for that app.

`SERVICE_HEADER` is exported if you want the header name in code, and `result.identity` tells you which identity a request used.

## Staying up under a flood

The middleware can't absorb a network-level DDoS: that needs an edge network such as Cloudflare in front of your app. It does keep your app working when a flood of requests reaches it.

- **Under-attack mode** turns on from the console, from your code (`SwarmTechShield.getClient(opts).setUnderAttack(true)`), or by itself when traffic runs at 5 times its recent level (and at least 50 requests a second) for 20 seconds. It halves the per-IP burst limit and makes inspection block rather than observe, then switches off after a calm minute.
- **Load shedding** watches event-loop lag on long-running servers. Above 200 ms it answers low-priority anonymous requests with a fast `503` and `Retry-After`, and keeps serving logins, checkout, health checks, signed-in users and allow-listed IPs.
- **Early rejection** skips reading the body of any request that will be blocked anyway.

```js
app.use(SwarmTechShield.express({
  ...shield,
  getUser: (req) => req.user?.id,                 // signed-in users are never shed
  resilience: {
    loadShedding: { maxLagMs: 150, priorityPaths: ["/login", "/checkout*", "/api/orders*"] },
  },
}));
```

Set `resilience: false` to turn all of this off.

## Options

| Option | Default | What it does |
|---|---|---|
| `connectionKey` | required | The app's connection key. |
| `syncUrl` | required | URL of `syncRuleCache`. |
| `logUrl` | none | URL of `submitTrafficLog`. Omit to turn off logging. |
| `failMode` | `"open"` | `"open"` allows or `"closed"` blocks requests while no usable rules exist. Replaced by the app's own setting after the first sync. |
| `responseSignals` | on | 404 floods (block), 401/403 floods (throttle) and 5xx spikes (log) from what your app answered. See *Response signals*. `false` turns it off. |
| `failClosedPaths` | `[]` | Paths that fail closed even when `failMode` is open, e.g. `["/login", "/checkout", "/admin"]`. A prefix matches itself and anything below it (`/login` matches `/login/2fa`, not `/loginx`); a trailing `*` matches any continuation (`/api/pay*`). Replaced by the app's own list (set in the console) after the first sync. |
| `syncIntervalMs` | 30,000 | How often to check for rule changes. |
| `fullSyncEveryMs` | 300,000 | Download all rules at least this often, even if the version looks unchanged. |
| `maxStaleMs` | 900,000 | How long to keep enforcing the last good rules during an outage before applying the fail mode. |
| `firstSyncTimeoutMs` | 1,500 | Longest a cold start waits for rules. |
| `requestTimeoutMs` | 3,000 | Timeout for sync and log calls. |
| `attestUrl` / `attestTimeoutMs` | from `syncUrl` / 1,500 | Where device attestations are verified, and how long to wait. See *Mobile apps*. |
| `logAllowed` | `true` | Log allowed requests: `true`, `false`, or a sample rate such as `0.1`. Blocked, throttled and challenged requests are always logged. Your plan may also set a sample rate from the console; the lower of the two applies. Usage still counts every screened request. |
| `challenge` | none | Turnstile keys for challenge rules: `{ siteKey, secretKey }`. See *Challenge rules*. |
| `logQueryString` | `false` | Include query strings in logged paths. Off because they often carry tokens. |
| `logBatchSize` / `logFlushIntervalMs` | 100 / 5,000 | Log batching. |
| `maxQueue` | 5,000 | Log events kept in memory during an outage; the oldest are dropped first. |
| `localBlockSeconds` | 900 | How long this server remembers an IP that auto-detection caught. |
| `burst` | `{ maxRequests: 120, windowSeconds: 60 }` | Burst auto-block; `false` disables it. |
| `autoDetection` | `true` | Legacy path-signature and scanner-UA detection. |
| `inspection` | observe mode | Deep request inspection. `true` to block, `false` to turn off, or a config object (see above). |
| `maxBodyBytes` | `65536` | Bytes of the request body read for inspection and decoys. `0` turns body reading off. |
| `decoys` | on | Trap routes, bait with canary credentials, hidden form field. `false` disables. |
| `outcomes` | on | Login, payment and sign-up limits fed by `reportOutcome()`. |
| `dependencies` / `reportDependencies` | none / `true` | Installed package versions, for dependency-matched virtual patches. |
| `verification` | `true` | Answer signed probes from the SwarmTech Shield checker. |
| `resilience` | on | Under-attack mode, load shedding and early rejection: `{ underAttack, auto, burst, enforceInspection, loadShedding, loadProbe }`, or `false`. |
| Adapters: `getUser` | none | Return the signed-in account for per-account limits. |
| `onError` | none | `(error, context) => void` for sync, log and configuration problems, and (context `update`) a one-time notice when SwarmTech Shield reports a newer middleware. Without it, that notice goes to `console.warn`. |
| Response: `blockedStatus`, `blockedBody`, `throttledStatus`, `retryAfterSeconds` | 403, `"Forbidden"`, 429, 60 | What blocked visitors receive. The body never names the rule. |
| Adapters: `skip`, `getClientIp`, `trustedHeader`, `trustedProxyCount`, `countryHeader`, `onBlocked` (Express) | | See above. |

## When SwarmTech Shield is unreachable

The middleware never needs SwarmTech Shield on the request path: it screens against rules it keeps in memory, so a Shield outage changes nothing until those rules are 15 minutes old. That's also why it's the better choice than calling the `screenRequest` endpoint directly (gateway mode), where every request depends on Shield answering. If your own code does the screening, use the client directly; it is the caching gateway client:

```ts
const shield = SwarmTechShield.getClient({ connectionKey, syncUrl, logUrl, failClosedPaths: ["/login", "/checkout"] });
const result = await shield.check({ ip, method, path, userAgent });
if (!result.allowed) return reject(result);
```


| Situation | What happens |
|---|---|
| Cold start, SwarmTech Shield down | The first request waits up to 1.5 s for rules; after that no request waits. `failMode` applies and a retry runs every 5 s in the background. |
| Outage after rules loaded | Keeps enforcing the last good rules for `maxStaleMs` (15 min), then applies the app's fail mode, with its fail-closed paths refused and everything else let through. |
| Key rejected or app paused | **Lets all traffic through** (`source: "disabled"`), calls `onError`, and retries every 30 s. A wrong key or a paused app never takes your site down. |
| Sync rate-limited (HTTP 429) | Keeps enforcing the last good rules and waits for the server's `Retry-After` (5 s to 5 min) before trying again. |
| Log upload fails | Events stay queued (up to `maxQueue`) and are retried after 10 s. |
| Any internal error | `check()` never throws; the fail mode applies. |
| Missing connection key or URL (edge/Base44 adapters) | Requests are let through and the problem is reported once via `onError` (or `console.error`). The Express adapter throws at startup instead, so you see it immediately. |

## Limits worth knowing

- **Log uploads are signed** (from 0.6.0). Each batch carries an HMAC signature with a timestamp and a one-time nonce, so a captured batch can't be replayed or altered. The server checks the timestamp within 5 minutes, so keep the server's clock in sync (NTP); a badly wrong clock shows up as `stale_signature` errors in `onError`. Signing proves the batch came from something holding the connection key. Anyone who steals the key could sign too, so keep it secret, and rotate it if it leaks.

- **Counts are per server.** Rate limits and burst detection count requests in each server's memory. An app running on 3 servers allows up to 3× a limit. Use SwarmTech Shield's server-side screening, or a shared store, if you need exact global limits.
- **Not in the middleware yet:** the adaptive safe-throttle (it needs the app's profile, which `syncRuleCache` doesn't send), port-scan detection, and block escalation. Escalation happens on the server when it receives the logs.
- **Log volume:** each upload carries up to 100 events, and one upload runs at a time per server. If more traffic arrives than that can carry (or the server's upload limit is reached), allowed events are dropped first; blocked and throttled events are kept and sent first. `client.status().droppedLogs` shows the count. For busy apps, set `logAllowed` to a sample rate such as `0.1`.
- **Incidents:** each server flags at most one incident per IP and rule every 30 minutes, and never for blocklist hits. This keeps AI alert costs bounded even before the server-side fixes in the plan land.

## Keeping the server and the middleware identical

`src/engine.ts` is written to drop straight into the Base44 app as `base44/shared/ruleEngine.ts`. That file is in `base44-drop-in/`, next to `vectors.json` and a Deno test. It keeps every export your backend functions use today (`matchRule`, `traceRequest`, `detectSignals`, `detectConflicts`, `explainRule`, `ipMatches`…) and adds `evaluate()`, which Phase 1.1 switches `screenRequest` to.

```bash
node scripts/check-engine.mjs ../swarmtechshield-app/base44/shared/ruleEngine.ts   # fails if the two copies differ
```

Both copies run `test/vectors.json` (59 cases). Change a rule in one engine without copying it to the other, and a test fails.

## Development

```bash
npm test          # 120 tests: engine vectors, client (against a local mock of the two endpoints), adapters
npm run typecheck
npm run build     # dist/esm + dist/cjs + type declarations
```

See `PUBLISHING.md` for releasing to npm.

## Licence

MIT. See `LICENSE`.
