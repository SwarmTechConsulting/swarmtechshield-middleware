# Changelog

## Unreleased

## 0.18.0 (2026-12-25)

Password spraying and breached passwords (December 2026).

- **Password spraying.** Pass `password` in login reports (`reportOutcome({ type: "login", …, password })`) and the middleware notices the same password failing for many accounts: 10 accounts within an hour by default. Login defence then switches on with the same soft challenge as credential stuffing, and the episode is reported once, with counts only (`kind: "password_spray"`). The password is turned into a random-keyed tag at once and is never stored, logged or sent. Configure with `outcomes.login.spray`, or `false`. Apps that don't pass `password` see no change.
- **Breached passwords.** New `checkBreachedPassword(password)` for sign-up, password change and reset. It looks the password up in Pwned Passwords by the first 5 characters of its SHA-1 hash, and answers `checked: false` instead of failing when the service can't be reached.
- `status().loginDefence` gains `spray`; its `active` and `until` now cover both kinds of attack.

## 0.17.0 (2026-12-20)

Prompt-injection inspection and update notices (December 2026).

- **Prompt-injection inspection** (category `llm`, OWASP agentic guidance). `llm-control-token` (paranoia 1, blocks): chat-template control tokens such as `<|im_start|>`, `<<SYS>>`, `[/INST]` in the query, headers, cookies or body. `llm-instruction-override` (paranoia 1, score 3, below the default threshold): "ignore/disregard previous instructions" phrasing, recorded as a finding and blocking only alongside another finding. `llm-role-hijack` and `llm-exfil-image` (paranoia 2, score 3): "you are now in developer mode" / "reveal your system prompt", and markdown images that carry data to another site. Switch off with `disabledRules: ["llm"]`.
- **Update notices.** When SwarmTech Shield's sync answer carries `latest_sdk` and it is newer than the installed version, the middleware says so once in the app's logs (`onError` with context `update`, or `console.warn` when no `onError` is set), with the version to install. `status().latestSdk` shows it.
- **Runtime on sync.** Full syncs report the runtime (`deno`, `node`, `bun`, `workers` or `unknown`) so the console can show the right update steps for each app.

## 0.16.0 (2026-12-18)

Mobile device posture and attestation (December 2026). The console applies device rules only to apps on 0.16.0 or later.

- **Device rules.** A phone app adds an `X-Shield-Device` header to its calls (`{"posture":"rooted","signals":["root"]}`, or a bare posture), and device rules from the console now match on it: rooted, emulator, tampered, clean, unknown. Before this release the middleware ignored device rules, so they never matched. Pass `device` on `RequestInfo` to supply the report yourself. Reports are bounded and closed-set; a stronger signal wins over a weaker label; no header counts as unknown.
- **Attestation.** The header can carry a Google Play Integrity token or an Apple App Attest assertion. When a device rule lists `attested` or `unattested`, the middleware asks SwarmTech Shield's `attestDevice` function to verify it (the Google and Apple checks need keys only Shield holds). Play Integrity answers are cached for up to 5 minutes per token, method and path; App Attest assertions are single-use and never cached. A verification that fails or times out (`attestTimeoutMs`, default 1.5 s) counts as unattested, so only rules on unattested requests fail closed. No call is made when no rule needs it. New options `attestUrl` (default: derived from `syncUrl`) and `attestTimeoutMs`.
- **Logs and results** carry `device_posture`, `device_signals`, `device_attestation` and its reason, and `result.device` shows them to your code. A triggered device rule is reported under its own name and type `device`.
- **WordPress plugin** forwards the `X-Shield-Device` header to the screening API.

## 0.15.0 (2026-12-10)

No-code setup support (December 2026).

- **Edge gateway passthrough mode.** `edgeGateway({ origin: "passthrough" })` (or `EDGE_PASSTHROUGH`) runs the Worker on a route of the site's own hostname: allowed requests continue to the site's own origin with the Host header kept, so no separate origin URL is needed. If `originSecret` is set and a request arrives already carrying it, the gateway answers 508 instead of looping.
- **Edge gateway defaults to passthrough** when `ORIGIN_URL` is empty or `"passthrough"`, and the template's `wrangler.toml` now says `passthrough`. `SHIELD_ORIGIN_SECRET` is optional. Added `.dev.vars.example` for the Deploy to Cloudflare button. The template needs 0.15.0 or later.
- **`npm run bundle:edge`** builds the gateway as one self-contained ES module (`dist/edge-gateway.worker.js` + `.sha256`) for upload through Cloudflare's API, used by the console's "Connect Cloudflare" setup.
- **WordPress plugin** in `wordpress-plugin/` (not part of the npm package): screens logins, the admin area, XML-RPC, the REST API and visitor form posts through the screening API. The SwarmTech Shield console offers it as a download.

## 0.14.0 (2026-12-09)

Challenge rules, plan-based log sampling, edge caching (December 2026).

- **Challenge rules.** A rule with `action: "challenge"` makes the visitor pass a Cloudflare Turnstile check before the request goes through. Pass your Turnstile keys as `challenge: { siteKey, secretKey }`. Browsers asking for a page get a small challenge page; other requests get 403 `{"error":"challenge_required"}`. A passed check sets a signed, HttpOnly pass cookie (`__shield_pass`, 30 min, bound to the IP and user agent) and redirects back; a pass never gets past block rules. The token comes back to `/.well-known/shield-challenge` and is verified with Turnstile's siteverify, the only network call on that one request. Without keys, a challenge rule lets the request through with `result.challenge` set and warns once. New verdict: `challenged`.
- **Usage counts every screened request.** Each sync now reports how many requests were screened since the last one (`screened`), kept across failed syncs, so the plan's monthly count stays right when allowed requests aren't logged.
- **Plan-based log sampling.** The server can send `log_allowed_rate` with each sync; the lower of it and your `logAllowed` option applies. Blocked, throttled and challenged requests are always logged. `client.allowedLogRate()` and `status().allowedLogRate` show the rate in force.
- **Edge gateway static caching.** `edgeGateway({ cacheStatic: true })` stores static files (images, fonts, scripts, styles) in Cloudflare's edge cache after screening. Only GET requests without cookies or Authorization, and 200 answers without Set-Cookie, private or no-store, are cached. Off by default.

Security review fixes (December 2026).

- **Request inspection catches more evasions:** `OR true` and `'||'` SQL concatenation, `java<tab>script:` and line-break-split script URLs, a shell command after an encoded line break in the query (`1%0aid`), overlong UTF-8 dots (`%c0%ae`), Tomcat's `..;/`, full-width characters (normalised with NFKC before matching), and SSRF URLs with disguised IPs (decimal, hex, octal, IPv4-mapped IPv6). All paranoia 1; ordinary values such as `true`, `Tom || Jerry` and a note ending in `cat` stay clean.
- **Service identities honour their limits:** a token past its `expires_at`, or sent from outside its `allowed_ips`, is ignored and the request is screened as usual. This holds even when the middleware is running on a cached rule snapshot.
- **The console can choose the inspection mode** (`inspection_mode` on sync). Without an `inspection` option the console's choice applies (observe until someone changes it); with one, your code's choice stands and the console can only switch observe to block.
- **No automatic IP blocks from cross-site requests:** a request whose `Sec-Fetch-Site` is `cross-site` (an image or form on another site, sent by an innocent visitor's browser) is still blocked on its own, but no longer blocks the visitor's IP. Stops attackers getting real visitors blocked by embedding attack URLs on their own pages.
- **Fewer false positives on `/*`:** a bare `/*` or `*/` in a path (`/files/*/list`) is no longer treated as SQL injection. Comment markers count only next to a quote or an SQL keyword, and such a hit blocks the request without blocking the IP.

## 0.13.0 (2026-11-15)

Edge gateway.

- **`edgeGateway()`** runs SwarmTech Shield as a reverse proxy on Cloudflare Workers: every request is screened at the edge with cached rules, and only allowed ones are forwarded to `origin`, so the app needs no code changes and a flood never reaches it or calls SwarmTech Shield per request. It sends `x-shield-edge: <originSecret>` (removing any copy a visitor sent) so the origin can refuse bypass, adds X-Forwarded-For/-Host/-Proto and X-Real-IP, drops hop-by-hop headers, passes redirects and WebSockets back untouched, feeds the origin's status to response signals, and answers 502/504 when the origin is down. Refuses an origin that is its own host (a loop).
- **`edge-gateway/`**: a ready-to-deploy Worker with wrangler.toml, secrets and origin-locking instructions.

## 0.12.0 (2026-11-15)

Response signals.

- **The middleware now acts on what your app answered.** 40 responses of 404 in 60 s from one IP (forced browsing, enumeration) block it on this server; 25 responses of 401/403 in 60 s (token guessing, access probing) throttle it; 50 responses of 5xx in 60 s across the app log one incident. Each is logged as an incident, and SwarmTech Shield raises an alert. Static assets never count. Express reports statuses on its own; elsewhere call `result.reportResponse(status)`. Configure with `responseSignals`, or set it to `false`. `status().responseSignals` shows the state.

## 0.11.0 (2026-11-15)

Route exemptions, and one engine with SwarmTech Shield.

- **`criteria.exclude_paths`.** Any rule (every type, rate limits included) can list path patterns it never applies to, such as `^/webhooks/` for a webhook receiver a bot rule would otherwise block. Patterns run on the linear-time matcher, like `criteria.path`. SwarmTech Shield uses this for per-route exemptions from managed rule packs. Versions before this ignore the field, so the rule applies everywhere there.
- **SwarmTech Shield now runs this exact engine** (`src/engine.ts`, copied byte for byte and checked with `scripts/check-engine.mjs`), so the gateway and the middleware always reach the same verdict. `test/vectors.json` is run by both.
- IPv4-compatible IPv6 addresses (`::203.0.113.5`) are treated as the IPv4 address, so they can't slip past an IPv4 rule. `explainRule` describes reputation rules and exemptions.

## 0.10.0 (2026-11-15)

Source reputation rules.

- **`reputation` rules are enforced.** A rule of type `reputation` (`criteria.lists`, optional `method` and `path`) matches when the source IP is on one of the platform threat lists: `spamhaus_drop`, `tor` or `datacenter`. Lists arrive in the sync response as `threat_lists`, only those your rules use and only when the version you hold (`threat_list_versions`, sent on full syncs) is out of date. Matching is in memory (merged ranges, bisection) and identical to SwarmTech Shield's. `status().threatLists` shows the lists held. Versions before 0.10.0 ignore these rules.

## 0.9.0 (2026-11-14)

Credential stuffing across many IPs.

- **App-wide login defence.** Login protection now also watches all login outcomes together and spots credential stuffing from proxy pools, which per-IP and per-account limits miss: by default 30+ failed logins from 10+ IPs for 10+ accounts with 70%+ failing, within 10 minutes. During an episode, login requests carry `result.challenge` (default response) so your handler can ask for a CAPTCHA or second factor; or use `response: "throttle-unknown"` to throttle IPs without a recent successful login. It never blocks IPs.
- Each episode is logged once as an incident with counts only (no usernames), even when `logAllowed` is off, so SwarmTech Shield raises a credential-stuffing alert. `status().loginDefence` shows the state.

## 0.8.0 (2026-11-14)

Per-route fail mode.

- **`failClosedPaths`** (and the app's list from the console, delivered on sync as `fail_closed_paths`): paths that fail closed when no usable rules exist, while every other route follows the app's fail mode. Keep login, payment and admin refused during an outage without taking the whole site down. Applies before the first sync, after rules go stale (`maxStaleMs`), and on internal errors. `status().failClosedPaths` shows the list in force.
- The README now recommends `getClient().check()` as the caching gateway client for code that screens requests itself, instead of calling the `screenRequest` endpoint per request.

## 0.7.0 (2026-11-14)

Client IPs that can't be spoofed.

- **Next.js trusts `x-real-ip` only on Vercel.** Off Vercel (detected from Vercel's system environment variables), `x-real-ip` and `x-vercel-ip-country` could come from the visitor, who could then slip past an IP block or get someone else's IP blocked. They are no longer read there: set `trustedHeader`, `trustedProxyCount` or `getClientIp`. Until you do, the IP is left empty (IP rules can't apply) and `onError` explains once. **Behaviour change** for self-hosted Next.js.
- **Generic `screenRequest` needs an explicit IP source** for the same reason: it no longer falls back to `X-Forwarded-For`. Pass `getClientIp` (for `Deno.serve`, `info.remoteAddr.hostname`), `trustedHeader` or `trustedProxyCount`. **Behaviour change.**
- **Every adapter reports where the IP came from** and how far it can be trusted (`platform`, `configured`, `socket`, `assumed`, `none`) in full syncs and `client.status().ipSource`, so the console can warn about spoofable setups. Base44's `X-Forwarded-For` default is reported as `assumed`.
- **Express warns when it looks to be behind an unconfigured proxy** (a private peer address with `X-Forwarded-For` set), where every visitor would appear as the proxy's IP.

## 0.6.0 (2026-11-14)

- **Old-name aliases removed.** Only the SwarmTech Shield names remain: `SwarmTechShield`, `ShieldClient`, `ShieldOptions` and Express's `req.swarmtechshield`. The GitHub repository is now `SwarmTechConsulting/swarmtechshield-middleware`.
- The README now shows the real connection-key prefix, `sts_conn_…`.

Signed log uploads.

- **Every log batch is signed.** `x-shield-signature: t=<unix>,n=<nonce>,v1=<HMAC-SHA256>` over `"<t>.<n>.<body>"`, keyed with the SHA-256 of the connection key (what SwarmTech Shield stores). The server refuses unsigned, altered, stale (over 5 minutes) and replayed batches. **SwarmTech Shield requires this from 0.6.0 on: older versions' log uploads are refused.**

Rule patterns can no longer slow requests down.

- **Linear-time pattern matching.** Path and signature patterns in rules, virtual-patch patterns and inspection-exclusion paths now run on a built-in linear-time matcher (`src/linearRegex.ts`) instead of `RegExp`. JavaScript's `RegExp` backtracks, so a pattern such as `(a+)+$` could take seconds on a short request; now every pattern costs time in proportion to the request, whatever it looks like. Matching is still case-insensitive.
- Supported syntax is the usual subset: classes, groups (including named and non-capturing), alternation, `\d \w \s \b`, anchors and every quantifier. Lookahead/lookbehind and back-references aren't supported: a rule pattern that uses them falls back to a plain substring check (as invalid patterns always have), and a virtual patch that uses them is reported by `load()` and skipped. The SwarmTech Shield console refuses such patterns when they are written.
- Plain-text patterns (no regex features) are matched as substrings directly.

Service identities and synthetic traffic.

- **Service identities.** A request carrying `x-shield-service-token` with a token issued in the console is recognised by its SHA-256 hash, which arrives in the sync response as `service_identities`. A **service** identity skips screening; a **synthetic** identity is screened normally but is never counted towards rate limits, bursts or the flood baseline, never causes an IP block, and never raises an incident. Both are logged with `traffic_class`, so the console keeps them out of attack statistics. Unknown tokens are ignored. `result.identity` reports the identity; `SERVICE_HEADER` is exported.

## 0.5.0 (2026-10-29)

Resilience against application-layer floods. (Network-level DDoS needs an edge network in front; see the roadmap's Phase G.)

- **Under-attack mode.** Switched on by the console (`under_attack` in the sync response), from your code (`client.setUnderAttack(true)` or `resilience: { underAttack: true }`), or automatically when traffic runs at 5x its recent median and at least 50 requests a second for 20 seconds. It switches off after a calm minute. While on, the per-IP burst limit drops from 120 to 60 requests a minute, and request inspection blocks instead of only observing.
- **Load shedding.** On long-running servers (Express, or any client with `timers: true`), the middleware watches event-loop lag. Above 200 ms, anonymous requests to low-priority paths get a fast `503` with `Retry-After`; login, checkout, health checks, signed-in users (`getUser`) and allow-listed IPs are kept. Bring your own load metric with `resilience.loadProbe`. Shed requests are summarised in one log event every 30 seconds instead of one event each.
- **Early rejection.** A request from a blocked IP, or one that will be shed, no longer has its body read, so rejecting a flood costs almost nothing.
- `status().resilience` reports the request rate, baseline, load, under-attack state and shed count.

## 0.4.0 (2026-10-29)

Active defences that only an in-app middleware can provide.

- **Decoys and canary credentials.** Trap routes (`/.env`, `/.git/config`, `/wp-admin`, `/phpmyadmin` and similar) that no real visitor requests. Touching one blocks the request and the IP on that server. Bait paths answer with a believable fake file carrying canary credentials derived from the connection key; anyone who later presents one of those values in any request is identified with near certainty. A hidden form field (`website_url` by default, see `honeypotFieldHtml()`) catches automated form submissions. On by default; `decoys: false` turns it off. Allow rules still win, and explicit rules and the blocklist are untouched.
- **Login, payment and sign-up protection.** The app reports outcomes with `reportOutcome({ type, ip, user, success, fingerprint })`. The middleware then limits failed logins per account (catching credential stuffing spread across many IPs), the number of accounts tried from one IP, card testing (many cards from one IP or account on checkout paths) and sign-up bursts. Adapters take a `getUser(req)` option. Inert until you report outcomes.
- **Dependency-matched virtual patches.** Pass `dependencies` (or use `detectDependencies()` from the new `@swarmtechshield/middleware/node` entry). The client sends the list with full syncs and applies `virtual_patches` from the sync response only when the installed version is in the affected range, with the advisory and the fixed version in the block reason.
- **Signed verification probes.** The SwarmTech Shield checker can prove a route is protected: a probe signed with the connection key (HMAC-SHA256, 5-minute window, single use) gets `x-shield-status`, and a `test-block` probe gets a 403 with `x-shield-test: blocked`, without being logged as an attack. Unsigned or replayed probes are ignored. `decorate(response, result)` adds the header on allowed responses.
- `status()` now reports the inspection mode, whether decoys are on, and the active virtual patches.

## 0.3.0 (2026-10-23)

- **Deep request inspection.** A new scoring engine (`inspect`) checks the path, query string, headers, cookies and body for SQL injection, cross-site scripting, path traversal, command injection, SSRF, template injection, XXE, NoSQL injection, prototype pollution, Log4Shell-style lookups and probes for sensitive files. Findings are scored the way the OWASP Core Rule Set works: one high-confidence finding, or several weaker ones together, cross the block threshold.
  - On by default in **observe mode**, so it reports what it would block without changing any verdict. Set `inspection: true` to block, or pass a config object (`{ mode, paranoia, threshold, autoBlockScore, exclusions, disabledRules }`).
  - Four paranoia levels. Level 1 (default) is high-confidence only; higher levels catch more and flag more, so raise them per app after watching observe-mode output.
  - The Express and fetch adapters now read the request body (within a 64 KB cap, configurable with `maxBodyBytes`) and pass the headers, so inspection sees the whole request. The original body is never consumed.
  - A high-scoring request (score 10+) also blocklists the IP on that server for `localBlockSeconds`; a single threshold hit blocks only that request.
  - Allow rules still win over inspection, and the legacy path-signature scan is superseded only when inspection is actively blocking, so enabling it never reduces protection.
  - A built-in attack/normal test corpus checks detection stays at or above 95% and false positives at or below 2%.

## 0.2.0 (2026-10-23)

- **Published as `@swarmtechshield/middleware`.** The main export is `SwarmTechShield`, with `ShieldClient` and `ShieldOptions`. Express puts the result on `req.swarmtechshield`.
- A rate-limited sync (HTTP 429) now keeps the last good rules and waits for the server's `Retry-After` (5 s to 5 min) instead of retrying every 30 seconds. Log uploads honour `Retry-After` too.
- The SDK header is now `x-swarmtechshield-sdk`.
- Release workflow fixed so publishing from GitHub uses trusted publishing (0.1.1 was tagged on GitHub but never published).
- GitHub Actions updated to Node 24.

## 0.1.1 (2026-10-13)

- Tagged on GitHub but never published to npm (the release workflow failed; fixed in 0.2.0).
- `npm version patch|minor|major` now updates `SDK_VERSION`, the changelog and the README in one step.

## 0.1.0 (2026-10-13)

First version. MIT licence.

- Local rule evaluation from a synced cache (`syncRuleCache`), with background log upload (`submitTrafficLog`).
- Adapters: Express, Next.js middleware, Cloudflare Workers, Base44/Deno functions, and a generic `Request` handler.
- Shared engine (`src/engine.ts`), written to drop into the Base44 app, with the Phase 1 fixes:
  - allow rules are checked first and can't be overridden;
  - expired blocks are ignored;
  - max-size pattern rules work;
  - `rate_limit` rules work;
  - paths are URL-decoded before signature matching;
  - `curl` and `python-requests` are no longer auto-blocked;
  - IPv6 and IPv4-mapped addresses are supported.
- Fail open or fail closed, keeps the last good rules through outages, and lets traffic through when the key is rejected or the app is paused.
- Incident flags are deduplicated per IP and rule; query strings are left out of logs by default.
- Blocked and throttled log events are queued separately and sent first, so they're never dropped before allowed ones.
- 59 shared engine test vectors, plus client and adapter tests (96 in total).
