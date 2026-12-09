// Express / Connect middleware.
//
//   app.set("trust proxy", 1);           // so req.ip is the real client behind your load balancer
//   app.use(SwarmTechShield.express({ connectionKey, syncUrl, logUrl }));
//
// By default the client IP is Express's req.ip, which follows your "trust proxy" setting.
// Pass trustedHeader / trustedProxyCount / getClientIp to override.

import { getClient, type CheckResult } from "../client.ts";
import { cleanIp, clientIpFromHeaders, isPrivateIp, BEHIND_PROXY, type IpSource } from "../ip.ts";
import { bodySizeFrom, type AdapterOptions } from "./shared.ts";

// Minimal structural types so the package has no dependency on @types/express.
export interface ExpressLikeRequest {
  ip?: string;
  method?: string;
  originalUrl?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
  /** Parsed body, if a body parser (express.json / express.urlencoded) ran before this middleware. */
  body?: unknown;
  socket?: { remoteAddress?: string; localPort?: number };
  swarmtechshield?: CheckResult;
}
export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  set?(field: string, value: string): ExpressLikeResponse;
  setHeader?(field: string, value: string): unknown;
  type?(t: string): ExpressLikeResponse;
  send(body?: unknown): unknown;
  headersSent?: boolean;
  statusCode?: number;
  on?(event: "finish", listener: () => void): unknown;
}
export type NextFunction = (err?: unknown) => void;

export interface ExpressOptions extends AdapterOptions {
  /** Return the client IP yourself. */
  getClientIp?: (req: ExpressLikeRequest) => string;
  /** Skip screening for some requests (e.g. your own health check). */
  skip?: (req: ExpressLikeRequest) => boolean;
  /** Custom handling for blocked or throttled requests. */
  onBlocked?: (req: ExpressLikeRequest, res: ExpressLikeResponse, next: NextFunction, result: CheckResult) => void;
}

function setHeader(res: ExpressLikeResponse, k: string, v: string) {
  if (res.set) res.set(k, v);
  else res.setHeader?.(k, v);
}

function safeUser(options: ExpressOptions, req: ExpressLikeRequest): string | undefined {
  try {
    return options.getUser?.(req);
  } catch {
    return undefined;
  }
}

function header(req: ExpressLikeRequest, name: string): string | undefined {
  const v = req.headers[name.toLowerCase()];
  return Array.isArray(v) ? v.join(",") : v;
}

export function express(options: ExpressOptions) {
  const client = getClient({ timers: true, ...options });
  const useHeaders = !!(options.trustedHeader || options.trustedProxyCount);
  let warnedProxy = false;

  // The client IP and how far it can be trusted (reported to the console on sync).
  const resolveIp = (req: ExpressLikeRequest): { ip: string; source: IpSource } => {
    if (options.getClientIp) return { ip: cleanIp(options.getClientIp(req)), source: { method: "getClientIp", trust: "configured" } };
    if (useHeaders) {
      const method = options.trustedHeader ? `header:${options.trustedHeader.toLowerCase()}` : `x-forwarded-for:${Math.max(1, Math.floor(options.trustedProxyCount || 1))}`;
      return { ip: clientIpFromHeaders((h) => header(req, h), options, [], req.socket?.remoteAddress), source: { method, trust: "configured" } };
    }
    const socket = cleanIp(req.socket?.remoteAddress);
    const viaExpress = cleanIp(req.ip);
    // Express's "trust proxy" setting makes req.ip differ from the socket address.
    if (viaExpress && socket && viaExpress !== socket) return { ip: viaExpress, source: { method: "express:trust-proxy", trust: "configured" } };
    const ip = viaExpress || socket;
    const proxied = !!ip && isPrivateIp(ip) && !!header(req, "x-forwarded-for");
    return { ip, source: { method: "socket", trust: "socket", ...(proxied ? { warning: BEHIND_PROXY } : {}) } };
  };

  return function swarmTechShield(req: ExpressLikeRequest, res: ExpressLikeResponse, next: NextFunction): void {
    // Errors thrown by later handlers go to Express's error handling (as Express itself does),
    // never into this promise chain, where they would become unhandled rejections.
    const proceed = () => {
      try {
        next();
      } catch (err) {
        next(err);
      }
    };
    if (options.skip?.(req)) return proceed();

    let ip: string;
    try {
      const resolved = resolveIp(req);
      ip = resolved.ip;
      client.noteIpSource(resolved.source);
      if (resolved.source.warning && !warnedProxy) {
        warnedProxy = true;
        const e = new Error(resolved.source.warning);
        if (options.onError) options.onError(e, "config");
        else console.warn(`[swarmtechshield] ${e.message}`);
      }
    } catch {
      ip = "";
    }

    client
      .check({
        ip,
        method: req.method,
        path: req.originalUrl || req.url || "/",
        userAgent: header(req, "user-agent"),
        bodySize: bodySizeFrom(header(req, "content-length")),
        country: options.countryHeader ? header(req, options.countryHeader) : undefined,
        port: req.socket?.localPort,
        headers: req.headers,
        // Inspect the body only when a body parser has already populated req.body.
        // This middleware never reads the raw stream itself, so it can't interfere with your handlers.
        body: options.inspection === false && options.decoys === false ? undefined : req.body,
        contentType: header(req, "content-type"),
        user: safeUser(options, req),
      })
      .then((result) => {
        req.swarmtechshield = result;
        if (result.verification && !res.headersSent) {
          for (const [k, v] of Object.entries(result.verification.headers)) setHeader(res, k, v);
        }
        if (result.allowed) {
          // Response signals: count what the app answers (404 floods, 401/403 floods, 5xx spikes).
          if (result.reportResponse && res.on) {
            const report = result.reportResponse;
            res.on("finish", () => report(Number(res.statusCode)));
          }
          return proceed();
        }
        if (result.challengeResponse) {
          if (res.headersSent) return;
          for (const [k, v] of Object.entries(result.challengeResponse.headers)) setHeader(res, k, v);
          res.status(result.challengeResponse.status).send(result.challengeResponse.body);
          return;
        }
        if (options.onBlocked && !result.decoy) return options.onBlocked(req, res, next, result);
        if (res.headersSent) return;
        if (result.shed) {
          setHeader(res, "Retry-After", String(result.retryAfterSeconds ?? 5));
          res.status(503).send("Service Unavailable");
          return;
        }
        if (result.decoy) {
          setHeader(res, "Content-Type", result.decoy.contentType);
          setHeader(res, "Cache-Control", "no-store");
          res.status(result.decoy.status).send(result.decoy.body);
          return;
        }
        if (result.throttled) {
          const retry = String(options.retryAfterSeconds ?? 60);
          if (res.set) res.set("Retry-After", retry);
          else res.setHeader?.("Retry-After", retry);
          res.status(options.throttledStatus ?? 429).send("Too Many Requests");
          return;
        }
        res.status(options.blockedStatus ?? 403).send(options.blockedBody ?? "Forbidden");
      }, () => proceed());
  };
}
