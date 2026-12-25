// @swarmtechshield/middleware
//
// Drop-in request screening for SwarmTech Shield. Rules are checked locally from a
// synced cache, so no network call sits on the request path; traffic logs are sent
// in the background.

import { express } from "./adapters/express.ts";
import { base44, cloudflare, nextjs, screenRequest } from "./adapters/fetch.ts";
import { decorate, toResponse } from "./adapters/shared.ts";
import { edgeGateway } from "./adapters/edge.ts";
import { createClient, getClient } from "./client.ts";
import * as engine from "./engine.ts";
import { checkBreachedPassword } from "./passwords.ts";
import type { ShieldOptions } from "./client.ts";
import type { OutcomeReport } from "./defence.ts";

/** Report a login, payment or sign-up outcome for the client these options identify. */
function reportOutcome(options: ShieldOptions, report: OutcomeReport): void {
  try {
    getClient(options).reportOutcome(report);
  } catch {
    /* misconfigured: nothing to record */
  }
}

export const SwarmTechShield = {
  express,
  nextjs,
  cloudflare,
  base44,
  screenRequest,
  edgeGateway,
  toResponse,
  decorate,
  reportOutcome,
  checkBreachedPassword,
  createClient,
  getClient,
  engine,
};

export default SwarmTechShield;

export { express, nextjs, cloudflare, base44, screenRequest, edgeGateway, toResponse, decorate, reportOutcome, checkBreachedPassword, createClient, getClient, engine };
export { ShieldClient, SDK_VERSION } from "./client.ts";
export type { ShieldOptions, RequestInfo, CheckResult, CheckSource, FailMode } from "./client.ts";
export type { ExpressOptions } from "./adapters/express.ts";
export type { FetchAdapterOptions, WaitUntilContext } from "./adapters/fetch.ts";
export type { AdapterOptions, ResponseOptions } from "./adapters/shared.ts";
export type { Decision, Rule, BlockEntry, TraceStep, Verdict } from "./engine.ts";
export { cleanIp, clientIpFromHeaders, fromForwardedFor } from "./ip.ts";
export { inspect, collectParts, parseBody, INSPECTION_RULES } from "./inspect.ts";
export type {
  InspectionConfig,
  InspectionInput,
  InspectionResult,
  InspectionMode,
  InspectionExclusion,
  Finding,
  Location,
  Paranoia,
} from "./inspect.ts";
export { honeypotFieldHtml, signProbe, satisfies, DEFAULT_DECOY_PATHS, DEFAULT_OUTCOME_RULES, DEFAULT_DISTRIBUTED, DEFAULT_SPRAY, PROBE_HEADER, SERVICE_HEADER } from "./defence.ts";
export type { ServiceIdentity } from "./defence.ts";
export type {
  DecoyOptions,
  DecoyResponse,
  OutcomeConfig,
  OutcomeReport,
  OutcomeRule,
  OutcomeType,
  DistributedRule,
  SprayRule,
  StuffingStats,
  VirtualPatch,
  ActivePatch,
  ProbeResult,
} from "./defence.ts";
export type { BreachCheckOptions, BreachCheckResult } from "./passwords.ts";
export { DEFAULT_PRIORITY_PATHS } from "./resilience.ts";
export type { ResilienceOptions, ResilienceState } from "./resilience.ts";
export { ResponseSignals, STATIC_ASSETS } from "./responses.ts";
export type { ResponseSignalOptions, ResponseSignal, SignalThreshold } from "./responses.ts";
export { EDGE_HEADER, EDGE_PASSTHROUGH } from "./adapters/edge.ts";
export { CHALLENGE_PATH, PASS_COOKIE } from "./challenge.ts";
export type { ChallengeOptions, ChallengeResponse } from "./challenge.ts";
export type { EdgeOptions, EdgeConfig } from "./adapters/edge.ts";
export { DEVICE_HEADER, DEVICE_SIGNALS, normalizeDeviceReport, deviceFromHeader } from "./device.ts";
export type { DeviceReport, DevicePosture, AttestationClaim, AttestationState } from "./device.ts";
