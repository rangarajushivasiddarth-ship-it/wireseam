export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";

export type AttackKind = "race" | "webhook-replay" | "tenant-idor";

export type Verdict = "PASS" | "FAIL" | "WARN" | "ERROR";

export type ExitCode = 0 | 1 | 2;

export interface WireRequestSpec {
  method: HttpMethod;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}

export interface PinnedAddress {
  hostname: string;
  ip: string;
  family: 4 | 6;
  port: number;
  protocol: "http:" | "https:";
  pathAndQuery: string;
  isLoopback: boolean;
}

export interface SafetyPolicy {
  allowPrivate: boolean;
  allowHosts: string[];
  maxConcurrency: number;
  defaultTimeoutMs: number;
  requireConfirmRemote: boolean;
}

export interface RawHttpResponse {
  index: number;
  statusCode: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  byteLength: number;
  ttfbMs: number;
  totalMs: number;
  releaseOffsetUs: number;
  error?: string;
}

export interface WaveResult {
  transport: string;
  targetUrl: string;
  concurrency: number;
  barrierReleaseSpreadMs: number;
  responses: RawHttpResponse[];
  startedAtIso: string;
  finishedAtIso: string;
  warnings: string[];
}

export interface ExpectRule {
  maxSuccessStatuses?: number;
  successStatuses?: number[];
  forbidSubstrings?: string[];
  requireSubstrings?: string[];
  maxAllowedLatencyMs?: number;
}

export interface HookSpec {
  url: string;
  method?: HttpMethod;
  headers?: Record<string, string>;
  body?: string;
}

export interface RaceCheckConfig {
  id: string;
  kind: "race";
  name: string;
  request: WireRequestSpec;
  concurrency: number;
  waves?: number;
  beforeWave?: HookSpec;
  afterWave?: HookSpec;
  expect: ExpectRule;
}

export interface WebhookReplayConfig {
  id: string;
  kind: "webhook-replay";
  name: string;
  url: string;
  secretEnvVar: string;
  preset?: "stripe" | "razorpay" | "github" | "shopify";
  signatureHeader: string;
  signaturePrefix?: string;
  signatureFormat?: "hex" | "base64";
  algorithm?: "sha256" | "sha1";
  timestampHeader?: string;
  payloads: Array<{ label: string; body: string; delayMs?: number }>;
  concurrentDuplicates?: number;
  expect: ExpectRule;
}

export interface TenantIdorConfig {
  id: string;
  kind: "tenant-idor";
  name: string;
  request: WireRequestSpec;
  tenantAHeaders: Record<string, string>;
  tenantBHeaders: Record<string, string>;
  canaryStrings: string[];
  expectStatusForCrossTenant?: number[];
}

export type CheckConfig = RaceCheckConfig | WebhookReplayConfig | TenantIdorConfig;

export interface WireseamConfig {
  schemaVersion: 1;
  project: string;
  baseUrl?: string;
  allowPrivate?: boolean;
  allowHosts?: string[];
  checks: CheckConfig[];
}

export interface Finding {
  checkId: string;
  kind: AttackKind;
  name: string;
  verdict: Verdict;
  summary: string;
  evidence: string[];
  barrierReleaseSpreadMs?: number;
  statusHistogram: Record<string, number>;
  redactedSample?: {
    requestHeaders: Record<string, string>;
    responseHeaders: Record<string, string>;
    bodySnippet: string;
  };
}

export type WorkflowEntryStatus = "TESTED" | "SKIPPED" | "MANUAL";

export interface WorkflowLedgerEntry {
  method: string;
  target: string;
  status: WorkflowEntryStatus;
  reason: string;
  skipCode?: string;
}

export interface Receipt {
  schemaVersion: 1;
  tool: "wireseam";
  toolVersion: string;
  project: string;
  startedAtIso: string;
  finishedAtIso: string;
  verdict: Verdict;
  exitCode: ExitCode;
  findings: Finding[];
  warnings: string[];
  workflowLedger?: WorkflowLedgerEntry[];
  fingerprintSha256: string;
}

/**
 * V1 implements "h1-last-byte". V2 plugs in "h2-single-packet" through this interface.
 */
export interface TransportAdapter {
  readonly id: string;
  sendSynchronizedWave(
    requests: WireRequestSpec[],
    policy: SafetyPolicy,
    signal?: AbortSignal
  ): Promise<WaveResult>;
}

/**
 * V2 extension slot for fault injection, route diffing, and lock profiling plugins.
 */
export interface AttackPlugin {
  readonly id: string;
  readonly kind: string;
  run(check: CheckConfig, transport: TransportAdapter, policy: SafetyPolicy): Promise<Finding>;
}
