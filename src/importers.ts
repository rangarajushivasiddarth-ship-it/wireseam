import type { HttpMethod, RaceCheckConfig, WireseamConfig } from "./types.js";

export interface ImportOptions {
  project: string;
  concurrency?: number;
  maxSuccessStatuses?: number;
  /** Include GET/HEAD requests in HAR imports (default: false — race checks target mutations). */
  includeReadMethods?: boolean;
  /** Keep raw auth headers in memory for a single interactive run (NEVER write to disk). */
  keepRawHeaders?: boolean;
}

const VALID_METHODS = new Set<HttpMethod>(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);
const MUTATING_METHODS = new Set<HttpMethod>(["POST", "PUT", "PATCH", "DELETE"]);
const STATIC_ASSET_RE =
  /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|svg|ico|woff2?|ttf|otf)(?:\?|$)/i;
const METADATA_PATH_RE =
  /(?:^|\/)(?:manifest\.json|site\.webmanifest|robots\.txt|sitemap\.xml|favicon\.ico|browserconfig\.xml)$/i;
const THIRD_PARTY_HOST_RE =
  /(?:^|\.)(?:mapbox\.com|googleapis\.com|gstatic\.com|google-analytics\.com|googletagmanager\.com|doubleclick\.net|sentry\.io|posthog\.com|segment\.io|segment\.com|mixpanel\.com|amplitude\.com|hotjar\.com|intercom\.io|crisp\.chat|cloudflareinsights\.com)$/i;

function slugify(value: string): string {
  const cleaned = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned || "imported-check";
}

function extractHeaders(
  rawHeaders: Array<{ name: string; value: string }>,
  keepRawHeaders: boolean
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of rawHeaders) {
    const name = h.name.trim();
    if (!name || name.startsWith(":")) continue;
    const lower = name.toLowerCase();
    if (lower === "authorization") {
      if (keepRawHeaders) {
        out[name] = h.value;
      } else {
        const scheme = h.value.trim().split(/\s+/)[0] ?? "";
        out[name] = scheme.toLowerCase() === "bearer" ? "Bearer ${API_TOKEN}" : "${API_TOKEN}";
      }
      continue;
    }
    if (lower === "cookie") {
      out[name] = keepRawHeaders ? h.value : "${API_COOKIE}";
      continue;
    }
    if (lower === "x-api-key" || lower === "api-key" || lower === "apikey") {
      out[name] = keepRawHeaders ? h.value : "${API_KEY}";
      continue;
    }
    if (lower === "content-type" || lower === "accept") {
      out[name] = h.value;
    }
  }
  return out;
}

export function buildConfigFromOpenApi(
  rawText: string,
  options: Partial<ImportOptions> = {}
): WireseamConfig {
  const spec = JSON.parse(rawText.replace(/^\uFEFF/, "")) as Record<string, unknown>;
  if (!spec || typeof spec !== "object" || !spec.paths || typeof spec.paths !== "object") {
    throw new Error("Invalid OpenAPI/Swagger JSON: missing paths object");
  }

  let baseUrl: string | undefined;
  if (Array.isArray(spec.servers) && spec.servers.length > 0) {
    const first = spec.servers[0] as { url?: unknown };
    if (typeof first?.url === "string" && /^https?:\/\//i.test(first.url)) {
      baseUrl = first.url.replace(/\/+$/, "");
    }
  } else if (typeof spec.host === "string") {
    const schemes = Array.isArray(spec.schemes) ? spec.schemes : ["https"];
    const basePath = typeof spec.basePath === "string" ? spec.basePath : "";
    baseUrl = `${String(schemes[0] ?? "https")}://${spec.host}${basePath}`.replace(/\/+$/, "");
  }

  const paths = spec.paths as Record<string, Record<string, unknown>>;
  const concurrency = options.concurrency ?? 8;
  const maxSuccess = options.maxSuccessStatuses ?? 1;
  const checks: RaceCheckConfig[] = [];
  const usedIds = new Set<string>();

  for (const [routePath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== "object") continue;
    for (const [methodKey, op] of Object.entries(pathItem)) {
      const upper = methodKey.toUpperCase() as HttpMethod;
      if (!VALID_METHODS.has(upper)) continue;

      const opObj = op && typeof op === "object" ? (op as Record<string, unknown>) : {};
      const hasAuth = Array.isArray(opObj.security)
        ? opObj.security.length > 0
        : Array.isArray(spec.security) && spec.security.length > 0;
      const headers: Record<string, string> = {};
      if (hasAuth) headers["Authorization"] = "Bearer ${API_TOKEN}";
      if (upper === "POST" || upper === "PUT" || upper === "PATCH") {
        headers["Content-Type"] = "application/json";
      }

      const rawId =
        typeof opObj.operationId === "string" && opObj.operationId.trim()
          ? opObj.operationId
          : `${upper}-${routePath}`;
      let id = slugify(rawId);
      let n = 2;
      while (usedIds.has(id)) {
        id = `${slugify(rawId)}-${n++}`;
      }
      usedIds.add(id);

      const url = baseUrl ? routePath : `http://127.0.0.1:3000${routePath}`;
      checks.push({
        id,
        kind: "race",
        name:
          typeof opObj.summary === "string" && opObj.summary.trim()
            ? opObj.summary.trim()
            : `${upper} ${routePath}`,
        request: {
          method: upper,
          url,
          ...(Object.keys(headers).length > 0 ? { headers } : {}),
        },
        concurrency,
        waves: 1,
        expect: { maxSuccessStatuses: maxSuccess },
      });
    }
  }

  if (checks.length === 0) {
    throw new Error("OpenAPI spec contains no supported HTTP operations");
  }

  return {
    schemaVersion: 1,
    project: options.project ?? "wireseam",
    ...(baseUrl ? { baseUrl } : {}),
    checks,
  };
}

export type HarEntryStatus = "TESTED" | "SKIPPED";
export type HarSkipReason =
  | "READ_ONLY"
  | "STATIC_ASSET"
  | "METADATA"
  | "THIRD_PARTY"
  | "DUPLICATE"
  | "INVALID_URL";

export interface HarWorkflowEntry {
  method: string;
  target: string;
  status: HarEntryStatus;
  reason: string;
  skipCode?: HarSkipReason;
}

export interface HarInspectionResult {
  config: WireseamConfig;
  totalEntries: number;
  ledger: HarWorkflowEntry[];
}

export function inspectHar(
  rawText: string,
  options: Partial<ImportOptions> = {}
): HarInspectionResult {
  const har = JSON.parse(rawText.replace(/^\uFEFF/, "")) as {
    log?: {
      entries?: Array<{
        request?: {
          method?: string;
          url?: string;
          headers?: Array<{ name: string; value: string }>;
          postData?: { text?: string };
        };
      }>;
    };
  };

  const entries = har?.log?.entries;
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error("Invalid HAR file: missing log.entries array");
  }

  const concurrency = options.concurrency ?? 8;
  const maxSuccess = options.maxSuccessStatuses ?? 1;
  const includeReadMethods = options.includeReadMethods === true;
  const keepRawHeaders = options.keepRawHeaders === true;
  const checks: RaceCheckConfig[] = [];
  const ledger: HarWorkflowEntry[] = [];
  const usedIds = new Set<string>();
  const seenKey = new Set<string>();

  for (const entry of entries) {
    const req = entry?.request;
    if (!req || typeof req.method !== "string" || typeof req.url !== "string") continue;
    const upper = req.method.toUpperCase() as HttpMethod;

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url);
    } catch {
      ledger.push({
        method: upper,
        target: req.url.slice(0, 120),
        status: "SKIPPED",
        skipCode: "INVALID_URL",
        reason: "Malformed URL",
      });
      continue;
    }

    const shortTarget = `${parsedUrl.host}${parsedUrl.pathname}`;

    if (!VALID_METHODS.has(upper)) {
      ledger.push({
        method: upper,
        target: shortTarget,
        status: "SKIPPED",
        skipCode: "READ_ONLY",
        reason: "Unsupported method",
      });
      continue;
    }

    if (STATIC_ASSET_RE.test(req.url)) {
      ledger.push({
        method: upper,
        target: shortTarget,
        status: "SKIPPED",
        skipCode: "STATIC_ASSET",
        reason: "Static asset",
      });
      continue;
    }

    if (!includeReadMethods && !MUTATING_METHODS.has(upper)) {
      ledger.push({
        method: upper,
        target: shortTarget,
        status: "SKIPPED",
        skipCode: "READ_ONLY",
        reason: "Read-only method (race checks target mutations)",
      });
      continue;
    }

    if (METADATA_PATH_RE.test(parsedUrl.pathname)) {
      ledger.push({
        method: upper,
        target: shortTarget,
        status: "SKIPPED",
        skipCode: "METADATA",
        reason: "App metadata file",
      });
      continue;
    }

    if (THIRD_PARTY_HOST_RE.test(parsedUrl.hostname)) {
      ledger.push({
        method: upper,
        target: shortTarget,
        status: "SKIPPED",
        skipCode: "THIRD_PARTY",
        reason: "Third-party telemetry or vendor host",
      });
      continue;
    }

    const dedupeKey = `${upper} ${parsedUrl.origin}${parsedUrl.pathname}`;
    if (seenKey.has(dedupeKey)) {
      ledger.push({
        method: upper,
        target: shortTarget,
        status: "SKIPPED",
        skipCode: "DUPLICATE",
        reason: "Duplicate endpoint already queued",
      });
      continue;
    }
    seenKey.add(dedupeKey);

    const headers = extractHeaders(
      Array.isArray(req.headers) ? req.headers : [],
      keepRawHeaders
    );
    let id = slugify(`${upper}-${parsedUrl.pathname}`);
    let n = 2;
    while (usedIds.has(id)) {
      id = `${slugify(`${upper}-${parsedUrl.pathname}`)}-${n++}`;
    }
    usedIds.add(id);

    checks.push({
      id,
      kind: "race",
      name: `${upper} ${parsedUrl.pathname}`,
      request: {
        method: upper,
        url: req.url,
        ...(Object.keys(headers).length > 0 ? { headers } : {}),
        ...(typeof req.postData?.text === "string" && req.postData.text.length > 0
          ? { body: req.postData.text }
          : {}),
      },
      concurrency,
      waves: 1,
      expect: { maxSuccessStatuses: maxSuccess },
    });

    ledger.push({
      method: upper,
      target: shortTarget,
      status: "TESTED",
      reason: "Queued for synchronized race check",
    });
  }

  if (checks.length === 0) {
    throw new Error(
      "HAR file contains no mutating API requests (POST/PUT/PATCH/DELETE). Trigger a state-changing action while recording, then re-export."
    );
  }

  return {
    config: {
      schemaVersion: 1,
      project: options.project ?? "wireseam",
      checks,
    },
    totalEntries: entries.length,
    ledger,
  };
}

export function buildConfigFromHar(
  rawText: string,
  options: Partial<ImportOptions> = {}
): WireseamConfig {
  return inspectHar(rawText, options).config;
}
