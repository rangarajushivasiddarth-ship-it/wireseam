import type { CheckConfig } from "./types.js";

const ENV_VAR_PATTERN = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

export function expandEnvString(value: string, env: NodeJS.ProcessEnv = process.env): string {
  return value.replace(ENV_VAR_PATTERN, (_match, name: string) => {
    const resolved = env[name];
    if (resolved === undefined || resolved === "") {
      throw new Error(`Missing environment variable "${name}" referenced in header config`);
    }
    return resolved;
  });
}

export function expandEnvHeaders(
  headers: Record<string, string> | undefined,
  env: NodeJS.ProcessEnv = process.env
): Record<string, string> | undefined {
  if (!headers) return undefined;
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    out[key] = expandEnvString(value, env);
  }
  return out;
}

export function assertValidCheckConfig(check: unknown, index: number): void {
  const label = `checks[${index}]`;
  if (check === null || typeof check !== "object" || Array.isArray(check)) {
    throw new Error(`${label} must be a JSON object`);
  }
  const c = check as Record<string, unknown>;
  const isNonEmptyStr = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;
  const isObj = (v: unknown): v is Record<string, unknown> =>
    v !== null && typeof v === "object" && !Array.isArray(v);
  const isStrMap = (v: unknown): boolean =>
    isObj(v) && Object.values(v).every((x) => typeof x === "string");

  if (!isNonEmptyStr(c["id"])) {
    throw new Error(`${label}.id must be a non-empty string`);
  }
  const kind = c["kind"];
  if (kind !== "race" && kind !== "webhook-replay" && kind !== "tenant-idor") {
    throw new Error(`${label}.kind must be "race", "webhook-replay", or "tenant-idor"`);
  }

  if (kind === "race") {
    if (!isObj(c["request"]) || !isNonEmptyStr(c["request"]["url"])) {
      throw new Error(`${label} (race) requires request.url as a non-empty string`);
    }
    if (typeof c["concurrency"] !== "number" || !Number.isFinite(c["concurrency"]) || c["concurrency"] < 1) {
      throw new Error(`${label} (race) requires concurrency >= 1`);
    }
    if (c["waves"] !== undefined && (typeof c["waves"] !== "number" || !Number.isFinite(c["waves"]) || c["waves"] < 1)) {
      throw new Error(`${label} (race) waves must be a number >= 1`);
    }
    if (c["beforeWave"] !== undefined && (!isObj(c["beforeWave"]) || !isNonEmptyStr(c["beforeWave"]["url"]))) {
      throw new Error(`${label} (race) beforeWave.url must be a non-empty string`);
    }
    if (c["afterWave"] !== undefined && (!isObj(c["afterWave"]) || !isNonEmptyStr(c["afterWave"]["url"]))) {
      throw new Error(`${label} (race) afterWave.url must be a non-empty string`);
    }
    if (c["expect"] !== undefined && !isObj(c["expect"])) {
      throw new Error(`${label} (race) expect must be a JSON object`);
    }
    return;
  }

  if (kind === "webhook-replay") {
    if (!isNonEmptyStr(c["url"])) {
      throw new Error(`${label} (webhook-replay) requires top-level "url" as a non-empty string (not request.url)`);
    }
    if (!isNonEmptyStr(c["secretEnvVar"])) {
      throw new Error(`${label} (webhook-replay) requires "secretEnvVar" as a non-empty string`);
    }
    if (!isNonEmptyStr(c["signatureHeader"])) {
      throw new Error(`${label} (webhook-replay) requires "signatureHeader" as a non-empty string`);
    }
    if (!Array.isArray(c["payloads"]) || c["payloads"].length === 0) {
      throw new Error(`${label} (webhook-replay) requires a non-empty "payloads" array`);
    }
    for (let j = 0; j < c["payloads"].length; j++) {
      const p = c["payloads"][j];
      if (!isObj(p) || !isNonEmptyStr(p["label"]) || typeof p["body"] !== "string") {
        throw new Error(`${label}.payloads[${j}] requires non-empty string "label" and string "body"`);
      }
    }
    return;
  }

  if (!isObj(c["request"]) || !isNonEmptyStr(c["request"]["url"])) {
    throw new Error(`${label} (tenant-idor) requires request.url as a non-empty string`);
  }
  if (!isStrMap(c["tenantAHeaders"]) || !isStrMap(c["tenantBHeaders"])) {
    throw new Error(`${label} (tenant-idor) requires tenantAHeaders and tenantBHeaders string maps`);
  }
  if (!Array.isArray(c["canaryStrings"]) || !c["canaryStrings"].every((s) => typeof s === "string")) {
    throw new Error(`${label} (tenant-idor) requires canaryStrings as an array of strings`);
  }
}

export function resolveWithBase(rawUrl: string, baseUrl: string | undefined): string {
  if (baseUrl && typeof rawUrl === "string" && rawUrl.startsWith("/")) {
    return new URL(rawUrl, baseUrl).toString();
  }
  return rawUrl;
}

export function applyBaseUrl(check: CheckConfig, baseUrl: string | undefined): CheckConfig {
  if (check.kind === "race") {
    return {
      ...check,
      request: {
        ...check.request,
        url: resolveWithBase(check.request.url, baseUrl),
        ...(check.request.headers ? { headers: expandEnvHeaders(check.request.headers) } : {}),
      },
      ...(check.beforeWave
        ? {
            beforeWave: {
              ...check.beforeWave,
              url: resolveWithBase(check.beforeWave.url, baseUrl),
              ...(check.beforeWave.headers ? { headers: expandEnvHeaders(check.beforeWave.headers) } : {}),
            },
          }
        : {}),
      ...(check.afterWave
        ? {
            afterWave: {
              ...check.afterWave,
              url: resolveWithBase(check.afterWave.url, baseUrl),
              ...(check.afterWave.headers ? { headers: expandEnvHeaders(check.afterWave.headers) } : {}),
            },
          }
        : {}),
    };
  }
  if (check.kind === "webhook-replay") {
    return {
      ...check,
      url: resolveWithBase(check.url, baseUrl),
    };
  }
  return {
    ...check,
    request: {
      ...check.request,
      url: resolveWithBase(check.request.url, baseUrl),
      ...(check.request.headers ? { headers: expandEnvHeaders(check.request.headers) } : {}),
    },
    tenantAHeaders: expandEnvHeaders(check.tenantAHeaders) ?? {},
    tenantBHeaders: expandEnvHeaders(check.tenantBHeaders) ?? {},
  };
}
