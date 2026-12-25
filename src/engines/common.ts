import {
  isSensitiveHeaderName,
  redactHeaders,
  truncateAndRedactBody,
} from "../redaction.js";
import type {
  ExpectRule,
  Finding,
  HookSpec,
  RawHttpResponse,
  SafetyPolicy,
  TransportAdapter,
  WireRequestSpec,
} from "../types.js";

export function buildStatusHistogram(responses: RawHttpResponse[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const res of responses) {
    const key = res.statusCode > 0 ? String(res.statusCode) : "ERR";
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}

export function isSuccessStatus(statusCode: number, rule?: ExpectRule): boolean {
  if (rule?.successStatuses && rule.successStatuses.length > 0) {
    return rule.successStatuses.includes(statusCode);
  }
  return statusCode >= 200 && statusCode < 300;
}

export function mergeHeaders(
  base: Record<string, string> | undefined,
  override: Record<string, string> | undefined
): Record<string, string> {
  const out: Record<string, string> = {};
  const keyMap = new Map<string, string>();

  const apply = (source: Record<string, string> | undefined): void => {
    if (!source) return;
    for (const [k, v] of Object.entries(source)) {
      const lower = k.toLowerCase();
      const prev = keyMap.get(lower);
      if (prev !== undefined && prev !== k) {
        delete out[prev];
      }
      keyMap.set(lower, k);
      out[k] = v;
    }
  };

  apply(base);
  apply(override);
  return out;
}

export function collectSensitiveValues(headers: Record<string, string>): string[] {
  const secrets: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    if (!isSensitiveHeaderName(k)) continue;
    const trimmed = v.trim();
    if (trimmed.length >= 4) secrets.push(trimmed);
    const stripped = trimmed.replace(/^(Bearer|Basic)\s+/i, "").trim();
    if (stripped.length >= 4 && stripped !== trimmed) {
      secrets.push(stripped);
    }
  }
  return secrets;
}

export function makeRedactedSample(
  requestHeaders: Record<string, string>,
  response: RawHttpResponse | undefined,
  extraSecrets: string[] = []
): Finding["redactedSample"] | undefined {
  if (!response) return undefined;
  return {
    requestHeaders: redactHeaders(requestHeaders, extraSecrets),
    responseHeaders: redactHeaders(response.headers, extraSecrets),
    bodySnippet: truncateAndRedactBody(response.body || response.error || "", 512, extraSecrets),
  };
}

export function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function invokeHook(
  hook: HookSpec,
  transport: TransportAdapter,
  policy: SafetyPolicy,
  signal?: AbortSignal
): Promise<{ ok: boolean; statusCode: number; message?: string }> {
  const spec: WireRequestSpec = {
    method: hook.method ?? "POST",
    url: hook.url,
    ...(hook.headers ? { headers: hook.headers } : {}),
    ...(hook.body !== undefined ? { body: hook.body } : {}),
  };

  const wave = await transport.sendSynchronizedWave([spec], policy, signal);
  const res = wave.responses[0];
  if (!res) {
    return { ok: false, statusCode: 0, message: "Hook returned no response" };
  }
  if (res.statusCode === 0) {
    return { ok: false, statusCode: 0, message: res.error ?? "Hook request failed" };
  }
  if (res.statusCode >= 400) {
    return {
      ok: false,
      statusCode: res.statusCode,
      message: `Hook returned HTTP ${res.statusCode}`,
    };
  }
  return { ok: true, statusCode: res.statusCode };
}
