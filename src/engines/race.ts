import { validateConcurrency } from "../safety.js";
import type {
  Finding,
  RaceCheckConfig,
  RawHttpResponse,
  SafetyPolicy,
  TransportAdapter,
  Verdict,
} from "../types.js";
import { redactText } from "../redaction.js";
import {
  buildStatusHistogram,
  collectSensitiveValues,
  invokeHook,
  isSuccessStatus,
  makeRedactedSample,
} from "./common.js";

function extractServerErrorDetail(
  resp: RawHttpResponse | undefined,
  extraSecrets: string[]
): string | undefined {
  if (!resp) return undefined;
  const rawBody = (resp.body ?? "").trim();
  if (!rawBody) return undefined;

  try {
    const parsed = JSON.parse(rawBody) as Record<string, unknown>;
    if (parsed && typeof parsed === "object") {
      const parts: string[] = [];
      if (typeof parsed.code === "string" || typeof parsed.code === "number") {
        parts.push(`code: ${String(parsed.code)}`);
      }
      const msg =
        typeof parsed.message === "string"
          ? parsed.message
          : typeof parsed.error === "string"
            ? parsed.error
            : typeof parsed.error_description === "string"
              ? parsed.error_description
              : undefined;
      if (msg) parts.push(msg.slice(0, 140));
      if (parts.length > 0) {
        return redactText(parts.join(" | "), extraSecrets);
      }
    }
  } catch {
    // Non-JSON body; fall through to plain snippet.
  }

  const singleLine = rawBody.replace(/\s+/g, " ").slice(0, 140);
  return redactText(singleLine, extraSecrets);
}

function summarizeAuthHeaders(headers: Record<string, string>): string {
  const keys = Object.keys(headers).map((k) => k.trim());
  const lower = new Set(keys.map((k) => k.toLowerCase()));
  const sentLabel = keys.length > 0 ? keys.join(", ") : "none";
  const missing: string[] = [];
  if (!lower.has("authorization")) missing.push("Authorization");
  if (lower.has("apikey") && !lower.has("authorization")) {
    return `Sent: ${sentLabel} | Missing: ${missing.join(", ")} (browser HAR often strips Bearer tokens)`;
  }
  return missing.length > 0
    ? `Sent: ${sentLabel} | Missing: ${missing.join(", ")}`
    : `Sent: ${sentLabel}`;
}

export async function runRaceCheck(
  check: RaceCheckConfig,
  transport: TransportAdapter,
  policy: SafetyPolicy,
  signal?: AbortSignal
): Promise<Finding> {
  const reqHeaders = check.request.headers ?? {};
  const extraSecrets = collectSensitiveValues(reqHeaders);

  try {
    validateConcurrency(check.concurrency, policy);
  } catch (err) {
    return {
      checkId: check.id,
      kind: "race",
      name: check.name,
      verdict: "ERROR",
      summary: err instanceof Error ? err.message : String(err),
      evidence: [],
      statusHistogram: {},
    };
  }

  const waves = check.waves ?? 1;
  if (!Number.isInteger(waves) || waves < 1) {
    return {
      checkId: check.id,
      kind: "race",
      name: check.name,
      verdict: "ERROR",
      summary: `Invalid waves count: ${waves} (must be an integer >= 1)`,
      evidence: [],
      statusHistogram: {},
    };
  }

  const maxSuccess = check.expect.maxSuccessStatuses ?? 1;
  const allResponses: RawHttpResponse[] = [];
  const evidence: string[] = [];
  let maxSpreadMs = 0;
  let maxWaveSuccesses = 0;
  let totalSuccesses = 0;
  let failedAssertion = false;
  let firstError: string | undefined;

  for (let w = 1; w <= waves; w++) {
    if (signal?.aborted) {
      firstError = "Check aborted";
      break;
    }

    if (check.beforeWave) {
      try {
        const hookRes = await invokeHook(check.beforeWave, transport, policy, signal);
        if (!hookRes.ok) {
          return {
            checkId: check.id,
            kind: "race",
            name: check.name,
            verdict: "ERROR",
            summary: `beforeWave hook failed on wave ${w}: ${hookRes.message ?? "unknown error"}`,
            evidence,
            statusHistogram: buildStatusHistogram(allResponses),
          };
        }
      } catch (err) {
        return {
          checkId: check.id,
          kind: "race",
          name: check.name,
          verdict: "ERROR",
          summary: `beforeWave hook threw on wave ${w}: ${err instanceof Error ? err.message : String(err)}`,
          evidence,
          statusHistogram: buildStatusHistogram(allResponses),
        };
      }
    }

    let waveRes;
    try {
      const requests = Array.from({ length: check.concurrency }, () => check.request);
      waveRes = await transport.sendSynchronizedWave(requests, policy, signal);
    } catch (err) {
      firstError = err instanceof Error ? err.message : String(err);
      break;
    } finally {
      if (check.afterWave) {
        try {
          const hookRes = await invokeHook(check.afterWave, transport, policy, signal);
          if (!hookRes.ok) {
            evidence.push(`afterWave hook warning (wave ${w}): ${hookRes.message ?? "failed"}`);
          }
        } catch (err) {
          evidence.push(
            `afterWave hook error (wave ${w}): ${err instanceof Error ? err.message : String(err)}`
          );
        }
      }
    }

    maxSpreadMs = Math.max(maxSpreadMs, waveRes.barrierReleaseSpreadMs);
    for (const warning of waveRes.warnings) {
      if (!evidence.includes(warning)) evidence.push(warning);
    }

    allResponses.push(...waveRes.responses);
    const waveValid = waveRes.responses.filter((r) => r.statusCode > 0);
    const waveErrors = waveRes.responses.filter((r) => r.statusCode === 0);
    const waveSuccesses = waveValid.filter((r) => isSuccessStatus(r.statusCode, check.expect));
    totalSuccesses += waveSuccesses.length;
    maxWaveSuccesses = Math.max(maxWaveSuccesses, waveSuccesses.length);

    evidence.push(
      `Wave ${w}/${waves}: ${waveSuccesses.length}/${check.concurrency} succeeded, barrier spread ${waveRes.barrierReleaseSpreadMs.toFixed(3)}ms, errors ${waveErrors.length}`
    );

    if (waveSuccesses.length > maxSuccess) {
      failedAssertion = true;
      evidence.push(
        `FAIL (wave ${w}): ${waveSuccesses.length} concurrent successes exceeded maxSuccessStatuses (${maxSuccess})`
      );
    }

    if (check.expect.forbidSubstrings && check.expect.forbidSubstrings.length > 0) {
      for (const forbidden of check.expect.forbidSubstrings) {
        const hit = waveValid.find((r) => r.body.includes(forbidden));
        if (hit) {
          failedAssertion = true;
          evidence.push(
            `FAIL (wave ${w}): forbidden substring "${forbidden}" appeared in HTTP ${hit.statusCode} response`
          );
        }
      }
    }

    if (
      check.expect.requireSubstrings &&
      check.expect.requireSubstrings.length > 0 &&
      waveSuccesses.length > 0
    ) {
      for (const required of check.expect.requireSubstrings) {
        const ok = waveSuccesses.every((r) => r.body.includes(required));
        if (!ok) {
          failedAssertion = true;
          evidence.push(
            `FAIL (wave ${w}): required substring "${required}" missing from a successful response`
          );
        }
      }
    }

    if (check.expect.maxAllowedLatencyMs !== undefined && waveValid.length > 0) {
      const slowest = Math.max(...waveValid.map((r) => r.totalMs));
      if (slowest > check.expect.maxAllowedLatencyMs) {
        failedAssertion = true;
        evidence.push(
          `FAIL (wave ${w}): slowest response ${slowest.toFixed(1)}ms exceeded limit ${check.expect.maxAllowedLatencyMs}ms`
        );
      }
    }
  }

  const histogram = buildStatusHistogram(allResponses);
  const sampleTarget =
    allResponses.find((r) => isSuccessStatus(r.statusCode, check.expect)) ??
    allResponses.find((r) => r.statusCode > 0) ??
    allResponses[0];
  const redactedSample = makeRedactedSample(reqHeaders, sampleTarget, extraSecrets);

  if (firstError !== undefined && allResponses.length === 0) {
    return {
      checkId: check.id,
      kind: "race",
      name: check.name,
      verdict: "ERROR",
      summary: firstError,
      evidence,
      barrierReleaseSpreadMs: maxSpreadMs,
      statusHistogram: histogram,
      ...(redactedSample ? { redactedSample } : {}),
    };
  }

  const validResponses = allResponses.filter((r) => r.statusCode > 0);
  if (validResponses.length === 0) {
    const detail = firstError ?? allResponses.find((r) => r.error)?.error;
    return {
      checkId: check.id,
      kind: "race",
      name: check.name,
      verdict: "ERROR",
      summary: detail
        ? `All requests failed with transport errors (0 HTTP responses received): ${detail}`
        : "All requests failed with transport errors (0 HTTP responses received)",
      evidence,
      barrierReleaseSpreadMs: maxSpreadMs,
      statusHistogram: histogram,
      ...(redactedSample ? { redactedSample } : {}),
    };
  }

  let verdict: Verdict;
  let summary: string;

  const waveLabel = waves === 1 ? "1 wave" : `${waves} waves`;
  if (failedAssertion) {
    verdict = "FAIL";
    summary =
      maxWaveSuccesses > maxSuccess
        ? `${maxWaveSuccesses}/${check.concurrency} concurrent requests succeeded across ${waveLabel} (allowed: ${maxSuccess} per wave)`
        : `Assertion failed across ${waveLabel} of ${check.concurrency} concurrent requests`;
  } else if (totalSuccesses === 0) {
    verdict = "WARN";
    const sampleErr = validResponses[0];
    const detail = extractServerErrorDetail(sampleErr, extraSecrets);
    const statusPrefix = sampleErr ? `HTTP ${sampleErr.statusCode}` : "0 valid responses";
    const headerSummary = summarizeAuthHeaders(reqHeaders);
    summary = detail
      ? `0 successful responses across ${waveLabel} - ${statusPrefix} | ${detail}`
      : `0 successful responses across ${waveLabel} - ${statusPrefix}. Check auth headers, payload, and URL.`;
    evidence.push(`Header check: ${headerSummary}`);
  } else if (firstError !== undefined) {
    verdict = "ERROR";
    summary = `Aborted mid-run: ${firstError}`;
  } else {
    verdict = "PASS";
    summary = `Protected across ${waveLabel} of ${check.concurrency} synchronized requests (${maxWaveSuccesses}/${check.concurrency} succeeded, allowed: ${maxSuccess})`;
  }

  return {
    checkId: check.id,
    kind: "race",
    name: check.name,
    verdict,
    summary,
    evidence,
    barrierReleaseSpreadMs: maxSpreadMs,
    statusHistogram: histogram,
    ...(redactedSample ? { redactedSample } : {}),
  };
}
