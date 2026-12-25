import crypto from "node:crypto";
import { validateConcurrency } from "../safety.js";
import { formatPresetSignature, resolveWebhookSigningConfig } from "../webhook-presets.js";
import type {
  Finding,
  RawHttpResponse,
  SafetyPolicy,
  TransportAdapter,
  Verdict,
  WebhookReplayConfig,
  WireRequestSpec,
} from "../types.js";
import {
  buildStatusHistogram,
  isSuccessStatus,
  makeRedactedSample,
  sleepMs,
} from "./common.js";

export function signWebhookPayload(
  rawBody: Buffer,
  secret: string,
  algorithm: "sha256" | "sha1",
  format: "hex" | "base64",
  prefix: string,
  timestamp?: string
): string {
  const signedBytes =
    timestamp !== undefined
      ? Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), rawBody])
      : rawBody;
  const digest = crypto.createHmac(algorithm, secret).update(signedBytes).digest(format);
  return `${prefix}${digest}`;
}

export async function runWebhookReplayCheck(
  check: WebhookReplayConfig,
  transport: TransportAdapter,
  policy: SafetyPolicy,
  signal?: AbortSignal
): Promise<Finding> {
  const secret = process.env[check.secretEnvVar];
  if (!secret) {
    return {
      checkId: check.id,
      kind: "webhook-replay",
      name: check.name,
      verdict: "ERROR",
      summary: `Missing webhook secret in environment variable "${check.secretEnvVar}"`,
      evidence: [],
      statusHistogram: {},
    };
  }

  const firstPayload = check.payloads[0];
  if (!firstPayload) {
    return {
      checkId: check.id,
      kind: "webhook-replay",
      name: check.name,
      verdict: "ERROR",
      summary: "webhook-replay check requires at least 1 payload",
      evidence: [],
      statusHistogram: {},
    };
  }

  const concurrentDuplicates = check.concurrentDuplicates ?? 1;
  try {
    validateConcurrency(concurrentDuplicates, policy);
  } catch (err) {
    return {
      checkId: check.id,
      kind: "webhook-replay",
      name: check.name,
      verdict: "ERROR",
      summary: err instanceof Error ? err.message : String(err),
      evidence: [],
      statusHistogram: {},
    };
  }

  let signing;
  try {
    signing = resolveWebhookSigningConfig(check);
  } catch (err) {
    return {
      checkId: check.id,
      kind: "webhook-replay",
      name: check.name,
      verdict: "ERROR",
      summary: err instanceof Error ? err.message : String(err),
      evidence: [],
      statusHistogram: {},
    };
  }
  const maxSuccess = check.expect.maxSuccessStatuses ?? 1;
  const extraSecrets: string[] = [secret];

  const buildSignedRequest = (body: string): { spec: WireRequestSpec; signature: string } => {
    const rawBytes = Buffer.from(body, "utf8");
    const needsTs = Boolean(signing.timestampHeader || signing.includeTimestampInHeader);
    const ts = needsTs ? String(Math.floor(Date.now() / 1000)) : undefined;
    const signature = formatPresetSignature(rawBytes, secret, signing, ts);
    extraSecrets.push(signature);

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      [signing.signatureHeader]: signature,
    };
    if (signing.timestampHeader && ts !== undefined) {
      headers[signing.timestampHeader] = ts;
    }

    return {
      signature,
      spec: {
        method: "POST",
        url: check.url,
        headers,
        body,
      },
    };
  };

  const allResponses: RawHttpResponse[] = [];
  const evidence: string[] = [];
  let maxSpreadMs = 0;
  let lastRequestHeaders: Record<string, string> = {};

  try {
    const startSeqIndex = concurrentDuplicates > 1 ? 1 : 0;

    if (concurrentDuplicates > 1) {
      if (firstPayload.delayMs && firstPayload.delayMs > 0) {
        await sleepMs(firstPayload.delayMs);
      }
      const signed = buildSignedRequest(firstPayload.body);
      lastRequestHeaders = signed.spec.headers ?? {};
      const requests = Array.from({ length: concurrentDuplicates }, () => signed.spec);
      const wave = await transport.sendSynchronizedWave(requests, policy, signal);
      maxSpreadMs = Math.max(maxSpreadMs, wave.barrierReleaseSpreadMs);
      for (const warning of wave.warnings) {
        if (!evidence.includes(warning)) evidence.push(warning);
      }
      allResponses.push(...wave.responses);
      const waveSuccess = wave.responses.filter((r) => isSuccessStatus(r.statusCode, check.expect)).length;
      evidence.push(
        `Concurrent duplicate burst (${firstPayload.label}): ${waveSuccess}/${concurrentDuplicates} accepted (barrier spread ${wave.barrierReleaseSpreadMs.toFixed(3)}ms)`
      );
    }

    for (let i = startSeqIndex; i < check.payloads.length; i++) {
      const payload = check.payloads[i];
      if (!payload) continue;
      if (signal?.aborted) throw new Error("Check aborted");
      if (payload.delayMs && payload.delayMs > 0) {
        await sleepMs(payload.delayMs);
      }
      const signed = buildSignedRequest(payload.body);
      lastRequestHeaders = signed.spec.headers ?? {};
      const wave = await transport.sendSynchronizedWave([signed.spec], policy, signal);
      for (const warning of wave.warnings) {
        if (!evidence.includes(warning)) evidence.push(warning);
      }
      const res = wave.responses[0];
      if (res) {
        allResponses.push(res);
        evidence.push(
          `Sequential delivery (${payload.label}): HTTP ${res.statusCode > 0 ? res.statusCode : "ERR"}`
        );
      }
    }
  } catch (err) {
    return {
      checkId: check.id,
      kind: "webhook-replay",
      name: check.name,
      verdict: "ERROR",
      summary: err instanceof Error ? err.message : String(err),
      evidence,
      barrierReleaseSpreadMs: maxSpreadMs,
      statusHistogram: buildStatusHistogram(allResponses),
    };
  }

  const histogram = buildStatusHistogram(allResponses);
  const validResponses = allResponses.filter((r) => r.statusCode > 0);
  const sampleTarget =
    validResponses.find((r) => isSuccessStatus(r.statusCode, check.expect)) ??
    validResponses[0] ??
    allResponses[0];
  const redactedSample = makeRedactedSample(lastRequestHeaders, sampleTarget, extraSecrets);

  if (validResponses.length === 0) {
    return {
      checkId: check.id,
      kind: "webhook-replay",
      name: check.name,
      verdict: "ERROR",
      summary: (() => {
        const detail = allResponses.find((r) => r.error)?.error;
        return detail
          ? `All webhook deliveries failed with transport errors: ${detail}`
          : "All webhook deliveries failed with transport errors";
      })(),
      evidence,
      barrierReleaseSpreadMs: maxSpreadMs,
      statusHistogram: histogram,
      ...(redactedSample ? { redactedSample } : {}),
    };
  }

  const successes = validResponses.filter((r) => isSuccessStatus(r.statusCode, check.expect));
  let failedAssertion = false;

  if (successes.length > maxSuccess) {
    failedAssertion = true;
    evidence.push(
      `FAIL: ${successes.length} webhook deliveries accepted, exceeding maxSuccessStatuses (${maxSuccess})`
    );
  }

  if (check.expect.forbidSubstrings && check.expect.forbidSubstrings.length > 0) {
    for (const forbidden of check.expect.forbidSubstrings) {
      const hit = validResponses.find((r) => r.body.includes(forbidden));
      if (hit) {
        failedAssertion = true;
        evidence.push(
          `FAIL: forbidden substring "${forbidden}" appeared in HTTP ${hit.statusCode} response`
        );
      }
    }
  }

  if (
    check.expect.requireSubstrings &&
    check.expect.requireSubstrings.length > 0 &&
    successes.length > 0
  ) {
    for (const required of check.expect.requireSubstrings) {
      const ok = successes.every((r) => r.body.includes(required));
      if (!ok) {
        failedAssertion = true;
        evidence.push(
          `FAIL: required substring "${required}" missing from an accepted webhook response`
        );
      }
    }
  }

  let verdict: Verdict;
  let summary: string;

  if (failedAssertion) {
    verdict = "FAIL";
    summary =
      successes.length > maxSuccess
        ? `${successes.length}/${validResponses.length} webhook deliveries accepted (allowed: ${maxSuccess})`
        : `Webhook assertion failed (${successes.length}/${validResponses.length} accepted, allowed: ${maxSuccess})`;
  } else if (successes.length === 0) {
    verdict = "WARN";
    summary = `0/${validResponses.length} webhook deliveries accepted. Verify HMAC secret, signature header, and URL before trusting this run.`;
  } else {
    verdict = "PASS";
    summary = `Idempotency enforced: ${successes.length}/${validResponses.length} webhook deliveries accepted (allowed: ${maxSuccess})`;
  }

  return {
    checkId: check.id,
    kind: "webhook-replay",
    name: check.name,
    verdict,
    summary,
    evidence,
    ...(concurrentDuplicates > 1 ? { barrierReleaseSpreadMs: maxSpreadMs } : {}),
    statusHistogram: histogram,
    ...(redactedSample ? { redactedSample } : {}),
  };
}
