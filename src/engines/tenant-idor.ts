import type {
  Finding,
  SafetyPolicy,
  TenantIdorConfig,
  TransportAdapter,
  Verdict,
  WireRequestSpec,
} from "../types.js";
import {
  buildStatusHistogram,
  collectSensitiveValues,
  makeRedactedSample,
  mergeHeaders,
} from "./common.js";

const DEFAULT_EXPECTED_CROSS_TENANT_STATUSES = [401, 403, 404];

export async function runTenantIdorCheck(
  check: TenantIdorConfig,
  transport: TransportAdapter,
  policy: SafetyPolicy,
  signal?: AbortSignal
): Promise<Finding> {
  if (check.canaryStrings.length === 0) {
    return {
      checkId: check.id,
      kind: "tenant-idor",
      name: check.name,
      verdict: "ERROR",
      summary: "tenant-idor check requires at least 1 canaryString owned by tenant A",
      evidence: [],
      statusHistogram: {},
    };
  }

  const headersA = mergeHeaders(check.request.headers, check.tenantAHeaders);
  const headersB = mergeHeaders(check.request.headers, check.tenantBHeaders);
  const extraSecrets = [
    ...collectSensitiveValues(headersA),
    ...collectSensitiveValues(headersB),
  ];

  const reqA: WireRequestSpec = { ...check.request, headers: headersA };
  const reqB: WireRequestSpec = { ...check.request, headers: headersB };
  const expectedStatuses = check.expectStatusForCrossTenant ?? DEFAULT_EXPECTED_CROSS_TENANT_STATUSES;

  let resA;
  let resB;
  const evidence: string[] = [];

  try {
    const waveA = await transport.sendSynchronizedWave([reqA], policy, signal);
    resA = waveA.responses[0];
    if (!resA || resA.statusCode === 0) {
      return {
        checkId: check.id,
        kind: "tenant-idor",
        name: check.name,
        verdict: "ERROR",
        summary: `Tenant A control request failed: ${resA?.error ?? "no response"}`,
        evidence,
        statusHistogram: resA ? buildStatusHistogram([resA]) : {},
      };
    }

    const bodyAndHeadersA = `${resA.body}\n${JSON.stringify(resA.headers)}`;
    const confirmedCanaries = check.canaryStrings.filter((c) => bodyAndHeadersA.includes(c));
    evidence.push(
      `Tenant A control: HTTP ${resA.statusCode} (${confirmedCanaries.length}/${check.canaryStrings.length} canary strings visible)`
    );

    if (resA.statusCode < 200 || resA.statusCode >= 300 || confirmedCanaries.length === 0) {
      return {
        checkId: check.id,
        kind: "tenant-idor",
        name: check.name,
        verdict: "WARN",
        summary:
          "Tenant A control did not return 2xx with a configured canaryString. Verify test data before trusting this run.",
        evidence,
        statusHistogram: buildStatusHistogram([resA]),
        ...(makeRedactedSample(headersA, resA, extraSecrets)
          ? { redactedSample: makeRedactedSample(headersA, resA, extraSecrets) }
          : {}),
      };
    }

    const waveB = await transport.sendSynchronizedWave([reqB], policy, signal);
    resB = waveB.responses[0];
    if (!resB || resB.statusCode === 0) {
      return {
        checkId: check.id,
        kind: "tenant-idor",
        name: check.name,
        verdict: "ERROR",
        summary: `Tenant B cross-tenant request failed: ${resB?.error ?? "no response"}`,
        evidence,
        statusHistogram: resB ? buildStatusHistogram([resA, resB]) : buildStatusHistogram([resA]),
      };
    }

    const bodyAndHeadersB = `${resB.body}\n${JSON.stringify(resB.headers)}`;
    const leakedCanaries = confirmedCanaries.filter((c) => bodyAndHeadersB.includes(c));
    const statusAllowed = expectedStatuses.includes(resB.statusCode);

    evidence.push(
      `Tenant B cross-tenant probe: HTTP ${resB.statusCode} (expected ${expectedStatuses.join("/")}), leaked canaries: ${leakedCanaries.length}`
    );

    let verdict: Verdict;
    let summary: string;

    if (leakedCanaries.length > 0) {
      verdict = "FAIL";
      const canaryNoun = leakedCanaries.length === 1 ? "canary value" : "canary values";
      summary = `Cross-tenant leak: Tenant A control HTTP ${resA.statusCode}, Tenant B probe HTTP ${resB.statusCode} exposed ${leakedCanaries.length} ${canaryNoun}`;
      evidence.push(`FAIL: leaked canary markers: ${leakedCanaries.join(", ")}`);
    } else if (!statusAllowed) {
      verdict = "FAIL";
      summary = `Tenant B probe returned HTTP ${resB.statusCode} (expected ${expectedStatuses.join("/")})`;
    } else {
      verdict = "PASS";
      summary = `Isolated: Tenant A control HTTP ${resA.statusCode}, Tenant B probe HTTP ${resB.statusCode} with 0 leaked values`;
    }

    const redactedSample = makeRedactedSample(headersB, resB, extraSecrets);
    return {
      checkId: check.id,
      kind: "tenant-idor",
      name: check.name,
      verdict,
      summary,
      evidence,
      statusHistogram: buildStatusHistogram([resA, resB]),
      ...(redactedSample ? { redactedSample } : {}),
    };
  } catch (err) {
    return {
      checkId: check.id,
      kind: "tenant-idor",
      name: check.name,
      verdict: "ERROR",
      summary: err instanceof Error ? err.message : String(err),
      evidence,
      statusHistogram: buildStatusHistogram([...(resA ? [resA] : []), ...(resB ? [resB] : [])]),
    };
  }
}
