import test from "node:test";
import assert from "node:assert/strict";
import { renderReceiptSarif } from "../dist/sarif.js";

test("renderReceiptSarif emits valid SARIF 2.1.0 and omits PASS findings from results", () => {
  const sarif = renderReceiptSarif(
    {
      schemaVersion: 1,
      tool: "wireseam",
      toolVersion: "0.1.3",
      project: "sarif-test",
      startedAtIso: "2026-12-26T00:00:00.000Z",
      finishedAtIso: "2026-12-26T00:00:01.000Z",
      verdict: "FAIL",
      exitCode: 1,
      warnings: [],
      fingerprintSha256: "abc123",
      findings: [
        {
          checkId: "race-1",
          kind: "race",
          name: "Wallet debit race",
          verdict: "FAIL",
          summary: "8/8 concurrent requests succeeded",
          evidence: ["HTTP 200 x8"],
          barrierReleaseSpreadMs: 0.42,
          statusHistogram: { "200": 8 },
        },
        {
          checkId: "idor-1",
          kind: "tenant-idor",
          name: "Tenant isolation",
          verdict: "PASS",
          summary: "Blocked cross-tenant read",
          evidence: [],
          statusHistogram: { "403": 1 },
        },
      ],
    },
    "wireseam.config.json"
  );

  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "wireseam");
  assert.equal(sarif.runs[0].tool.driver.informationUri.startsWith("https://"), true);
  assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, "wireseam/race-condition");
  assert.equal(sarif.runs[0].results[0].level, "error");
});