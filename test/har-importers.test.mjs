import assert from "node:assert/strict";
import test from "node:test";
import { buildConfigFromHar } from "../dist/importers.js";

function makeHar(entries) {
  return JSON.stringify({ log: { entries } });
}

test("buildConfigFromHar keeps only mutating API calls and skips noise hosts/metadata", () => {
  const har = makeHar([
    { request: { method: "GET", url: "https://app.example.com/api/me", headers: [] } },
    { request: { method: "POST", url: "https://app.example.com/manifest.json", headers: [] } },
    { request: { method: "POST", url: "https://api.mapbox.com/geocoding/v5/test", headers: [] } },
    {
      request: {
        method: "POST",
        url: "https://app.example.com/api/orders",
        headers: [
          { name: "Authorization", value: "Bearer secret-jwt" },
          { name: "apikey", value: "secret-api-key" },
          { name: "Cookie", value: "sid=secret-cookie" },
          { name: "Content-Type", value: "application/json" },
        ],
        postData: { text: "{\"amount\":100}" },
      },
    },
  ]);

  const redacted = buildConfigFromHar(har, { project: "demo" });
  assert.equal(redacted.checks.length, 1);
  assert.equal(redacted.checks[0].request.method, "POST");
  assert.equal(redacted.checks[0].request.headers.Authorization, "Bearer ${API_TOKEN}");
  assert.equal(redacted.checks[0].request.headers.apikey, "${API_KEY}");
  assert.equal(redacted.checks[0].request.headers.Cookie, "${API_COOKIE}");

  const live = buildConfigFromHar(har, { project: "demo", keepRawHeaders: true });
  assert.equal(live.checks[0].request.headers.Authorization, "Bearer secret-jwt");
  assert.equal(live.checks[0].request.headers.apikey, "secret-api-key");
  assert.equal(live.checks[0].request.headers.Cookie, "sid=secret-cookie");
});

test("buildConfigFromHar throws clear message when HAR has no mutating requests", () => {
  const har = makeHar([
    { request: { method: "GET", url: "https://app.example.com/api/profile", headers: [] } },
  ]);
  assert.throws(
    () => buildConfigFromHar(har, { project: "demo" }),
    /no mutating API requests/i
  );
});
import { buildReceipt, renderReceiptHtml } from "../dist/receipt.js";
import { inspectHar } from "../dist/importers.js";

test("inspectHar returns tested and skipped workflow ledger entries", () => {
  const har = makeHar([
    { request: { method: "GET", url: "https://app.example.com/api/me", headers: [] } },
    { request: { method: "POST", url: "https://api.mapbox.com/geocoding/v5/test", headers: [] } },
    { request: { method: "POST", url: "https://app.example.com/api/orders", headers: [] } },
  ]);

  const result = inspectHar(har, { project: "demo" });
  assert.equal(result.totalEntries, 3);
  assert.equal(result.ledger.filter((e) => e.status === "TESTED").length, 1);
  assert.equal(result.ledger.filter((e) => e.status === "SKIPPED").length, 2);
});

test("renderReceiptHtml includes escaped Workflow Ledger table", () => {
  const receipt = buildReceipt({
    toolVersion: "3.3.0",
    project: "ledger-demo",
    startedAtIso: "2026-12-28T00:00:00.000Z",
    finishedAtIso: "2026-12-28T00:00:00.100Z",
    findings: [
      {
        checkId: "post-orders",
        kind: "race",
        name: "POST /api/orders",
        verdict: "WARN",
        summary: "0 successful responses ? HTTP 401 | code: 42501 | rls violation",
        evidence: ["Header check: Sent: apikey | Missing: Authorization"],
        statusHistogram: { "401": 8 },
      },
    ],
    workflowLedger: [
      { method: "POST", target: "app.example.com/api/orders", status: "TESTED", reason: "Queued" },
      { method: "GET", target: "app.example.com/api/me", status: "SKIPPED", reason: "Read-only" },
      { method: "WEBHOOK", target: "webhook-replay", status: "MANUAL", reason: "Needs signing secret" },
    ],
  });

  const html = renderReceiptHtml(receipt);
  assert.match(html, /Workflow ledger/i);
  assert.match(html, /1 tested/i);
  assert.match(html, /1 skipped/i);
  assert.match(html, /1 manual/i);
  assert.match(html, /code: 42501/);
});
