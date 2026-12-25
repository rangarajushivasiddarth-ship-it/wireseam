import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  buildReceipt,
  renderReceiptHtml,
  verifyReceiptFingerprint,
  writeReceiptFiles,
} from "../dist/receipt.js";

test("buildReceipt sets deterministic verdicts, exit codes, and tamper-evident SHA-256", () => {
  const passReceipt = buildReceipt({
    toolVersion: "0.1.0",
    project: "demo-pass",
    startedAtIso: "2026-12-25T13:00:00.000Z",
    finishedAtIso: "2026-12-25T13:00:01.000Z",
    findings: [
      {
        checkId: "c1",
        kind: "race",
        name: "Wallet lock",
        verdict: "PASS",
        summary: "Safe",
        evidence: ["Wave 1/1: 1/8 succeeded"],
        statusHistogram: { 200: 1, 409: 7 },
      },
    ],
  });
  assert.equal(passReceipt.verdict, "PASS");
  assert.equal(passReceipt.exitCode, 0);
  assert.equal(verifyReceiptFingerprint(passReceipt), true);

  // Tampering breaks fingerprint check.
  const tampered = { ...passReceipt, verdict: "FAIL" };
  assert.equal(verifyReceiptFingerprint(tampered), false);

  // Unverified WARN blocks silent green pass in CI (exit 2).
  const warnReceipt = buildReceipt({
    toolVersion: "0.1.0",
    project: "demo-warn",
    startedAtIso: "2026-12-25T13:00:00.000Z",
    finishedAtIso: "2026-12-25T13:00:01.000Z",
    findings: [
      {
        checkId: "c2",
        kind: "race",
        name: "Bad auth check",
        verdict: "WARN",
        summary: "0 successes",
        evidence: [],
        statusHistogram: { 401: 8 },
      },
    ],
  });
  assert.equal(warnReceipt.verdict, "WARN");
  assert.equal(warnReceipt.exitCode, 2);

  // Empty findings -> ERROR (exit 2).
  const emptyReceipt = buildReceipt({
    toolVersion: "0.1.0",
    project: "empty",
    startedAtIso: "2026-12-25T13:00:00.000Z",
    finishedAtIso: "2026-12-25T13:00:00.100Z",
    findings: [],
  });
  assert.equal(emptyReceipt.verdict, "ERROR");
  assert.equal(emptyReceipt.exitCode, 2);
});

test("renderReceiptHtml escapes XSS payloads, scrubs secrets, and stays pure #000000 offline", () => {
  const receipt = buildReceipt({
    toolVersion: "0.1.0",
    project: 'evil<script>alert("xss")</script>',
    startedAtIso: "2026-12-25T13:00:00.000Z",
    finishedAtIso: "2026-12-25T13:00:01.000Z",
    warnings: ["Bearer secret_warn_token_999"],
    findings: [
      {
        checkId: "wallet-race",
        kind: "race",
        name: "<b>Wallet</b>",
        verdict: "FAIL",
        summary: "Exploit caught with Bearer secret_summary_12345",
        evidence: ['<img src=x onerror="alert(1)">'],
        barrierReleaseSpreadMs: 0.25,
        statusHistogram: { 200: 5, 409: 3 },
        redactedSample: {
          requestHeaders: { Authorization: "Bearer super_secret_token_99999", "X-Test": "<svg>" },
          responseHeaders: { "Set-Cookie": "sid=leak" },
          bodySnippet: '{"err":"<script>boom()</script>"}',
        },
      },
    ],
  });

  const html = renderReceiptHtml(receipt);
  assert.equal(html.includes("--bg: #000000;"), true);
  assert.equal(html.includes("<script>"), false);
  assert.equal(html.includes("<img src=x"), false);
  assert.equal(html.includes("<svg>"), false);
  assert.equal(html.includes("secret_warn_token_999"), false);
  assert.equal(html.includes("secret_summary_12345"), false);
  assert.equal(html.includes("super_secret_token_99999"), false);
  assert.equal(html.includes("sid=leak"), false);
  assert.equal(html.includes(receipt.fingerprintSha256), true);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wireseam-receipt-"));
  try {
    const jsonPath = path.join(tmpDir, "wireseam-receipt.json");
    const htmlPath = path.join(tmpDir, "wireseam-report.html");
    writeReceiptFiles(receipt, { jsonPath, htmlPath });

    const saved = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
    assert.equal(verifyReceiptFingerprint(saved), true);
    assert.equal(fs.readFileSync(htmlPath, "utf8").includes("Content-Security-Policy"), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
