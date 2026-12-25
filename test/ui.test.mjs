import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildReceipt, renderReceiptHtml } from "../dist/receipt.js";

const CLI = path.resolve("dist/cli.js");
const FORBIDDEN_ANSI = [
  "1;91m",
  "1;93m",
  "220;38;38",
  "248;113;113",
  "234;179;8",
  "250;204;21",
];

function runCli(args, envOverrides = {}) {
  const env = { ...process.env };
  delete env.NO_COLOR;
  delete env.FORCE_COLOR;
  Object.assign(env, envOverrides);
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 20000,
    env,
  });
}

test("CLI respects NO_COLOR, FORCE_COLOR=0, and FORCE_COLOR=1 when piped", () => {
  const noColor = runCli([], { NO_COLOR: "1" });
  assert.equal(noColor.status, 0);
  assert.equal(noColor.stdout.includes("\u001b["), false);

  const forceZero = runCli([], { FORCE_COLOR: "0" });
  assert.equal(forceZero.status, 0);
  assert.equal(forceZero.stdout.includes("\u001b["), false);

  const forceOne = runCli([], { FORCE_COLOR: "1" });
  assert.equal(forceOne.status, 0);
  assert.equal(forceOne.stdout.includes("\u001b[38;2;"), true);
});

test("CLI uses only welcome-screen cyan/sky/indigo/violet palette across verdicts", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-ui-"));
  try {
    const outDir = path.join(tmp, "out");
    const vuln = runCli(["demo", "--mode", "vulnerable", "--out-dir", outDir], { FORCE_COLOR: "1" });
    assert.equal(vuln.status, 1);
    const fixed = runCli(["demo", "--mode", "fixed", "--no-files"], { FORCE_COLOR: "1" });
    assert.equal(fixed.status, 0);
    const replayOk = runCli(["replay", path.join(outDir, "wireseam-receipt.json")], { FORCE_COLOR: "1" });
    assert.equal(replayOk.status, 0);

    const combined = vuln.stdout + fixed.stdout + replayOk.stdout;
    assert.equal(combined.includes("\u001b[38;2;"), true);
    for (const bad of FORBIDDEN_ANSI) {
      assert.equal(combined.includes(bad), false, `Found forbidden off-palette ANSI code: ${bad}`);
    }
    assert.equal(vuln.stdout.includes("48;2;109;40;217m"), true);
    assert.equal(fixed.stdout.includes("48;2;34;211;238m"), true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("HTML receipt locks accents to welcome-screen palette on #000000", () => {
  const receipt = buildReceipt({
    project: "palette-check",
    toolVersion: "0.1.0",
    startedAtIso: "2026-12-25T00:00:00.000Z",
    finishedAtIso: "2026-12-25T00:00:01.000Z",
    findings: [
      {
        checkId: "c1",
        kind: "race",
        name: "palette",
        verdict: "FAIL",
        summary: "sample failure",
        evidence: [],
        statusHistogram: { 200: 2 },
      },
    ],
    warnings: [],
  });
  const html = renderReceiptHtml(receipt);
  assert.equal(html.includes("--bg: #000000;"), true);
  assert.equal(html.includes("--pass: #22d3ee;"), true);
  assert.equal(html.includes("--fail: #8b5cf6;"), true);
  assert.equal(html.includes("--warn: #818cf8;"), true);
  assert.equal(html.includes("#ff4d4d"), false);
  assert.equal(html.includes("#e6b800"), false);
});
