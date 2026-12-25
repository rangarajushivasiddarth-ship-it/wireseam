import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

test("CLI demo --mode vulnerable --sarif writes valid SARIF 2.1.0", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ws-sarif-"));
  const sarifPath = path.join(tmpDir, "out", "wireseam.sarif");
  try {
    const res = spawnSync(
      process.execPath,
      ["dist/cli.js", "demo", "--mode", "vulnerable", "--no-files", "--sarif", sarifPath],
      { encoding: "utf8" }
    );
    assert.equal(res.status, 1);
    assert.equal(fs.existsSync(sarifPath), true);
    const parsed = JSON.parse(fs.readFileSync(sarifPath, "utf8"));
    assert.equal(parsed.version, "2.1.0");
    assert.equal(parsed.runs[0].tool.driver.name, "wireseam");
    assert.ok(parsed.runs[0].results.length >= 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});