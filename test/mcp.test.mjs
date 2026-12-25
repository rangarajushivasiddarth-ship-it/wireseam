import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { handleMcpMessage } from "../dist/mcp/server.js";
import { buildReceipt } from "../dist/receipt.js";

test("MCP handles server/discover, legacy initialize, notifications, and error codes", async () => {
  const discover = await handleMcpMessage(
    { jsonrpc: "2.0", id: 1, method: "server/discover" },
    "0.1.0"
  );
  assert.ok(discover);
  assert.equal(discover.result.protocolVersion, "2026-07-28");
  assert.equal(discover.result.serverInfo.name, "wireseam");
  assert.equal(discover.result.tools.length, 5);

  const init = await handleMcpMessage(
    { jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-03-26" } },
    "0.1.0"
  );
  assert.ok(init);
  assert.equal(init.result.protocolVersion, "2025-03-26");

  const notif = await handleMcpMessage(
    { jsonrpc: "2.0", method: "notifications/initialized" },
    "0.1.0"
  );
  assert.equal(notif, null);

  const missing = await handleMcpMessage(
    { jsonrpc: "2.0", id: 3, method: "nonexistent/method" },
    "0.1.0"
  );
  assert.ok(missing);
  assert.equal(missing.error.code, -32601);

  const invalid = await handleMcpMessage({ id: 4, method: "ping" }, "0.1.0");
  assert.ok(invalid);
  assert.equal(invalid.error.code, -32600);
});

test("MCP wireseam_verify_receipt validates genuine receipts and flags tampered files", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wireseam-mcp-"));
  const receiptPath = path.join(tmpDir, "wireseam-receipt.json");
  try {
    const receipt = buildReceipt({
      toolVersion: "0.1.0",
      project: "mcp-receipt-test",
      startedAtIso: "2026-12-25T13:20:00.000Z",
      finishedAtIso: "2026-12-25T13:20:00.120Z",
      findings: [
        {
          checkId: "c1",
          kind: "race",
          name: "Wallet lock",
          verdict: "PASS",
          summary: "Protected",
          evidence: [],
          statusHistogram: { 200: 1, 409: 7 },
        },
      ],
    });
    fs.writeFileSync(receiptPath, JSON.stringify(receipt, null, 2), "utf8");

    const okRes = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "wireseam_verify_receipt", arguments: { receiptPath } },
      },
      "0.1.0"
    );
    const okPayload = JSON.parse(okRes.result.content[0].text);
    assert.equal(okRes.result.isError, false);
    assert.equal(okPayload.fingerprintValid, true);

    fs.writeFileSync(
      receiptPath,
      JSON.stringify({ ...receipt, verdict: "FAIL" }, null, 2),
      "utf8"
    );
    const badRes = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "wireseam_verify_receipt", arguments: { receiptPath } },
      },
      "0.1.0"
    );
    const badPayload = JSON.parse(badRes.result.content[0].text);
    assert.equal(badRes.result.isError, false);
    assert.equal(badPayload.fingerprintValid, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("wireseam mcp stdio process runs demo, blocks metadata SSRF, parses curl, and keeps stdout clean", async () => {
  const cliPath = path.resolve("dist/cli.js");
  const child = spawn(process.execPath, [cliPath, "mcp"], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });

  const messages = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "wireseam_demo", arguments: { mode: "vulnerable" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "wireseam_demo", arguments: { mode: "fixed" } } },
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "wireseam_run_race",
        arguments: { url: "http://169.254.169.254/latest/meta-data/", method: "GET", concurrency: 2 },
      },
    },
    {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "wireseam_parse_curl",
        arguments: {
          curl: "curl -X POST http://127.0.0.1:3000/api/wallet/debit -H 'Content-Type: application/json' -d '{\"amount\":100}'",
        },
      },
    },
  ];

  for (const msg of messages) {
    child.stdin.write(`${JSON.stringify(msg)}\n`);
  }
  child.stdin.end();

  const exitCode = await new Promise((resolve) => {
    child.once("close", (code) => resolve(code));
  });

  assert.equal(exitCode, 0);
  assert.match(stderr, /ready on stdio/);

  const lines = stdout.split(/\r?\n/).filter((l) => l.trim().length > 0);
  assert.equal(lines.length, 6);
  const byId = new Map();
  for (const line of lines) {
    const parsed = JSON.parse(line);
    assert.equal(parsed.jsonrpc, "2.0");
    byId.set(parsed.id, parsed);
  }

  const vulnCall = byId.get(3).result;
  assert.equal(vulnCall.isError, false);
  const vulnText = vulnCall.content[0].text;
  const vulnReceipt = JSON.parse(vulnText);
  assert.equal(vulnReceipt.verdict, "FAIL");
  assert.equal(vulnReceipt.exitCode, 1);
  assert.equal(vulnText.includes("ws_demo_"), false);
  assert.equal(vulnText.includes("tok_a_"), false);
  assert.equal(vulnText.includes("tok_b_"), false);

  const fixedCall = byId.get(4).result;
  assert.equal(fixedCall.isError, false);
  const fixedReceipt = JSON.parse(fixedCall.content[0].text);
  assert.equal(fixedReceipt.verdict, "PASS");
  assert.equal(fixedReceipt.exitCode, 0);

  const ssrfCall = byId.get(5).result;
  assert.equal(ssrfCall.isError, true);
  assert.match(ssrfCall.content[0].text, /metadata/i);

  const curlCall = byId.get(6).result;
  assert.equal(curlCall.isError, false);
  const parsedCfg = JSON.parse(curlCall.content[0].text);
  assert.equal(parsedCfg.checks[0].request.method, "POST");
  assert.equal(parsedCfg.checks[0].request.body, '{"amount":100}');
});
