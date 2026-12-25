import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const CLI = path.resolve("dist/cli.js");

function runCli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 20000,
    env: { ...process.env, NO_COLOR: "1" },
  });
}

async function getClosedPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

test("CLI validates flags, help, version, and unknown commands", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-cli-"));
  try {
    assert.equal(runCli(["--version"], tmp).status, 0);
    assert.match(runCli(["--version"], tmp).stdout, /^wireseam \d+\.\d+\.\d+/);
    assert.equal(runCli(["help"], tmp).status, 0);
    assert.equal(runCli(["unknown-cmd"], tmp).status, 2);
    assert.equal(runCli(["demo", "--mode", "bogus"], tmp).status, 2);
    assert.equal(runCli(["run", "--config", path.join(tmp, "missing.json"), "--no-files"], tmp).status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("CLI rejects malformed webhook-replay config cleanly without startsWith crash", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-badcfg-"));
  try {
    const badPath = path.join(tmp, "bad-webhook.json");
    fs.writeFileSync(
      badPath,
      JSON.stringify({
        schemaVersion: 1,
        project: "bad",
        baseUrl: "http://127.0.0.1:9",
        checks: [
          {
            id: "wh-bad",
            kind: "webhook-replay",
            name: "bad shape",
            secretEnvVar: "WIRESEAM_TEST_UNSET",
            request: { method: "POST", url: "/hook" },
          },
        ],
      })
    );
    const res = runCli(["run", "--config", badPath, "--no-files"], tmp);
    assert.equal(res.status, 2);
    const text = res.stdout + res.stderr;
    assert.equal(text.includes("startsWith"), false);
    assert.match(text, /top-level "url"/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("CLI valid webhook-replay config reports missing secret cleanly", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-whmiss-"));
  try {
    const cfgPath = path.join(tmp, "wh-miss.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        schemaVersion: 1,
        project: "wh-miss",
        checks: [
          {
            id: "wh-1",
            kind: "webhook-replay",
            name: "missing secret",
            url: "http://127.0.0.1:9/hook",
            secretEnvVar: "WIRESEAM_GUARANTEED_UNSET_9876",
            signatureHeader: "X-Signature",
            payloads: [{ label: "evt-1", body: "{\"id\":\"1\"}" }],
            expect: { maxSuccessStatuses: 1 },
          },
        ],
      })
    );
    const res = runCli(["run", "--config", cfgPath, "--no-files"], tmp);
    assert.equal(res.status, 2);
    assert.match(res.stdout + res.stderr, /Missing webhook secret/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("CLI race ERROR card includes concrete socket error detail on closed port", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-err-"));
  try {
    const port = await getClosedPort();
    const cfgPath = path.join(tmp, "closed.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        schemaVersion: 1,
        project: "closed-port",
        checks: [
          {
            id: "race-closed",
            kind: "race",
            name: "closed port",
            request: { method: "POST", url: `http://127.0.0.1:${port}/redeem` },
            concurrency: 3,
            expect: { maxSuccessStatuses: 1 },
          },
        ],
      })
    );
    const res = runCli(["run", "--config", cfgPath, "--no-files"], tmp);
    assert.equal(res.status, 2);
    assert.match(res.stdout, /transport errors.*:/i);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("CLI init and replay validate genuine and tampered receipts", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-initrep-"));
  try {
    const cfgPath = path.join(tmp, "gen.json");
    const initRes = runCli(["init", "--from-curl", "curl -X POST http://127.0.0.1:9/redeem", "--out", cfgPath], tmp);
    assert.equal(initRes.status, 0);
    assert.equal(fs.existsSync(cfgPath), true);

    const outDir = path.join(tmp, "demo");
    assert.equal(runCli(["demo", "--mode", "vulnerable", "--out-dir", outDir], tmp).status, 1);
    const receiptPath = path.join(outDir, "wireseam-receipt.json");
    assert.equal(runCli(["replay", receiptPath], tmp).status, 0);

    const tamperedPath = path.join(tmp, "tampered.json");
    const parsed = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
    parsed.verdict = "PASS";
    fs.writeFileSync(tamperedPath, JSON.stringify(parsed, null, 2) + "\n");
    assert.equal(runCli(["replay", tamperedPath], tmp).status, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("MCP wireseam_run_config rejects malformed webhook-replay check cleanly", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-mcpbad-"));
  try {
    const badPath = path.join(tmp, "bad.json");
    fs.writeFileSync(
      badPath,
      JSON.stringify({
        schemaVersion: 1,
        project: "bad-mcp",
        baseUrl: "http://127.0.0.1:9",
        checks: [
          {
            id: "wh-bad",
            kind: "webhook-replay",
            name: "bad shape",
            secretEnvVar: "WIRESEAM_TEST_UNSET",
            request: { method: "POST", url: "/hook" },
          },
        ],
      })
    );
    const reply = await new Promise((resolve) => {
      const c = spawn(process.execPath, [CLI, "mcp"], { cwd: tmp, env: { ...process.env, NO_COLOR: "1" } });
      let buf = "", done = false;
      const fin = (val) => {
        if (done) return;
        done = true;
        clearTimeout(t);
        if (c.exitCode !== null || c.signalCode !== null) { resolve(val); return; }
        const wt = setTimeout(() => resolve(val), 1500);
        c.once("close", () => { clearTimeout(wt); resolve(val); });
        try { c.stdin.end(); c.kill(); } catch {}
      };
      const t = setTimeout(() => fin(null), 5000);
      c.stdout.on("data", (d) => {
        buf += d;
        const ps = buf.split(/\r?\n/);
        buf = ps.pop() ?? "";
        for (const l of ps) {
          try {
            const msg = JSON.parse(l);
            if (msg.id === 2) fin(msg);
          } catch {}
        }
      });
      c.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "t", version: "1" } } }) + "\n");
      c.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "wireseam_run_config", arguments: { configPath: badPath } } }) + "\n");
    });
    assert.ok(reply, "Expected MCP response for wireseam_run_config");
    const serialized = JSON.stringify(reply);
    assert.equal(serialized.includes("startsWith"), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
