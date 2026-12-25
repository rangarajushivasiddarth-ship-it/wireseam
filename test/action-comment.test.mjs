import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const SCRIPT = path.resolve("scripts/action-comment.mjs");

function runScript(env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [SCRIPT], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

function startMockApi(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

function makeReceipt(overrides = {}) {
  return {
    schemaVersion: 1,
    project: "ci-demo|v1",
    verdict: "FAIL",
    exitCode: 1,
    fingerprintSha256: "a".repeat(64),
    findings: [
      {
        checkId: "wallet-race",
        kind: "race",
        verdict: "FAIL",
        summary: "8/8 succeeded | pipe\nnewline",
        barrierReleaseSpreadMs: 0.42,
      },
    ],
    warnings: ["Non-loopback target"],
    ...overrides,
  };
}

test("action-comment handles missing and invalid receipts without throwing", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-act-miss-"));
  try {
    const out1 = path.join(tmp, "out1.txt");
    const r1 = await runScript({
      RECEIPT_PATH: path.join(tmp, "missing.json"),
      GITHUB_OUTPUT: out1,
      POST_PR_COMMENT: "false",
    });
    assert.equal(r1.code, 0);
    assert.match(r1.stdout, /::warning::Receipt not found/i);
    assert.match(fs.readFileSync(out1, "utf8"), /verdict=ERROR/);

    const badJson = path.join(tmp, "bad.json");
    fs.writeFileSync(badJson, "{not-json", "utf8");
    const out2 = path.join(tmp, "out2.txt");
    const r2 = await runScript({
      RECEIPT_PATH: badJson,
      GITHUB_OUTPUT: out2,
      POST_PR_COMMENT: "false",
    });
    assert.equal(r2.code, 0);
    assert.match(r2.stdout, /::warning::Invalid receipt JSON/i);
    assert.match(fs.readFileSync(out2, "utf8"), /verdict=ERROR/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("action-comment writes summary, creates PR comment, and upserts existing comment", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-act-pr-"));
  const requests = [];
  let existingComments = [];
  const api = await startMockApi((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      requests.push({ method: req.method, url: req.url, body });
      res.writeHead(200, { "content-type": "application/json" });
      if (req.method === "GET") {
        res.end(JSON.stringify(existingComments));
        return;
      }
      res.end(JSON.stringify({ id: 77 }));
    });
  });

  try {
    const receiptPath = path.join(tmp, "receipt.json");
    fs.writeFileSync(receiptPath, JSON.stringify(makeReceipt()), "utf8");
    const eventPath = path.join(tmp, "event.json");
    fs.writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 42 } }), "utf8");
    const summaryPath = path.join(tmp, "summary.md");
    const outputPath = path.join(tmp, "output.txt");

    const env = {
      RECEIPT_PATH: receiptPath,
      GITHUB_EVENT_PATH: eventPath,
      GITHUB_EVENT_NAME: "pull_request",
      GITHUB_REPOSITORY: "octocat/demo",
      GITHUB_TOKEN: "test-token",
      GITHUB_API_URL: api.url,
      GITHUB_STEP_SUMMARY: summaryPath,
      GITHUB_OUTPUT: outputPath,
      POST_PR_COMMENT: "true",
    };

    const first = await runScript(env);
    assert.equal(first.code, 0);
    assert.match(first.stdout, /Created PR comment/);
    assert.equal(requests.length, 2);
    assert.equal(requests[1].method, "POST");
    assert.equal(requests[1].url, "/repos/octocat/demo/issues/42/comments");
    const posted = JSON.parse(requests[1].body).body;
    assert.equal(posted.includes("<!-- wireseam-ci-report -->"), true);
    assert.equal(posted.includes("8/8 succeeded \\| pipe newline"), true);
    assert.equal(posted.includes("0.420ms"), true);
    assert.equal(fs.readFileSync(summaryPath, "utf8").includes("<!-- wireseam-ci-report -->"), true);
    assert.match(fs.readFileSync(outputPath, "utf8"), /verdict=FAIL/);

    existingComments = [{ id: 77, body: "<!-- wireseam-ci-report -->\nold" }];
    const second = await runScript(env);
    assert.equal(second.code, 0);
    assert.match(second.stdout, /Updated PR comment #77/);
    assert.equal(requests.length, 4);
    assert.equal(requests[3].method, "PATCH");
    assert.equal(requests[3].url, "/repos/octocat/demo/issues/comments/77");
  } finally {
    await api.close();
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("action-comment degrades HTTP 403 PR comment errors to a warning", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ws-act-403-"));
  const api = await startMockApi((req, res) => {
    if (req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("[]");
      return;
    }
    res.writeHead(403, { "content-type": "application/json" });
    res.end(JSON.stringify({ message: "Resource not accessible by integration" }));
  });

  try {
    const receiptPath = path.join(tmp, "receipt.json");
    fs.writeFileSync(receiptPath, JSON.stringify(makeReceipt({ verdict: "PASS", exitCode: 0 })), "utf8");
    const eventPath = path.join(tmp, "event.json");
    fs.writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 9 } }), "utf8");
    const res = await runScript({
      RECEIPT_PATH: receiptPath,
      GITHUB_EVENT_PATH: eventPath,
      GITHUB_EVENT_NAME: "pull_request",
      GITHUB_REPOSITORY: "octocat/demo",
      GITHUB_TOKEN: "readonly-token",
      GITHUB_API_URL: api.url,
      POST_PR_COMMENT: "true",
    });
    assert.equal(res.code, 0);
    assert.match(res.stdout, /::warning::wireseam could not post PR comment \(HTTP 403\)/);
  } finally {
    await api.close();
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
