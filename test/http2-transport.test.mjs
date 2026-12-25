import test from "node:test";
import assert from "node:assert/strict";
import { H2SinglePacketTransport, buildHttp2Headers } from "../dist/transports/http2-single-packet.js";

test("buildHttp2Headers sets pseudo-headers and strips forbidden HTTP/1 headers", () => {
  const headers = buildHttp2Headers(
    {
      method: "POST",
      url: "https://example.com/debit?dry=1",
      headers: {
        Host: "example.com",
        Connection: "keep-alive",
        "Transfer-Encoding": "chunked",
        Authorization: "Bearer tok_123",
      },
      body: JSON.stringify({ amount: 100 }),
    },
    {
      hostname: "example.com",
      ip: "93.184.216.34",
      family: 4,
      port: 443,
      protocol: "https:",
      pathAndQuery: "/debit?dry=1",
      isLoopback: false,
    }
  );

  assert.equal(headers[":method"], "POST");
  assert.equal(headers[":scheme"], "https");
  assert.equal(headers[":authority"], "example.com");
  assert.equal(headers[":path"], "/debit?dry=1");
  assert.equal(headers["authorization"], "Bearer tok_123");
  assert.equal(headers["content-length"], String(Buffer.byteLength('{"amount":100}', "utf8")));
  assert.equal(headers["accept-encoding"], "identity");
  assert.equal("host" in headers, false);
  assert.equal("connection" in headers, false);
  assert.equal("transfer-encoding" in headers, false);
});

test("H2SinglePacketTransport falls back cleanly to h1-last-byte on plain HTTP", async () => {
  let called = false;
  const fakeFallback = {
    id: "h1-last-byte",
    async sendSynchronizedWave(requests) {
      called = true;
      const now = new Date().toISOString();
      return {
        transport: "h1-last-byte",
        targetUrl: requests[0].url,
        concurrency: requests.length,
        barrierReleaseSpreadMs: 0.1,
        responses: [],
        startedAtIso: now,
        finishedAtIso: now,
        warnings: [],
      };
    },
  };

  const transport = new H2SinglePacketTransport({ fallback: fakeFallback });
  const res = await transport.sendSynchronizedWave(
    [{ method: "POST", url: "http://127.0.0.1:49999/debit" }],
    {
      allowPrivate: true,
      allowHosts: ["127.0.0.1"],
      maxConcurrency: 8,
      defaultTimeoutMs: 5000,
      requireConfirmRemote: false,
    }
  );

  assert.equal(called, true);
  assert.equal(res.transport, "h1-last-byte");
  assert.ok(res.warnings.some((w) => w.includes("plain HTTP")));
});

test("H2SinglePacketTransport rejects empty wave cleanly", async () => {
  const transport = new H2SinglePacketTransport();
  const res = await transport.sendSynchronizedWave([], {
    allowPrivate: false,
    allowHosts: [],
    maxConcurrency: 8,
    defaultTimeoutMs: 5000,
    requireConfirmRemote: false,
  });
  assert.equal(res.transport, "h2-single-packet");
  assert.equal(res.concurrency, 0);
  assert.deepEqual(res.responses, []);
});