import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { classifyIp, DEFAULT_SAFETY_POLICY, resolveAndPinUrl } from "../dist/safety.js";
import { redactHeaders, redactText, redactUrl, truncateAndRedactBody } from "../dist/redaction.js";
import { H1LastByteTransport } from "../dist/transports/raw-http.js";

test("safety blocks metadata, private IPs, and IPv4-mapped IPv6 bypasses", async () => {
  assert.equal(classifyIp("127.0.0.1").isLoopback, true);
  assert.equal(classifyIp("169.254.169.254").isBlockedAlways, true);
  assert.equal(classifyIp("::ffff:a9fe:a9fe").isMetadata, true);
  assert.equal(classifyIp("fd00:ec2::254").isBlockedAlways, true);
  assert.equal(classifyIp("10.0.0.5").isPrivate, true);

  await assert.rejects(
    resolveAndPinUrl("http://169.254.169.254/latest/meta-data/", {
      ...DEFAULT_SAFETY_POLICY,
      allowPrivate: true,
      requireConfirmRemote: false,
    }),
    /metadata/i
  );

  await assert.rejects(
    resolveAndPinUrl("http://[::ffff:169.254.169.254]/", {
      ...DEFAULT_SAFETY_POLICY,
      allowPrivate: true,
      requireConfirmRemote: false,
    }),
    /metadata/i
  );

  await assert.rejects(
    resolveAndPinUrl("http://10.0.0.1/admin", {
      ...DEFAULT_SAFETY_POLICY,
      allowPrivate: false,
      requireConfirmRemote: false,
    }),
    /private/i
  );

  await assert.rejects(
    resolveAndPinUrl("file:///etc/passwd", DEFAULT_SAFETY_POLICY),
    /Unsupported protocol/i
  );

  const pinned = await resolveAndPinUrl("http://127.0.0.1:4567/api/wallet/debit?x=1#frag", DEFAULT_SAFETY_POLICY);
  assert.equal(pinned.ip, "127.0.0.1");
  assert.equal(pinned.pathAndQuery, "/api/wallet/debit?x=1");
  assert.equal(pinned.isLoopback, true);
});

test("redaction scrubs headers, tokens, quoted passwords, query params, and custom secrets", () => {
  const headers = redactHeaders({
    Authorization: "Bearer super_secret_token_12345",
    Cookie: "sid=abc",
    "Stripe-Signature": "t=1,v1=deadbeef",
    "Content-Type": "application/json",
  });
  assert.equal(headers["Authorization"], "[REDACTED]");
  assert.equal(headers["Cookie"], "[REDACTED]");
  assert.equal(headers["Stripe-Signature"], "[REDACTED]");
  assert.equal(headers["Content-Type"], "application/json");

  const rawBody = JSON.stringify({
    password: "my pass with spaces",
    jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345",
    stripeKey: "sk_live_1234567890abcdef",
    custom: "a+b*c?secret",
  });
  const cleanBody = truncateAndRedactBody(rawBody, 512, ["a+b*c?secret"]);
  assert.equal(cleanBody.includes("my pass with spaces"), false);
  assert.equal(cleanBody.includes("sk_live_"), false);
  assert.equal(cleanBody.includes("eyJhbGciOi"), false);
  assert.equal(cleanBody.includes("a+b*c?secret"), false);
  assert.equal(cleanBody.includes("[REDACTED]"), true);

  const cleanUrl = redactUrl("http://user:pass@127.0.0.1:3000/hook?api_key=xyz987&ok=1");
  assert.equal(cleanUrl.includes("pass@"), false);
  assert.equal(cleanUrl.includes("xyz987"), false);
  assert.equal(cleanUrl.includes("ok=1"), true);

  assert.equal(redactText("Bearer abcdef123456").includes("abcdef123456"), false);
});

test("H1LastByteTransport handles UTF-8 lengths, chunked replies, and catches a wallet double-debit race", async () => {
  let balance = 100;
  let debitsApproved = 0;

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const bodyText = Buffer.concat(chunks).toString("utf8");

    if (req.url === "/echo-utf8") {
      const parsed = JSON.parse(bodyText);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ received: parsed.note }));
      return;
    }

    if (req.url === "/chunked") {
      res.writeHead(200, { "transfer-encoding": "chunked", "content-type": "text/plain" });
      res.write("hello ");
      res.write("wireseam");
      res.end();
      return;
    }

    if (req.url === "/api/wallet/debit") {
      const parsed = JSON.parse(bodyText);
      const amount = Number(parsed.amount);
      // Deliberate check-then-act race (missing row lock)
      if (balance >= amount) {
        await new Promise((r) => setTimeout(r, 40));
        balance -= amount;
        debitsApproved += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, debitsApproved, balance }));
        return;
      }
      res.writeHead(409, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "insufficient_balance" }));
      return;
    }

    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  const transport = new H1LastByteTransport();

  try {
    // 1. Multi-byte UTF-8 Content-Length check
    const utf8Wave = await transport.sendSynchronizedWave(
      [
        {
          method: "POST",
          url: `${baseUrl}/echo-utf8`,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ note: "₹100 payout — café" }),
        },
      ],
      DEFAULT_SAFETY_POLICY
    );
    assert.equal(utf8Wave.responses[0].statusCode, 200);
    assert.equal(JSON.parse(utf8Wave.responses[0].body).received, "₹100 payout — café");

    // 2. Chunked transfer encoding decode check
    const chunkedWave = await transport.sendSynchronizedWave(
      [{ method: "GET", url: `${baseUrl}/chunked` }],
      DEFAULT_SAFETY_POLICY
    );
    assert.equal(chunkedWave.responses[0].statusCode, 200);
    assert.equal(chunkedWave.responses[0].body, "hello wireseam");

    // 3. Synchronized 8-request race burst against unguarded wallet debit endpoint
    const raceWave = await transport.sendSynchronizedWave(
      Array.from({ length: 8 }, () => ({
        method: "POST",
        url: `${baseUrl}/api/wallet/debit`,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ amount: 100 }),
      })),
      DEFAULT_SAFETY_POLICY
    );

    const successes = raceWave.responses.filter((r) => r.statusCode === 200).length;
    assert.ok(successes > 1, `Expected double-debit race (>1 approved), got ${successes}`);
    assert.equal(debitsApproved, successes);
    assert.ok(raceWave.barrierReleaseSpreadMs < 25, `Spread too high: ${raceWave.barrierReleaseSpreadMs}ms`);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
