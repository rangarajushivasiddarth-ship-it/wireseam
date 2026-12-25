import assert from "node:assert/strict";
import test from "node:test";
import { applyBaseUrl, assertValidCheckConfig, expandEnvHeaders } from "../dist/config.js";

test("expandEnvHeaders expands set variables and leaves plain headers untouched", () => {
  const out = expandEnvHeaders(
    {
      Authorization: "Bearer ${API_TOKEN}",
      "X-Static": "hello",
      "X-Multi": "${PREFIX}-${SUFFIX}",
    },
    { API_TOKEN: "tok_123", PREFIX: "a", SUFFIX: "b" }
  );
  assert.deepEqual(out, {
    Authorization: "Bearer tok_123",
    "X-Static": "hello",
    "X-Multi": "a-b",
  });
});

test("expandEnvHeaders throws naming missing or empty environment variables", () => {
  assert.throws(
    () => expandEnvHeaders({ Authorization: "Bearer ${MISSING_WS_TOKEN}" }, {}),
    /MISSING_WS_TOKEN/
  );
  assert.throws(
    () => expandEnvHeaders({ Authorization: "Bearer ${EMPTY_WS_TOKEN}" }, { EMPTY_WS_TOKEN: "" }),
    /EMPTY_WS_TOKEN/
  );
});

test("applyBaseUrl resolves relative URLs and expands env headers for race and tenant-idor", () => {
  const prev = process.env.WS_TEST_BEARER;
  process.env.WS_TEST_BEARER = "secret-val";
  try {
    const race = applyBaseUrl(
      {
        id: "r1",
        kind: "race",
        concurrency: 2,
        request: { url: "/debit", method: "POST", headers: { Authorization: "Bearer ${WS_TEST_BEARER}" } },
      },
      "http://127.0.0.1:4000"
    );
    assert.equal(race.request.url, "http://127.0.0.1:4000/debit");
    assert.equal(race.request.headers.Authorization, "Bearer secret-val");

    const idor = applyBaseUrl(
      {
        id: "i1",
        kind: "tenant-idor",
        request: { url: "/invoice/1", method: "GET" },
        tenantAHeaders: { Authorization: "Bearer ${WS_TEST_BEARER}" },
        tenantBHeaders: { Authorization: "Bearer static-b" },
        canaryStrings: ["secret-invoice"],
      },
      "http://127.0.0.1:4000"
    );
    assert.equal(idor.request.url, "http://127.0.0.1:4000/invoice/1");
    assert.equal(idor.tenantAHeaders.Authorization, "Bearer secret-val");
    assert.equal(idor.tenantBHeaders.Authorization, "Bearer static-b");
  } finally {
    if (prev === undefined) delete process.env.WS_TEST_BEARER;
    else process.env.WS_TEST_BEARER = prev;
  }
});

test("assertValidCheckConfig rejects malformed check shapes clearly", () => {
  assert.throws(() => assertValidCheckConfig(null, 0), /JSON object/);
  assert.throws(
    () => assertValidCheckConfig({ id: "w1", kind: "webhook-replay" }, 0),
    /top-level "url"/
  );
  assert.throws(
    () => assertValidCheckConfig({ id: "r1", kind: "race", concurrency: 0, request: { url: "/x" } }, 1),
    /concurrency >= 1/
  );
});
