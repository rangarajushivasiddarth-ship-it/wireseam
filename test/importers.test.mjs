import test from "node:test";
import assert from "node:assert/strict";
import { buildConfigFromOpenApi, buildConfigFromHar } from "../dist/importers.js";

test("buildConfigFromOpenApi imports routes with ${API_TOKEN} auth placeholder", () => {
  const spec = JSON.stringify({
    openapi: "3.0.3",
    servers: [{ url: "https://api.example.com/" }],
    security: [{ bearerAuth: [] }],
    paths: {
      "/wallets/debit": {
        post: { operationId: "debitWallet", summary: "Debit wallet" },
      },
      "/health": {
        get: { security: [] },
      },
    },
  });

  const cfg = buildConfigFromOpenApi(spec, { project: "demo-api", concurrency: 6 });
  assert.equal(cfg.baseUrl, "https://api.example.com");
  assert.equal(cfg.checks.length, 2);
  assert.equal(cfg.checks[0].id, "debitwallet");
  assert.equal(cfg.checks[0].concurrency, 6);
  assert.equal(cfg.checks[0].request.headers.Authorization, "Bearer ${API_TOKEN}");
  assert.equal(cfg.checks[1].request.headers, undefined);
});

test("buildConfigFromHar skips static assets and redacts Authorization/Cookie", () => {
  const har = JSON.stringify({
    log: {
      entries: [
        {
          request: {
            method: "GET",
            url: "https://app.example.com/static/app.js",
            headers: [],
          },
        },
        {
          request: {
            method: "POST",
            url: "https://app.example.com/api/transfer",
            headers: [
              { name: "Authorization", value: "Bearer live_secret_token" },
              { name: "Cookie", value: "session=abc123" },
              { name: "Content-Type", value: "application/json" },
            ],
            postData: { text: '{"amount":50}' },
          },
        },
      ],
    },
  });

  const cfg = buildConfigFromHar(har, { project: "har-demo" });
  assert.equal(cfg.checks.length, 1);
  assert.equal(cfg.checks[0].request.headers.Authorization, "Bearer ${API_TOKEN}");
  assert.equal(cfg.checks[0].request.headers.Cookie, "${API_COOKIE}");
  assert.equal(cfg.checks[0].request.body, '{"amount":50}');
});