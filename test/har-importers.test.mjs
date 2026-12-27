import assert from "node:assert/strict";
import test from "node:test";
import { buildConfigFromHar } from "../dist/importers.js";

function makeHar(entries) {
  return JSON.stringify({ log: { entries } });
}

test("buildConfigFromHar keeps only mutating API calls and skips noise hosts/metadata", () => {
  const har = makeHar([
    { request: { method: "GET", url: "https://app.example.com/api/me", headers: [] } },
    { request: { method: "POST", url: "https://app.example.com/manifest.json", headers: [] } },
    { request: { method: "POST", url: "https://api.mapbox.com/geocoding/v5/test", headers: [] } },
    {
      request: {
        method: "POST",
        url: "https://app.example.com/api/orders",
        headers: [
          { name: "Authorization", value: "Bearer secret-jwt" },
          { name: "apikey", value: "secret-api-key" },
          { name: "Cookie", value: "sid=secret-cookie" },
          { name: "Content-Type", value: "application/json" },
        ],
        postData: { text: "{\"amount\":100}" },
      },
    },
  ]);

  const redacted = buildConfigFromHar(har, { project: "demo" });
  assert.equal(redacted.checks.length, 1);
  assert.equal(redacted.checks[0].request.method, "POST");
  assert.equal(redacted.checks[0].request.headers.Authorization, "Bearer ${API_TOKEN}");
  assert.equal(redacted.checks[0].request.headers.apikey, "${API_KEY}");
  assert.equal(redacted.checks[0].request.headers.Cookie, "${API_COOKIE}");

  const live = buildConfigFromHar(har, { project: "demo", keepRawHeaders: true });
  assert.equal(live.checks[0].request.headers.Authorization, "Bearer secret-jwt");
  assert.equal(live.checks[0].request.headers.apikey, "secret-api-key");
  assert.equal(live.checks[0].request.headers.Cookie, "sid=secret-cookie");
});

test("buildConfigFromHar throws clear message when HAR has no mutating requests", () => {
  const har = makeHar([
    { request: { method: "GET", url: "https://app.example.com/api/profile", headers: [] } },
  ]);
  assert.throws(
    () => buildConfigFromHar(har, { project: "demo" }),
    /no mutating API requests/i
  );
});
