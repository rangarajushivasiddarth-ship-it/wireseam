import assert from "node:assert/strict";
import test from "node:test";
import { buildConfigFromCurl, parseCurlCommand } from "../dist/curl-parser.js";

test("parseCurlCommand handles multiline bash curl with JSON body and headers", () => {
  const bashCurl = [
    "curl 'http://127.0.0.1:3000/api/wallet/debit' \\",
    "  -H 'Content-Type: application/json' \\",
    "  -H 'Authorization: Bearer tok_123' \\",
    "  --data-raw '{\"amount\":100,\"note\":\"a\\nb\"}'",
  ].join("\n");

  const req = parseCurlCommand(bashCurl);
  assert.equal(req.method, "POST");
  assert.equal(req.url, "http://127.0.0.1:3000/api/wallet/debit");
  assert.equal(req.headers?.["Content-Type"], "application/json");
  assert.equal(req.headers?.["Authorization"], "Bearer tok_123");
  assert.equal(req.body, '{"amount":100,"note":"a\\nb"}');
});

test("parseCurlCommand handles Windows Chrome cmd caret escaping", () => {
  const cmdCurl = [
    'curl ^"http://127.0.0.1:3000/api/wallet/debit^" ^',
    '  -X ^"POST^" ^',
    '  -H ^"content-type: application/json^" ^',
    '  --data-raw ^"^{^\\^"amount^\\^":100^}^"',
  ].join("\r\n");

  const req = parseCurlCommand(cmdCurl);
  assert.equal(req.method, "POST");
  assert.equal(req.url, "http://127.0.0.1:3000/api/wallet/debit");
  assert.equal(req.headers?.["content-type"], "application/json");
  assert.equal(req.body, '{"amount":100}');
});

test("parseCurlCommand supports PowerShell escapes, --json, -G, and builds WireseamConfig", () => {
  const psCurl = 'curl.exe --json "{\\"amount\\":50}" "http://127.0.0.1:4000/api/orders"';
  const req = parseCurlCommand(psCurl);
  assert.equal(req.method, "POST");
  assert.equal(req.headers?.["Content-Type"], "application/json");
  assert.equal(req.headers?.["Accept"], "application/json");
  assert.equal(req.body, '{"amount":50}');

  const getReq = parseCurlCommand('curl -G -d "tenant=acme" "http://127.0.0.1:4000/api/invoices"');
  assert.equal(getReq.method, "GET");
  assert.equal(getReq.url, "http://127.0.0.1:4000/api/invoices?tenant=acme");
  assert.equal(getReq.body, undefined);

  const cfg = buildConfigFromCurl(psCurl, { project: "my-saas", concurrency: 10 });
  assert.equal(cfg.schemaVersion, 1);
  assert.equal(cfg.project, "my-saas");
  assert.equal(cfg.baseUrl, "http://127.0.0.1:4000");
  assert.equal(cfg.checks[0]?.kind, "race");
  assert.equal(cfg.checks[0]?.concurrency, 10);
});
