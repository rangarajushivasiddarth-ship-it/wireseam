import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  WEBHOOK_PRESETS,
  formatPresetSignature,
  resolveWebhookSigningConfig,
} from "../dist/webhook-presets.js";

const body = Buffer.from('{"id":"evt_1","type":"payment.succeeded"}', "utf8");
const secret = "whsec_test_secret";

test("Stripe preset emits t=<ts>,v1=<hmac-sha256-hex>", () => {
  const resolved = resolveWebhookSigningConfig({ preset: "stripe", signatureHeader: "Stripe-Signature" });
  assert.equal(resolved.signatureHeader, "Stripe-Signature");
  const sig = formatPresetSignature(body, secret, resolved, "1700000000");
  const expected = crypto
    .createHmac("sha256", secret)
    .update(`1700000000.${body.toString("utf8")}`)
    .digest("hex");
  assert.equal(sig, `t=1700000000,v1=${expected}`);
});

test("Razorpay preset emits raw hex HMAC-SHA256", () => {
  const resolved = resolveWebhookSigningConfig({ preset: "razorpay", signatureHeader: WEBHOOK_PRESETS.razorpay.signatureHeader });
  assert.equal(resolved.signatureHeader, "X-Razorpay-Signature");
  const sig = formatPresetSignature(body, secret, resolved);
  assert.equal(sig, crypto.createHmac("sha256", secret).update(body).digest("hex"));
});

test("GitHub preset emits sha256=<hex>", () => {
  const resolved = resolveWebhookSigningConfig({ preset: "github", signatureHeader: WEBHOOK_PRESETS.github.signatureHeader });
  assert.equal(resolved.signatureHeader, "X-Hub-Signature-256");
  const sig = formatPresetSignature(body, secret, resolved);
  assert.equal(sig, `sha256=${crypto.createHmac("sha256", secret).update(body).digest("hex")}`);
});

test("Shopify preset emits base64 HMAC-SHA256", () => {
  const resolved = resolveWebhookSigningConfig({ preset: "shopify", signatureHeader: WEBHOOK_PRESETS.shopify.signatureHeader });
  assert.equal(resolved.signatureHeader, "X-Shopify-Hmac-Sha256");
  const sig = formatPresetSignature(body, secret, resolved);
  assert.equal(sig, crypto.createHmac("sha256", secret).update(body).digest("base64"));
});

test("resolveWebhookSigningConfig rejects unknown preset clearly", () => {
  assert.throws(
    () => resolveWebhookSigningConfig({ preset: "unknown", signatureHeader: "X-Sig" }),
    /Unknown webhook preset/
  );
});