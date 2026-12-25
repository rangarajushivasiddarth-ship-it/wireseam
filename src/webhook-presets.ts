import crypto from "node:crypto";
import type { WebhookReplayConfig } from "./types.js";

export type WebhookPresetName = "stripe" | "razorpay" | "github" | "shopify";

export interface WebhookPresetSpec {
  readonly name: WebhookPresetName;
  readonly signatureHeader: string;
  readonly algorithm: "sha256" | "sha1";
  readonly signatureFormat: "hex" | "base64";
  readonly signaturePrefix: string;
  readonly includeTimestampInHeader: boolean;
  readonly description: string;
}

export const WEBHOOK_PRESETS: Record<WebhookPresetName, WebhookPresetSpec> = {
  stripe: {
    name: "stripe",
    signatureHeader: "Stripe-Signature",
    algorithm: "sha256",
    signatureFormat: "hex",
    signaturePrefix: "v1=",
    includeTimestampInHeader: true,
    description: "Stripe-Signature: t=<unix>,v1=<hmac-sha256-hex(t + '.' + body)>",
  },
  razorpay: {
    name: "razorpay",
    signatureHeader: "X-Razorpay-Signature",
    algorithm: "sha256",
    signatureFormat: "hex",
    signaturePrefix: "",
    includeTimestampInHeader: false,
    description: "X-Razorpay-Signature: <hmac-sha256-hex(body)>",
  },
  github: {
    name: "github",
    signatureHeader: "X-Hub-Signature-256",
    algorithm: "sha256",
    signatureFormat: "hex",
    signaturePrefix: "sha256=",
    includeTimestampInHeader: false,
    description: "X-Hub-Signature-256: sha256=<hmac-sha256-hex(body)>",
  },
  shopify: {
    name: "shopify",
    signatureHeader: "X-Shopify-Hmac-Sha256",
    algorithm: "sha256",
    signatureFormat: "base64",
    signaturePrefix: "",
    includeTimestampInHeader: false,
    description: "X-Shopify-Hmac-Sha256: <hmac-sha256-base64(body)>",
  },
};

export interface ResolvedWebhookSigning {
  signatureHeader: string;
  algorithm: "sha256" | "sha1";
  signatureFormat: "hex" | "base64";
  signaturePrefix: string;
  includeTimestampInHeader: boolean;
  timestampHeader?: string;
}

export function resolveWebhookSigningConfig(
  check: WebhookReplayConfig & { preset?: WebhookPresetName }
): ResolvedWebhookSigning {
  if (check.preset) {
    const preset = WEBHOOK_PRESETS[check.preset];
    if (!preset) {
      throw new Error(
        `Unknown webhook preset "${String(check.preset)}". Supported: ${Object.keys(WEBHOOK_PRESETS).join(", ")}`
      );
    }
    return {
      signatureHeader: check.signatureHeader ?? preset.signatureHeader,
      algorithm: check.algorithm ?? preset.algorithm,
      signatureFormat: check.signatureFormat ?? preset.signatureFormat,
      signaturePrefix: check.signaturePrefix ?? preset.signaturePrefix,
      includeTimestampInHeader: preset.includeTimestampInHeader,
      timestampHeader: check.timestampHeader,
    };
  }

  return {
    signatureHeader: check.signatureHeader,
    algorithm: check.algorithm ?? "sha256",
    signatureFormat: check.signatureFormat ?? "hex",
    signaturePrefix: check.signaturePrefix ?? "",
    includeTimestampInHeader: false,
    timestampHeader: check.timestampHeader,
  };
}

export function formatPresetSignature(
  rawBody: Buffer,
  secret: string,
  resolved: ResolvedWebhookSigning,
  timestamp?: string
): string {
  const signedBytes =
    timestamp !== undefined
      ? Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), rawBody])
      : rawBody;
  const digest = crypto
    .createHmac(resolved.algorithm, secret)
    .update(signedBytes)
    .digest(resolved.signatureFormat);

  if (resolved.includeTimestampInHeader && timestamp !== undefined) {
    return `t=${timestamp},${resolved.signaturePrefix}${digest}`;
  }
  return `${resolved.signaturePrefix}${digest}`;
}