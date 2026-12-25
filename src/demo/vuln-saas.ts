import crypto from "node:crypto";
import http from "node:http";
import type { CheckConfig } from "../types.js";

export type DemoMode = "vulnerable" | "fixed";

export interface DemoState {
  balance: number;
  debitsApproved: number;
  webhookCredits: number;
  lastEventSeq: number;
  processedEventIds: string[];
}

export interface DemoServerHandle {
  mode: DemoMode;
  baseUrl: string;
  webhookSecret: string;
  tenantAToken: string;
  tenantBToken: string;
  canary: string;
  getState: () => DemoState;
  reset: () => void;
  close: () => Promise<void>;
}

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractBearer(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  return match?.[1] ?? null;
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(body, "utf8")),
  });
  res.end(body);
}

async function readRawBody(req: http.IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

export async function startDemoServer(mode: DemoMode): Promise<DemoServerHandle> {
  const webhookSecret = `ws_demo_${crypto.randomBytes(16).toString("hex")}`;
  const tenantAToken = `tok_a_${crypto.randomBytes(12).toString("hex")}`;
  const tenantBToken = `tok_b_${crypto.randomBytes(12).toString("hex")}`;
  const canary = `ws_canary_acme_${crypto.randomBytes(4).toString("hex")}`;

  let balance = 100;
  let debitsApproved = 0;
  let webhookCredits = 0;
  let lastEventSeq = 0;
  const processedEventIds = new Set<string>();

  // In-process async mutex simulating Postgres SELECT ... FOR UPDATE row locking.
  let walletLock: Promise<void> = Promise.resolve();
  const withWalletLock = async <T>(fn: () => Promise<T>): Promise<T> => {
    const previous = walletLock;
    let release!: () => void;
    walletLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await fn();
    } finally {
      release();
    }
  };

  const reset = (): void => {
    balance = 100;
    debitsApproved = 0;
    webhookCredits = 0;
    lastEventSeq = 0;
    processedEventIds.clear();
  };

  const resolveTenant = (req: http.IncomingMessage): "tenant-a" | "tenant-b" | null => {
    const token = extractBearer(req.headers.authorization);
    if (!token) return null;
    if (safeEqualString(token, tenantAToken)) return "tenant-a";
    if (safeEqualString(token, tenantBToken)) return "tenant-b";
    return null;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (req.method === "POST" && pathname === "/api/demo/reset") {
        reset();
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && pathname === "/api/wallet/debit") {
        const caller = resolveTenant(req);
        if (!caller) {
          sendJson(res, 401, { ok: false, error: "unauthorized" });
          return;
        }

        const raw = await readRawBody(req);
        let amount: number;
        try {
          const parsed = JSON.parse(raw.toString("utf8")) as { amount?: unknown };
          amount = Number(parsed.amount);
        } catch {
          sendJson(res, 400, { ok: false, error: "invalid_json" });
          return;
        }
        if (!Number.isFinite(amount) || amount <= 0) {
          sendJson(res, 400, { ok: false, error: "invalid_amount" });
          return;
        }

        if (mode === "vulnerable") {
          // Missing row lock: concurrent check-then-act allows double debits.
          if (balance >= amount) {
            await new Promise((r) => setTimeout(r, 35));
            balance -= amount;
            debitsApproved += 1;
            sendJson(res, 200, { ok: true, debitsApproved, balance });
            return;
          }
          sendJson(res, 409, { ok: false, error: "insufficient_balance" });
          return;
        }

        const outcome = await withWalletLock(async () => {
          if (balance >= amount) {
            await new Promise((r) => setTimeout(r, 20));
            balance -= amount;
            debitsApproved += 1;
            return { ok: true as const, debitsApproved, balance };
          }
          return { ok: false as const };
        });

        if (outcome.ok) {
          sendJson(res, 200, outcome);
        } else {
          sendJson(res, 409, { ok: false, error: "insufficient_balance" });
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/webhooks/payment") {
        const raw = await readRawBody(req);
        const headerVal = req.headers["x-wireseam-signature"];
        const sigHeader = Array.isArray(headerVal) ? headerVal[0] : headerVal;
        const expectedHex = crypto.createHmac("sha256", webhookSecret).update(raw).digest("hex");
        const expected = `sha256=${expectedHex}`;

        if (!sigHeader || !safeEqualString(sigHeader, expected)) {
          sendJson(res, 401, { ok: false, error: "invalid_signature" });
          return;
        }

        let evt: { eventId?: unknown; sequence?: unknown; amount?: unknown };
        try {
          evt = JSON.parse(raw.toString("utf8")) as {
            eventId?: unknown;
            sequence?: unknown;
            amount?: unknown;
          };
        } catch {
          sendJson(res, 400, { ok: false, error: "invalid_json" });
          return;
        }

        const eventId = typeof evt.eventId === "string" ? evt.eventId : "";
        const sequence = typeof evt.sequence === "number" ? evt.sequence : undefined;
        const amount = Number(evt.amount);

        if (!eventId || !Number.isFinite(amount) || amount <= 0) {
          sendJson(res, 400, { ok: false, error: "invalid_event" });
          return;
        }

        if (mode === "fixed") {
          // Reserve eventId and sequence synchronously before awaiting downstream work.
          if (processedEventIds.has(eventId)) {
            sendJson(res, 409, { ok: false, error: "duplicate_event" });
            return;
          }
          if (sequence !== undefined && sequence <= lastEventSeq) {
            sendJson(res, 409, { ok: false, error: "stale_event_sequence" });
            return;
          }
          processedEventIds.add(eventId);
          if (sequence !== undefined) lastEventSeq = sequence;
          await new Promise((r) => setTimeout(r, 20));
          webhookCredits += amount;
          sendJson(res, 200, { ok: true, credited: true, webhookCredits });
          return;
        }

        // Vulnerable mode: accepts duplicate and out-of-order signed events.
        processedEventIds.add(eventId);
        if (sequence !== undefined && sequence > lastEventSeq) lastEventSeq = sequence;
        webhookCredits += amount;
        sendJson(res, 200, { ok: true, credited: true, webhookCredits });
        return;
      }

      const invoiceMatch = /^\/api\/tenants\/(tenant-[ab])\/invoice$/.exec(pathname);
      if (req.method === "GET" && invoiceMatch) {
        const caller = resolveTenant(req);
        if (!caller) {
          sendJson(res, 401, { ok: false, error: "unauthorized" });
          return;
        }
        const targetTenant = invoiceMatch[1];
        if (mode === "fixed" && caller !== targetTenant) {
          sendJson(res, 403, { ok: false, error: "forbidden" });
          return;
        }

        sendJson(res, 200, {
          tenantId: targetTenant,
          invoiceId: targetTenant === "tenant-a" ? "inv_acme_001" : "inv_beta_001",
          totalCents: targetTenant === "tenant-a" ? 49900 : 12000,
          note: targetTenant === "tenant-a" ? canary : "beta-only-record",
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: "not_found" });
    } catch {
      sendJson(res, 500, { ok: false, error: "internal_error" });
    }
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Failed to bind demo server port");
  }

  return {
    mode,
    baseUrl: `http://127.0.0.1:${address.port}`,
    webhookSecret,
    tenantAToken,
    tenantBToken,
    canary,
    getState: () => ({
      balance,
      debitsApproved,
      webhookCredits,
      lastEventSeq,
      processedEventIds: [...processedEventIds],
    }),
    reset,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

export function buildDemoChecks(handle: DemoServerHandle): CheckConfig[] {
  return [
    {
      id: "wallet-double-debit",
      kind: "race",
      name: "Wallet debit concurrency lock",
      request: {
        method: "POST",
        url: `${handle.baseUrl}/api/wallet/debit`,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${handle.tenantAToken}`,
        },
        body: JSON.stringify({ amount: 100 }),
      },
      concurrency: 8,
      waves: 1,
      beforeWave: {
        url: `${handle.baseUrl}/api/demo/reset`,
        method: "POST",
      },
      expect: {
        maxSuccessStatuses: 1,
      },
    },
    {
      id: "payment-webhook-replay",
      kind: "webhook-replay",
      name: "Payment webhook duplicate & stale replay",
      url: `${handle.baseUrl}/api/webhooks/payment`,
      secretEnvVar: "WIRESEAM_DEMO_WEBHOOK_SECRET",
      signatureHeader: "x-wireseam-signature",
      signaturePrefix: "sha256=",
      algorithm: "sha256",
      signatureFormat: "hex",
      concurrentDuplicates: 6,
      payloads: [
        {
          label: "payment.succeeded seq=2",
          body: JSON.stringify({ eventId: "evt_pay_002", sequence: 2, amount: 500 }),
        },
        {
          label: "payment.succeeded stale seq=1",
          body: JSON.stringify({ eventId: "evt_pay_001", sequence: 1, amount: 500 }),
        },
      ],
      expect: {
        maxSuccessStatuses: 1,
      },
    },
    {
      id: "tenant-invoice-idor",
      kind: "tenant-idor",
      name: "Cross-tenant invoice isolation",
      request: {
        method: "GET",
        url: `${handle.baseUrl}/api/tenants/tenant-a/invoice`,
      },
      tenantAHeaders: {
        Authorization: `Bearer ${handle.tenantAToken}`,
      },
      tenantBHeaders: {
        Authorization: `Bearer ${handle.tenantBToken}`,
      },
      canaryStrings: [handle.canary],
      expectStatusForCrossTenant: [401, 403, 404],
    },
  ];
}
