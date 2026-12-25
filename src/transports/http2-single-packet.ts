import http2 from "node:http2";
import tls from "node:tls";
import { resolveAndPinUrl, validateConcurrency } from "../safety.js";
import { H1LastByteTransport } from "./raw-http.js";
import type {
  PinnedAddress,
  RawHttpResponse,
  SafetyPolicy,
  TransportAdapter,
  WaveResult,
  WireRequestSpec,
} from "../types.js";

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const CRLF_OR_NULL = /[\r\n\0]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const FORBIDDEN_H2_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
  "host",
]);

export interface H2TransportOptions {
  fallback?: TransportAdapter;
  rejectUnauthorized?: boolean;
}

export function buildHttp2Headers(
  spec: WireRequestSpec,
  pinned: PinnedAddress
): http2.OutgoingHttpHeaders {
  if (CRLF_OR_NULL.test(spec.method) || CRLF_OR_NULL.test(pinned.pathAndQuery)) {
    throw new Error("Invalid control character in HTTP method or path");
  }

  const host = pinned.hostname.includes(":") ? `[${pinned.hostname}]` : pinned.hostname;
  const isDefaultPort =
    (pinned.protocol === "http:" && pinned.port === 80) ||
    (pinned.protocol === "https:" && pinned.port === 443);
  const authority = isDefaultPort ? host : `${host}:${pinned.port}`;

  const out: http2.OutgoingHttpHeaders = {
    ":method": spec.method,
    ":scheme": pinned.protocol === "https:" ? "https" : "http",
    ":authority": authority,
    ":path": pinned.pathAndQuery,
  };

  let hasAcceptEncoding = false;
  if (spec.headers) {
    for (const [key, value] of Object.entries(spec.headers)) {
      if (!HEADER_NAME_RE.test(key) || CRLF_OR_NULL.test(value)) {
        throw new Error(`Invalid header name or value for "${key}"`);
      }
      const lower = key.toLowerCase();
      if (FORBIDDEN_H2_HEADERS.has(lower)) continue;
      if (lower === "accept-encoding") hasAcceptEncoding = true;
      out[lower] = value;
    }
  }

  if (!hasAcceptEncoding) {
    out["accept-encoding"] = "identity";
  }

  if (spec.body !== undefined) {
    const bodyLen = Buffer.byteLength(spec.body, "utf8");
    if (out["content-length"] === undefined) {
      out["content-length"] = String(bodyLen);
    }
  }

  return out;
}

function errorResponse(index: number, message: string, releaseOffsetUs: number): RawHttpResponse {
  return {
    index,
    statusCode: 0,
    statusText: "",
    headers: {},
    body: "",
    byteLength: 0,
    ttfbMs: 0,
    totalMs: 0,
    releaseOffsetUs,
    error: message,
  };
}

export class H2SinglePacketTransport implements TransportAdapter {
  readonly id = "h2-single-packet";
  private readonly fallback: TransportAdapter;
  private readonly rejectUnauthorized: boolean;

  constructor(options: H2TransportOptions = {}) {
    this.fallback = options.fallback ?? new H1LastByteTransport();
    this.rejectUnauthorized = options.rejectUnauthorized ?? true;
  }

  async sendSynchronizedWave(
    requests: WireRequestSpec[],
    policy: SafetyPolicy,
    signal?: AbortSignal
  ): Promise<WaveResult> {
    if (requests.length === 0) {
      const now = new Date().toISOString();
      return {
        transport: this.id,
        targetUrl: "",
        concurrency: 0,
        barrierReleaseSpreadMs: 0,
        responses: [],
        startedAtIso: now,
        finishedAtIso: now,
        warnings: [],
      };
    }

    validateConcurrency(requests.length, policy);

    const pinnedList = await Promise.all(
      requests.map((req) => resolveAndPinUrl(req.url, policy))
    );

    const first = pinnedList[0]!;
    const sameOrigin = pinnedList.every(
      (p) =>
        p.protocol === first.protocol &&
        p.hostname === first.hostname &&
        p.port === first.port &&
        p.ip === first.ip
    );

    if (first.protocol !== "https:" || !sameOrigin) {
      const res = await this.fallback.sendSynchronizedWave(requests, policy, signal);
      const reason =
        first.protocol !== "https:"
          ? "Target uses plain HTTP; fell back to h1-last-byte transport."
          : "Requests target multiple origins; fell back to h1-last-byte transport.";
      return {
        ...res,
        warnings: [...res.warnings, reason],
      };
    }

    const startedAtIso = new Date().toISOString();
    const warnings: string[] = [];
    const timeoutMs = requests[0]?.timeoutMs ?? policy.defaultTimeoutMs;

    let session: http2.ClientHttp2Session;
    try {
      session = await new Promise<http2.ClientHttp2Session>((resolve, reject) => {
        const socket = tls.connect({
          host: first.ip,
          port: first.port,
          servername: first.hostname,
          ALPNProtocols: ["h2", "http/1.1"],
          rejectUnauthorized: this.rejectUnauthorized,
        });

        const timer = setTimeout(() => {
          socket.destroy(new Error(`TLS/HTTP2 connect timed out after ${timeoutMs}ms`));
        }, timeoutMs);

        socket.once("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });

        socket.once("secureConnect", () => {
          clearTimeout(timer);
          const alpn = socket.alpnProtocol;
          if (alpn !== "h2") {
            socket.destroy();
            reject(new Error(`ALPN_NOT_H2:${alpn || "none"}`));
            return;
          }

          const origin = `https://${first.hostname}:${first.port}`;
          const client = http2.connect(origin, {
            createConnection: () => socket,
          });
          client.once("error", reject);
          resolve(client);
        });
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith("ALPN_NOT_H2:")) {
        const res = await this.fallback.sendSynchronizedWave(requests, policy, signal);
        return {
          ...res,
          warnings: [
            ...res.warnings,
            `Server negotiated "${msg.slice("ALPN_NOT_H2:".length)}" instead of h2; fell back to h1-last-byte.`,
          ],
        };
      }
      throw err;
    }

    try {
      const streams: Array<{
        index: number;
        stream: http2.ClientHttp2Stream;
        finalByte: Buffer | null;
        timeoutMs: number;
        releasedAtNs: bigint | null;
        promise: Promise<RawHttpResponse>;
      }> = [];

      for (let i = 0; i < requests.length; i++) {
        const spec = requests[i]!;
        const pinned = pinnedList[i]!;
        const headers = buildHttp2Headers(spec, pinned);
        const bodyBuf = spec.body !== undefined ? Buffer.from(spec.body, "utf8") : Buffer.alloc(0);
        const reqTimeout = spec.timeoutMs ?? policy.defaultTimeoutMs;

        const stream = session.request(headers, { endStream: false });
        let finalByte: Buffer | null = null;
        if (bodyBuf.length > 0) {
          if (bodyBuf.length > 1) {
            stream.write(bodyBuf.subarray(0, bodyBuf.length - 1));
          }
          finalByte = bodyBuf.subarray(bodyBuf.length - 1);
        }

        const slot = {
          index: i,
          stream,
          finalByte,
          timeoutMs: reqTimeout,
          releasedAtNs: null as bigint | null,
          promise: null as unknown as Promise<RawHttpResponse>,
        };

        slot.promise = new Promise<RawHttpResponse>((resolve) => {
          const chunks: Buffer[] = [];
          let totalBytes = 0;
          let statusCode = 0;
          let resHeaders: Record<string, string> = {};
          let ttfbMs = 0;
          let settled = false;

          const finish = (res: RawHttpResponse) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve(res);
          };

          const timer = setTimeout(() => {
            stream.close(http2.constants.NGHTTP2_CANCEL);
            const relUs =
              slot.releasedAtNs !== null ? Number(slot.releasedAtNs - t0Ns) / 1000 : 0;
            finish(errorResponse(i, `Request timed out after ${reqTimeout}ms`, relUs));
          }, reqTimeout);

          stream.once("response", (hdrs) => {
            const nowNs = process.hrtime.bigint();
            if (slot.releasedAtNs !== null) {
              ttfbMs = Number(nowNs - slot.releasedAtNs) / 1_000_000;
            }
            statusCode = Number(hdrs[":status"] ?? 0);
            const flat: Record<string, string> = {};
            for (const [k, v] of Object.entries(hdrs)) {
              if (k.startsWith(":")) continue;
              flat[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v ?? "");
            }
            resHeaders = flat;
          });

          stream.on("data", (chunk: Buffer) => {
            if (totalBytes + chunk.length > MAX_RESPONSE_BYTES) {
              const keep = MAX_RESPONSE_BYTES - totalBytes;
              if (keep > 0) {
                chunks.push(chunk.subarray(0, keep));
                totalBytes += keep;
              }
              return;
            }
            chunks.push(chunk);
            totalBytes += chunk.length;
          });

          stream.once("end", () => {
            const endNs = process.hrtime.bigint();
            const relNs = slot.releasedAtNs ?? t0Ns;
            const body = Buffer.concat(chunks, totalBytes).toString("utf8");
            finish({
              index: i,
              statusCode,
              statusText: "",
              headers: resHeaders,
              body,
              byteLength: totalBytes,
              ttfbMs,
              totalMs: Number(endNs - relNs) / 1_000_000,
              releaseOffsetUs: Number(relNs - t0Ns) / 1000,
            });
          });

          stream.once("error", (err) => {
            const relUs =
              slot.releasedAtNs !== null ? Number(slot.releasedAtNs - t0Ns) / 1000 : 0;
            finish(errorResponse(i, err.message, relUs));
          });
        });

        streams.push(slot);
      }

      if (signal?.aborted) {
        for (const s of streams) {
          s.stream.close(http2.constants.NGHTTP2_CANCEL);
        }
        throw new Error("Wave aborted before release");
      }

      // Single-packet barrier: flush all final bytes / END_STREAM flags back-to-back
      const t0Ns = process.hrtime.bigint();
      let minNs = t0Ns;
      let maxNs = t0Ns;

      for (const s of streams) {
        const nowNs = process.hrtime.bigint();
        s.releasedAtNs = nowNs;
        if (nowNs < minNs) minNs = nowNs;
        if (nowNs > maxNs) maxNs = nowNs;
        if (s.finalByte !== null) {
          s.stream.end(s.finalByte);
        } else {
          s.stream.end();
        }
      }

      const barrierReleaseSpreadMs = Number(maxNs - minNs) / 1_000_000;
      const responses = await Promise.all(streams.map((s) => s.promise));
      const finishedAtIso = new Date().toISOString();

      return {
        transport: this.id,
        targetUrl: requests[0]!.url,
        concurrency: requests.length,
        barrierReleaseSpreadMs,
        responses,
        startedAtIso,
        finishedAtIso,
        warnings,
      };
    } finally {
      if (!session.destroyed) {
        session.close();
      }
    }
  }
}