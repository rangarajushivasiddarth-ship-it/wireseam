import net from "node:net";
import tls from "node:tls";
import { resolveAndPinUrl, validateConcurrency } from "../safety.js";
import type {
  PinnedAddress,
  RawHttpResponse,
  SafetyPolicy,
  TransportAdapter,
  WaveResult,
  WireRequestSpec,
} from "../types.js";

const CRLF_OR_NULL = /[\r\n\0]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const STATUS_LINE_RE = /^HTTP\/1\.[01]\s+(\d{3})(?:\s+(.*))?$/;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const DEFAULT_SETTLE_MS = 15;

interface BuiltRequest {
  prefix: Buffer;
  finalByte: Buffer;
  method: string;
}

interface SlotHandle {
  index: number;
  socket: net.Socket | tls.TLSSocket;
  built: BuiltRequest;
  timeoutMs: number;
  releasedAtNs: bigint | null;
  ttfbMs: number | null;
  done: boolean;
  responsePromise: Promise<RawHttpResponse>;
  resolveResponse: (res: RawHttpResponse) => void;
}

function defaultHostHeader(pinned: PinnedAddress): string {
  const host = pinned.hostname.includes(":") ? `[${pinned.hostname}]` : pinned.hostname;
  const isDefaultPort =
    (pinned.protocol === "http:" && pinned.port === 80) ||
    (pinned.protocol === "https:" && pinned.port === 443);
  return isDefaultPort ? host : `${host}:${pinned.port}`;
}

export function buildHttp1Request(spec: WireRequestSpec, pinned: PinnedAddress): BuiltRequest {
  if (CRLF_OR_NULL.test(spec.method) || CRLF_OR_NULL.test(pinned.pathAndQuery)) {
    throw new Error("Invalid control character in HTTP method or path");
  }

  const bodyBuf = spec.body !== undefined ? Buffer.from(spec.body, "utf8") : Buffer.alloc(0);
  const lines: string[] = [`${spec.method} ${pinned.pathAndQuery} HTTP/1.1`];

  let hasHost = false;
  let hasAcceptEncoding = false;

  if (spec.headers) {
    for (const [key, value] of Object.entries(spec.headers)) {
      if (!HEADER_NAME_RE.test(key) || CRLF_OR_NULL.test(value)) {
        throw new Error(`Invalid header name or value for "${key}"`);
      }
      const lower = key.toLowerCase();
      if (lower === "connection" || lower === "content-length" || lower === "transfer-encoding") {
        continue;
      }
      if (lower === "host") hasHost = true;
      if (lower === "accept-encoding") hasAcceptEncoding = true;
      lines.push(`${key}: ${value}`);
    }
  }

  if (!hasHost) {
    lines.push(`Host: ${defaultHostHeader(pinned)}`);
  }
  if (!hasAcceptEncoding) {
    lines.push("Accept-Encoding: identity");
  }
  lines.push("Connection: close");

  if (
    bodyBuf.length > 0 ||
    spec.method === "POST" ||
    spec.method === "PUT" ||
    spec.method === "PATCH"
  ) {
    lines.push(`Content-Length: ${bodyBuf.length}`);
  }

  const headBuf = Buffer.from(`${lines.join("\r\n")}\r\n\r\n`, "utf8");
  const fullBuf = bodyBuf.length > 0 ? Buffer.concat([headBuf, bodyBuf]) : headBuf;

  return {
    prefix: fullBuf.subarray(0, fullBuf.length - 1),
    finalByte: fullBuf.subarray(fullBuf.length - 1),
    method: spec.method,
  };
}

export function decodeChunkedBody(raw: Buffer): { complete: boolean; body: Buffer } {
  const chunks: Buffer[] = [];
  let offset = 0;

  while (true) {
    const lineEnd = raw.indexOf("\r\n", offset);
    if (lineEnd === -1) return { complete: false, body: Buffer.alloc(0) };

    const rawSizeLine = raw.subarray(offset, lineEnd).toString("ascii");
    const sizeToken = (rawSizeLine.split(";")[0] ?? "").trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeToken)) {
      throw new Error(`Invalid chunked encoding size: "${sizeToken}"`);
    }

    const size = Number.parseInt(sizeToken, 16);
    offset = lineEnd + 2;

    if (size === 0) {
      if (offset + 2 <= raw.length && raw[offset] === 0x0d && raw[offset + 1] === 0x0a) {
        return { complete: true, body: Buffer.concat(chunks) };
      }
      const trailerEnd = raw.indexOf("\r\n\r\n", offset);
      if (trailerEnd !== -1) {
        return { complete: true, body: Buffer.concat(chunks) };
      }
      return { complete: false, body: Buffer.alloc(0) };
    }

    if (offset + size + 2 > raw.length) {
      return { complete: false, body: Buffer.alloc(0) };
    }

    chunks.push(raw.subarray(offset, offset + size));
    offset += size + 2;
  }
}

function parseHeadersBlock(headerBlock: string): {
  statusCode: number;
  statusText: string;
  headers: Record<string, string>;
} {
  const lines = headerBlock.split("\r\n");
  const statusLine = lines[0] ?? "";
  const match = STATUS_LINE_RE.exec(statusLine);
  if (!match) {
    throw new Error(`Malformed HTTP status line: "${statusLine}"`);
  }

  const statusCode = Number.parseInt(match[1] ?? "0", 10);
  const statusText = (match[2] ?? "").trim();
  const headers: Record<string, string> = {};

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    const existing = headers[key];
    headers[key] = existing !== undefined ? `${existing}, ${value}` : value;
  }

  return { statusCode, statusText, headers };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function errorResponse(index: number, message: string, releaseOffsetUs = 0): RawHttpResponse {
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

export class H1LastByteTransport implements TransportAdapter {
  public readonly id = "h1-last-byte";
  private readonly settleMs: number;

  public constructor(settleMs = DEFAULT_SETTLE_MS) {
    this.settleMs = settleMs;
  }

  public async sendSynchronizedWave(
    requests: WireRequestSpec[],
    policy: SafetyPolicy,
    signal?: AbortSignal
  ): Promise<WaveResult> {
    if (requests.length === 0) {
      throw new Error("sendSynchronizedWave requires at least 1 request");
    }
    validateConcurrency(requests.length, policy);

    if (signal?.aborted) {
      throw new Error("Wave aborted before start");
    }

    const startedAtIso = new Date().toISOString();
    const warnings: string[] = [];
    const pinCache = new Map<string, PinnedAddress>();

    const pinnedList: PinnedAddress[] = [];
    for (const req of requests) {
      let pinned = pinCache.get(req.url);
      if (!pinned) {
        pinned = await resolveAndPinUrl(req.url, policy);
        pinCache.set(req.url, pinned);
      }
      pinnedList.push(pinned);
    }

    if (pinnedList.some((p) => !p.isLoopback)) {
      warnings.push(
        "Non-loopback target detected: HTTP/1.1 last-byte sync is affected by WAN jitter. Use V2 HTTP/2 single-packet transport for remote staging targets."
      );
    }

    const slots: SlotHandle[] = [];
    const readySlots: SlotHandle[] = [];
    let releaseStartNs = 0n;

    const finishSlot = (slot: SlotHandle, response: RawHttpResponse): void => {
      if (slot.done) return;
      slot.done = true;
      if (!slot.socket.destroyed) {
        slot.socket.destroy();
      }
      slot.resolveResponse(response);
    };

    const preparePromises = requests.map(async (req, index): Promise<void> => {
      const pinned = pinnedList[index];
      if (!pinned) return;

      const built = buildHttp1Request(req, pinned);
      const timeoutMs = req.timeoutMs ?? policy.defaultTimeoutMs;
      const socket =
        pinned.protocol === "https:"
          ? tls.connect({
              host: pinned.ip,
              port: pinned.port,
              ...(net.isIP(pinned.hostname) === 0 ? { servername: pinned.hostname } : {}),
            })
          : net.createConnection({
              host: pinned.ip,
              port: pinned.port,
            });

      socket.setNoDelay(true);

      let resolveResponse!: (res: RawHttpResponse) => void;
      const responsePromise = new Promise<RawHttpResponse>((resolve) => {
        resolveResponse = resolve;
      });

      const slot: SlotHandle = {
        index,
        socket,
        built,
        timeoutMs,
        releasedAtNs: null,
        ttfbMs: null,
        done: false,
        responsePromise,
        resolveResponse,
      };
      slots.push(slot);

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let parsedHead: { statusCode: number; statusText: string; headers: Record<string, string> } | null =
        null;
      let headerEndOffset = -1;

      const timer = setTimeout(() => {
        const offsetUs =
          slot.releasedAtNs !== null ? Number(slot.releasedAtNs - releaseStartNs) / 1000 : 0;
        finishSlot(slot, errorResponse(index, `Request timed out after ${timeoutMs}ms`, offsetUs));
      }, timeoutMs);

      const clearTimer = (): void => {
        clearTimeout(timer);
      };

      const onAbort = (): void => {
        clearTimer();
        finishSlot(slot, errorResponse(index, "Aborted by signal"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      const finalize = (res: RawHttpResponse): void => {
        clearTimer();
        signal?.removeEventListener("abort", onAbort);
        finishSlot(slot, res);
      };

      const tryComplete = (socketClosed: boolean): void => {
        if (slot.done) return;
        const raw = Buffer.concat(chunks);

        if (!parsedHead) {
          headerEndOffset = raw.indexOf("\r\n\r\n");
          if (headerEndOffset === -1) {
            if (socketClosed) {
              finalize(errorResponse(index, "Connection closed before HTTP headers were received"));
            }
            return;
          }
          try {
            parsedHead = parseHeadersBlock(raw.subarray(0, headerEndOffset).toString("latin1"));
          } catch (err) {
            const message = err instanceof Error ? err.message : String(err);
            finalize(errorResponse(index, message));
            return;
          }
        }

        const bodyRaw = raw.subarray(headerEndOffset + 4);
        const noBodyStatus =
          slot.built.method === "HEAD" ||
          parsedHead.statusCode === 204 ||
          parsedHead.statusCode === 304 ||
          (parsedHead.statusCode >= 100 && parsedHead.statusCode < 200);

        const transferEncoding = (parsedHead.headers["transfer-encoding"] ?? "").toLowerCase();
        const contentLengthRaw = parsedHead.headers["content-length"];

        let complete = false;
        let finalBody: Buffer = Buffer.alloc(0);

        if (noBodyStatus) {
          complete = true;
        } else if (transferEncoding.includes("chunked")) {
          try {
            const decoded = decodeChunkedBody(bodyRaw);
            if (decoded.complete) {
              complete = true;
              finalBody = decoded.body;
            } else if (socketClosed) {
              finalize(errorResponse(index, "Incomplete chunked response body"));
              return;
            }
          } catch (err) {
            const message = err instanceof Error ? err.message : String(err);
            finalize(errorResponse(index, message));
            return;
          }
        } else if (contentLengthRaw !== undefined && /^\d+$/.test(contentLengthRaw.trim())) {
          const expected = Number.parseInt(contentLengthRaw.trim(), 10);
          if (bodyRaw.length >= expected) {
            complete = true;
            finalBody = bodyRaw.subarray(0, expected);
          } else if (socketClosed) {
            finalize(
              errorResponse(index, `Truncated body: expected ${expected} bytes, got ${bodyRaw.length}`)
            );
            return;
          }
        } else if (socketClosed) {
          complete = true;
          finalBody = bodyRaw;
        }

        if (!complete) return;

        const nowNs = process.hrtime.bigint();
        const totalMs =
          slot.releasedAtNs !== null ? Number(nowNs - slot.releasedAtNs) / 1e6 : 0;
        const releaseOffsetUs =
          slot.releasedAtNs !== null ? Number(slot.releasedAtNs - releaseStartNs) / 1000 : 0;

        finalize({
          index,
          statusCode: parsedHead.statusCode,
          statusText: parsedHead.statusText,
          headers: parsedHead.headers,
          body: finalBody.toString("utf8"),
          byteLength: finalBody.length,
          ttfbMs: slot.ttfbMs ?? totalMs,
          totalMs,
          releaseOffsetUs,
        });
      };

      socket.on("data", (chunk: Buffer) => {
        if (slot.done) return;
        if (slot.ttfbMs === null && slot.releasedAtNs !== null) {
          slot.ttfbMs = Number(process.hrtime.bigint() - slot.releasedAtNs) / 1e6;
        }
        totalBytes += chunk.length;
        if (totalBytes > MAX_RESPONSE_BYTES) {
          finalize(errorResponse(index, `Response exceeded ${MAX_RESPONSE_BYTES} byte cap`));
          return;
        }
        chunks.push(chunk);
        tryComplete(false);
      });

      socket.on("end", () => {
        tryComplete(true);
      });

      socket.on("close", () => {
        if (!slot.done) {
          tryComplete(true);
        }
      });

      await new Promise<void>((resolveReady) => {
        let readyResolved = false;
        const donePreparing = (): void => {
          if (readyResolved) return;
          readyResolved = true;
          resolveReady();
        };

        const connectEvent = pinned.protocol === "https:" ? "secureConnect" : "connect";

        socket.on("error", (err: Error) => {
          finalize(errorResponse(index, err.message));
          donePreparing();
        });

        socket.once(connectEvent, () => {
          if (slot.done) {
            donePreparing();
            return;
          }
          try {
            const flushed = socket.write(built.prefix);
            if (flushed) {
              readySlots.push(slot);
              donePreparing();
            } else {
              socket.once("drain", () => {
                if (!slot.done) readySlots.push(slot);
                donePreparing();
              });
            }
          } catch (err) {
            finalize(errorResponse(index, err instanceof Error ? err.message : String(err)));
            donePreparing();
          }
        });

        // If timeout or abort destroys the socket before connect fires, unblock the barrier.
        socket.once("close", donePreparing);
      });
    });

    await Promise.all(preparePromises);

    const activeSlots = readySlots.filter((s) => !s.done && !s.socket.destroyed);
    if (activeSlots.length > 1 && this.settleMs > 0) {
      await sleep(this.settleMs);
    }

    const stillActive = activeSlots.filter((s) => !s.done && !s.socket.destroyed);
    releaseStartNs = process.hrtime.bigint();
    let releaseEndNs = releaseStartNs;

    // Synchronous single-tick flush of all held final bytes.
    for (const slot of stillActive) {
      slot.releasedAtNs = process.hrtime.bigint();
      try {
        slot.socket.write(slot.built.finalByte);
      } catch (err) {
        finishSlot(slot, errorResponse(slot.index, err instanceof Error ? err.message : String(err)));
      }
      releaseEndNs = process.hrtime.bigint();
    }

    const barrierReleaseSpreadMs =
      stillActive.length > 1 ? Number(releaseEndNs - releaseStartNs) / 1e6 : 0;

    let responses: RawHttpResponse[];
    try {
      responses = await Promise.all(slots.map((s) => s.responsePromise));
    } finally {
      for (const slot of slots) {
        if (!slot.socket.destroyed) slot.socket.destroy();
      }
    }

    responses.sort((a, b) => a.index - b.index);
    return {
      transport: this.id,
      targetUrl: requests[0]?.url ?? "",
      concurrency: requests.length,
      barrierReleaseSpreadMs,
      responses,
      startedAtIso,
      finishedAtIso: new Date().toISOString(),
      warnings,
    };
  }
}
