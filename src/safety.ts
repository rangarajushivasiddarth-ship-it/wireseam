import dns from "node:dns/promises";
import net from "node:net";
import type { PinnedAddress, SafetyPolicy } from "./types.js";

export const DEFAULT_SAFETY_POLICY: SafetyPolicy = {
  allowPrivate: false,
  allowHosts: [],
  maxConcurrency: 50,
  defaultTimeoutMs: 10_000,
  requireConfirmRemote: true,
};

export interface IpClassification {
  family: 4 | 6;
  isLoopback: boolean;
  isPrivate: boolean;
  isMetadata: boolean;
  isBlockedAlways: boolean;
  reason?: string;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  const [a, b, c, d] = nums;
  if (a === undefined || b === undefined || c === undefined || d === undefined) return null;
  return [a, b, c, d];
}

function expandIpv6(rawIp: string): number[] | null {
  const zoneIdx = rawIp.indexOf("%");
  const ip = zoneIdx === -1 ? rawIp : rawIp.slice(0, zoneIdx);

  const halves = ip.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token === undefined) return null;
      if (token.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Octets(token);
        if (!v4) return null;
        out.push(((v4[0] << 8) | v4[1]) >>> 0);
        out.push(((v4[2] << 8) | v4[3]) >>> 0);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  const left = parseSide(halves[0] ?? "");
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1] ?? "");
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function classifyIpv4Octets(a: number, b: number, c: number, d: number): IpClassification {
  if (a === 169 && b === 254 && c === 169 && d === 254) {
    return {
      family: 4,
      isLoopback: false,
      isPrivate: true,
      isMetadata: true,
      isBlockedAlways: true,
      reason: "Cloud metadata IP (169.254.169.254) is blocked",
    };
  }
  if (a === 127) {
    return { family: 4, isLoopback: true, isPrivate: true, isMetadata: false, isBlockedAlways: false };
  }
  if (a === 0) {
    return {
      family: 4,
      isLoopback: false,
      isPrivate: true,
      isMetadata: false,
      isBlockedAlways: true,
      reason: "Unspecified IPv4 range (0.0.0.0/8) is blocked",
    };
  }
  if (a >= 224) {
    return {
      family: 4,
      isLoopback: false,
      isPrivate: true,
      isMetadata: false,
      isBlockedAlways: true,
      reason: "Multicast or reserved IPv4 range is blocked",
    };
  }
  const isPrivate =
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127);
  return {
    family: 4,
    isLoopback: false,
    isPrivate,
    isMetadata: false,
    isBlockedAlways: false,
    ...(isPrivate ? { reason: "Private/link-local IPv4 range requires allowPrivate=true" } : {}),
  };
}

export function classifyIp(rawIp: string): IpClassification {
  const family = net.isIP(rawIp);
  if (family === 4) {
    const octets = parseIpv4Octets(rawIp);
    if (!octets) {
      return {
        family: 4,
        isLoopback: false,
        isPrivate: true,
        isMetadata: false,
        isBlockedAlways: true,
        reason: `Unparseable IPv4 address: ${rawIp}`,
      };
    }
    return classifyIpv4Octets(octets[0], octets[1], octets[2], octets[3]);
  }

  const groups = expandIpv6(rawIp);
  if (!groups) {
    return {
      family: 6,
      isLoopback: false,
      isPrivate: true,
      isMetadata: false,
      isBlockedAlways: true,
      reason: `Unparseable IPv6 address: ${rawIp}`,
    };
  }

  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups;

  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0) {
    return {
      family: 6,
      isLoopback: false,
      isPrivate: true,
      isMetadata: false,
      isBlockedAlways: true,
      reason: "Unspecified IPv6 address (::) is blocked",
    };
  }
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
    return { family: 6, isLoopback: true, isPrivate: true, isMetadata: false, isBlockedAlways: false };
  }
  // IPv4-mapped (::ffff:a.b.c.d) or legacy IPv4-compatible (::a.b.c.d)
  const isV4Mapped = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff;
  const isV4Compat = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0;
  if (isV4Mapped || isV4Compat) {
    const inner = classifyIpv4Octets((g6 >>> 8) & 0xff, g6 & 0xff, (g7 >>> 8) & 0xff, g7 & 0xff);
    return { ...inner, family: 6 };
  }
  // AWS IMDS IPv6 fd00:ec2::254
  if (g0 === 0xfd00 && g1 === 0x0ec2 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0x0254) {
    return {
      family: 6,
      isLoopback: false,
      isPrivate: true,
      isMetadata: true,
      isBlockedAlways: true,
      reason: "Cloud metadata IPv6 (fd00:ec2::254) is blocked",
    };
  }
  if ((g0 & 0xff00) === 0xff00) {
    return {
      family: 6,
      isLoopback: false,
      isPrivate: true,
      isMetadata: false,
      isBlockedAlways: true,
      reason: "Multicast IPv6 range is blocked",
    };
  }
  const isLinkLocal = (g0 & 0xffc0) === 0xfe80;
  const isUniqueLocal = (g0 & 0xfe00) === 0xfc00;
  const isPrivate = isLinkLocal || isUniqueLocal;
  return {
    family: 6,
    isLoopback: false,
    isPrivate,
    isMetadata: false,
    isBlockedAlways: false,
    ...(isPrivate ? { reason: "Private/link-local IPv6 range requires allowPrivate=true" } : {}),
  };
}

function normalizeHostname(hostname: string): string {
  const lower = hostname.toLowerCase().replace(/\.$/, "");
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

function isHostAllowListed(hostname: string, port: number, allowHosts: string[]): boolean {
  const hostPort = `${hostname}:${port}`;
  return allowHosts.some((entry) => {
    const normalized = entry.trim().toLowerCase().replace(/\.$/, "");
    return normalized === hostname || normalized === hostPort;
  });
}

export function validateConcurrency(concurrency: number, policy: SafetyPolicy): void {
  if (!Number.isInteger(concurrency) || concurrency < 1) {
    throw new Error(`Concurrency must be a positive integer, got ${concurrency}`);
  }
  if (concurrency > policy.maxConcurrency) {
    throw new Error(
      `Concurrency ${concurrency} exceeds safety limit (${policy.maxConcurrency})`
    );
  }
}

export async function resolveAndPinUrl(
  rawUrl: string,
  policy: SafetyPolicy = DEFAULT_SAFETY_POLICY
): Promise<PinnedAddress> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid target URL: ${rawUrl}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol "${parsed.protocol}" (only http: and https: are allowed)`);
  }

  const hostname = normalizeHostname(parsed.hostname);
  if (!hostname) {
    throw new Error(`Target URL is missing a hostname: ${rawUrl}`);
  }

  const port = parsed.port
    ? Number.parseInt(parsed.port, 10)
    : parsed.protocol === "https:"
      ? 443
      : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in URL: ${rawUrl}`);
  }

  const allowListed = isHostAllowListed(hostname, port, policy.allowHosts);
  if (policy.allowHosts.length > 0 && !allowListed) {
    throw new Error(
      `Host "${hostname}:${port}" is not in allowHosts (${policy.allowHosts.join(", ")})`
    );
  }

  const literalFamily = net.isIP(hostname);
  const candidates: Array<{ address: string; family: 4 | 6 }> =
    literalFamily === 4 || literalFamily === 6
      ? [{ address: hostname, family: literalFamily }]
      : (await dns.lookup(hostname, { all: true, verbatim: true })).map((entry) => ({
          address: entry.address,
          family: entry.family === 6 ? 6 : 4,
        }));

  if (candidates.length === 0) {
    throw new Error(`DNS lookup returned no addresses for "${hostname}"`);
  }

  // Validate every resolved IP to guard against mixed-record DNS rebinding.
  const classified = candidates.map((candidate) => ({
    candidate,
    info: classifyIp(candidate.address),
  }));

  for (const { candidate, info } of classified) {
    if (info.isBlockedAlways) {
      throw new Error(
        `Safety block for "${hostname}" -> ${candidate.address}: ${info.reason ?? "disallowed IP"}`
      );
    }
    if (info.isPrivate && !info.isLoopback && !policy.allowPrivate) {
      throw new Error(
        `Safety block for "${hostname}" -> ${candidate.address}: ${info.reason ?? "private IP blocked"}`
      );
    }
  }

  // Prefer IPv4 on dual-stack loopback (Windows localhost often resolves ::1 first while servers bind 127.0.0.1).
  const preferred =
    classified.find((item) => item.info.isLoopback && item.candidate.family === 4) ??
    classified.find((item) => item.candidate.family === 4) ??
    classified[0];

  if (!preferred) {
    throw new Error(`No usable address found for "${hostname}"`);
  }

  if (!preferred.info.isLoopback && policy.requireConfirmRemote && !allowListed) {
    throw new Error(
      `Remote target "${hostname}:${port}" requires explicit opt-in (add to allowHosts or disable requireConfirmRemote)`
    );
  }

  const pathAndQuery = `${parsed.pathname || "/"}${parsed.search}`;
  return {
    hostname,
    ip: preferred.candidate.address,
    family: preferred.candidate.family,
    port,
    protocol: parsed.protocol,
    pathAndQuery,
    isLoopback: preferred.info.isLoopback,
  };
}
