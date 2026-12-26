import path from "node:path";
import type { HttpMethod, WireRequestSpec, WireseamConfig } from "./types.js";

const VALID_METHODS = new Set<HttpMethod>(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);
const CRLF_OR_NULL = /[\r\n\0]/;

const IGNORED_BOOLEAN_FLAGS = new Set([
  "-s",
  "--silent",
  "-S",
  "--show-error",
  "-L",
  "--location",
  "-i",
  "--include",
  "-v",
  "--verbose",
  "-k",
  "--insecure",
  "--compressed",
  "-f",
  "--fail",
  "--http1.1",
  "--http2",
  "-N",
  "--no-buffer",
]);

const IGNORED_VALUE_FLAGS = new Set([
  "-o",
  "--output",
  "-m",
  "--max-time",
  "--connect-timeout",
  "--retry",
  "-w",
  "--write-out",
  "-c",
  "--cookie-jar",
  "-x",
  "--proxy",
]);

export interface CurlToConfigOptions {
  project: string;
  checkId?: string;
  checkName?: string;
  concurrency?: number;
  maxSuccessStatuses?: number;
}

function normalizeNewlines(raw: string): string {
  return raw.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
}

function tokenizeCmdCurl(raw: string): string[] {
  const input = normalizeNewlines(raw).replace(/\^[ \t]*\n/g, " ");
  const tokens: string[] = [];
  let current = "";
  let hasToken = false;
  let inQuote = false;
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    if (ch === undefined) break;

    if (inQuote) {
      if (input.slice(i, i + 4) === '^\\^"') {
        current += '"';
        i += 4;
        continue;
      }
      if (ch === "^" && input[i + 1] === '"') {
        inQuote = false;
        i += 2;
        continue;
      }
      if (ch === "^" && input[i + 1] !== undefined) {
        current += input[i + 1];
        i += 2;
        continue;
      }
      if (ch === "\\" && input[i + 1] === '"') {
        current += '"';
        i += 2;
        continue;
      }
      if (ch === '"') {
        inQuote = false;
        i += 1;
        continue;
      }
      current += ch;
      i += 1;
      continue;
    }

    if (ch === " " || ch === "\t" || ch === "\n") {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      i += 1;
      continue;
    }

    if (ch === "^" && input[i + 1] === '"') {
      inQuote = true;
      hasToken = true;
      i += 2;
      continue;
    }
    if (ch === "^" && input[i + 1] !== undefined) {
      current += input[i + 1];
      hasToken = true;
      i += 2;
      continue;
    }
    if (ch === '"') {
      inQuote = true;
      hasToken = true;
      i += 1;
      continue;
    }
    current += ch;
    hasToken = true;
    i += 1;
  }

  if (inQuote) {
    throw new Error("Unclosed quote in cmd-style curl command");
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

function tokenizeShellCurl(raw: string): string[] {
  const input = normalizeNewlines(raw);
  const tokens: string[] = [];
  let current = "";
  let hasToken = false;
  let mode: "none" | "single" | "double" | "ansi" = "none";
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    const next = input[i + 1];
    if (ch === undefined) break;

    if (mode === "single") {
      if (ch === "'") {
        mode = "none";
      } else {
        current += ch;
      }
      i += 1;
      continue;
    }

    if (mode === "ansi") {
      if (ch === "'") {
        mode = "none";
        i += 1;
        continue;
      }
      if (ch === "\\" && next !== undefined) {
        if (next === "n") current += "\n";
        else if (next === "r") current += "\r";
        else if (next === "t") current += "\t";
        else current += next;
        i += 2;
        continue;
      }
      current += ch;
      i += 1;
      continue;
    }

    if (mode === "double") {
      if (ch === '"') {
        mode = "none";
        i += 1;
        continue;
      }
      if ((ch === "\\" || ch === "`") && next === "\n") {
        i += 2;
        continue;
      }
      if (ch === "\\" && (next === '"' || next === "\\" || next === "$" || next === "`")) {
        current += next;
        i += 2;
        continue;
      }
      if (ch === "`" && next === '"') {
        current += '"';
        i += 2;
        continue;
      }
      current += ch;
      i += 1;
      continue;
    }

    if (ch === " " || ch === "\t" || ch === "\n") {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      i += 1;
      continue;
    }
    if ((ch === "\\" || ch === "`") && next === "\n") {
      i += 2;
      continue;
    }
    if (ch === "`" && next === '"') {
      current += '"';
      hasToken = true;
      i += 2;
      continue;
    }
    if (ch === "\\" && next !== undefined) {
      current += next;
      hasToken = true;
      i += 2;
      continue;
    }
    if (ch === "$" && next === "'") {
      mode = "ansi";
      hasToken = true;
      i += 2;
      continue;
    }
    if (ch === "'") {
      mode = "single";
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      mode = "double";
      hasToken = true;
      i += 1;
      continue;
    }

    current += ch;
    hasToken = true;
    i += 1;
  }

  if (mode !== "none") {
    throw new Error("Unclosed quote in curl command");
  }
  if (hasToken) {
    tokens.push(current);
  }
  return tokens;
}

export function tokenizeCurl(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Empty curl command");
  }
  const isCmdStyle = /\^"|\^[ \t]*\r?\n|\^\{|\^\}/.test(trimmed);
  return isCmdStyle ? tokenizeCmdCurl(trimmed) : tokenizeShellCurl(trimmed);
}

function setHeaderCaseInsensitive(
  headers: Record<string, string>,
  key: string,
  value: string,
  overwrite = true
): void {
  const cleanKey = key.trim();
  const cleanValue = value.trim();
  if (!cleanKey) return;
  if (CRLF_OR_NULL.test(cleanKey) || CRLF_OR_NULL.test(cleanValue)) {
    throw new Error(`Invalid control character in header "${cleanKey}"`);
  }

  const lower = cleanKey.toLowerCase();
  const existingKey = Object.keys(headers).find((k) => k.toLowerCase() === lower);
  if (existingKey !== undefined) {
    if (!overwrite) return;
    delete headers[existingKey];
  }
  headers[cleanKey] = cleanValue;
}

function parseHeaderLine(rawHeader: string, headers: Record<string, string>): void {
  const colonIdx = rawHeader.indexOf(":");
  if (colonIdx === -1) return;
  const key = rawHeader.slice(0, colonIdx);
  const value = rawHeader.slice(colonIdx + 1);
  setHeaderCaseInsensitive(headers, key, value, true);
}

export function parseCurlCommand(raw: string): WireRequestSpec {
  const tokens = tokenizeCurl(raw);
  let i = 0;

  const first = tokens[0];
  if (first !== undefined) {
    const base = path.win32.basename(first).toLowerCase();
    if (base === "curl" || base === "curl.exe") {
      i = 1;
    }
  }

  let explicitMethod: string | undefined;
  let forceGet = false;
  let url: string | undefined;
  let usedJsonFlag = false;
  const headers: Record<string, string> = {};
  const dataParts: string[] = [];

  const readNext = (flag: string): string => {
    const val = tokens[i + 1];
    if (val === undefined) {
      throw new Error(`Missing value for curl flag "${flag}"`);
    }
    i += 1;
    return val;
  };

  for (; i < tokens.length; i++) {
    const token = tokens[i];
    if (token === undefined) continue;

    if (token === "-X" || token === "--request") {
      explicitMethod = readNext(token).toUpperCase();
      continue;
    }
    if (token.startsWith("--request=")) {
      explicitMethod = token.slice("--request=".length).toUpperCase();
      continue;
    }
    if (token.startsWith("-X") && token.length > 2) {
      explicitMethod = token.slice(2).toUpperCase();
      continue;
    }

    if (token === "-H" || token === "--header") {
      parseHeaderLine(readNext(token), headers);
      continue;
    }
    if (token.startsWith("--header=")) {
      parseHeaderLine(token.slice("--header=".length), headers);
      continue;
    }
    if (token.startsWith("-H") && token.length > 2) {
      parseHeaderLine(token.slice(2), headers);
      continue;
    }

    if (
      token === "-d" ||
      token === "--data" ||
      token === "--data-raw" ||
      token === "--data-binary" ||
      token === "--data-ascii" ||
      token === "--data-urlencode"
    ) {
      dataParts.push(readNext(token));
      continue;
    }
    if (
      token.startsWith("--data=") ||
      token.startsWith("--data-raw=") ||
      token.startsWith("--data-binary=") ||
      token.startsWith("--data-ascii=") ||
      token.startsWith("--data-urlencode=")
    ) {
      const eq = token.indexOf("=");
      dataParts.push(token.slice(eq + 1));
      continue;
    }
    if (token.startsWith("-d") && token.length > 2) {
      dataParts.push(token.slice(2));
      continue;
    }

    if (token === "--json") {
      usedJsonFlag = true;
      dataParts.push(readNext(token));
      continue;
    }
    if (token.startsWith("--json=")) {
      usedJsonFlag = true;
      dataParts.push(token.slice("--json=".length));
      continue;
    }

    if (token === "--url") {
      url = readNext(token);
      continue;
    }
    if (token.startsWith("--url=")) {
      url = token.slice("--url=".length);
      continue;
    }

    if (token === "-u" || token === "--user") {
      const creds = readNext(token);
      const encoded = Buffer.from(creds, "utf8").toString("base64");
      setHeaderCaseInsensitive(headers, "Authorization", `Basic ${encoded}`, true);
      continue;
    }
    if (token === "-b" || token === "--cookie") {
      setHeaderCaseInsensitive(headers, "Cookie", readNext(token), true);
      continue;
    }
    if (token === "-A" || token === "--user-agent") {
      setHeaderCaseInsensitive(headers, "User-Agent", readNext(token), true);
      continue;
    }
    if (token === "-e" || token === "--referer") {
      setHeaderCaseInsensitive(headers, "Referer", readNext(token), true);
      continue;
    }

    if (token === "-G" || token === "--get") {
      forceGet = true;
      continue;
    }
    if (token === "-I" || token === "--head") {
      explicitMethod = "HEAD";
      continue;
    }

    if (IGNORED_BOOLEAN_FLAGS.has(token)) {
      continue;
    }
    if (IGNORED_VALUE_FLAGS.has(token)) {
      readNext(token);
      continue;
    }
    if (token.startsWith("--") && token.includes("=")) {
      continue;
    }
    if (token.startsWith("-")) {
      continue;
    }

    if (url === undefined) {
      url = token;
    }
  }

  if (!url) {
    throw new Error("No target URL found in curl command");
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new Error(`Invalid URL in curl command: ${url}`);
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error(`Unsupported URL protocol "${parsedUrl.protocol}" (expected http: or https:)`);
  }

  if (usedJsonFlag) {
    setHeaderCaseInsensitive(headers, "Content-Type", "application/json", false);
    setHeaderCaseInsensitive(headers, "Accept", "application/json", false);
  }

  let body: string | undefined = dataParts.length > 0 ? dataParts.join("&") : undefined;
  let methodRaw: string;

  if (forceGet) {
    if (body !== undefined && body.length > 0) {
      const sep = parsedUrl.search ? "&" : "?";
      parsedUrl.search = `${parsedUrl.search}${sep}${body}`;
      body = undefined;
    }
    methodRaw = explicitMethod ?? "GET";
  } else if (explicitMethod !== undefined) {
    methodRaw = explicitMethod;
  } else if (body !== undefined) {
    methodRaw = "POST";
  } else {
    methodRaw = "GET";
  }

  if (!VALID_METHODS.has(methodRaw as HttpMethod)) {
    throw new Error(`Unsupported HTTP method "${methodRaw}"`);
  }

  const hasHeaders = Object.keys(headers).length > 0;
  return {
    method: methodRaw as HttpMethod,
    url: parsedUrl.toString(),
    ...(hasHeaders ? { headers } : {}),
    ...(body !== undefined ? { body } : {}),
  };
}

function redactImportedHeader(name: string, value: string): string {
  const lower = name.toLowerCase();
  if (lower === "authorization") {
    const scheme = value.trim().split(/\s+/)[0];
    return scheme && scheme.toLowerCase() === "bearer" ? "Bearer ${API_TOKEN}" : "${API_TOKEN}";
  }
  if (lower === "cookie") return "${API_COOKIE}";
  if (lower === "x-api-key" || lower === "apikey") return "${API_KEY}";
  return value;
}

export function buildConfigFromCurl(raw: string, options: Partial<CurlToConfigOptions> = {}): WireseamConfig {
  const request = parseCurlCommand(raw);
  const origin = new URL(request.url).origin;
  const safeHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(request.headers ?? {})) {
    safeHeaders[k] = redactImportedHeader(k, v);
  }

  return {
    schemaVersion: 1,
    project: options.project ?? "wireseam",
    baseUrl: origin,
    checks: [
      {
        id: options.checkId ?? "imported-race-check",
        kind: "race",
        name: options.checkName ?? `${request.method} ${new URL(request.url).pathname}`,
        request: {
          ...request,
          headers: safeHeaders,
        },
        concurrency: options.concurrency ?? 8,
        waves: 1,
        expect: {
          maxSuccessStatuses: options.maxSuccessStatuses ?? 1,
        },
      },
    ],
  };
}
