import http from "node:http";
import { assertValidCheckConfig, applyBaseUrl } from "../config.js";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { buildConfigFromCurl } from "../curl-parser.js";
import { buildDemoChecks, startDemoServer } from "../demo/vuln-saas.js";
import type { DemoMode } from "../demo/vuln-saas.js";
import { runRaceCheck } from "../engines/race.js";
import { runTenantIdorCheck } from "../engines/tenant-idor.js";
import { runWebhookReplayCheck } from "../engines/webhook-replay.js";
import { buildReceipt, verifyReceiptFingerprint } from "../receipt.js";
import { redactText } from "../redaction.js";
import { DEFAULT_SAFETY_POLICY } from "../safety.js";
import { H2SinglePacketTransport } from "../transports/http2-single-packet.js";
import type {
  CheckConfig,
  Finding,
  HttpMethod,
  RaceCheckConfig,
  Receipt,
  SafetyPolicy,
  WireseamConfig,
} from "../types.js";

const DISCOVERY_PROTOCOL_VERSION = "2026-07-28";
const SUPPORTED_LEGACY_VERSIONS = new Set([
  "2026-07-28",
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);
const VALID_KINDS = new Set(["race", "webhook-replay", "tenant-idor"]);
const VALID_METHODS = new Set<HttpMethod>(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
  };
}

interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const MCP_TOOL_DEFINITIONS: McpToolDefinition[] = [
  {
    name: "wireseam_demo",
    description:
      "Run the built-in local SaaS demo server (vulnerable or fixed) and return a redacted verification receipt covering race conditions, HMAC webhook replays, and cross-tenant IDOR.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        mode: {
          type: "string",
          enum: ["vulnerable", "fixed"],
          description: "Demo server mode to verify (defaults to vulnerable).",
        },
      },
    },
  },
  {
    name: "wireseam_run_config",
    description:
      "Run checks defined in a local wireseam.config.json file against a running backend and return a redacted receipt.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["configPath"],
      properties: {
        configPath: {
          type: "string",
          description: "Path to wireseam.config.json.",
        },
        checkId: {
          type: "string",
          description: "Optional single check id to execute.",
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Optional concurrency override for race checks.",
        },
        allowRemote: {
          type: "boolean",
          description: "Explicit opt-in for non-loopback targets (defaults to false).",
        },
        allowPrivate: {
          type: "boolean",
          description: "Explicit opt-in for RFC1918/private targets (defaults to false).",
        },
      },
    },
  },
  {
    name: "wireseam_run_race",
    description:
      "Send a synchronized HTTP/1.1 last-byte race wave against a single endpoint and return a redacted receipt. Remote and private targets are blocked unless opted in.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: {
          type: "string",
          description: "Target http or https URL.",
        },
        method: {
          type: "string",
          enum: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
          description: "HTTP method (defaults to POST when body is set, otherwise GET).",
        },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Optional HTTP request headers.",
        },
        body: {
          type: "string",
          description: "Optional UTF-8 request body.",
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Number of synchronized requests (defaults to 8).",
        },
        maxSuccessStatuses: {
          type: "integer",
          minimum: 1,
          description: "Maximum allowed 2xx responses per wave (defaults to 1).",
        },
        allowRemote: {
          type: "boolean",
          description: "Explicit opt-in for non-loopback targets (defaults to false).",
        },
        allowPrivate: {
          type: "boolean",
          description: "Explicit opt-in for private IP ranges (defaults to false).",
        },
      },
    },
  },
  {
    name: "wireseam_verify_receipt",
    description:
      "Verify the SHA-256 fingerprint of a saved wireseam-receipt.json file to detect tampering.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["receiptPath"],
      properties: {
        receiptPath: {
          type: "string",
          description: "Path to wireseam-receipt.json.",
        },
      },
    },
  },
  {
    name: "wireseam_parse_curl",
    description:
      "Parse a bash, PowerShell, or Windows cmd curl command into a wireseam.config.json object.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["curl"],
      properties: {
        curl: {
          type: "string",
          description: "Raw curl command text.",
        },
        project: {
          type: "string",
          description: "Project name for the generated config (defaults to current directory name).",
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description: "Default concurrency for the generated race check (defaults to 8).",
        },
        maxSuccessStatuses: {
          type: "integer",
          minimum: 1,
          description: "Maximum allowed 2xx responses per wave (defaults to 1).",
        },
      },
    },
  },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function getOptionalString(args: Record<string, unknown>, key: string): string | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "string") {
    throw new Error(`Argument "${key}" must be a string`);
  }
  return val;
}

function getOptionalBoolean(args: Record<string, unknown>, key: string): boolean {
  const val = args[key];
  if (val === undefined) return false;
  if (typeof val !== "boolean") {
    throw new Error(`Argument "${key}" must be a boolean`);
  }
  return val;
}

function getOptionalPositiveInt(
  args: Record<string, unknown>,
  key: string
): number | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "number" || !Number.isInteger(val) || val < 1) {
    throw new Error(`Argument "${key}" must be a positive integer`);
  }
  return val;
}

function getOptionalHeaders(
  args: Record<string, unknown>,
  key: string
): Record<string, string> | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (!isRecord(val)) {
    throw new Error(`Argument "${key}" must be an object of string values`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(val)) {
    if (typeof v !== "string") {
      throw new Error(`Header "${k}" must be a string`);
    }
    out[k] = v;
  return out;
}


}

function loadConfigForMcp(configPath: string): WireseamConfig {
  const fullPath = path.resolve(configPath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Config file not found: ${fullPath}`);
  }
  const parsed: unknown = JSON.parse(fs.readFileSync(fullPath, "utf8").replace(/^\uFEFF/, ""));
  if (!isRecord(parsed)) {
    throw new Error(`Config must be a JSON object: ${fullPath}`);
  }
  if (parsed["schemaVersion"] !== 1) {
    throw new Error(`Unsupported schemaVersion (expected 1) in ${fullPath}`);
  }
  if (typeof parsed["project"] !== "string" || parsed["project"].trim().length === 0) {
    throw new Error(`Config "project" must be a non-empty string`);
  }
  const checks = parsed["checks"];
  if (!Array.isArray(checks) || checks.length === 0) {
    throw new Error(`Config "checks" must be a non-empty array`);
  }
  for (const item of checks) {
    if (!isRecord(item)) {
      throw new Error("Each check entry must be an object");
    }
    if (typeof item["id"] !== "string" || typeof item["name"] !== "string") {
      throw new Error("Each check must have string id and name fields");
    }
    if (typeof item["kind"] !== "string" || !VALID_KINDS.has(item["kind"])) {
      throw new Error(`Unsupported check kind: "${String(item["kind"])}"`);
    }
  }
  return parsed as unknown as WireseamConfig;
}

async function runChecksToReceipt(params: {
  toolVersion: string;
  project: string;
  checks: CheckConfig[];
  policy: SafetyPolicy;
  warnings?: string[];
}): Promise<Receipt> {
  const transport = new H2SinglePacketTransport();
  const startedAtIso = new Date().toISOString();
  const findings: Finding[] = [];

  for (const check of params.checks) {
    if (check.kind === "race") {
      findings.push(await runRaceCheck(check, transport, params.policy));
    } else if (check.kind === "webhook-replay") {
      findings.push(await runWebhookReplayCheck(check, transport, params.policy));
    } else {
      findings.push(await runTenantIdorCheck(check, transport, params.policy));
    }
  }

  return buildReceipt({
    toolVersion: params.toolVersion,
    project: params.project,
    startedAtIso,
    finishedAtIso: new Date().toISOString(),
    findings,
    warnings: params.warnings ?? [],
  });
}

function suggestFix(kind: string, verdict: string): string {
  if (verdict === "PASS") return "No action needed.";
  if (verdict === "WARN") return "Verify auth headers, request payload, and target URL before trusting this run.";
  if (verdict === "ERROR") return "Check that the target server is reachable and config fields are valid.";
  switch (kind) {
    case "race":
      return "Use an atomic DB update (e.g., WHERE balance >= amount), SELECT ... FOR UPDATE, or an idempotency key constraint.";
    case "webhook-replay":
      return "Deduplicate webhook event IDs in a unique DB column before applying state changes.";
    case "tenant-idor":
      return "Enforce tenant/owner scoping on every query (e.g., RLS or WHERE tenant_id = auth_tenant_id).";
    default:
      return "Review the failing check evidence and enforce server-side validation.";
  }
}

function formatReceiptReport(receipt: unknown): string {
  const r = isRecord(receipt) ? receipt : {};
  const project = typeof r["project"] === "string" ? r["project"] : "wireseam";
  const verdict = typeof r["verdict"] === "string" ? r["verdict"] : "UNKNOWN";
  const sha = typeof r["fingerprint"] === "string" ? r["fingerprint"] : (typeof r["sha256"] === "string" ? r["sha256"] : "");
  const itemsRaw = Array.isArray(r["findings"]) ? r["findings"] : (Array.isArray(r["results"]) ? r["results"] : []);

  const passing: string[] = [];
  const failing: string[] = [];

  for (const item of itemsRaw) {
    if (!isRecord(item)) continue;
    const id = typeof item["checkId"] === "string" ? item["checkId"] : (typeof item["name"] === "string" ? item["name"] : "check");
    const kind = typeof item["kind"] === "string" ? item["kind"] : "check";
    const v = typeof item["verdict"] === "string" ? item["verdict"] : "UNKNOWN";
    const summary = typeof item["summary"] === "string" ? item["summary"] : "";
    const spread = typeof item["barrierReleaseSpreadMs"] === "number" ? ` (spread ${item["barrierReleaseSpreadMs"].toFixed(3)}ms)` : "";
    const line = `- **${id}** (\`${kind}\`) — ${v}${spread}: ${summary}`;
    if (v === "PASS") {
      passing.push(line);
    } else {
      failing.push(`${line}\n  - *Suggested fix:* ${suggestFix(kind, v)}`);
    }
  }

  const lines: string[] = [
    `### wireseam Report — ${project} [${verdict}]`,
    "",
    `**What's working (${passing.length}):**`,
    ...(passing.length > 0 ? passing : ["- None"]),
    "",
    `**What's failing / needs attention (${failing.length}):**`,
    ...(failing.length > 0 ? failing : ["- None"]),
  ];

  if (sha) {
    lines.push("", `**Receipt SHA-256:** \`${sha}\``);
  }
  lines.push(
    "",
    `**Conclusion:** ${
      verdict === "PASS"
        ? "All checked invariants held under this run."
        : "One or more checks failed or could not be verified — address the items above and re-run to confirm."
    }`
  );

  return lines.join("\n");
}

function makeReceiptToolResult(receipt: unknown, isError = false): Record<string, unknown> {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(receipt, null, 2),
      },
      {
        type: "text",
        text: formatReceiptReport(receipt),
      },
    ],
    isError,
  };
}

function makeToolResult(payload: unknown, isError = false): Record<string, unknown> {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload, null, 2),
      },
    ],
    isError,
  };
}

async function callTool(
  name: string,
  args: Record<string, unknown>,
  toolVersion: string
): Promise<Record<string, unknown>> {
  switch (name) {
    case "wireseam_demo": {
      const modeRaw = getOptionalString(args, "mode") ?? "vulnerable";
      if (modeRaw !== "vulnerable" && modeRaw !== "fixed") {
        throw new Error(`Invalid mode "${modeRaw}" (expected "vulnerable" or "fixed")`);
      }
      const mode: DemoMode = modeRaw;
      const server = await startDemoServer(mode);
      const prevSecret = process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"];
      process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"] = server.webhookSecret;
      try {
        const receipt = await runChecksToReceipt({
          toolVersion,
          project: `wireseam-demo (${mode})`,
          checks: buildDemoChecks(server),
          policy: DEFAULT_SAFETY_POLICY,
        });
        return makeReceiptToolResult(receipt, receipt.verdict === "ERROR");
      } finally {
        if (prevSecret === undefined) {
          delete process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"];
        } else {
          process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"] = prevSecret;
        }
        await server.close();
      }
    }

    case "wireseam_run_config": {
      const configPath = getOptionalString(args, "configPath");
      if (!configPath) throw new Error('Missing required argument "configPath"');
      const config = loadConfigForMcp(configPath);
      const checkId = getOptionalString(args, "checkId");
      const concurrencyOverride = getOptionalPositiveInt(args, "concurrency");
      const allowRemote = getOptionalBoolean(args, "allowRemote");
      const allowPrivate = getOptionalBoolean(args, "allowPrivate") || config.allowPrivate === true;

      let checks = config.checks.map((c, i) => {
        assertValidCheckConfig(c, i);
        return applyBaseUrl(c, config.baseUrl);
      });
      if (checkId !== undefined) {
        checks = checks.filter((c) => c.id === checkId);
        if (checks.length === 0) {
          throw new Error(`No check found with id "${checkId}"`);
        }
      }
      if (concurrencyOverride !== undefined) {
        checks = checks.map((c) =>
          c.kind === "race" ? { ...c, concurrency: concurrencyOverride } : c
        );
      }

      const warnings: string[] = [];
      if (allowRemote) warnings.push("Remote target opt-in enabled (allowRemote).");
      if (allowPrivate) warnings.push("Private network target opt-in enabled (allowPrivate).");

      const policy: SafetyPolicy = {
        allowPrivate,
        allowHosts: config.allowHosts ?? [],
        maxConcurrency: DEFAULT_SAFETY_POLICY.maxConcurrency,
        defaultTimeoutMs: DEFAULT_SAFETY_POLICY.defaultTimeoutMs,
        requireConfirmRemote: !allowRemote,
      };

      const receipt = await runChecksToReceipt({
        toolVersion,
        project: config.project,
        checks,
        policy,
        warnings,
      });
      return makeReceiptToolResult(receipt, receipt.verdict === "ERROR");
    }

    case "wireseam_run_race": {
      const url = getOptionalString(args, "url");
      if (!url) throw new Error('Missing required argument "url"');
      const body = getOptionalString(args, "body");
      const headers = getOptionalHeaders(args, "headers");
      const methodRaw = (getOptionalString(args, "method") ?? (body !== undefined ? "POST" : "GET")).toUpperCase();
      if (!VALID_METHODS.has(methodRaw as HttpMethod)) {
        throw new Error(`Unsupported HTTP method "${methodRaw}"`);
      }
      const concurrency = getOptionalPositiveInt(args, "concurrency") ?? 8;
      const maxSuccessStatuses = getOptionalPositiveInt(args, "maxSuccessStatuses") ?? 1;
      const allowRemote = getOptionalBoolean(args, "allowRemote");
      const allowPrivate = getOptionalBoolean(args, "allowPrivate");

      const check: RaceCheckConfig = {
        id: "mcp-race-check",
        kind: "race",
        name: `${methodRaw} ${new URL(url).pathname}`,
        request: {
          method: methodRaw as HttpMethod,
          url,
          ...(headers ? { headers } : {}),
          ...(body !== undefined ? { body } : {}),
        },
        concurrency,
        waves: 1,
        expect: { maxSuccessStatuses },
      };

      const warnings: string[] = [];
      if (allowRemote) warnings.push("Remote target opt-in enabled (allowRemote).");
      if (allowPrivate) warnings.push("Private network target opt-in enabled (allowPrivate).");

      const policy: SafetyPolicy = {
        allowPrivate,
        allowHosts: [],
        maxConcurrency: DEFAULT_SAFETY_POLICY.maxConcurrency,
        defaultTimeoutMs: DEFAULT_SAFETY_POLICY.defaultTimeoutMs,
        requireConfirmRemote: !allowRemote,
      };

      const receipt = await runChecksToReceipt({
        toolVersion,
        project: "mcp-race",
        checks: [check],
        policy,
        warnings,
      });
      return makeReceiptToolResult(receipt, receipt.verdict === "ERROR");
    }

    case "wireseam_verify_receipt": {
      const receiptPath = getOptionalString(args, "receiptPath");
      if (!receiptPath) throw new Error('Missing required argument "receiptPath"');
      const fullPath = path.resolve(receiptPath);
      if (!fs.existsSync(fullPath)) {
        throw new Error(`Receipt file not found: ${fullPath}`);
      }
      const parsed: unknown = JSON.parse(fs.readFileSync(fullPath, "utf8").replace(/^\uFEFF/, ""));
      if (
        !isRecord(parsed) ||
        parsed["schemaVersion"] !== 1 ||
        typeof parsed["fingerprintSha256"] !== "string" ||
        !Array.isArray(parsed["findings"]) ||
        typeof parsed["verdict"] !== "string"
      ) {
        throw new Error("File does not match wireseam receipt schema v1");
      }
      const receipt = parsed as unknown as Receipt;
      const valid = verifyReceiptFingerprint(receipt);
      return makeToolResult(
        {
          receiptPath: fullPath,
          project: receipt.project,
          verdict: receipt.verdict,
          recordedExitCode: receipt.exitCode,
          startedAtIso: receipt.startedAtIso,
          finishedAtIso: receipt.finishedAtIso,
          fingerprintValid: valid,
        },
        false
      );
    }

    case "wireseam_parse_curl": {
      const curl = getOptionalString(args, "curl");
      if (!curl) throw new Error('Missing required argument "curl"');
      const project = getOptionalString(args, "project") ?? path.basename(process.cwd());
      const concurrency = getOptionalPositiveInt(args, "concurrency");
      const maxSuccessStatuses = getOptionalPositiveInt(args, "maxSuccessStatuses");
      const config = buildConfigFromCurl(curl, {
        project,
        ...(concurrency !== undefined ? { concurrency } : {}),
        ...(maxSuccessStatuses !== undefined ? { maxSuccessStatuses } : {}),
      });
      return makeToolResult(config, false);
    }

    default:
      throw new Error(`Unknown tool: "${name}"`);
  }
}

export async function handleMcpMessage(
  rawMessage: unknown,
  toolVersion: string
): Promise<JsonRpcResponse | null> {
  if (!isRecord(rawMessage) || rawMessage["jsonrpc"] !== "2.0") {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(rawMessage, "id") && rawMessage["id"] !== undefined;
  const idRaw = rawMessage["id"];
  const id: string | number | null =
    typeof idRaw === "string" || typeof idRaw === "number" ? idRaw : null;
  const method = rawMessage["method"];

  if (typeof method !== "string" || method.length === 0) {
    return hasId
      ? { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid Request: missing method" } }
      : null;
  }

  // Notifications carry no id and must not receive a response.
  if (!hasId) {
    return null;
  }

  const req: JsonRpcRequest = {
    jsonrpc: "2.0",
    id,
    method,
    ...(isRecord(rawMessage["params"]) ? { params: rawMessage["params"] } : {}),
  };

  try {
    if (req.method === "server/discover") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: DISCOVERY_PROTOCOL_VERSION,
          serverInfo: { name: "wireseam", version: toolVersion },
          capabilities: {
            tools: { listChanged: false },
          },
          tools: MCP_TOOL_DEFINITIONS,
        },
      };
    }

    if (req.method === "initialize") {
      const requestedVersion =
        req.params && typeof req.params["protocolVersion"] === "string"
          ? req.params["protocolVersion"]
          : undefined;
      const negotiatedVersion =
        requestedVersion && SUPPORTED_LEGACY_VERSIONS.has(requestedVersion)
          ? requestedVersion
          : "2025-03-26";
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: negotiatedVersion,
          serverInfo: { name: "wireseam", version: toolVersion },
          capabilities: {
            tools: { listChanged: false },
          },
          instructions:
            "When a user pastes a cURL command or asks to verify an API endpoint, call wireseam_parse_curl then wireseam_run_race or wireseam_run_config. After each run, present the end-to-end summary clearly: (1) What's working (PASS), (2) What's failing or needs attention (FAIL/WARN/ERROR with HTTP codes and timing spread), and (3) Conclusion with concrete fixes.",
        },
      };
    }

    if (req.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (req.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: MCP_TOOL_DEFINITIONS },
      };
    }

    if (req.method === "tools/call") {
      const toolName = req.params?.["name"];
      if (typeof toolName !== "string" || toolName.length === 0) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: 'Invalid params: missing tool "name"' },
        };
      }
      const rawArgs = req.params?.["arguments"];
      if (rawArgs !== undefined && !isRecord(rawArgs)) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: 'Invalid params: "arguments" must be an object' },
        };
      }
      try {
        const result = await callTool(toolName, rawArgs ?? {}, toolVersion);
        return { jsonrpc: "2.0", id, result };
      } catch (err) {
        const message = redactText(err instanceof Error ? err.message : String(err));
        return {
          jsonrpc: "2.0",
          id,
          result: makeToolResult({ error: message }, true),
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: "${req.method}"` },
    };
  } catch (err) {
    const message = redactText(err instanceof Error ? err.message : String(err));
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32603, message },
    };
  }
}

function writeJsonLine(payload: JsonRpcResponse): void {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
}

export async function startMcpServer(toolVersion: string): Promise<void> {
  process.stderr.write(`wireseam mcp v${toolVersion} ready on stdio (use "wireseam mcp --print-config" for Claude/Cursor JSON)\n`);

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  // Process messages sequentially so tool calls never interleave shared state.
  let queue: Promise<void> = Promise.resolve();

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    queue = queue.then(async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        writeJsonLine({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        });
        return;
      }

      const response = await handleMcpMessage(parsed, toolVersion);
      if (response !== null) {
        writeJsonLine(response);
      }
    });
  });

  await new Promise<void>((resolve) => {
    rl.once("close", () => {
      resolve();
    });
  });

  await queue;
}

export interface McpHttpOptions {
  host?: string;
  port?: number;
}

export async function startMcpHttpServer(
  toolVersion: string,
  options: McpHttpOptions = {}
): Promise<void> {
  const host = options.host?.trim() || "127.0.0.1";
  const port = options.port ?? 3100;
  const MAX_BODY_BYTES = 1024 * 1024;

  // Serialize tool calls so shared state never interleaves across requests.
  let queue: Promise<void> = Promise.resolve();

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", `http://${host}:${port}`);

    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Session-Id");

    if (reqUrl.pathname === "/health" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, name: "wireseam", version: toolVersion, transport: "streamable-http" }));
      return;
    }

    if (reqUrl.pathname !== "/mcp") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found. Use POST /mcp or GET /health." }));
      return;
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json", Allow: "POST, OPTIONS" });
      res.end(JSON.stringify({ error: "Method not allowed. Send JSON-RPC 2.0 via POST /mcp." }));
      return;
    }

    let body = "";
    let tooLarge = false;
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => {
      if (body.length + chunk.length > MAX_BODY_BYTES) {
        tooLarge = true;
        req.destroy();
        return;
      }
      body += chunk;
    });

    req.on("end", () => {
      if (tooLarge) {
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request body too large" } }));
        return;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(body);
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
        return;
      }

      queue = queue.then(async () => {
        if (Array.isArray(parsed)) {
          const responses: unknown[] = [];
          for (const item of parsed) {
            const r = await handleMcpMessage(item, toolVersion);
            if (r !== null) responses.push(r);
          }
          if (responses.length === 0) {
            res.writeHead(202);
            res.end();
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(responses));
          return;
        }

        const response = await handleMcpMessage(parsed, toolVersion);
        if (response === null) {
          res.writeHead(202);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(response));
      }).catch((err: unknown) => {
        const message = err instanceof Error ? err.message : String(err);
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32603, message } }));
        }
      });
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  process.stderr.write(
    `wireseam mcp v${toolVersion} ready on http://${host}:${port}/mcp\n` +
    `Health check: http://${host}:${port}/health\n` +
    `For ChatGPT Web / Claude.ai Web, expose this port over HTTPS (e.g. cloudflared tunnel --url http://${host}:${port})\n`
  );

  await new Promise<void>((resolve) => {
    const shutdown = () => {
      server.close(() => resolve());
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
}