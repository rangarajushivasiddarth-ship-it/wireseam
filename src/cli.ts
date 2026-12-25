#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { buildConfigFromCurl } from "./curl-parser.js";
import { buildDemoChecks, startDemoServer } from "./demo/vuln-saas.js";
import type { DemoMode } from "./demo/vuln-saas.js";
import { runRaceCheck } from "./engines/race.js";
import { runTenantIdorCheck } from "./engines/tenant-idor.js";
import { runWebhookReplayCheck } from "./engines/webhook-replay.js";
import { startMcpServer } from "./mcp/server.js";
import { buildReceipt, verifyReceiptFingerprint, writeReceiptFiles } from "./receipt.js";
import { redactUrl } from "./redaction.js";
import { DEFAULT_SAFETY_POLICY } from "./safety.js";
import { H1LastByteTransport } from "./transports/raw-http.js";
import type { CheckConfig, Finding, Receipt, SafetyPolicy, WireseamConfig } from "./types.js";
import {
  renderReceiptOutput,
  renderReplayOutput,
  renderUsageFlags,
  renderWelcomeScreen,
} from "./ui.js";

const VALID_KINDS = new Set(["race", "webhook-replay", "tenant-idor"]);

const VALUE_FLAGS = new Set([
  "--mode",
  "--config",
  "--check",
  "--concurrency",
  "--max-concurrency",
  "--json",
  "--html",
  "--out-dir",
  "--out",
  "--from-curl",
  "--from-curl-file",
  "--project",
  "--id",
  "--name",
  "--max-success",
]);

interface ParsedArgs {
  command: string | undefined;
  positionals: string[];
  flags: Map<string, string | true>;
}

function readToolVersion(): string {
  try {
    const raw = fs.readFileSync(new URL("../package.json", import.meta.url), "utf8");
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === "string" ? parsed.version : "0.1.0";
  } catch {
    return "0.1.0";
  }
}

function parseArgs(argv: string[]): ParsedArgs {
  const flags = new Map<string, string | true>();
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;

    if (arg === "--") {
      for (let j = i + 1; j < argv.length; j++) {
        const rest = argv[j];
        if (rest !== undefined) positionals.push(rest);
      }
      break;
    }

    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags.set(arg.slice(0, eq), arg.slice(eq + 1));
        continue;
      }
      if (VALUE_FLAGS.has(arg)) {
        const next = argv[i + 1];
        if (next === undefined) {
          throw new Error(`Missing value for flag "${arg}"`);
        }
        flags.set(arg, next);
        i += 1;
        continue;
      }
      flags.set(arg, true);
      continue;
    }

    if (arg === "-h" || arg === "-v") {
      flags.set(arg, true);
      continue;
    }

    positionals.push(arg);
  }

  return {
    command: positionals[0],
    positionals: positionals.slice(1),
    flags,
  };
}

function getStringFlag(flags: Map<string, string | true>, key: string): string | undefined {
  const val = flags.get(key);
  return typeof val === "string" ? val : undefined;
}

function hasBoolFlag(flags: Map<string, string | true>, key: string): boolean {
  return flags.get(key) === true;
}

function parsePositiveInt(raw: string, flagName: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid integer for ${flagName}: "${raw}"`);
  }
  const n = Number.parseInt(raw, 10);
  if (n < 1) {
    throw new Error(`${flagName} must be >= 1`);
  }
  return n;
}

function resolveReceiptPaths(flags: Map<string, string | true>): {
  jsonPath: string;
  htmlPath: string;
} {
  const outDir = getStringFlag(flags, "--out-dir") ?? ".";
  const jsonFlag = getStringFlag(flags, "--json");
  const htmlFlag = getStringFlag(flags, "--html");
  return {
    jsonPath: path.resolve(jsonFlag ?? path.join(outDir, "wireseam-receipt.json")),
    htmlPath: path.resolve(htmlFlag ?? path.join(outDir, "wireseam-report.html")),
  };
}

function assertValidCheckConfig(check: unknown, index: number): void {
  const label = `checks[${index}]`;
  if (check === null || typeof check !== "object" || Array.isArray(check)) {
    throw new Error(`${label} must be a JSON object`);
  }
  const c = check as Record<string, unknown>;
  const isNonEmptyStr = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;
  const isObj = (v: unknown): v is Record<string, unknown> =>
    v !== null && typeof v === "object" && !Array.isArray(v);
  const isStrMap = (v: unknown): boolean =>
    isObj(v) && Object.values(v).every((x) => typeof x === "string");

  if (!isNonEmptyStr(c["id"])) {
    throw new Error(`${label}.id must be a non-empty string`);
  }
  const kind = c["kind"];
  if (kind !== "race" && kind !== "webhook-replay" && kind !== "tenant-idor") {
    throw new Error(`${label}.kind must be "race", "webhook-replay", or "tenant-idor"`);
  }

  if (kind === "race") {
    if (!isObj(c["request"]) || !isNonEmptyStr(c["request"]["url"])) {
      throw new Error(`${label} (race) requires request.url as a non-empty string`);
    }
    if (typeof c["concurrency"] !== "number" || !Number.isFinite(c["concurrency"]) || c["concurrency"] < 1) {
      throw new Error(`${label} (race) requires concurrency >= 1`);
    }
    if (c["waves"] !== undefined && (typeof c["waves"] !== "number" || !Number.isFinite(c["waves"]) || c["waves"] < 1)) {
      throw new Error(`${label} (race) waves must be a number >= 1`);
    }
    if (c["beforeWave"] !== undefined && (!isObj(c["beforeWave"]) || !isNonEmptyStr(c["beforeWave"]["url"]))) {
      throw new Error(`${label} (race) beforeWave.url must be a non-empty string`);
    }
    if (c["afterWave"] !== undefined && (!isObj(c["afterWave"]) || !isNonEmptyStr(c["afterWave"]["url"]))) {
      throw new Error(`${label} (race) afterWave.url must be a non-empty string`);
    }
    if (c["expect"] !== undefined && !isObj(c["expect"])) {
      throw new Error(`${label} (race) expect must be a JSON object`);
    }
    return;
  }

  if (kind === "webhook-replay") {
    if (!isNonEmptyStr(c["url"])) {
      throw new Error(`${label} (webhook-replay) requires top-level "url" as a non-empty string (not request.url)`);
    }
    if (!isNonEmptyStr(c["secretEnvVar"])) {
      throw new Error(`${label} (webhook-replay) requires "secretEnvVar" as a non-empty string`);
    }
    if (!isNonEmptyStr(c["signatureHeader"])) {
      throw new Error(`${label} (webhook-replay) requires "signatureHeader" as a non-empty string`);
    }
    if (!Array.isArray(c["payloads"]) || c["payloads"].length === 0) {
      throw new Error(`${label} (webhook-replay) requires a non-empty "payloads" array`);
    }
    for (let j = 0; j < c["payloads"].length; j++) {
      const p = c["payloads"][j];
      if (!isObj(p) || !isNonEmptyStr(p["label"]) || typeof p["body"] !== "string") {
        throw new Error(`${label}.payloads[${j}] requires non-empty string "label" and string "body"`);
      }
    }
    return;
  }

  if (!isObj(c["request"]) || !isNonEmptyStr(c["request"]["url"])) {
    throw new Error(`${label} (tenant-idor) requires request.url as a non-empty string`);
  }
  if (!isStrMap(c["tenantAHeaders"]) || !isStrMap(c["tenantBHeaders"])) {
    throw new Error(`${label} (tenant-idor) requires tenantAHeaders and tenantBHeaders string maps`);
  }
  if (!Array.isArray(c["canaryStrings"]) || !c["canaryStrings"].every((s) => typeof s === "string")) {
    throw new Error(`${label} (tenant-idor) requires canaryStrings as an array of strings`);
  }
}

function resolveWithBase(rawUrl: string, baseUrl: string | undefined): string {
  if (baseUrl && typeof rawUrl === "string" && rawUrl.startsWith("/")) {
    return new URL(rawUrl, baseUrl).toString();
  }
  return rawUrl;
}

function applyBaseUrl(check: CheckConfig, baseUrl: string | undefined): CheckConfig {
  if (!baseUrl) return check;
  if (check.kind === "race") {
    return {
      ...check,
      request: { ...check.request, url: resolveWithBase(check.request.url, baseUrl) },
      ...(check.beforeWave
        ? { beforeWave: { ...check.beforeWave, url: resolveWithBase(check.beforeWave.url, baseUrl) } }
        : {}),
      ...(check.afterWave
        ? { afterWave: { ...check.afterWave, url: resolveWithBase(check.afterWave.url, baseUrl) } }
        : {}),
    };
  }
  if (check.kind === "webhook-replay") {
    return { ...check, url: resolveWithBase(check.url, baseUrl) };
  }
  return {
    ...check,
    request: { ...check.request, url: resolveWithBase(check.request.url, baseUrl) },
  };
}

function loadConfig(filePath: string): WireseamConfig {
  const fullPath = path.resolve(filePath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Config file not found: ${fullPath}`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(fullPath, "utf8"));
  } catch (err) {
    throw new Error(`Invalid JSON in ${fullPath}: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Config must be a JSON object: ${fullPath}`);
  }
  const obj = raw as Record<string, unknown>;
  if (obj["schemaVersion"] !== 1) {
    throw new Error(`Unsupported schemaVersion (expected 1) in ${fullPath}`);
  }
  if (typeof obj["project"] !== "string" || obj["project"].trim().length === 0) {
    throw new Error(`Config "project" must be a non-empty string`);
  }
  if (!Array.isArray(obj["checks"]) || obj["checks"].length === 0) {
    throw new Error(`Config "checks" must be a non-empty array`);
  }
  for (let i = 0; i < obj["checks"].length; i++) {
    assertValidCheckConfig(obj["checks"][i], i);
  }

  for (const item of obj["checks"]) {
    if (item === null || typeof item !== "object") {
      throw new Error("Each check entry must be an object");
    }
    const c = item as Record<string, unknown>;
    if (typeof c["id"] !== "string" || typeof c["name"] !== "string") {
      throw new Error("Each check must have string id and name fields");
    }
    if (typeof c["kind"] !== "string" || !VALID_KINDS.has(c["kind"])) {
      throw new Error(`Unsupported check kind: "${String(c["kind"])}"`);
    }
  }

  return raw as WireseamConfig;
}

async function executeChecks(params: {
  project: string;
  checks: CheckConfig[];
  policy: SafetyPolicy;
  toolVersion: string;
  flags: Map<string, string | true>;
  warnings?: string[];
}): Promise<number> {
  const transport = new H1LastByteTransport();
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

  const receipt = buildReceipt({
    toolVersion: params.toolVersion,
    project: params.project,
    startedAtIso,
    finishedAtIso: new Date().toISOString(),
    findings,
    warnings: params.warnings ?? [],
  });

  const noFiles = hasBoolFlag(params.flags, "--no-files");
  let written: { jsonPath: string; htmlPath: string } | undefined;
  if (!noFiles) {
    written = resolveReceiptPaths(params.flags);
    writeReceiptFiles(receipt, written);
  }

  process.stdout.write(renderReceiptOutput(receipt, written));
  return receipt.exitCode;
}

async function handleDemo(flags: Map<string, string | true>, toolVersion: string): Promise<number> {
  const modeRaw = getStringFlag(flags, "--mode") ?? "vulnerable";
  if (modeRaw !== "vulnerable" && modeRaw !== "fixed") {
    throw new Error(`Invalid --mode "${modeRaw}" (expected "vulnerable" or "fixed")`);
  }
  const mode: DemoMode = modeRaw;

  const server = await startDemoServer(mode);
  const prevSecret = process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"];
  process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"] = server.webhookSecret;

  try {
    const checks = buildDemoChecks(server);
    return await executeChecks({
      project: `wireseam-demo (${mode})`,
      checks,
      policy: DEFAULT_SAFETY_POLICY,
      toolVersion,
      flags,
    });
  } finally {
    if (prevSecret === undefined) {
      delete process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"];
    } else {
      process.env["WIRESEAM_DEMO_WEBHOOK_SECRET"] = prevSecret;
    }
    await server.close();
  }
}

async function handleRun(flags: Map<string, string | true>, toolVersion: string): Promise<number> {
  const configPath = getStringFlag(flags, "--config") ?? "wireseam.config.json";
  const config = loadConfig(configPath);
  const checkFilter = getStringFlag(flags, "--check");
  const concurrencyRaw = getStringFlag(flags, "--concurrency");
  const maxConcurrencyRaw = getStringFlag(flags, "--max-concurrency");
  const concurrencyOverride =
    concurrencyRaw !== undefined ? parsePositiveInt(concurrencyRaw, "--concurrency") : undefined;
  const maxConcurrency =
    maxConcurrencyRaw !== undefined
      ? parsePositiveInt(maxConcurrencyRaw, "--max-concurrency")
      : DEFAULT_SAFETY_POLICY.maxConcurrency;

  let checks = config.checks.map((c) => applyBaseUrl(c, config.baseUrl));
  if (checkFilter !== undefined) {
    checks = checks.filter((c) => c.id === checkFilter);
    if (checks.length === 0) {
      throw new Error(`No check found with id "${checkFilter}"`);
    }
  }
  if (concurrencyOverride !== undefined) {
    checks = checks.map((c) => (c.kind === "race" ? { ...c, concurrency: concurrencyOverride } : c));
  }

  const allowPrivate = hasBoolFlag(flags, "--allow-private") || config.allowPrivate === true;
  const allowRemote = hasBoolFlag(flags, "--allow-remote");
  const warnings: string[] = [];
  if (allowRemote) {
    warnings.push("Remote target opt-in enabled (--allow-remote).");
  }
  if (allowPrivate) {
    warnings.push("Private network target opt-in enabled (allowPrivate).");
  }

  const policy: SafetyPolicy = {
    allowPrivate,
    allowHosts: config.allowHosts ?? [],
    maxConcurrency,
    defaultTimeoutMs: DEFAULT_SAFETY_POLICY.defaultTimeoutMs,
    requireConfirmRemote: !allowRemote,
  };

  return executeChecks({
    project: config.project,
    checks,
    policy,
    toolVersion,
    flags,
    warnings,
  });
}

function handleReplay(positionals: string[]): number {
  const target = path.resolve(positionals[0] ?? "wireseam-receipt.json");
  if (!fs.existsSync(target)) {
    throw new Error(`Receipt file not found: ${target}`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(target, "utf8"));
  } catch (err) {
    throw new Error(`Invalid receipt JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Receipt must be a JSON object");
  }
  const obj = raw as Record<string, unknown>;
  if (
    obj["schemaVersion"] !== 1 ||
    typeof obj["fingerprintSha256"] !== "string" ||
    !Array.isArray(obj["findings"]) ||
    typeof obj["verdict"] !== "string"
  ) {
    throw new Error("File does not match wireseam receipt schema v1");
  }

  const receipt = raw as Receipt;
  const valid = verifyReceiptFingerprint(receipt);
  process.stdout.write(renderReplayOutput({ target, receipt, valid }));
  return valid ? 0 : 1;
}

function handleInit(flags: Map<string, string | true>): number {
  const curlInline = getStringFlag(flags, "--from-curl");
  const curlFile = getStringFlag(flags, "--from-curl-file");
  if (!curlInline && !curlFile) {
    throw new Error('Provide --from-curl "<command>" or --from-curl-file <path>');
  }
  if (curlInline && curlFile) {
    throw new Error("Use either --from-curl or --from-curl-file, not both");
  }

  const rawCurl = curlFile ? fs.readFileSync(path.resolve(curlFile), "utf8") : (curlInline ?? "");
  const outPath = path.resolve(getStringFlag(flags, "--out") ?? "wireseam.config.json");
  const project = getStringFlag(flags, "--project") ?? path.basename(process.cwd());
  const checkId = getStringFlag(flags, "--id");
  const checkName = getStringFlag(flags, "--name");
  const concurrencyRaw = getStringFlag(flags, "--concurrency");
  const maxSuccessRaw = getStringFlag(flags, "--max-success");

  const config = buildConfigFromCurl(rawCurl, {
    project,
    ...(checkId ? { checkId } : {}),
    ...(checkName ? { checkName } : {}),
    ...(concurrencyRaw !== undefined
      ? { concurrency: parsePositiveInt(concurrencyRaw, "--concurrency") }
      : {}),
    ...(maxSuccessRaw !== undefined
      ? { maxSuccessStatuses: parsePositiveInt(maxSuccessRaw, "--max-success") }
      : {}),
  });

  const jsonContent = `${JSON.stringify(config, null, 2).replaceAll("\r\n", "\n")}\n`;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, jsonContent, { encoding: "utf8" });

  const firstCheck = config.checks[0];
  const targetDisplay =
    firstCheck && firstCheck.kind === "race"
      ? `${firstCheck.request.method} ${redactUrl(firstCheck.request.url)}`
      : "check";
  process.stdout.write(`wrote ${outPath}\n`);
  process.stdout.write(`check: ${targetDisplay}\n`);
  process.stdout.write(
    "note: review generated headers and avoid committing live auth tokens or cookies.\n"
  );
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const toolVersion = readToolVersion();
  const parsed = parseArgs(argv);

  if (hasBoolFlag(parsed.flags, "--version") || hasBoolFlag(parsed.flags, "-v")) {
    process.stdout.write(`wireseam ${toolVersion}\n`);
    return 0;
  }

  if (!parsed.command) {
    process.stdout.write(renderWelcomeScreen(toolVersion));
    return 0;
  }

  if (
    parsed.command === "help" ||
    hasBoolFlag(parsed.flags, "--help") ||
    hasBoolFlag(parsed.flags, "-h")
  ) {
    process.stdout.write(renderWelcomeScreen(toolVersion));
    process.stdout.write(renderUsageFlags());
    return 0;
  }

  switch (parsed.command) {
    case "demo":
      return handleDemo(parsed.flags, toolVersion);
    case "run":
      return handleRun(parsed.flags, toolVersion);
    case "replay":
      return handleReplay(parsed.positionals);
    case "init":
      return handleInit(parsed.flags);
    case "mcp":
      await startMcpServer(toolVersion);
      return 0;
    default:
      process.stderr.write(`wireseam error: unknown command "${parsed.command}"\n`);
      process.stderr.write("Run \"wireseam help\" for available commands.\n");
      return 2;
  }
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`wireseam error: ${message}\n`);
    process.exitCode = 2;
  });
