#!/usr/bin/env node
import { execFileSync, spawn } from "node:child_process";
import { createInterface } from "node:readline/promises";
import { assertValidCheckConfig, applyBaseUrl } from "./config.js";
import fs from "node:fs";
import path from "node:path";
import { buildConfigFromCurl } from "./curl-parser.js";
import { buildDemoChecks, startDemoServer } from "./demo/vuln-saas.js";
import type { DemoMode } from "./demo/vuln-saas.js";
import { runRaceCheck } from "./engines/race.js";
import { runTenantIdorCheck } from "./engines/tenant-idor.js";
import { runWebhookReplayCheck } from "./engines/webhook-replay.js";
import { startMcpHttpServer, startMcpServer } from "./mcp/server.js";
import { buildReceipt, verifyReceiptFingerprint, writeReceiptFiles } from "./receipt.js";
import { redactUrl } from "./redaction.js";
import { DEFAULT_SAFETY_POLICY } from "./safety.js";
import { renderReceiptSarif } from "./sarif.js";
import { buildConfigFromHar, buildConfigFromOpenApi, inspectHar } from "./importers.js";
import { H2SinglePacketTransport } from "./transports/http2-single-packet.js";
import type {CheckConfig, Finding, Receipt, SafetyPolicy, WireseamConfig, WorkflowLedgerEntry } from "./types.js";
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
  "--sarif",
  "--url",
  "--port",
  "--host",
  "--out-dir",
  "--out",
  "--from-curl",
  "--from-curl-file",
  "--from-openapi",
  "--from-har",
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

const BOOL_FLAGS = new Set([
  "--allow-private",
  "--allow-remote",
  "--from-clipboard",
  "--help",
  "--no-files",
  "--http",
  "--print-config",
  "--version",
]);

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
        const key = arg.slice(0, eq);
        if (!VALUE_FLAGS.has(key) && !BOOL_FLAGS.has(key)) {
          throw new Error(`Unknown flag "${key}"`);
        }
        flags.set(key, arg.slice(eq + 1));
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
      if (BOOL_FLAGS.has(arg)) {
        flags.set(arg, true);
        continue;
      }
      throw new Error(`Unknown flag "${arg}"`);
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

function loadConfig(filePath: string): WireseamConfig {
  const fullPath = path.resolve(filePath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Config file not found: ${fullPath}\nRun "wireseam init" to generate one.`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(fullPath, "utf8").replace(/^\uFEFF/, ""));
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
  workflowLedger?: WorkflowLedgerEntry[];
}): Promise<number> {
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

  const receipt = buildReceipt({
    toolVersion: params.toolVersion,
    project: params.project,
    startedAtIso,
    finishedAtIso: new Date().toISOString(),
    findings,
    warnings: params.warnings ?? [],
    workflowLedger: params.workflowLedger,
  });

  const noFiles = hasBoolFlag(params.flags, "--no-files");
  let written: { jsonPath: string; htmlPath: string } | undefined;
  if (!noFiles) {
    written = resolveReceiptPaths(params.flags);
    writeReceiptFiles(receipt, written);
  }

  process.stdout.write(renderReceiptOutput(receipt, written));

  const sarifFlag = getStringFlag(params.flags, "--sarif");
  if (sarifFlag) {
    const sarifPath = path.resolve(sarifFlag);
    const sarifDir = path.dirname(sarifPath);
    if (!fs.existsSync(sarifDir)) {
      fs.mkdirSync(sarifDir, { recursive: true });
    }
    fs.writeFileSync(sarifPath, JSON.stringify(renderReceiptSarif(receipt), null, 2) + "\n", "utf8");
    process.stdout.write(`  SARIF    ${sarifPath}\n`);
  }
  process.stdout.write(`\n  NEXT\n`);
  if (written) {
    process.stdout.write(`    Open report   ${written.htmlPath}\n`);
    process.stdout.write(`    Verify hash   wireseam replay ${written.jsonPath}\n`);
  }
  process.stdout.write(`    Your own API  wireseam init --from-clipboard   (or --url <endpoint>)\n\n`);
  return receipt.exitCode;
}

async function handleDemo(flags: Map<string, string | true>, toolVersion: string): Promise<number> {
  const concurrencyRaw = getStringFlag(flags, "--concurrency");
  if (concurrencyRaw !== undefined) {
    parsePositiveInt(concurrencyRaw, "--concurrency");
    throw new Error(`--concurrency is not supported for "wireseam demo" (use "wireseam run" or "wireseam init")`);
  }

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

async function handleRun(flags: Map<string, string | true>, toolVersion: string, positionals: string[] = []): Promise<number> {
  const configPath = getStringFlag(flags, "--config") ?? positionals[0] ?? "wireseam.config.json";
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
    throw new Error(`Receipt file not found: ${target}\nRun "wireseam demo" or "wireseam run" first.`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(target, "utf8").replace(/^\uFEFF/, ""));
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

function readClipboardText(): string {
  try {
    if (process.platform === "win32") {
      return execFileSync("powershell", ["-NoProfile", "-Command", "Get-Clipboard -Raw"], { encoding: "utf8" }).trim();
    }
    if (process.platform === "darwin") {
      return execFileSync("pbpaste", [], { encoding: "utf8" }).trim();
    }
    return execFileSync("xclip", ["-selection", "clipboard", "-o"], { encoding: "utf8" }).trim();
  } catch {
    throw new Error("Could not read clipboard. Save the cURL to a file and use --from-curl-file <path> instead.");
  }
}

function openInBrowser(filePath: string): void {
  const abs = path.resolve(filePath);
  try {
    if (process.platform === "win32") {
      spawn("cmd", ["/c", "start", "", abs], { detached: true, stdio: "ignore" }).unref();
    } else if (process.platform === "darwin") {
      spawn("open", [abs], { detached: true, stdio: "ignore" }).unref();
    } else {
      spawn("xdg-open", [abs], { detached: true, stdio: "ignore" }).unref();
    }
  } catch {
    process.stdout.write(`  Open manually: ${abs}\n`);
  }
}

function normalizeUrlInput(raw: string): string | null {
  const trimmed = raw.trim().replace(/^["']|["']$/g, "");
  if (!trimmed || /\s/.test(trimmed)) return null;
  const candidate = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : /^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#].*)?$/i.test(trimmed) || /^localhost(:\d+)?([/:?#].*)?$/i.test(trimmed)
      ? `https://${trimmed}`
      : null;
  if (!candidate) return null;
  try {
    const u = new URL(candidate);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.toString();
  } catch {
    return null;
  }
}

async function promptOpenHtml(
  rl: ReturnType<typeof createInterface>,
  flags: Map<string, string | true>
): Promise<void> {
  if (hasBoolFlag(flags, "--no-files")) return;
  const { htmlPath } = resolveReceiptPaths(flags);
  if (!fs.existsSync(htmlPath)) return;
  const openAns = (await rl.question("  Open full HTML report in browser? [Y/n] ")).trim().toLowerCase();
  if (openAns === "" || openAns === "y" || openAns === "yes") {
    openInBrowser(htmlPath);
  }
}

async function handleInteractive(
  toolVersion: string,
  flags: Map<string, string | true>
): Promise<number> {
  process.stdout.write(renderWelcomeScreen(toolVersion));
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    let rawInput = "";
    let inputKind: "curl" | "har" | "url" | null = null;
    let clip = "";
    try {
      clip = readClipboardText();
    } catch {
      clip = "";
    }
    if (/^\s*curl\b/i.test(clip)) {
      const useClip = (await rl.question("\n  Found a cURL command on your clipboard. Run checks? [Y/n] "))
        .trim()
        .toLowerCase();
      if (useClip === "" || useClip === "y" || useClip === "yes") {
        rawInput = clip;
        inputKind = "curl";
      }
    }

    if (!inputKind) {
      process.stdout.write("\n  CHOOSE ONE\n");
      process.stdout.write("    1  or  demo          Run vulnerable demo (catches all 3 bugs)\n");
      process.stdout.write("    2  or  demo fixed    Run fixed demo (all 3 pass)\n");
      process.stdout.write("    <url>                Quick check a URL (e.g. api.example.com)\n");
      process.stdout.write("    <cURL / .har path>   Paste a cURL or drag-and-drop a .har file\n");
      process.stdout.write("    exit                 Quit\n\n");

      while (!inputKind) {
        const line = await rl.question("  wireseam> ");
        const trimmed = line.trim();
        const lower = trimmed.toLowerCase();

        if (trimmed === "" || lower === "exit" || lower === "quit" || lower === "q") {
          process.stdout.write("  Bye.\n");
          return 0;
        }
        if (lower === "1" || lower === "demo" || lower === "wireseam demo" || lower.includes("demo --mode vulnerable")) {
          const demoFlags = new Map(flags);
          demoFlags.set("--mode", "vulnerable");
          const code = await handleDemo(demoFlags, toolVersion);
          await promptOpenHtml(rl, demoFlags);
          return code;
        }
        if (lower === "2" || lower === "demo fixed" || lower === "fixed" || lower.includes("demo --mode fixed")) {
          const demoFlags = new Map(flags);
          demoFlags.set("--mode", "fixed");
          const code = await handleDemo(demoFlags, toolVersion);
          await promptOpenHtml(rl, demoFlags);
          return code;
        }
        if (lower === "help" || lower === "wireseam help") {
          process.stdout.write(renderUsageFlags());
          continue;
        }

        const unquoted = trimmed.replace(/^&\s*/, "").replace(/^["']|["']$/g, "");
        if (/\.har$/i.test(unquoted)) {
          if (!fs.existsSync(unquoted)) {
            process.stdout.write(`  HAR file not found: ${unquoted}\n`);
            continue;
          }
          rawInput = unquoted;
          inputKind = "har";
          break;
        }
        if (/^curl\b/i.test(trimmed)) {
          const parts = [line];
          let current = line;
          while (/[\\^`]\s*$/.test(current)) {
            const next = await rl.question("      ... ");
            parts.push(next);
            current = next;
            if (next.trim() === "") break;
          }
          rawInput = parts.join("\n");
          inputKind = "curl";
          break;
        }

        const normalizedUrl = normalizeUrlInput(trimmed);
        if (normalizedUrl) {
          rawInput = normalizedUrl;
          inputKind = "url";
          break;
        }

        process.stdout.write(
          `  Not sure what "${trimmed}" is. Try: 1 (demo), a URL (like api.example.com), a cURL, a .har path, or exit.\n`
        );
      }
    }

    const project = getStringFlag(flags, "--project") ?? path.basename(process.cwd());
    let config: WireseamConfig;
    let workflowLedger: WorkflowLedgerEntry[] | undefined;
    if (inputKind === "har") {
      const inspected = inspectHar(fs.readFileSync(path.resolve(rawInput), "utf8"), {
        project,
        keepRawHeaders: true,
      });
      config = inspected.config;
      workflowLedger = [
        ...inspected.ledger,
        {
          method: "WEBHOOK",
          target: "webhook-replay",
          status: "MANUAL",
          reason: "Requires server HMAC signing secret in wireseam.config.json",
        },
        {
          method: "IDOR",
          target: "tenant-idor",
          status: "MANUAL",
          reason: "Requires two test account tokens and a Tenant A canary value",
        },
      ];
    } else if (inputKind === "url") {
      config = buildConfigFromCurl(`curl -X GET "${rawInput}"`, { project });
    } else {
      config = buildConfigFromCurl(rawInput, { project });
    }

    const checks = config.checks.map((c) => applyBaseUrl(c, config.baseUrl));
    const hasRemote = checks.some((c) => {
      const rawUrl = c.kind === "race" ? c.request?.url : (c as { url?: string }).url;
      if (!rawUrl) return false;
      try {
        const h = new URL(rawUrl).hostname;
        return h !== "127.0.0.1" && h !== "localhost" && h !== "::1";
      } catch {
        return false;
      }
    });

    let allowRemote = hasBoolFlag(flags, "--allow-remote");
    if (hasRemote && !allowRemote) {
      const ok = (
        await rl.question("\n  Target is a remote URL. Only test staging/accounts you own. Continue? [y/N] ")
      )
        .trim()
        .toLowerCase();
      if (ok !== "y" && ok !== "yes") {
        process.stdout.write("  Cancelled.\n");
        return 0;
      }
      allowRemote = true;
    }

    const policy: SafetyPolicy = {
      allowPrivate: hasBoolFlag(flags, "--allow-private"),
      allowHosts: config.allowHosts ?? [],
      maxConcurrency: DEFAULT_SAFETY_POLICY.maxConcurrency,
      defaultTimeoutMs: DEFAULT_SAFETY_POLICY.defaultTimeoutMs,
      requireConfirmRemote: !allowRemote,
    };

    const warnings: string[] = [];
    if (allowRemote) {
      warnings.push("Remote target confirmed interactively.");
    }
    if (inputKind === "har") {
      const missingAuth = checks.some((c) => {
        if (c.kind !== "race") return false;
        const keys = Object.keys(c.request.headers ?? {}).map((k) => k.toLowerCase());
        return keys.includes("apikey") && !keys.includes("authorization");
      });
      if (missingAuth) {
        warnings.push(
          "HAR contains apikey but no Authorization header (Chrome/Edge often strips it on export). If you see HTTP 401, use Copy as cURL in DevTools instead."
        );
      }
      warnings.push(
        "Note: HAR files can only run race checks on mutating routes. Configure webhook-replay (signing secret) and tenant-idor (two test accounts) in wireseam.config.json."
      );
    }

    const exitCode = await executeChecks({
      project: config.project,
      checks,
      policy,
      toolVersion,
      flags,
      warnings,
      workflowLedger,
    });

    await promptOpenHtml(rl, flags);
    return exitCode;
  } finally {
    rl.close();
  }
}

function redactHeaderValue(name: string, value: string): string {
  const lower = name.toLowerCase();
  if (lower === "authorization") {
    const scheme = value.trim().split(/\s+/)[0];
    return scheme && scheme.toLowerCase() === "bearer" ? "Bearer ${API_TOKEN}" : "${API_TOKEN}";
  }
  if (lower === "cookie") return "${API_COOKIE}";
  if (lower === "x-api-key" || lower === "apikey") return "${API_KEY}";
  return value;
}

function handleInit(flags: Map<string, string | true>): number {
  const fromClipboard = flags.get("--from-clipboard") === true;
  const directUrlRaw = getStringFlag(flags, "--url");
  const curlRaw = getStringFlag(flags, "--from-curl");
  const curlFile = getStringFlag(flags, "--from-curl-file");
  const openapiFile = getStringFlag(flags, "--from-openapi");
  const harFile = getStringFlag(flags, "--from-har");

  const sourceFlags = [fromClipboard, Boolean(directUrlRaw), Boolean(curlRaw), Boolean(curlFile), Boolean(openapiFile), Boolean(harFile)].filter(Boolean);
  if (sourceFlags.length === 0) {
    throw new Error(
      'Provide one of:\n' +
      '  wireseam init --from-clipboard      (copy as cURL in DevTools/Postman first)\n' +
      '  wireseam init --url <endpoint>      (quick starter config for a direct URL)\n' +
      '  wireseam init --from-curl-file <p>  (read cURL from a text file)\n' +
      '  wireseam init --from-openapi <p>    (import an OpenAPI spec)\n' +
      '  wireseam init --from-har <p>        (import a browser HAR export)'
    );
  }
  if (sourceFlags.length > 1) {
    throw new Error("Use only one input source flag at a time");
  }

  let curlInline = curlRaw;
  if (fromClipboard) {
    const clip = readClipboardText();
    if (!clip) {
      throw new Error("Clipboard is empty. Copy a cURL command from DevTools or Postman first.");
    }
    curlInline = clip;
  } else if (directUrlRaw) {
    const cleanUrl = directUrlRaw.trim().replace(/^<|>$/g, "").trim();
    if (!cleanUrl) {
      throw new Error("URL cannot be empty.");
    }
    try {
      const u = new URL(cleanUrl);
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        throw new Error("unsupported protocol");
      }
    } catch {
      throw new Error(`Invalid --url "${cleanUrl}" (expected http:// or https:// URL)`);
    }
    curlInline = `curl -X GET "${cleanUrl}" -H "Authorization: Bearer \${API_TOKEN}"`;
  }

  const outPath = path.resolve(getStringFlag(flags, "--out") ?? "wireseam.config.json");
  const project = getStringFlag(flags, "--project") ?? path.basename(process.cwd());
  const checkId = getStringFlag(flags, "--id");
  const checkName = getStringFlag(flags, "--name");
  const concurrencyRaw = getStringFlag(flags, "--concurrency");
  const maxSuccessRaw = getStringFlag(flags, "--max-success");
  const concurrency = concurrencyRaw !== undefined ? parsePositiveInt(concurrencyRaw, "--concurrency") : undefined;
  const maxSuccessStatuses = maxSuccessRaw !== undefined ? parsePositiveInt(maxSuccessRaw, "--max-success") : undefined;

  let config: WireseamConfig;
  if (openapiFile) {
    const raw = fs.readFileSync(path.resolve(openapiFile), "utf8");
    config = buildConfigFromOpenApi(raw, {
      project,
      ...(concurrency !== undefined ? { concurrency } : {}),
      ...(maxSuccessStatuses !== undefined ? { maxSuccessStatuses } : {}),
    });
  } else if (harFile) {
    const raw = fs.readFileSync(path.resolve(harFile), "utf8");
    config = buildConfigFromHar(raw, {
      project,
      ...(concurrency !== undefined ? { concurrency } : {}),
      ...(maxSuccessStatuses !== undefined ? { maxSuccessStatuses } : {}),
    });
  } else {
    const rawCurl = curlFile ? fs.readFileSync(path.resolve(curlFile), "utf8").replace(/^\uFEFF/, "") : (curlInline ?? "");
    config = buildConfigFromCurl(rawCurl, {
      project,
      ...(checkId ? { checkId } : {}),
      ...(checkName ? { checkName } : {}),
      ...(concurrency !== undefined ? { concurrency } : {}),
      ...(maxSuccessStatuses !== undefined ? { maxSuccessStatuses } : {}),
    });
  }

  const outDir = path.dirname(outPath);
  if (!fs.existsSync(outDir)) {
    fs.mkdirSync(outDir, { recursive: true });
  }
  for (const check of config.checks) {
    if ("request" in check && check.request && check.request.headers) {
      for (const [k, v] of Object.entries(check.request.headers)) {
        if (typeof v === "string") {
          check.request.headers[k] = redactHeaderValue(k, v);
        }
      }
    }
  }
  const redactedJson = `${JSON.stringify(config, null, 2)}\n`;
  fs.writeFileSync(outPath, redactedJson, { encoding: "utf8" });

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
    if (process.stdin.isTTY && process.stdout.isTTY) {
      return handleInteractive(toolVersion, parsed.flags);
    }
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
      return handleRun(parsed.flags, toolVersion, parsed.positionals);
    case "replay":
      return handleReplay(parsed.positionals);
    case "init":
      return handleInit(parsed.flags);
    case "mcp": {
      if (parsed.flags.get("--print-config") === true) {
        const cfg = {
          mcpServers: {
            wireseam: {
              command: "wireseam",
              args: ["mcp"],
            },
          },
        };
        process.stdout.write(`${JSON.stringify(cfg, null, 2)}\n`);
        process.stderr.write(
          "\nAdd the JSON above to:\n" +
          "  Claude Desktop (Windows): %APPDATA%\\Claude\\claude_desktop_config.json\n" +
          "  Claude Desktop (macOS):   ~/Library/Application Support/Claude/claude_desktop_config.json\n" +
          "  Cursor / Windsurf:        .cursor/mcp.json\n" +
          "  ChatGPT Web / Claude Web: run `wireseam mcp --http --port 3100` behind an HTTPS tunnel\n\n"
        );
        return 0;
      }
      if (parsed.flags.get("--http") === true) {
        const portRaw = getStringFlag(parsed.flags, "--port");
        const host = getStringFlag(parsed.flags, "--host") ?? "127.0.0.1";
        let port = 3100;
        if (portRaw !== undefined) {
          port = Number(portRaw);
          if (!Number.isInteger(port) || port < 1 || port > 65535) {
            throw new Error(`Invalid --port "${portRaw}" (must be 1-65535)`);
          }
        }
        await startMcpHttpServer(toolVersion, { host, port });
        return 0;
      }
      await startMcpServer(toolVersion);
      return 0;
    }
    default: {
      const cmd = parsed.command.toLowerCase();
      const typoMap: Record<string, string> = {
        inti: "init",
        inint: "init",
        dmeo: "demo",
        deom: "demo",
        rnu: "run",
        repaly: "replay",
        replat: "replay",
        hlep: "help",
        mp: "mcp",
        mpc: "mcp",
      };
      const suggestion = typoMap[cmd];
      process.stderr.write(`wireseam error: unknown command "${parsed.command}"\n`);
      if (suggestion) {
        process.stderr.write(`Did you mean "wireseam ${suggestion}"?\n`);
      }
      process.stderr.write("Run \"wireseam help\" for available commands.\n");
      return 2;
    }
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
