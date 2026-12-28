import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { redactHeaders, redactText } from "./redaction.js";
import type { ExitCode, Finding, Receipt, Verdict, WorkflowLedgerEntry } from "./types.js";

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalize(item));
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry === undefined) continue;
      sorted[key] = canonicalize(entry);
    }
    return sorted;
  }
  return value;
}

export function computeReceiptFingerprint(receiptWithoutHash: Omit<Receipt, "fingerprintSha256">): string {
  const payload = JSON.stringify(canonicalize(receiptWithoutHash));
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

export function verifyReceiptFingerprint(receipt: Receipt): boolean {
  const { fingerprintSha256, ...rest } = receipt;
  if (!/^[0-9a-f]{64}$/.test(fingerprintSha256)) return false;
  const expected = computeReceiptFingerprint(rest);
  return crypto.timingSafeEqual(
    Buffer.from(fingerprintSha256, "hex"),
    Buffer.from(expected, "hex")
  );
}

export function determineVerdictAndExitCode(findings: Finding[]): {
  verdict: Verdict;
  exitCode: ExitCode;
} {
  if (findings.length === 0) {
    return { verdict: "ERROR", exitCode: 2 };
  }
  if (findings.some((f) => f.verdict === "FAIL")) {
    return { verdict: "FAIL", exitCode: 1 };
  }
  if (findings.some((f) => f.verdict === "ERROR")) {
    return { verdict: "ERROR", exitCode: 2 };
  }
  if (findings.some((f) => f.verdict === "WARN")) {
    // Exit 2 prevents unverified checks (e.g. bad auth or missing canary) from passing CI silently.
    return { verdict: "WARN", exitCode: 2 };
  }
  return { verdict: "PASS", exitCode: 0 };
}

function sanitizeFinding(finding: Finding): Finding {
  const cleanSample = finding.redactedSample
    ? {
        requestHeaders: redactHeaders(finding.redactedSample.requestHeaders),
        responseHeaders: redactHeaders(finding.redactedSample.responseHeaders),
        bodySnippet: redactText(finding.redactedSample.bodySnippet),
      }
    : undefined;

  return {
    ...finding,
    summary: redactText(finding.summary),
    evidence: finding.evidence.map((line) => redactText(line)),
    ...(cleanSample ? { redactedSample: cleanSample } : {}),
  };
}

export function buildReceipt(params: {
  toolVersion: string;
  project: string;
  startedAtIso: string;
  finishedAtIso: string;
  findings: Finding[];
  warnings?: string[];
  workflowLedger?: WorkflowLedgerEntry[];
}): Receipt {
  const sanitizedFindings = params.findings.map(sanitizeFinding);
  const { verdict, exitCode } = determineVerdictAndExitCode(sanitizedFindings);
  const cleanWarnings = (params.warnings ?? []).map((w) => redactText(w));
  const cleanLedger =
    params.workflowLedger && params.workflowLedger.length > 0
      ? params.workflowLedger.map((entry) => ({
          ...entry,
          target: redactText(entry.target),
          reason: redactText(entry.reason),
        }))
      : undefined;

  const base: Omit<Receipt, "fingerprintSha256"> = {
    schemaVersion: 1,
    tool: "wireseam",
    toolVersion: params.toolVersion,
    project: params.project,
    startedAtIso: params.startedAtIso,
    finishedAtIso: params.finishedAtIso,
    verdict,
    exitCode,
    findings: sanitizedFindings,
    warnings: cleanWarnings,
    ...(cleanLedger ? { workflowLedger: cleanLedger } : {}),
  };

  return {
    ...base,
    fingerprintSha256: computeReceiptFingerprint(base),
  };
}

function escapeHtml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderKeyValues(record: Record<string, string>): string {
  const entries = Object.entries(record).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return '<span class="muted">none</span>';
  return entries
    .map(([k, v]) => `<div><span class="muted">${escapeHtml(k)}:</span> ${escapeHtml(v)}</div>`)
    .join("\n");
}

function renderHistogram(histogram: Record<string, number>): string {
  const entries = Object.entries(histogram).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return '<span class="muted">none</span>';
  return entries
    .map(([code, count]) => `<span class="chip">${escapeHtml(code)} x${count}</span>`)
    .join(" ");
}

function renderFindingCard(finding: Finding): string {
  const badgeClass = `badge badge-${finding.verdict.toLowerCase()}`;
  const evidenceHtml =
    finding.evidence.length > 0
      ? `<ul>${finding.evidence.map((line) => `<li>${escapeHtml(line)}</li>`).join("\n")}</ul>`
      : '<p class="muted">No evidence lines recorded.</p>';

  const spreadHtml =
    finding.barrierReleaseSpreadMs !== undefined
      ? `<div class="meta-item"><span class="muted">Barrier spread</span> ${finding.barrierReleaseSpreadMs.toFixed(3)}ms</div>`
      : "";

  const sampleHtml = finding.redactedSample
    ? `<details>
        <summary>Redacted HTTP sample</summary>
        <div class="sample-grid">
          <div>
            <h4>Request headers</h4>
            <div class="kv">${renderKeyValues(finding.redactedSample.requestHeaders)}</div>
          </div>
          <div>
            <h4>Response headers</h4>
            <div class="kv">${renderKeyValues(finding.redactedSample.responseHeaders)}</div>
          </div>
        </div>
        <h4>Body snippet</h4>
        <pre>${escapeHtml(finding.redactedSample.bodySnippet || "(empty)")}</pre>
      </details>`
    : "";

  return `<article class="card">
    <div class="card-head">
      <div>
        <div class="kind">${escapeHtml(finding.kind)} / ${escapeHtml(finding.checkId)}</div>
        <h3>${escapeHtml(finding.name)}</h3>
      </div>
      <span class="${badgeClass}">${escapeHtml(finding.verdict)}</span>
    </div>
    <p class="summary">${escapeHtml(finding.summary)}</p>
    <div class="meta-row">
      <div class="meta-item"><span class="muted">Statuses</span> ${renderHistogram(finding.statusHistogram)}</div>
      ${spreadHtml}
    </div>
    ${evidenceHtml}
    ${sampleHtml}
  </article>`;
}

function renderWorkflowLedger(entries?: WorkflowLedgerEntry[]): string {
  if (!entries || entries.length === 0) return "";
  const tested = entries.filter((e) => e.status === "TESTED").length;
  const skipped = entries.filter((e) => e.status === "SKIPPED").length;
  const manual = entries.filter((e) => e.status === "MANUAL").length;
  const rows = entries
    .map((e) => {
      const cls =
        e.status === "TESTED"
          ? "badge-pass"
          : e.status === "MANUAL"
            ? "badge-warn"
            : "badge-skipped";
      return `<tr>
        <td><span class="badge ${cls}">${escapeHtml(e.status)}</span></td>
        <td class="mono-method">${escapeHtml(e.method)}</td>
        <td class="wrap">${escapeHtml(e.target)}</td>
        <td>${escapeHtml(e.reason)}</td>
      </tr>`;
    })
    .join("\n");
  return `<section class="ledger">
    <h2>Workflow ledger (${entries.length} total &middot; ${tested} tested &middot; ${skipped} skipped &middot; ${manual} manual)</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Status</th><th>Method</th><th>Target</th><th>Reason</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  </section>`;
}

export function renderReceiptHtml(receipt: Receipt): string {
  const warningsHtml =
    receipt.warnings.length > 0
      ? `<section class="warnings">
          <h2>Warnings</h2>
          <ul>${receipt.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("\n")}</ul>
        </section>`
      : "";

  const findingsHtml = receipt.findings.map(renderFindingCard).join("\n");
  const ledgerHtml = renderWorkflowLedger(receipt.workflowLedger);
  const passed = receipt.findings.filter((f) => f.verdict === "PASS").length;
  const failed = receipt.findings.filter((f) => f.verdict === "FAIL").length;
  const warned = receipt.findings.filter((f) => f.verdict === "WARN" || f.verdict === "ERROR").length;
  const elapsedMs = Math.max(0, Date.parse(receipt.finishedAtIso) - Date.parse(receipt.startedAtIso));
  const durationLabel = Number.isFinite(elapsedMs) ? `${elapsedMs}ms` : "n/a";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>wireseam receipt | ${escapeHtml(receipt.project)}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #000000;
      --fg: #ffffff;
      --muted: #8a8a8a;
      --line: #222222;
      --line-strong: #444444;
      --fail: #8b5cf6;
      --warn: #818cf8;
      --pass: #22d3ee;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      line-height: 1.55;
      padding: 32px 20px 56px;
    }
    main { max-width: 920px; margin: 0 auto; }
    header {
      border-bottom: 1px solid var(--line-strong);
      padding-bottom: 20px;
      margin-bottom: 24px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
    }
    .brand { font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--muted); }
    h1 { margin: 4px 0 0; font-size: 24px; font-weight: 600; letter-spacing: -0.02em; }
    h2 { margin: 0 0 10px; font-size: 12px; letter-spacing: 0.1em; text-transform: uppercase; color: var(--muted); }
    h3 { margin: 4px 0 0; font-size: 16px; font-weight: 600; }
    h4 { margin: 14px 0 6px; font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); }
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 1px;
      background: var(--line);
      border: 1px solid var(--line);
      margin-bottom: 24px;
    }
    .stat { padding: 14px 16px; background: var(--bg); }
    .stat-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }
    .stat-val { font-size: 20px; margin-top: 2px; }
    .warnings {
      border: 1px solid var(--warn);
      padding: 14px 16px;
      margin-bottom: 24px;
    }
    .card {
      border: 1px solid var(--line);
      padding: 18px;
      margin-bottom: 16px;
    }
    .card-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      border-bottom: 1px solid var(--line);
      padding-bottom: 12px;
      margin-bottom: 12px;
    }
    .kind { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }
    .summary { margin: 0 0 12px; }
    .meta-row { display: flex; flex-wrap: wrap; gap: 16px; margin-bottom: 12px; font-size: 12px; }
    .meta-item { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .chip { border: 1px solid var(--line-strong); padding: 1px 7px; font-size: 11px; }
    .badge {
      padding: 4px 10px;
      border: 1px solid var(--line-strong);
      font-size: 11px;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      white-space: nowrap;
    }
    .badge-pass { border-color: var(--pass); color: var(--pass); }
    .badge-fail { border-color: var(--fail); color: var(--fail); }
    .badge-warn, .badge-error { border-color: var(--warn); color: var(--warn); }
    .badge-skipped { border-color: var(--line-strong); color: var(--muted); }
    .ledger { margin-bottom: 24px; }
    .table-wrap { border: 1px solid var(--line); overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
    th { color: var(--muted); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; }
    tr:last-child td { border-bottom: none; }
    .mono-method { white-space: nowrap; color: var(--fg); }
    .wrap { overflow-wrap: anywhere; }
    ul { margin: 0 0 12px; padding-left: 18px; }
    li { margin-bottom: 4px; }
    details { border-top: 1px solid var(--line); padding-top: 10px; margin-top: 4px; }
    summary { cursor: pointer; color: var(--muted); font-size: 12px; }
    summary:hover { color: var(--fg); }
    .sample-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    .kv { font-size: 12px; overflow-wrap: anywhere; }
    pre {
      margin: 0;
      border: 1px solid var(--line);
      padding: 12px;
      overflow-x: auto;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      font-size: 12px;
    }
    .muted { color: var(--muted); }
    footer {
      border-top: 1px solid var(--line);
      margin-top: 28px;
      padding-top: 16px;
      font-size: 11px;
      color: var(--muted);
      overflow-wrap: anywhere;
    }
  </style>
</head>
<body>
  <main>
    <header>
      <div>
        <div class="brand">wireseam v${escapeHtml(receipt.toolVersion)} / local verification receipt</div>
        <h1>${escapeHtml(receipt.project)}</h1>
      </div>
      <span class="badge badge-${receipt.verdict.toLowerCase()}">${escapeHtml(receipt.verdict)} (exit ${receipt.exitCode})</span>
    </header>
    <section class="stats">
      <div class="stat"><div class="stat-label">Checks</div><div class="stat-val">${receipt.findings.length}</div></div>
      <div class="stat"><div class="stat-label">Passed</div><div class="stat-val">${passed}</div></div>
      <div class="stat"><div class="stat-label">Failed</div><div class="stat-val">${failed}</div></div>
      <div class="stat"><div class="stat-label">Warn / Error</div><div class="stat-val">${warned}</div></div>
    </section>
    ${warningsHtml}
    ${ledgerHtml}
    <section>
      <h2>Findings</h2>
      ${findingsHtml}
    </section>
    <footer>
      <div>Window: ${escapeHtml(receipt.startedAtIso)} to ${escapeHtml(receipt.finishedAtIso)} (${escapeHtml(durationLabel)})</div>
      <div>SHA-256: ${escapeHtml(receipt.fingerprintSha256)}</div>
    </footer>
  </main>
</body>
</html>
`;
}

export function writeReceiptFiles(
  receipt: Receipt,
  options: { jsonPath: string; htmlPath: string }
): void {
  const jsonContent = `${JSON.stringify(receipt, null, 2).replaceAll("\r\n", "\n")}\n`;
  const htmlContent = renderReceiptHtml(receipt).replaceAll("\r\n", "\n");

  const jsonDir = path.dirname(path.resolve(options.jsonPath));
  if (!fs.existsSync(jsonDir)) {
    fs.mkdirSync(jsonDir, { recursive: true });
  }
  const htmlDir = path.dirname(path.resolve(options.htmlPath));
  if (!fs.existsSync(htmlDir)) {
    fs.mkdirSync(htmlDir, { recursive: true });
  }
  fs.writeFileSync(options.jsonPath, jsonContent, { encoding: "utf8" });
  fs.writeFileSync(options.htmlPath, htmlContent, { encoding: "utf8" });
}
