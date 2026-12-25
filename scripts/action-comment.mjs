import fs from "node:fs";

const MARKER = "<!-- wireseam-ci-report -->";

function escapeCell(value) {
  return String(value ?? "")
    .replaceAll("\r", " ")
    .replaceAll("\n", " ")
    .replaceAll("|", "\\|")
    .trim()
    .slice(0, 200);
}

function buildMarkdown(receipt) {
  const findings = Array.isArray(receipt.findings) ? receipt.findings : [];
  const passed = findings.filter((f) => f.verdict === "PASS").length;
  const failed = findings.filter((f) => f.verdict === "FAIL").length;
  const other = findings.length - passed - failed;
  const counts = [`${passed} passed`, `${failed} failed`];
  if (other > 0) counts.push(`${other} warn/error`);

  const lines = [
    MARKER,
    `### wireseam: ${escapeCell(receipt.verdict)} (exit ${escapeCell(receipt.exitCode)})`,
    "",
    `Project: \`${escapeCell(receipt.project)}\` | Checks: ${findings.length} (${counts.join(", ")})`,
    "",
    "| Status | Check | Kind | Summary | Spread |",
    "| :--- | :--- | :--- | :--- | :--- |",
  ];

  for (const f of findings) {
    const spread =
      typeof f.barrierReleaseSpreadMs === "number"
        ? `${f.barrierReleaseSpreadMs.toFixed(3)}ms`
        : "n/a";
    lines.push(
      `| **${escapeCell(f.verdict)}** | \`${escapeCell(f.checkId)}\` | ${escapeCell(f.kind)} | ${escapeCell(f.summary)} | ${spread} |`
    );
  }

  if (Array.isArray(receipt.warnings) && receipt.warnings.length > 0) {
    lines.push("");
    lines.push("Warnings:");
    for (const w of receipt.warnings) {
      lines.push(`- ${escapeCell(w)}`);
    }
  }

  lines.push("");
  lines.push(`SHA-256: \`${escapeCell(receipt.fingerprintSha256)}\``);
  return `${lines.join("\n")}\n`;
}

function appendOutput(key, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  fs.appendFileSync(outFile, `${key}=${String(value).replaceAll("\n", " ")}\n`, "utf8");
}

function readPullRequestNumber() {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return null;
  try {
    const payload = JSON.parse(fs.readFileSync(eventPath, "utf8"));
    const num = payload?.pull_request?.number;
    return Number.isInteger(num) ? num : null;
  } catch {
    return null;
  }
}

async function upsertPrComment(body) {
  const token = process.env.GITHUB_TOKEN;
  const repo = process.env.GITHUB_REPOSITORY;
  const eventName = process.env.GITHUB_EVENT_NAME;
  const prNumber = readPullRequestNumber();

  if (eventName !== "pull_request" || !prNumber || !token || !repo) {
    return;
  }

  const apiBase = (process.env.GITHUB_API_URL || "https://api.github.com").replace(/\/$/, "");
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "wireseam-ci-action",
    "Content-Type": "application/json",
  };

  try {
    const listRes = await fetch(
      `${apiBase}/repos/${repo}/issues/${prNumber}/comments?per_page=100`,
      { headers }
    );
    if (!listRes.ok) {
      console.log(`::warning::wireseam could not list PR comments (HTTP ${listRes.status}).`);
      return;
    }

    const comments = await listRes.json();
    const existing = Array.isArray(comments)
      ? comments.find((c) => typeof c?.body === "string" && c.body.includes(MARKER))
      : undefined;

    const targetUrl = existing
      ? `${apiBase}/repos/${repo}/issues/comments/${existing.id}`
      : `${apiBase}/repos/${repo}/issues/${prNumber}/comments`;
    const method = existing ? "PATCH" : "POST";

    const writeRes = await fetch(targetUrl, {
      method,
      headers,
      body: JSON.stringify({ body }),
    });
    if (!writeRes.ok) {
      console.log(`::warning::wireseam could not post PR comment (HTTP ${writeRes.status}).`);
      return;
    }
    console.log(existing ? `Updated PR comment #${existing.id}.` : "Created PR comment.");
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.log(`::warning::wireseam PR comment skipped: ${message}`);
  }
}

async function main() {
  const receiptPath = process.env.RECEIPT_PATH || "wireseam-receipt.json";
  if (!fs.existsSync(receiptPath)) {
    console.log(`::warning::Receipt not found at ${receiptPath}; skipping summary.`);
    appendOutput("verdict", "ERROR");
    return;
  }

  let receipt;
  try {
    receipt = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.log(`::warning::Invalid receipt JSON at ${receiptPath}: ${message}`);
    appendOutput("verdict", "ERROR");
    return;
  }

  appendOutput("verdict", receipt.verdict || "ERROR");
  const markdown = buildMarkdown(receipt);

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    fs.appendFileSync(summaryPath, `${markdown}\n`, "utf8");
  }

  if (process.env.POST_PR_COMMENT === "true") {
    await upsertPrComment(markdown);
  }
}

main();
