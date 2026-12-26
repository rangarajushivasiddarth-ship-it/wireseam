import type { Receipt, Verdict } from "./types.js";

type Rgb = readonly [number, number, number];

const WELCOME_INNER_WIDTH = 44;
const BOX_INNER_WIDTH = 74;
const ESC = "\u001b";
const ANSI_PATTERN = new RegExp(ESC + "\\[[0-9;]*m", "g");

const GLYPHS: Record<string, readonly string[]> = {
  W: [
    "110000011",
    "110000011",
    "110010011",
    "110111011",
    "011101110",
  ],
  I: [
    "111111",
    "001100",
    "001100",
    "001100",
    "111111",
  ],
  R: [
    "1111110",
    "1100011",
    "1111110",
    "1100011",
    "1100011",
  ],
  E: [
    "1111111",
    "1100000",
    "1111100",
    "1100000",
    "1111111",
  ],
  S: [
    "0111111",
    "1100000",
    "0111110",
    "0000011",
    "1111110",
  ],
  A: [
    "0111110",
    "1100011",
    "1111111",
    "1100011",
    "1100011",
  ],
  M: [
    "111000111",
    "111101111",
    "110111011",
    "110010011",
    "110000011",
  ],
};

// Ice-Cyan -> Sky -> Indigo palette (distinct from warm orange themes)
const WIRE_GRADIENT: readonly Rgb[] = [
  [165, 243, 252],
  [103, 232, 249],
  [34, 211, 238],
  [14, 165, 233],
  [2, 132, 199],
];
const SEAM_GRADIENT: readonly Rgb[] = [
  [56, 189, 248],
  [96, 165, 250],
  [129, 140, 248],
  [139, 92, 246],
  [109, 40, 217],
];
const WIRE_SHADOW: Rgb = [28, 88, 122];
const SEAM_SHADOW: Rgb = [52, 62, 126];
const ACCENT_CYAN: Rgb = [34, 211, 238];
const ACCENT_BRIGHT: Rgb = [103, 232, 249];
const SLATE_DIM: Rgb = [125, 140, 160];
const BORDER_DIM: Rgb = [58, 72, 92];

function useColor(): boolean {
  if (process.env["NO_COLOR"] !== undefined) return false;
  const force = process.env["FORCE_COLOR"];
  if (force === "0" || force === "false") return false;
  if (process.env["TERM"] === "dumb") return false;
  if (force !== undefined && force !== "") return true;
  return Boolean(process.stdout.isTTY);
}

function rgb(color: Rgb, text: string, enabled: boolean): string {
  if (!enabled) return text;
  return `${ESC}[38;2;${color[0]};${color[1]};${color[2]}m${text}${ESC}[0m`;
}

function makeStyle(enabled: boolean) {
  const wrap = (code: string, text: string): string =>
    enabled ? `${ESC}[${code}m${text}${ESC}[0m` : text;
  return {
    bold: (t: string): string => wrap("1;97", t),
    white: (t: string): string => wrap("97", t),
    dim: (t: string): string => rgb(SLATE_DIM, t, enabled),
    border: (t: string): string => rgb(BORDER_DIM, t, enabled),
    accent: (t: string): string => rgb(ACCENT_CYAN, t, enabled),
    accentBright: (t: string): string => rgb(ACCENT_BRIGHT, t, enabled),
    fail: (t: string): string => wrap("1;38;2;139;92;246", t),
    warn: (t: string): string => wrap("1;38;2;129;140;248", t),
    pill: (verdict: Verdict): string => {
      if (!enabled) return `[${verdict}]`;
      const label = ` ${verdict} `;
      if (verdict === "PASS") return wrap("1;38;2;0;0;0;48;2;34;211;238", label);
      if (verdict === "FAIL") return wrap("1;38;2;255;255;255;48;2;109;40;217", label);
      return wrap("1;38;2;0;0;0;48;2;129;140;248", label);
    },
    tag: (verdict: Verdict): string => {
      const padded = verdict.padEnd(5);
      if (!enabled) return padded;
      if (verdict === "PASS") return `${ESC}[1;38;2;34;211;238m${padded}${ESC}[0m`;
      if (verdict === "FAIL") return `${ESC}[1;38;2;139;92;246m${padded}${ESC}[0m`;
      return `${ESC}[1;38;2;129;140;248m${padded}${ESC}[0m`;
    },
  };
}

function shadowChar(left: boolean, top: boolean, diag: boolean): string {
  if (left && top) return "╔";
  if (left && diag) return "║";
  if (left) return "╗";
  if (top && diag) return "═";
  if (top) return "╚";
  if (diag) return "╝";
  return " ";
}

function renderShadowWord(
  word: string,
  fillGradient: readonly Rgb[],
  shadowColor: Rgb,
  enabled: boolean,
  indent = "  "
): string[] {
  const rows = 5;
  const bitmap: string[] = Array.from({ length: rows }, () => "");

  for (let i = 0; i < word.length; i++) {
    const ch = word[i] ?? "";
    const glyph = GLYPHS[ch];
    if (!glyph) continue;
    const gap = i === 0 ? "" : "00";
    for (let r = 0; r < rows; r++) {
      bitmap[r] = (bitmap[r] ?? "") + gap + (glyph[r] ?? "");
    }
  }

  const cols = bitmap[0]?.length ?? 0;
  const isFill = (r: number, c: number): boolean =>
    r >= 0 && r < rows && c >= 0 && c < cols && bitmap[r]?.[c] === "1";

  const out: string[] = [];
  for (let r = 0; r <= rows; r++) {
    const fillColor = fillGradient[Math.min(r, fillGradient.length - 1)] ?? ACCENT_CYAN;
    let line = indent;
    let runChar = "";
    let runIsFill = false;

    const flush = (): void => {
      if (!runChar) return;
      line += runIsFill ? rgb(fillColor, runChar, enabled) : rgb(shadowColor, runChar, enabled);
      runChar = "";
    };

    for (let c = 0; c <= cols; c++) {
      const filled = isFill(r, c);
      if (filled) {
        if (!runIsFill) flush();
        runIsFill = true;
        runChar += "█";
      } else {
        const ch = shadowChar(isFill(r, c - 1), isFill(r - 1, c), isFill(r - 1, c - 1));
        if (runIsFill) flush();
        runIsFill = false;
        runChar += ch;
      }
    }
    flush();
    out.push(line);
  }

  return out;
}

function visibleLength(text: string): number {
  return text.replace(ANSI_PATTERN, "").length;
}

function truncateText(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  if (maxLen <= 3) return text.slice(0, maxLen);
  return `${text.slice(0, maxLen - 3)}...`;
}

function roundedBox(lines: string[], innerWidth: number, colorFn: (t: string) => string): string[] {
  const bar = "─".repeat(innerWidth + 2);
  const top = colorFn(`╭${bar}╮`);
  const bottom = colorFn(`╰${bar}╯`);
  const body = lines.map((content) => {
    const pad = Math.max(0, innerWidth - visibleLength(content));
    const filler = " ".repeat(pad);
    return `${colorFn("│")} ${content}${filler} ${colorFn("│")}`;
  });
  return [top, ...body, bottom];
}

function splitLine(left: string, right: string, innerWidth: number): string {
  const gap = Math.max(2, innerWidth - visibleLength(left) - visibleLength(right));
  return `${left}${" ".repeat(gap)}${right}`;
}

function formatHistogram(histogram: Record<string, number>): string {
  const entries = Object.entries(histogram).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length === 0) return "none";
  return entries.map(([code, count]) => `${code} x${count}`).join(", ");
}

export function renderWelcomeScreen(toolVersion: string): string {
  const colorOn = useColor();
  const s = makeStyle(colorOn);

  const versionTag = s.dim(`v${toolVersion}`);
  const welcomeLine1 = `${s.accentBright("◆")} ${s.white("Welcome to")} ${s.bold("wireseam")} ${versionTag}`;
  const welcomeLine2 = `  ${s.dim("local-first / zero runtime deps / MIT")}`;
  const welcomeBox = roundedBox([welcomeLine1, welcomeLine2], WELCOME_INNER_WIDTH, s.accent);

  const wireWord = renderShadowWord("WIRE", WIRE_GRADIENT, WIRE_SHADOW, colorOn, "  ");
  const seamWord = renderShadowWord("SEAM", SEAM_GRADIENT, SEAM_SHADOW, colorOn, "  ");

  const lines: string[] = [
    "",
    ...welcomeBox,
    "",
    ...wireWord,
    ...seamWord,
    "",
    `  ${s.accentBright("›")} ${s.white("Runtime verifier for races, webhooks, and tenant IDOR")}`,
    "",
    `  ${s.dim("COMMANDS")}`,
    `    ${s.bold("wireseam demo")}      ${s.dim("Run built-in vulnerable or fixed target")}`,
    `    ${s.bold("wireseam run")}       ${s.dim("Verify checks in wireseam.config.json")}`,
    `    ${s.bold("wireseam init")}      ${s.dim("Create config (--from-clipboard, --url, OpenAPI, HAR)")}`,
    `    ${s.bold("wireseam replay")}    ${s.dim("Verify SHA-256 receipt integrity")}`,
    `    ${s.bold("wireseam mcp")}       ${s.dim("Start stdio MCP server (--print-config for setup)")}`,
    "",
    `  ${s.dim("QUICK START")}`,
    `    ${s.white("wireseam demo --mode vulnerable")}   ${s.dim("catch all 3 bugs (exit 1)")}`,
    `    ${s.white("wireseam demo --mode fixed")}        ${s.dim("verify all 3 pass (exit 0)")}`,
    "",
  ];
  return `${lines.join("\n")}\n`;
}

export function renderUsageFlags(): string {
  const s = makeStyle(useColor());
  const lines: string[] = [
    `  ${s.dim("OPTIONS")}`,
    "    wireseam demo   [--mode vulnerable|fixed] [--out-dir <dir>] [--json <file>] [--html <file>] [--no-files]",
    "    wireseam run    [--config <file>] [--check <id>] [--concurrency <n>] [--max-concurrency <n>]",
    "                    [--allow-remote] [--allow-private] [--out-dir <dir>] [--json <file>] [--html <file>] [--no-files]",
    "    wireseam replay [receipt.json]",
    "    wireseam init   (--from-clipboard | --url <url> | --from-curl <cmd> | --from-curl-file <file>) [--out <file>]",
    "                    [--project <name>] [--id <id>] [--name <name>] [--concurrency <n>] [--max-success <n>]",
    "    wireseam mcp",
    "",
    `  ${s.dim("EXIT CODES")}`,
    "    0  PASS (or valid receipt fingerprint)",
    "    1  FAIL (or tampered receipt)",
    "    2  WARN or ERROR",
    "",
  ];
  return `${lines.join("\n")}\n`;
}

export function renderReceiptOutput(
  receipt: Receipt,
  written?: { jsonPath: string; htmlPath: string }
): string {
  const s = makeStyle(useColor());
  const passed = receipt.findings.filter((f) => f.verdict === "PASS").length;
  const failed = receipt.findings.filter((f) => f.verdict === "FAIL").length;
  const issues = receipt.findings.filter(
    (f) => f.verdict === "WARN" || f.verdict === "ERROR"
  ).length;
  const elapsedMs = Math.max(
    0,
    Date.parse(receipt.finishedAtIso) - Date.parse(receipt.startedAtIso)
  );
  const durationLabel = Number.isFinite(elapsedMs) ? `${elapsedMs}ms` : "n/a";
  const maxIdLen = receipt.findings.reduce((max, f) => Math.max(max, f.checkId.length), 0);

  const countParts = [`${passed} pass`, `${failed} fail`];
  if (issues > 0) countParts.push(`${issues} warn/error`);

  const versionTag = s.dim(`v${receipt.toolVersion}`);
  const metaText = s.dim(`exit ${receipt.exitCode}  ${durationLabel}`);
  const topLeft = `${s.accentBright("◆")} ${s.bold("WIRESEAM")} ${versionTag}`;
  const topRight = `${s.pill(receipt.verdict)}  ${metaText}`;
  const subRight = s.dim(countParts.join(" / "));
  const maxProjectLen = Math.max(12, BOX_INNER_WIDTH - 2 - visibleLength(subRight) - 2);
  const subLeft = `  ${s.white(truncateText(receipt.project, maxProjectLen))}`;

  const headerBorderFn =
    receipt.verdict === "FAIL" ? s.fail : receipt.verdict === "PASS" ? s.accent : s.warn;

  const headerLines = [
    splitLine(topLeft, topRight, BOX_INNER_WIDTH),
    splitLine(subLeft, subRight, BOX_INNER_WIDTH),
  ];
  const headerBox = roundedBox(headerLines, BOX_INNER_WIDTH, headerBorderFn);

  const lines: string[] = ["", ...headerBox, ""];

  for (const finding of receipt.findings) {
    const idLabel = finding.checkId.padEnd(maxIdLen);
    const totalCount = Object.values(finding.statusHistogram).reduce((a, b) => a + b, 0);
    const httpNote =
      finding.kind === "tenant-idor" && totalCount === 2
        ? `${formatHistogram(finding.statusHistogram)} (1 control, 1 probe)`
        : formatHistogram(finding.statusHistogram);
    const spreadPart =
      finding.barrierReleaseSpreadMs !== undefined
        ? `  |  spread ${finding.barrierReleaseSpreadMs.toFixed(3)}ms`
        : "";
    const httpMeta = s.dim(`HTTP ${httpNote}${spreadPart}`);
    lines.push(`  ${s.tag(finding.verdict)}  ${s.bold(idLabel)}  ${s.dim(finding.kind)}`);
    lines.push(`         ${finding.summary}`);
    lines.push(`         ${httpMeta}`);
    lines.push("");
  }

  if (receipt.warnings.length > 0) {
    lines.push(`  ${s.warn("WARNINGS")}`);
    for (const warning of receipt.warnings) {
      lines.push(`  ${s.dim("-")} ${warning}`);
    }
    lines.push("");
  }

  lines.push(s.border("─".repeat(BOX_INNER_WIDTH + 4)));
  lines.push(`  ${s.dim("SHA-256")}  ${receipt.fingerprintSha256}`);
  if (written) {
    lines.push(`  ${s.dim("Receipt")}  ${written.jsonPath}`);
    lines.push(`  ${s.dim("Report ")}  ${written.htmlPath}`);
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}

export function renderReplayOutput(params: {
  target: string;
  receipt: Receipt;
  valid: boolean;
}): string {
  const s = makeStyle(useColor());
  const badge = params.valid ? s.pill("PASS") : s.pill("FAIL");
  const statusText = params.valid
    ? s.accentBright("VALID")
    : s.fail("MISMATCH (receipt may have been modified)");

  const topLeft = `${s.accentBright("◆")} ${s.bold("WIRESEAM")} ${s.dim("receipt check")}`;
  const headerBorderFn = params.valid ? s.accent : s.fail;
  const headerBox = roundedBox([splitLine(topLeft, badge, BOX_INNER_WIDTH)], BOX_INNER_WIDTH, headerBorderFn);

  const lines: string[] = [
    "",
    ...headerBox,
    "",
    `  ${s.dim("Fingerprint")}  ${statusText}`,
    `  ${s.dim("Project    ")}  ${params.receipt.project}`,
    `  ${s.dim("Status     ")}  ${params.receipt.verdict} (recorded exit ${params.receipt.exitCode})`,
    `  ${s.dim("Window     ")}  ${params.receipt.startedAtIso} to ${params.receipt.finishedAtIso}`,
    `  ${s.dim("Receipt    ")}  ${params.target}`,
    "",
  ];
  return `${lines.join("\n")}\n`;
}
