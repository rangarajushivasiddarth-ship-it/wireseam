import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const errors = [];

const pkgPath = path.join(root, "package.json");
const pkgRaw = fs.readFileSync(pkgPath);
if (pkgRaw[0] === 0xef && pkgRaw[1] === 0xbb && pkgRaw[2] === 0xbf) {
  errors.push("package.json contains a UTF-8 BOM");
}
const pkg = JSON.parse(pkgRaw.toString("utf8"));
const runtimeDeps = Object.keys(pkg.dependencies ?? {});
if (runtimeDeps.length > 0) {
  errors.push(`Runtime dependencies must stay empty, found: ${runtimeDeps.join(", ")}`);
}

const textDirs = ["src", "test", "scripts", "dist"];
const textExts = new Set([".ts", ".js", ".mjs", ".json", ".yml", ".md"]);

function walk(dir) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
      continue;
    }
    if (!textExts.has(path.extname(entry.name))) continue;
    const buf = fs.readFileSync(full);
    const rel = path.relative(root, full);
    if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
      errors.push(`${rel} contains a UTF-8 BOM`);
    }
    if (buf.includes(0x0d)) {
      errors.push(`${rel} contains CR/CRLF line endings`);
    }
  }
}

for (const dir of textDirs) {
  walk(path.join(root, dir));
}

const cliPath = path.join(root, "dist", "cli.js");
if (fs.existsSync(cliPath)) {
  const cliText = fs.readFileSync(cliPath, "utf8");
  if (!cliText.startsWith("#!/usr/bin/env node\n")) {
    errors.push("dist/cli.js is missing LF shebang (#!/usr/bin/env node)");
  }
}

if (errors.length > 0) {
  console.error("verify-build failed:");
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log("verify-build passed: zero runtime deps, UTF-8 no BOM, LF endings.");
