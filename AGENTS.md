# AGENTS.md

## Project Summary

`wireseam` is a zero-dependency TypeScript/Node.js runtime verifier for HTTP race conditions, HMAC webhook replays, and cross-tenant IDOR bugs.

## Hard Constraints

- Keep `package.json` runtime `dependencies` empty (dev tools belong in `devDependencies` only).
- Write all text files as UTF-8 without BOM and with LF (`\n`) line endings.
- Keep relative TypeScript imports ending in `.js` (`"type": "module"` + `NodeNext`).
- Do not write logs to `stdout` inside `src/mcp/server.ts`; `stdout` is reserved for JSON-RPC frames.
- Run redaction before persisting receipts or returning MCP tool payloads.
- Do not weaken `src/safety.ts` SSRF/metadata blocks or remote-target opt-in defaults.
- Preserve exit codes: `0` = `PASS`, `1` = `FAIL`, `2` = `WARN` or `ERROR`.
- Avoid em-dashes in source strings, CLI output, and docs.
- Keep `package.json` `"files"` scoped to `["dist", "LICENSE", "README.md"]`.

## Key Paths

- `src/cli.ts` - CLI entrypoint (`demo`, `run`, `replay`, `init`, `mcp`)
- `src/safety.ts` - DNS pinning, SSRF/metadata filtering, concurrency limits
- `src/redaction.ts` - Header, query, token, and body secret scrubbing
- `src/transports/raw-http.ts` - `H1LastByteTransport` (`node:net` / `node:tls`)
- `src/engines/` - `race.ts`, `webhook-replay.ts`, `tenant-idor.ts`, `common.ts`
- `src/receipt.ts` - SHA-256 fingerprint, exit-code rules, offline `#000000` HTML report
- `src/curl-parser.ts` - bash, PowerShell, and Windows `cmd` `curl` parser
- `src/mcp/server.ts` - dual-era stdio MCP server (`server/discover` and `initialize`)
- `src/demo/vuln-saas.ts` - local vulnerable/fixed SaaS verification target
- `scripts/verify-build.mjs` - verifies zero runtime deps, UTF-8 no BOM, LF endings, LF shebang
- `scripts/action-comment.mjs` - GitHub Step Summary and single upserted PR comment helper

## Verification Commands

```bash
npm run build
npm run verify
npm test
npm pack --dry-run
```

On Windows PowerShell 5.1, set `$env:npm_config_cache = "D:\npm-cache"` and run commands on separate lines (no `&&`).
