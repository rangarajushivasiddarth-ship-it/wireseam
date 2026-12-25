# wireseam

Zero-dependency Node.js CLI and MCP server that verifies HTTP race conditions, HMAC webhook replays, and cross-tenant IDOR bugs against a running backend.

Your unit tests can pass while concurrent requests double-debit a wallet, a replayed webhook credits twice, or Tenant B reads Tenant A's record. `wireseam` fires those checks locally or in CI with no Burp Suite, Python, or Docker setup, then writes a redacted JSON receipt (with SHA-256 fingerprint) and a standalone `#000000` HTML report.

## Requirements

- Node.js 22 or newer (CI targets Node.js 24)
- Zero runtime dependencies

## Quick Start

Run the built-in SaaS demo server (vulnerable mode catches all three bugs and exits `1`; fixed mode passes all three and exits `0`):

```bash
# Run directly from npm
npx wireseam demo --mode vulnerable
npx wireseam demo --mode fixed

# From a local checkout
npm install
npm run build
node dist/cli.js demo --mode vulnerable
node dist/cli.js demo --mode fixed
```

Each run writes:

- `wireseam-receipt.json` - redacted structured results with a SHA-256 fingerprint
- `wireseam-report.html` - self-contained offline report with escaped output and no external assets

Verify a saved receipt has not been edited:

```bash
npx wireseam replay wireseam-receipt.json
```

## Generate a Config from `curl`

Paste a `curl` command from Chrome DevTools or your terminal (supports bash, PowerShell, and Windows `cmd` caret escaping):

```bash
npx wireseam init --from-curl-file request.curl --project my-api --concurrency 8
```

Review generated headers before committing and avoid storing live tokens or cookies in `wireseam.config.json`.

## Configuration (`wireseam.config.json`)

`wireseam run` reads `schemaVersion: 1` with one or more checks (`race`, `webhook-replay`, or `tenant-idor`):

```json
{
  "schemaVersion": 1,
  "project": "billing-api",
  "baseUrl": "[http://127.0.0.1:3000](http://127.0.0.1:3000)",
  "checks": [
    {
      "id": "wallet-double-debit",
      "kind": "race",
      "name": "Wallet debit concurrency lock",
      "request": {
        "method": "POST",
        "url": "/api/wallet/debit",
        "headers": {
          "Content-Type": "application/json",
          "Authorization": "Bearer replace-with-local-test-token"
        },
        "body": "{\"amount\":100}"
      },
      "concurrency": 8,
      "waves": 1,
      "beforeWave": {
        "url": "/api/test/reset",
        "method": "POST"
      },
      "expect": {
        "maxSuccessStatuses": 1
      }
    },
    {
      "id": "payment-webhook-replay",
      "kind": "webhook-replay",
      "name": "Payment webhook duplicate and stale replay",
      "url": "/api/webhooks/payment",
      "secretEnvVar": "WEBHOOK_SECRET",
      "signatureHeader": "x-wireseam-signature",
      "signaturePrefix": "sha256=",
      "algorithm": "sha256",
      "signatureFormat": "hex",
      "concurrentDuplicates": 6,
      "payloads": [
        { "label": "seq=2", "body": "{\"eventId\":\"evt_2\",\"sequence\":2,\"amount\":500}" },
        { "label": "stale seq=1", "body": "{\"eventId\":\"evt_1\",\"sequence\":1,\"amount\":500}" }
      ],
      "expect": {
        "maxSuccessStatuses": 1
      }
    },
    {
      "id": "tenant-invoice-idor",
      "kind": "tenant-idor",
      "name": "Cross-tenant invoice isolation",
      "request": {
        "method": "GET",
        "url": "/api/tenants/tenant-a/invoice"
      },
      "tenantAHeaders": {
        "Authorization": "Bearer replace-with-tenant-a-token"
      },
      "tenantBHeaders": {
        "Authorization": "Bearer replace-with-tenant-b-token"
      },
      "canaryStrings": ["replace-with-tenant-a-only-value"],
      "expectStatusForCrossTenant": [401, 403, 404]
    }
  ]
}
```

## CLI Commands and Exit Codes

```text
wireseam demo [--mode vulnerable|fixed] [--out-dir <dir>] [--json <file>] [--html <file>] [--no-files]
wireseam run [--config <file>] [--check <id>] [--concurrency <n>] [--max-concurrency <n>]
             [--allow-remote] [--allow-private] [--out-dir <dir>] [--json <file>] [--html <file>] [--no-files]
wireseam replay [receipt.json]
wireseam init (--from-curl <cmd> | --from-curl-file <file>) [--out <file>]
              [--project <name>] [--id <id>] [--name <name>] [--concurrency <n>] [--max-success <n>]
wireseam mcp
```

| Exit Code | Meaning |
| :--- | :--- |
| `0` | All checks returned `PASS` (or `replay` fingerprint is valid) |
| `1` | One or more checks returned `FAIL` (or `replay` fingerprint mismatch) |
| `2` | `WARN` or `ERROR` (prevents bad auth, missing secrets, or absent canaries from passing CI silently) |

## MCP Server

Start the stdio MCP server with `wireseam mcp` (supports both `server/discover` `2026-07-28` and legacy `initialize` handshakes; logs go to `stderr` only):

```json
{
  "mcpServers": {
    "wireseam": {
      "command": "npx",
      "args": ["-y", "wireseam", "mcp"]
    }
  }
}
```

Exposed tools:

- `wireseam_demo` - runs the built-in vulnerable or fixed demo server
- `wireseam_run_config` - runs checks from a local `wireseam.config.json`
- `wireseam_run_race` - runs a synchronized HTTP/1.1 last-byte wave against a single URL
- `wireseam_verify_receipt` - checks the SHA-256 fingerprint of a saved receipt
- `wireseam_parse_curl` - converts a `curl` command into a `wireseam.config.json` object

## Safety Defaults

- Resolves DNS once and pins the IP to reduce DNS-rebinding risk
- Blocks cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, IPv4-mapped IPv6 forms) and reserved/unspecified ranges
- Blocks private networks unless `--allow-private` (or `allowPrivate: true`) is set
- Blocks non-loopback remote targets unless `--allow-remote` (or `allowHosts` allow-listing) is set
- Scrubs sensitive headers, bearer tokens, JWTs, known API key prefixes, query secrets, and caller-provided secrets before saving receipts or returning MCP payloads

Only run `wireseam` against systems you own or have explicit permission to test.

## GitHub Action

`action.yml` runs `wireseam`, writes a job summary table, and creates or updates a single marked PR comment (`<!-- wireseam-ci-report -->`). When run from another repository, add `actions/setup-node@v4` (Node 22+) and pin the action tag (the fallback installs the matching `wireseam` version from npm):

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with:
      node-version: "24"
  - uses: rangarajushivasiddarth-ship-it/wireseam@v0.1.2
    with:
      command: run
      config: wireseam.config.json
```

Read-only fork tokens degrade PR comment updates to a warning without masking the `wireseam` exit code.

## Scope and Roadmap

- **V1 (current):** Local/CI CLI, HTTP/1.1 last-byte sync transport, signed HMAC webhook replay, tenant canary IDOR, redacted JSON and `#000000` HTML receipts, `curl` parser, dual-era stdio MCP, and composite GitHub Action. HTTP/1.1 last-byte sync is most accurate on loopback or same-runner CI; non-loopback WAN targets trigger a jitter warning.
- **V2 (planned):** HTTP/2 single-packet transport for remote staging URLs, recording proxy, PR diff route slicing, and fault/cache plugins.

## Development

```bash
npm run build
npm run verify
npm test
npm pack --dry-run
```

## License

MIT
