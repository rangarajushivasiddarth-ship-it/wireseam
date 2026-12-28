# Wireseam<img width="1829" height="860" alt="image" src="https://github.com/user-attachments/assets/4e3d27ab-f98a-4a47-bd58-938fd7c0bfff" />

Green tests don't mean your backend is safe. Two requests arrive milliseconds apart and drain a wallet twice. A retried payment webhook doubles a credit. A user on Tenant B swaps an ID and reads Tenant A's invoice.

**wireseam** catches all three against a live backend in seconds—locally, with zero runtime dependencies, and no Burp Suite, Python, or Docker in sight. Point it at a running server and it fires synchronized race waves, replays signed webhooks, probes tenant boundaries with canary values, and hands you a redacted SHA-256 JSON receipt alongside an offline `#000000` HTML report.


## You must have Node.js installed

`wireseam` runs on Node.js, and `npx` comes bundled with it. If Node.js 22 or newer is not installed on your machine, `npx wireseam` will not run.

Check your laptop first:

```bash
node -v
```

You should see `v22.x.x` or `v24.x.x`. If your terminal says `node` is not recognized, install it first:

- **Windows:** `winget install OpenJS.NodeJS.LTS`
- **macOS:** `brew install node`
- **Linux / other:** download Node.js 22+ from [nodejs.org](https://nodejs.org)

Once Node.js is installed, you do not need to clone anything or install global packages. Just run:

```bash
npx --yes wireseam@latest
(or)
npx wireseam
```

## wireseam vs. Turbo Intruder/other tools..

If you already know **Turbo Intruder**, it is great at what it was built for: a manual security-research extension inside Burp Suite where you write Python scripts to send raw HTTP requests during a pentest.

`wireseam` solves a different day-to-day problem for developers shipping backends. You run it from a normal terminal, drop in a `.har` export or a `cURL` command, or plug it into CI so a pull request fails automatically when a concurrency lock, webhook check, or tenant boundary regresses.

| | **Turbo Intruder/other tools..** | **wireseam** |
|---|---|---|
| **Setup** | Requires Burp Suite and its Python extension runtime | Requires Node.js 22+ only; zero runtime dependencies |
| **Workflow** | Manual pentest scripting inside a desktop GUI | Interactive CLI (`npx`), JSON config, CI exit codes, or optional MCP |
| **What it checks** | Raw HTTP racing and custom Python-scripted bursts | Race conditions, HMAC webhook replays, and tenant canary IDOR |
| **Output** | Burp request table for manual inspection | Redacted SHA-256 JSON receipt, offline `#000000` HTML report, Workflow Ledger, and SARIF |
| **Safety defaults** | Manual operator responsibility | DNS pinning, SSRF/metadata blocking, secret redaction, remote confirmation |

In short, Turbo Intruder is a power tool for manual security testing inside Burp. `wireseam` is a lightweight verification step you can run on your own laptop in seconds or enforce in CI on every PR.

*A quick note on timing:* HTTP/1.1 last-byte sync is most accurate on localhost or same-runner CI. Over the open internet or mobile networks, network jitter can widen arrival times, and `wireseam` reports the actual barrier spread directly on each finding card (for example `0.023ms` and `0.167ms` in the screenshots below) so you can judge each run honestly.

## What wireseam checks

**Race conditions.** Sends synchronized waves of concurrent mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) and reports how many succeeded alongside the barrier spread. If only one request should win and eight succeed, the check returns `FAIL` (exit `1`).

**Webhook replays.** Signs payloads with HMAC (including Stripe, Razorpay, GitHub, and Shopify presets), sends concurrent duplicates and stale out-of-order sequences, and checks that your endpoint rejects replays instead of processing them twice.

**Tenant IDOR.** Requests a Tenant A resource with Tenant B's credentials and checks whether Tenant A's canary value leaks back or whether the server properly responds with `401`, `403`, or `404`.

## Quick start

Start with the built-in SaaS demo server so you never touch a live backend first. Vulnerable mode catches all three bugs and exits `1`. Fixed mode passes all three and exits `0`.

```bash
# Run directly from npm
npx --yes wireseam@latest demo --mode vulnerable
npx --yes wireseam@latest demo --mode fixed

# From a local checkout
npm install
npm run build
node dist/cli.js demo --mode vulnerable
node dist/cli.js demo --mode fixed
```

Every run writes two local files:

- **`wireseam-receipt.json`** — redacted structured results stamped with a SHA-256 fingerprint
- **`wireseam-report.html`** — offline `#000000` report with escaped output, a Workflow Ledger, and no external assets

You can verify later that a saved receipt was not edited:

```bash
npx --yes wireseam@latest replay wireseam-receipt.json
```

## Testing your own app with a `.har` file

1. Open your app in Chrome or Edge, press `F12`, and open the **Network** tab.
2. Perform the action you want to inspect (for example, submitting a form or triggering an API call).
3. Right-click inside the request list and choose **Save all as HAR with content**.
4. Launch `wireseam` with `npx --yes wireseam@latest` and paste the path to your `.har` file at the `wireseam>` prompt.
5. Review the terminal summary, warnings, and SHA-256 receipt. Press `Y` to open `wireseam-report.html` in your browser.

### Good to know before reading a `.har` report

**Why rows say `SKIPPED`.** `wireseam` only fires concurrent race waves at unique mutating API requests (`POST`, `PUT`, `PATCH`, `DELETE`). Static assets (`.css`, `.jpg`, `.png`), read-only `GET` requests, and duplicate endpoints that are already queued are intentionally listed as `SKIPPED` in the Workflow Ledger so you can see exactly what was left out.

**Why `Authorization` may be missing.** Chrome and Edge often strip `Authorization` headers when exporting a `.har` file. If a route returns `HTTP 401` or a missing-user `HTTP 400`, right-click that single request in DevTools, choose **Copy as cURL**, and paste it into `wireseam` instead.

**Idempotent `PATCH` routes.** If an endpoint is safe to repeat (for example, marking a message as read) and returns `204` across concurrent requests, that is usually expected behavior rather than a double-debit bug. Focus race checks on non-idempotent mutations like debits, bookings, signups, or coupon redemptions.

**Webhooks and IDOR stay `MANUAL` on a single `.har`.** Those checks need a signing secret or two test accounts, so configure them in `wireseam.config.json`.

## Generate a config from `cURL`

Supports bash, PowerShell, and Windows `cmd` caret escaping:

```bash
npx --yes wireseam@latest init --from-curl-file request.curl --project my-api --concurrency 8
```

Review the generated headers before committing anything and avoid storing live production tokens or cookies in `wireseam.config.json`.

## Configuration (`wireseam.config.json`)

Use `wireseam run` when you want full control over race checks, signed webhook replays, and tenant isolation:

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

## CLI commands and exit codes

```text
wireseam demo [--mode vulnerable|fixed] [--out-dir <dir>] [--json <file>] [--html <file>] [--no-files]
wireseam run [--config <file>] [--check <id>] [--concurrency <n>] [--max-concurrency <n>]
             [--allow-remote] [--allow-private] [--out-dir <dir>] [--json <file>] [--html <file>] [--no-files]
wireseam replay [receipt.json]
wireseam init (--from-curl <cmd> | --from-curl-file <file>) [--out <file>]
              [--project <name>] [--id <id>] [--name <name>] [--concurrency <n>] [--max-success <n>]
wireseam mcp
```

| Exit code | Meaning |
|---|---|
| `0` | All checks returned `PASS` (or replay fingerprint is valid) |
| `1` | One or more checks returned `FAIL` (or replay fingerprint mismatch) |
| `2` | `WARN` or `ERROR` (prevents bad auth, missing secrets, or absent canaries from passing CI silently) |

## Safety defaults

`wireseam` resolves DNS once and pins the IP to reduce DNS-rebinding risk. It blocks cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, and IPv4-mapped IPv6 forms) as well as reserved ranges, blocks private networks unless `--allow-private` (or `allowPrivate: true`) is set, and blocks non-loopback remote targets unless you confirm interactively or pass `--allow-remote`. Sensitive headers, bearer tokens, JWTs, known API key prefixes, query secrets, and caller-provided secrets are scrubbed before saving receipts or returning MCP payloads.

Only run `wireseam` against systems you own or have explicit permission to test.

## Optional: GitHub Actions

If you want `wireseam` to run automatically on pull requests, add `action.yml` to your repository and call it from a workflow:

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with:
      node-version: "24"
  - uses: rangarajushivasiddarth-ship-it/wireseam@v3.3.0
    with:
      command: run
      config: wireseam.config.json
```

Read-only fork tokens degrade PR comment updates to a warning without masking the `wireseam` exit code.

## Optional: MCP server (for AI editors and MCP studios)

If you work inside an MCP-compatible editor or studio (such as Cursor, Claude Desktop, VS Code, or similar clients), `wireseam` also runs over stdio (`server/discover` `2026-07-28` and legacy `initialize` handshakes; logs go to stderr only):

```json
{
  "mcpServers": {
    "wireseam": {
      "command": "npx",
      "args": ["-y", "wireseam@latest", "mcp"]
    }
  }
}
```

Exposed tools: `wireseam_demo`, `wireseam_run_config`, `wireseam_run_race`, `wireseam_verify_receipt`, and `wireseam_parse_curl`.

## Development

```bash
npm run build
npm run verify
npm test
npm pack --dry-run
```

## License

MIT
