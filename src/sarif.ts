import type { Finding, Receipt, Verdict } from "./types.js";

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          helpUri: string;
          defaultConfiguration: { level: "error" | "warning" | "note" };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
        };
      }>;
      properties: {
        checkId: string;
        kind: string;
        verdict: Verdict;
        barrierReleaseSpreadMs?: number;
        statusHistogram: Record<string, number>;
      };
    }>;
  }>;
}

const RULE_META: Record<
  Finding["kind"],
  { id: string; name: string; description: string }
> = {
  race: {
    id: "wireseam/race-condition",
    name: "ConcurrentRaceCondition",
    description: "Concurrent requests violated the expected success limit.",
  },
  "webhook-replay": {
    id: "wireseam/webhook-replay",
    name: "WebhookReplayAccepted",
    description: "Duplicate or replayed signed webhook deliveries were accepted.",
  },
  "tenant-idor": {
    id: "wireseam/tenant-idor",
    name: "CrossTenantAccess",
    description: "A cross-tenant request returned data belonging to another tenant.",
  },
};

function verdictToLevel(verdict: Verdict): "error" | "warning" | "note" {
  if (verdict === "FAIL" || verdict === "ERROR") return "error";
  if (verdict === "WARN") return "warning";
  return "note";
}

export function renderReceiptSarif(
  receipt: Receipt,
  configUri = "wireseam.config.json"
): SarifLog {
  const seenKinds = new Set<Finding["kind"]>();
  const rules: SarifLog["runs"][0]["tool"]["driver"]["rules"] = [];

  for (const finding of receipt.findings) {
    if (seenKinds.has(finding.kind)) continue;
    seenKinds.add(finding.kind);
    const meta = RULE_META[finding.kind];
    rules.push({
      id: meta.id,
      name: meta.name,
      shortDescription: { text: meta.description },
      helpUri: "https://github.com/rangarajushivasiddarth-ship-it/wireseam",
      defaultConfiguration: { level: "error" },
    });
  }

  const results = receipt.findings
    .filter((f) => f.verdict !== "PASS")
    .map((finding) => {
      const meta = RULE_META[finding.kind];
      const messageText =
        finding.evidence.length > 0
          ? `${finding.name}: ${finding.summary} (${finding.evidence[0]})`
          : `${finding.name}: ${finding.summary}`;
      return {
        ruleId: meta.id,
        level: verdictToLevel(finding.verdict),
        message: { text: messageText },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: configUri },
            },
          },
        ],
        properties: {
          checkId: finding.checkId,
          kind: finding.kind,
          verdict: finding.verdict,
          ...(finding.barrierReleaseSpreadMs !== undefined
            ? { barrierReleaseSpreadMs: finding.barrierReleaseSpreadMs }
            : {}),
          statusHistogram: finding.statusHistogram,
        },
      };
    });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "wireseam",
            version: receipt.toolVersion,
            informationUri: "https://github.com/rangarajushivasiddarth-ship-it/wireseam",
            rules,
          },
        },
        results,
      },
    ],
  };
}