import assert from "node:assert/strict";
import test from "node:test";
import { buildDemoChecks, startDemoServer } from "../dist/demo/vuln-saas.js";
import { mergeHeaders } from "../dist/engines/common.js";
import { runRaceCheck } from "../dist/engines/race.js";
import { runTenantIdorCheck } from "../dist/engines/tenant-idor.js";
import { runWebhookReplayCheck } from "../dist/engines/webhook-replay.js";
import { DEFAULT_SAFETY_POLICY } from "../dist/safety.js";
import { H1LastByteTransport } from "../dist/transports/raw-http.js";

test("mergeHeaders overrides keys case-insensitively", () => {
  const merged = mergeHeaders(
    { authorization: "Bearer old_token", "Content-Type": "application/json" },
    { Authorization: "Bearer new_token" }
  );
  assert.equal(merged["authorization"], undefined);
  assert.equal(merged["Authorization"], "Bearer new_token");
  assert.equal(merged["Content-Type"], "application/json");
});

test("all 3 engines catch every bug on vulnerable SaaS demo server", async () => {
  const server = await startDemoServer("vulnerable");
  const prevSecret = process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;
  process.env.WIRESEAM_DEMO_WEBHOOK_SECRET = server.webhookSecret;
  const transport = new H1LastByteTransport();

  try {
    const [raceCheck, webhookCheck, idorCheck] = buildDemoChecks(server);
    assert.ok(raceCheck && webhookCheck && idorCheck);

    const raceFinding = await runRaceCheck(raceCheck, transport, DEFAULT_SAFETY_POLICY);
    assert.equal(raceFinding.verdict, "FAIL", raceFinding.summary);
    assert.ok(server.getState().debitsApproved > 1);
    assert.equal(JSON.stringify(raceFinding).includes(server.tenantAToken), false);

    const webhookFinding = await runWebhookReplayCheck(
      webhookCheck,
      transport,
      DEFAULT_SAFETY_POLICY
    );
    assert.equal(webhookFinding.verdict, "FAIL", webhookFinding.summary);
    assert.ok(server.getState().webhookCredits > 500);
    assert.equal(JSON.stringify(webhookFinding).includes(server.webhookSecret), false);

    const idorFinding = await runTenantIdorCheck(idorCheck, transport, DEFAULT_SAFETY_POLICY);
    assert.equal(idorFinding.verdict, "FAIL", idorFinding.summary);
    assert.equal(JSON.stringify(idorFinding).includes(server.tenantAToken), false);
    assert.equal(JSON.stringify(idorFinding).includes(server.tenantBToken), false);
  } finally {
    if (prevSecret === undefined) delete process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;
    else process.env.WIRESEAM_DEMO_WEBHOOK_SECRET = prevSecret;
    await server.close();
  }
});

test("all 3 engines pass on fixed SaaS demo server", async () => {
  const server = await startDemoServer("fixed");
  const prevSecret = process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;
  process.env.WIRESEAM_DEMO_WEBHOOK_SECRET = server.webhookSecret;
  const transport = new H1LastByteTransport();

  try {
    const [raceCheck, webhookCheck, idorCheck] = buildDemoChecks(server);
    assert.ok(raceCheck && webhookCheck && idorCheck);

    const raceFinding = await runRaceCheck(raceCheck, transport, DEFAULT_SAFETY_POLICY);
    assert.equal(raceFinding.verdict, "PASS", raceFinding.summary);
    assert.equal(server.getState().debitsApproved, 1);

    const webhookFinding = await runWebhookReplayCheck(
      webhookCheck,
      transport,
      DEFAULT_SAFETY_POLICY
    );
    assert.equal(webhookFinding.verdict, "PASS", webhookFinding.summary);
    assert.equal(server.getState().webhookCredits, 500);

    const idorFinding = await runTenantIdorCheck(idorCheck, transport, DEFAULT_SAFETY_POLICY);
    assert.equal(idorFinding.verdict, "PASS", idorFinding.summary);
  } finally {
    if (prevSecret === undefined) delete process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;
    else process.env.WIRESEAM_DEMO_WEBHOOK_SECRET = prevSecret;
    await server.close();
  }
});

test("engines refuse false-green PASS on missing secrets, bad auth, or absent canary", async () => {
  const server = await startDemoServer("fixed");
  const transport = new H1LastByteTransport();
  const prevSecret = process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;
  delete process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;

  try {
    const [raceCheck, webhookCheck, idorCheck] = buildDemoChecks(server);
    assert.ok(raceCheck && webhookCheck && idorCheck);

    // Missing webhook secret env var -> ERROR
    const missingEnv = await runWebhookReplayCheck(webhookCheck, transport, DEFAULT_SAFETY_POLICY);
    assert.equal(missingEnv.verdict, "ERROR");

    // Wrong auth token on race check -> WARN (not false PASS)
    const badAuthRace = await runRaceCheck(
      {
        ...raceCheck,
        request: {
          ...raceCheck.request,
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer wrong_token_value",
          },
        },
      },
      transport,
      DEFAULT_SAFETY_POLICY
    );
    assert.equal(badAuthRace.verdict, "WARN");

    // Missing canary in Tenant A control response -> WARN (not false PASS)
    const badCanary = await runTenantIdorCheck(
      { ...idorCheck, canaryStrings: ["never_exists_in_response"] },
      transport,
      DEFAULT_SAFETY_POLICY
    );
    assert.equal(badCanary.verdict, "WARN");
  } finally {
    if (prevSecret === undefined) delete process.env.WIRESEAM_DEMO_WEBHOOK_SECRET;
    else process.env.WIRESEAM_DEMO_WEBHOOK_SECRET = prevSecret;
    await server.close();
  }
});
