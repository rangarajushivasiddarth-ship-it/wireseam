import http from "node:http";

const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const PORT = Number(process.env.PORT || 4100);

if (!SUPABASE_URL || !SUPABASE_KEY) {
  console.error("Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY");
  process.exit(1);
}

async function callRpc(fnName, body) {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fnName}`, {
    method: "POST",
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`RPC ${fnName} failed: HTTP ${res.status} ${await res.text()}`);
  }
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "POST" && req.url === "/reset") {
      await callRpc("ws_reset_wallet", { p_wallet_id: "bench-wallet", p_balance: 100 });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method === "POST" && (req.url === "/debit/vulnerable" || req.url === "/debit/fixed")) {
      const fn = req.url === "/debit/vulnerable" ? "ws_debit_vulnerable" : "ws_debit_fixed";
      const ok = await callRpc(fn, { p_wallet_id: "bench-wallet", p_amount: 100 });
      res.writeHead(ok ? 200 : 409, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ debited: ok }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not found" }));
  } catch (err) {
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Supabase wallet benchmark proxy listening on http://127.0.0.1:${PORT}`);
});