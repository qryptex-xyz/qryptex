// Proves that two deployed addresses run exactly this repository's QryptexKeys and QryptexInbox.
//   (cd contracts && ./setup.sh && forge build --force) && npm run contracts:artifacts -- --check
//   npm run verify-deployment -- --keys 0x.. --keys-tx 0x.. --inbox 0x.. --inbox-tx 0x..
// Prints OK/FAIL per check and exits non-zero on any FAIL. See scripts/verify-lib.mjs.
// RPC: VERIFY_RPC_URL from your shell, else a public Robinhood Chain endpoint.
import { readFileSync } from "node:fs";
import { verifyDeployment } from "./verify-lib.mjs";

const RPC = process.env.VERIFY_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
const args = process.argv.slice(2);
const opt = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);

async function rpc(method, params) {
  const res = await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  if (!body || typeof body !== "object" || !("result" in body || "error" in body)) throw new Error("malformed JSON-RPC answer");
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

if (!opt("--keys") || !opt("--inbox")) {
  console.log("usage: npm run verify-deployment -- --keys <address> --keys-tx <tx> --inbox <address> --inbox-tx <tx>");
  process.exit(2);
}
let ART;
try {
  ART = JSON.parse(readFileSync(new URL("../src/lib/contracts/artifacts.json", import.meta.url), "utf8")).contracts;
} catch {
  console.log("FAIL src/lib/contracts/artifacts.json is missing. Run: cd contracts && ./setup.sh && forge build --force && cd .. && npm run contracts:artifacts");
  process.exit(1);
}
const result = await verifyDeployment({ keys: opt("--keys"), keysTx: opt("--keys-tx"), inbox: opt("--inbox"), inboxTx: opt("--inbox-tx"), rpc, ART });
for (const l of result.lines) console.log(l);
console.log(result.ok ? "MATCH: these addresses run QryptexKeys and QryptexInbox from this build." : "MISMATCH: do not trust this deployment.");
process.exit(result.ok ? 0 : 1);
