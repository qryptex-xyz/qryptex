import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { encodeAbiParameters, toFunctionSelector } from "viem";
import { expectedCreation, expectedRuntime, verifyDeployment } from "./verify-lib.mjs";

const A = (n) => `0x${n.toString(16).padStart(40, "0")}`;
const KEYS = A(0x1d3);
const INBOX = A(0x2e4);
const TXK = `0x${"ab".repeat(32)}`;
const TXI = `0x${"cd".repeat(32)}`;
const ART = JSON.parse(readFileSync(new URL("../src/lib/contracts/artifacts.json", import.meta.url), "utf8")).contracts;
const W = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const SEL_CHAIN_BLOCK = toFunctionSelector("chainBlock()");
const SEL_KEYS = toFunctionSelector("keys()");

function chain(over = {}) {
  const codes = { [KEYS]: expectedRuntime(ART, "QryptexKeys"), [INBOX]: expectedRuntime(ART, "QryptexInbox", KEYS), ...over.codes };
  const txs = {
    [TXK]: { input: over.inputK ?? ART.QryptexKeys.creation, to: null, created: KEYS, status: "0x1" },
    [TXI]: { input: over.inputI ?? expectedCreation(ART, "QryptexInbox", KEYS), to: over.to ?? null, created: over.created ?? INBOX, status: over.status ?? "0x1" },
  };
  return async (method, params) => {
    if (method === "eth_chainId") return over.chainId ?? "0x1237";
    if (method === "eth_getCode") return codes[params[0]] ?? "0x";
    if (method === "eth_call") {
      if (params[0].data === SEL_CHAIN_BLOCK) return over.head ?? W(132000000);
      if (params[0].data === SEL_KEYS) return over.keysView ?? `0x${KEYS.slice(2).padStart(64, "0")}`;
      return W(3);
    }
    if (method === "eth_getTransactionByHash") return txs[params[0]] ? { input: txs[params[0]].input, to: txs[params[0]].to } : null;
    if (method === "eth_getTransactionReceipt") return txs[params[0]] ? { status: txs[params[0]].status, contractAddress: txs[params[0]].created } : null;
    throw new Error(method);
  };
}
const run = (over = {}, args = {}) => verifyDeployment({ keys: KEYS, keysTx: TXK, inbox: INBOX, inboxTx: TXI, rpc: chain(over), ART, ...args });

test("QryptexKeys has no immutables; QryptexInbox's only immutable is the keys address", () => {
  assert.equal(ART.QryptexKeys.immutables.length, 0);
  assert.ok(ART.QryptexInbox.immutables.length > 0);
  for (const im of ART.QryptexInbox.immutables) assert.deepEqual([im.name, im.length], ["keys", 32]);
  const rt = expectedRuntime(ART, "QryptexInbox", KEYS);
  const im = ART.QryptexInbox.immutables[0];
  assert.equal(rt.slice(2 + im.start * 2, 2 + (im.start + 32) * 2), KEYS.slice(2).padStart(64, "0"));
  assert.ok(expectedCreation(ART, "QryptexInbox", KEYS).endsWith(encodeAbiParameters([{ type: "address" }], [KEYS]).slice(2)));
});

test("a faithful deployment matches", async () => {
  const r = await run();
  assert.equal(r.ok, true, r.lines.join("\n"));
  assert.equal(r.lines.filter((l) => l.startsWith("OK")).length, 7);
});

test("wrong chain, wrong code, wrong immutable, dead views, wrong tx or no tx fail", async () => {
  assert.equal((await run({ chainId: "0x1" })).ok, false);
  assert.equal((await run({ codes: { [KEYS]: "0x6000" } })).ok, false);
  // Inbox built against another keys contract.
  assert.equal((await run({ codes: { [INBOX]: expectedRuntime(ART, "QryptexInbox", A(7)) } })).ok, false);
  assert.equal((await run({ keysView: W(7) })).ok, false);
  assert.equal((await run({ head: "0x" })).ok, false);
  assert.equal((await run({ inputK: ART.QryptexKeys.creation + "00" })).ok, false);
  assert.equal((await run({ inputI: expectedCreation(ART, "QryptexInbox", A(7)) })).ok, false);
  assert.equal((await run({ created: A(9) })).ok, false);
  assert.equal((await run({ status: "0x0" })).ok, false);
  assert.equal((await run({ to: A(5) })).ok, false);
  assert.equal((await run({}, { inboxTx: undefined })).ok, false);
  assert.equal((await run({}, { keys: undefined })).ok, false);
});

test("an unreachable RPC fails, never passes", async () => {
  const r = await verifyDeployment({ keys: KEYS, keysTx: TXK, inbox: INBOX, inboxTx: TXI, rpc: async () => { throw new Error("down"); }, ART });
  assert.equal(r.ok, false);
});
