// Checks behind `npm run verify-deployment` (pure: the caller passes the RPC function, so the rules are unit tested).
//
// How it decides that two addresses run this repository's QryptexKeys and QryptexInbox:
//   - QryptexKeys has no constructor arguments and no immutables: its runtime code must equal this build's runtime byte for
//     byte, and its creation transaction's input must equal this build's creation code.
//   - QryptexInbox has one constructor argument and one immutable, both the QryptexKeys address: its runtime must equal this
//     build's runtime with that address written into every immutable slot, its creation input must be this build's creation
//     code followed by the ABI-encoded QryptexKeys address, and keys() must return that address.
//   - chainBlock(), totalWallets() and noteCount() must answer: the contracts behave, not only look right.
import { encodeAbiParameters, toFunctionSelector } from "viem";

export const NAMES = ["QryptexKeys", "QryptexInbox"];
export const CHAIN_ID = 4663;
const SEL = {
  chainBlock: toFunctionSelector("chainBlock()"),
  totalWallets: toFunctionSelector("totalWallets()"),
  noteCount: toFunctionSelector("noteCount()"),
  keys: toFunctionSelector("keys()"),
};

const isAddr = (a) => typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a);
const isTx = (h) => typeof h === "string" && /^0x[0-9a-fA-F]{64}$/.test(h);
const isHex = (h) => typeof h === "string" && /^0x[0-9a-fA-F]*$/.test(h);
const same = (a, b) => String(a ?? "").toLowerCase() === String(b ?? "").toLowerCase();
const word = (addr) => addr.toLowerCase().slice(2).padStart(64, "0");

/** This build's runtime for `name`, with every immutable slot filled (QryptexInbox: the QryptexKeys address). */
export function expectedRuntime(ART, name, keysAddress) {
  const a = ART[name];
  let hex = a.runtime.toLowerCase().slice(2);
  for (const im of a.immutables) {
    if (im.name !== "keys" || im.length !== 32) throw new Error(`unexpected immutable ${im.name}`);
    if (!isAddr(keysAddress)) throw new Error("the QryptexKeys address is needed to rebuild QryptexInbox's runtime");
    hex = hex.slice(0, im.start * 2) + word(keysAddress) + hex.slice((im.start + im.length) * 2);
  }
  return `0x${hex}`;
}

export function expectedCreation(ART, name, keysAddress) {
  const c = ART[name].creation.toLowerCase();
  return name === "QryptexInbox" ? c + encodeAbiParameters([{ type: "address" }], [keysAddress]).slice(2).toLowerCase() : c;
}

/** input: { keys, keysTx, inbox, inboxTx, rpc, ART }. Returns { ok, lines }. */
export async function verifyDeployment({ keys, keysTx, inbox, inboxTx, rpc, ART }) {
  const lines = [];
  let failed = false;
  const ok = (m) => lines.push(`OK   ${m}`);
  const fail = (m) => {
    failed = true;
    lines.push(`FAIL ${m}`);
  };
  const done = () => ({ ok: !failed, lines });

  try {
    const id = await rpc("eth_chainId", []);
    if (Number(BigInt(id)) !== CHAIN_ID) {
      fail(`chain id ${id}, expected ${CHAIN_ID}`);
      return done();
    }
    ok(`chain id ${CHAIN_ID} (Robinhood Chain)`);
  } catch (e) {
    fail(`chain id unreadable: ${e.message}`);
    return done();
  }
  if (!isAddr(keys) || !isAddr(inbox)) {
    fail("give --keys <address> and --inbox <address>");
    return done();
  }

  const targets = [
    { name: "QryptexKeys", at: keys, tx: keysTx },
    { name: "QryptexInbox", at: inbox, tx: inboxTx },
  ];
  for (const t of targets) {
    try {
      const c = await rpc("eth_getCode", [t.at, "latest"]);
      if (!isHex(c) || c.length <= 2) throw new Error(`no code at ${t.at}`);
      const want = expectedRuntime(ART, t.name, keys);
      if (String(c).toLowerCase() === want) ok(`${t.name} at ${t.at}: runtime matches this build byte for byte${ART[t.name].immutables.length ? " (immutable keys = QryptexKeys address)" : ""}`);
      else fail(`${t.name} at ${t.at}: runtime differs from this build`);
    } catch (e) {
      fail(`${t.name}: ${e.message}`);
    }
  }

  try {
    const call = (to, data) => rpc("eth_call", [{ to, data }, "latest"]);
    const [b, w, n, k] = await Promise.all([call(keys, SEL.chainBlock), call(keys, SEL.totalWallets), call(inbox, SEL.noteCount), call(inbox, SEL.keys)]);
    const word32 = (x) => isHex(x) && x.length === 66;
    if (word32(b) && BigInt(b) > 0n && word32(w) && word32(n)) ok(`chainBlock() = ${BigInt(b)}, totalWallets() = ${BigInt(w)}, noteCount() = ${BigInt(n)}`);
    else fail("chainBlock() / totalWallets() / noteCount() did not answer as expected");
    if (word32(k) && same(`0x${k.slice(26)}`, keys)) ok(`QryptexInbox.keys() = ${keys}`);
    else fail(`QryptexInbox.keys() does not point at ${keys}`);
  } catch (e) {
    fail(`views unreadable: ${e.message}`);
  }

  for (const t of targets) {
    if (!isTx(t.tx)) {
      fail(`${t.name}: no valid creation tx given; runtime alone is not a full match`);
      continue;
    }
    try {
      const [tx, rc] = await Promise.all([rpc("eth_getTransactionByHash", [t.tx]), rpc("eth_getTransactionReceipt", [t.tx])]);
      const want = expectedCreation(ART, t.name, keys);
      if (!tx || !rc) fail(`${t.name}: creation tx ${t.tx} not found`);
      else if (rc.status !== "0x1") fail(`${t.name}: creation tx failed`);
      else if (!same(rc.contractAddress, t.at)) fail(`${t.name}: tx created ${rc.contractAddress}, not ${t.at}`);
      else if (tx.to) fail(`${t.name}: tx has a recipient, not a deployment`);
      else if (String(tx.input).toLowerCase() === want)
        ok(`${t.name}: creation input is exactly this build's creation code${t.name === "QryptexInbox" ? " + the QryptexKeys address" : " (no constructor arguments)"}`);
      else fail(`${t.name}: creation input differs from this build`);
    } catch (e) {
      fail(`${t.name}: creation tx unreadable: ${e.message}`);
    }
  }
  return done();
}
