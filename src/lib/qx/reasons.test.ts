import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ACK_REASONS, KEY_REASONS, SEND_REASONS, reasonText } from "./reasons";

function constants(file: string): Map<string, bigint> {
  const src = readFileSync(new URL(`../../../contracts/src/${file}`, import.meta.url), "utf8");
  const out = new Map<string, bigint>();
  for (const m of src.matchAll(/uint256 public constant (R_[A-Z0-9_]+) = 1 << (\d+);/g)) out.set(m[1], 1n << BigInt(m[2]));
  return out;
}

test("key reason bits match QryptexKeys.sol", () => {
  const sol = constants("QryptexKeys.sol");
  assert.equal(sol.size, KEY_REASONS.length);
  for (const r of KEY_REASONS) assert.equal(sol.get(r.name), r.bit, r.name);
});

test("send and ack reason bits match QryptexInbox.sol", () => {
  const sol = constants("QryptexInbox.sol");
  assert.equal(sol.size, SEND_REASONS.length + ACK_REASONS.length);
  for (const r of [...SEND_REASONS, ...ACK_REASONS]) assert.equal(sol.get(r.name), r.bit, r.name);
});

test("reason text joins every set bit", () => {
  assert.match(reasonText(2n | 64n, SEND_REASONS), /not published a key.*blocked/);
  assert.equal(reasonText(0n, SEND_REASONS), "unknown reason");
});
