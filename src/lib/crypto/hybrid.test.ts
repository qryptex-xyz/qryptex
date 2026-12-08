import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "@noble/hashes/utils.js";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  checkBundle,
  decapsulateHybrid,
  deriveKeys,
  encapsulateHybrid,
  fingerprint,
  frameText,
  generateIdentity,
  keyHash,
  openNote,
  openWithSecrets,
  OpenError,
  sealNote,
  sealWithSecrets,
  sealedSizeFor,
  unframeText,
  type NoteContext,
} from "./hybrid";
import { KEM_PART_BYTES, KEY_BUNDLE_BYTES, MLKEM_PK_BYTES, PAD_BLOCK } from "./constants";

const alice = "0x1111111111111111111111111111111111111111";
const bob = "0x2222222222222222222222222222222222222222";
const ctx: NoteContext = { chainId: 4663, recipient: bob, keyVersion: 1, sender: alice };

async function rejectsWith(p: Promise<unknown>, code: string) {
  await assert.rejects(p, (e: unknown) => e instanceof OpenError && e.code === code);
}

test("round trip: a note sealed to Bob's bundle opens with Bob's keys", async () => {
  const keys = deriveKeys(generateIdentity());
  assert.equal(keys.bundle.length, KEY_BUNDLE_BYTES);
  const note = await sealNote(keys.bundle, ctx, "Refund 0.2 ETH to 0xabc… please — tx 0x1234");
  assert.equal(note.kemPart.length, KEM_PART_BYTES);
  assert.equal(note.sealed.length, sealedSizeFor(note.textBytes));
  const out = await openNote(keys, note.kemPart, note.sealed, ctx);
  assert.equal(out.text, "Refund 0.2 ETH to 0xabc… please — tx 0x1234");
  assert.equal(out.senderBound, true);
});

test("hybrid: a wrong ML-KEM shared secret alone makes opening fail", async () => {
  const keys = deriveKeys(generateIdentity());
  const parts = encapsulateHybrid(keys.bundle);
  const note = await sealWithSecrets(parts, keys.bundle, ctx, "hello");
  const real = decapsulateHybrid(keys, note.kemPart);
  assert.deepEqual(real.ssMlkem, parts.ssMlkem);
  assert.deepEqual(real.ssX25519, parts.ssX25519);
  // Control: the right pair opens.
  assert.equal((await openWithSecrets(real, note.kemPart, note.sealed, keys.bundle, ctx)).text, "hello");
  // Correct X25519 secret, wrong ML-KEM secret.
  await rejectsWith(
    openWithSecrets({ ssMlkem: randomBytes(32), ssX25519: real.ssX25519 }, note.kemPart, note.sealed, keys.bundle, ctx),
    "auth-failed",
  );
});

test("hybrid: a wrong X25519 shared secret alone makes opening fail", async () => {
  const keys = deriveKeys(generateIdentity());
  const parts = encapsulateHybrid(keys.bundle);
  const note = await sealWithSecrets(parts, keys.bundle, ctx, "hello");
  const real = decapsulateHybrid(keys, note.kemPart);
  await rejectsWith(
    openWithSecrets({ ssMlkem: real.ssMlkem, ssX25519: randomBytes(32) }, note.kemPart, note.sealed, keys.bundle, ctx),
    "auth-failed",
  );
});

test("hybrid with real keys: holding only one of the two secret keys does not open the note", async () => {
  const bobKeys = deriveKeys(generateIdentity());
  const other = deriveKeys(generateIdentity());
  const note = await sealNote(bobKeys.bundle, ctx, "only Bob");
  // Attacker has Bob's X25519 secret (classical key broken) but not his ML-KEM secret.
  await rejectsWith(openNote({ ...bobKeys, mlkemSecret: other.mlkemSecret }, note.kemPart, note.sealed, ctx), "auth-failed");
  // Attacker has Bob's ML-KEM secret but not his X25519 secret.
  await rejectsWith(openNote({ ...bobKeys, x25519Secret: other.x25519Secret }, note.kemPart, note.sealed, ctx), "auth-failed");
  // Both right: opens.
  assert.equal((await openNote(bobKeys, note.kemPart, note.sealed, ctx)).text, "only Bob");
});

test("tampering with any stored byte fails with a clear error", async () => {
  const keys = deriveKeys(generateIdentity());
  const note = await sealNote(keys.bundle, ctx, "do not change me");
  for (const i of [0, 500, 1087, 1100, 1119]) {
    const kem = note.kemPart.slice();
    kem[i] ^= 0x01;
    await assert.rejects(openNote(keys, kem, note.sealed, ctx), (e: unknown) => e instanceof OpenError);
  }
  for (const i of [5, 13, 20, note.sealed.length - 1]) {
    const s = note.sealed.slice();
    s[i] ^= 0x80;
    await rejectsWith(openNote(keys, note.kemPart, s, ctx), "auth-failed");
  }
  const bad = note.sealed.slice();
  bad[0] = 9;
  await rejectsWith(openNote(keys, note.kemPart, bad, ctx), "malformed");
  await rejectsWith(openNote(keys, note.kemPart.slice(0, 1000), note.sealed, ctx), "malformed");
});

test("context binding: other sender, recipient, key version or chain fails", async () => {
  const keys = deriveKeys(generateIdentity());
  const note = await sealNote(keys.bundle, ctx, "bound");
  for (const c of [
    { ...ctx, sender: "0x3333333333333333333333333333333333333333" },
    { ...ctx, recipient: alice },
    { ...ctx, keyVersion: 2 },
    { ...ctx, chainId: 1 },
  ]) {
    await rejectsWith(openNote(keys, note.kemPart, note.sealed, c), "auth-failed");
  }
});

test("a note sealed without a sender opens for any sender and says it is unbound", async () => {
  const keys = deriveKeys(generateIdentity());
  const note = await sealNote(keys.bundle, { ...ctx, sender: null }, "unbound");
  const out = await openNote(keys, note.kemPart, note.sealed, { ...ctx, sender: "0x4444444444444444444444444444444444444444" });
  assert.equal(out.text, "unbound");
  assert.equal(out.senderBound, false);
});

test("bundle checks: wrong length, bad ML-KEM coefficient, zero X25519 key", () => {
  const keys = deriveKeys(generateIdentity());
  assert.deepEqual(checkBundle(keys.bundle), { ok: true });
  assert.equal(checkBundle(keys.bundle.slice(1)).ok, false);
  const badKem = keys.bundle.slice();
  badKem[0] = 0xff;
  badKem[1] = 0xff; // first coefficient = 0xfff = 4095 >= 3329
  assert.equal(checkBundle(badKem).ok, false);
  const zeroX = keys.bundle.slice();
  zeroX.fill(0, MLKEM_PK_BYTES);
  assert.equal(checkBundle(zeroX).ok, false);
  assert.throws(() => encapsulateHybrid(badKem));
});

test("low-order X25519 points are refused on both sides", async () => {
  const keys = deriveKeys(generateIdentity());
  const lowOrder = new Uint8Array(32);
  lowOrder[0] = 1; // u = 1 is a low-order point
  const bundle = keys.bundle.slice();
  bundle.set(lowOrder, MLKEM_PK_BYTES);
  assert.throws(() => encapsulateHybrid(bundle));
  const note = await sealNote(keys.bundle, ctx, "x");
  const kem = note.kemPart.slice();
  kem.set(lowOrder, 1088);
  await rejectsWith(openNote(keys, kem, note.sealed, ctx), "low-order");
});

test("padding hides the exact length inside 64-byte steps; limits enforced", () => {
  assert.equal(frameText("a").length, PAD_BLOCK);
  assert.equal(frameText("x".repeat(62)).length, PAD_BLOCK);
  assert.equal(frameText("x".repeat(63)).length, PAD_BLOCK * 2);
  assert.equal(unframeText(frameText("héllo ✓")), "héllo ✓");
  assert.throws(() => frameText(""));
  assert.throws(() => frameText("x".repeat(2001)));
  const f = frameText("abc");
  f[10] = 1; // non-zero padding
  assert.throws(() => unframeText(f));
});

test("fingerprint and key hash are stable and derived from the bundle", () => {
  const id = generateIdentity();
  const a = deriveKeys(id);
  const b = deriveKeys({ mlkemSeed: id.mlkemSeed.slice(), x25519Secret: id.x25519Secret.slice() });
  assert.equal(keyHash(a.bundle), keyHash(b.bundle));
  assert.match(fingerprint(a.bundle), /^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
  assert.equal(fingerprint(a.bundle).replace(/ /g, ""), keyHash(a.bundle).slice(2, 34));
  // x25519 secret really produces the public half in the bundle
  assert.deepEqual(a.bundle.slice(MLKEM_PK_BYTES), x25519.getPublicKey(id.x25519Secret));
});
