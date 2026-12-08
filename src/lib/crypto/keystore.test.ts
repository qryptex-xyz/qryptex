import "fake-indexeddb/auto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { deriveKeys, generateIdentity, keyHash, openNote, sealNote } from "./hybrid";
import { DEFAULT_KDF, makeBackup, parseBackup, unwrapIdentity, wrapIdentity, WrongPassphraseError } from "./keystore";
import { deleteKey, listKeys, saveKey, setKeyVersion } from "./idb";

const owner = "0x5555555555555555555555555555555555555555" as const;
// Smaller Argon2id cost for the bulk of the tests; one test runs the shipped profile.
const FAST = { m: 8192, t: 1, p: 1 };

test("wrap/unwrap with the shipped Argon2id profile returns the same keys", async () => {
  const id = generateIdentity();
  const w = await wrapIdentity(id, "correct horse battery", { chainId: 4663, address: owner }, DEFAULT_KDF);
  assert.equal(w.kdf.m, 19456);
  assert.equal(w.keyHash, keyHash(deriveKeys(id).bundle));
  const back = await unwrapIdentity(w, "correct horse battery");
  assert.deepEqual(back.mlkemSeed, id.mlkemSeed);
  assert.deepEqual(back.x25519Secret, id.x25519Secret);
});

test("wrong passphrase and edited records are refused", async () => {
  const w = await wrapIdentity(generateIdentity(), "first passphrase", { chainId: 4663, address: owner }, FAST);
  await assert.rejects(unwrapIdentity(w, "second passphrase"), WrongPassphraseError);
  const edited = { ...w, ciphertext: (w.ciphertext.slice(0, -2) + (w.ciphertext.endsWith("00") ? "01" : "00")) as `0x${string}` };
  await assert.rejects(unwrapIdentity(edited, "first passphrase"), WrongPassphraseError);
  // Moving a record to another address breaks the AES-GCM associated data.
  await assert.rejects(unwrapIdentity({ ...w, address: "0x6666666666666666666666666666666666666666" }, "first passphrase"));
  await assert.rejects(wrapIdentity(generateIdentity(), "short", { chainId: 4663, address: owner }, FAST));
});

test("IndexedDB stores only wrapped records; list, version update, delete", async () => {
  const a = await wrapIdentity(generateIdentity(), "passphrase one", { chainId: 4663, address: owner }, FAST);
  const b = await wrapIdentity(generateIdentity(), "passphrase one", { chainId: 4663, address: owner }, FAST);
  await saveKey(a);
  await saveKey(b);
  await setKeyVersion(b, 2);
  await setKeyVersion(a, 1);
  const list = await listKeys(4663, owner.toUpperCase().replace("0X", "0x"));
  assert.deepEqual(list.map((k) => k.keyVersion), [1, 2]);
  for (const k of list) assert.ok(!("mlkemSeed" in k) && k.ciphertext.length > 100);
  assert.equal((await listKeys(1, owner)).length, 0);
  await deleteKey(a);
  assert.equal((await listKeys(4663, owner)).length, 1);
});

test("backup export -> import on a fresh browser opens an old note", async () => {
  const id = generateIdentity();
  const keys = deriveKeys(id);
  const ctx = { chainId: 4663, recipient: owner, keyVersion: 1, sender: "0x7777777777777777777777777777777777777777" };
  const note = await sealNote(keys.bundle, ctx, "kept across devices");
  const w = await wrapIdentity(id, "backup passphrase", { chainId: 4663, address: owner, keyVersion: 1 }, FAST);
  const file = JSON.stringify(makeBackup([w]));
  assert.ok(!file.includes("mlkemSeed"));
  const parsed = parseBackup(file);
  const restored = deriveKeys(await unwrapIdentity(parsed.keys[0], "backup passphrase"));
  assert.equal((await openNote(restored, note.kemPart, note.sealed, ctx)).text, "kept across devices");
});

test("hostile backup files are refused before any work", async () => {
  const w = await wrapIdentity(generateIdentity(), "backup passphrase", { chainId: 4663, address: owner }, FAST);
  assert.throws(() => parseBackup("not json"));
  assert.throws(() => parseBackup(JSON.stringify({ format: "other" })));
  assert.throws(() => parseBackup(JSON.stringify(makeBackup([{ ...w, kdf: { ...w.kdf, m: 4_000_000 } }]))), /out of range/);
  assert.throws(() => parseBackup(JSON.stringify(makeBackup([{ ...w, keyHash: `0x${"00".repeat(32)}` }]))), /does not match/);
  assert.throws(() => parseBackup("x".repeat(600 * 1024)), /too large/);
});
