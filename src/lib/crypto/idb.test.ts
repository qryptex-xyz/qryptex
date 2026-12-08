import "fake-indexeddb/auto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateIdentity } from "./hybrid";
import { makeBackup, wrapIdentity, WrongPassphraseError, type WrappedKey } from "./keystore";
import { KeyExistsError, getKey, importBackup, listKeys, saveKey } from "./idb";

const FAST = { m: 8192, t: 1, p: 1 };
const chainId = 4663;
const flip = (h: string) => `${h.slice(0, -2)}${h.endsWith("00") ? "01" : "00"}` as `0x${string}`;
const wrap = (address: `0x${string}`, pass = "backup passphrase") => wrapIdentity(generateIdentity(), pass, { chainId, address }, FAST);

test("saveKey uses add(): a second record with the same id is refused and the first stays", async () => {
  const owner = "0x1111111111111111111111111111111111111111" as const;
  const w = await wrap(owner);
  await saveKey(w);
  const other: WrappedKey = { ...w, keyVersion: 9, ciphertext: flip(w.ciphertext) };
  await assert.rejects(saveKey(other), KeyExistsError);
  const stored = await getKey(w);
  assert.equal(stored?.ciphertext, w.ciphertext);
  assert.equal(stored?.keyVersion, 0);
});

test("a valid new backup is imported after the passphrase opens it", async () => {
  const owner = "0x2222222222222222222222222222222222222222" as const;
  const a = await wrap(owner);
  const b = await wrap(owner);
  const r = await importBackup(JSON.stringify(makeBackup([a, b])), "backup passphrase", { chainId, address: owner });
  assert.equal(r.added.length, 2);
  assert.equal(r.unchanged.length, 0);
  assert.equal((await listKeys(chainId, owner)).length, 2);
});

test("importing a key that is already stored never overwrites it", async () => {
  const owner = "0x3333333333333333333333333333333333333333" as const;
  const w = await wrap(owner);
  await saveKey(w);
  // Same key, re-wrapped copy in the backup (different salt/nonce): the passphrase proves it is the same key, so no-op.
  const again = await importBackup(JSON.stringify(makeBackup([w])), "backup passphrase", { chainId, address: owner });
  assert.equal(again.added.length, 0);
  assert.equal(again.unchanged.length, 1);
  // Wrong passphrase for the already stored key: refused, stored copy untouched.
  await assert.rejects(importBackup(JSON.stringify(makeBackup([w])), "not the passphrase", { chainId, address: owner }), WrongPassphraseError);
  // A record with the same id but altered ciphertext cannot pass the passphrase check, so it can never replace the stored one.
  await assert.rejects(importBackup(JSON.stringify(makeBackup([{ ...w, ciphertext: flip(w.ciphertext) }])), "backup passphrase", { chainId, address: owner }));
  assert.equal((await getKey(w))?.ciphertext, w.ciphertext);
  assert.equal((await listKeys(chainId, owner)).length, 1);
});

test("tampered backups are rejected and nothing is written", async () => {
  const owner = "0x4444444444444444444444444444444444444444" as const;
  const good = await wrap(owner);
  const victim = await wrap(owner);
  // Swap in another key's public bundle and hash: the decrypted secrets do not derive it.
  const swapped: WrappedKey = { ...victim, publicBundle: good.publicBundle, keyHash: good.keyHash, fingerprint: good.fingerprint };
  await assert.rejects(importBackup(JSON.stringify(makeBackup([good, swapped])), "backup passphrase", { chainId, address: owner }));
  // Edited ciphertext.
  await assert.rejects(importBackup(JSON.stringify(makeBackup([{ ...victim, ciphertext: flip(victim.ciphertext) }])), "backup passphrase", { chainId, address: owner }));
  // Record moved to another address (AES-GCM associated data no longer matches).
  const moved = { ...victim, address: owner };
  const elsewhere = await wrap("0x5555555555555555555555555555555555555555");
  await assert.rejects(importBackup(JSON.stringify(makeBackup([{ ...elsewhere, address: moved.address }])), "backup passphrase", { chainId, address: owner }));
  // Nothing from any rejected file was stored, including the good record that shared a file with a bad one.
  assert.equal((await listKeys(chainId, owner)).length, 0);
  // A backup for another wallet is refused.
  await assert.rejects(importBackup(JSON.stringify(makeBackup([elsewhere])), "backup passphrase", { chainId, address: owner }), /no keys for the connected wallet/);
});
