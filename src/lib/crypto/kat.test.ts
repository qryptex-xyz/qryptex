// ML-KEM-768 against NIST's own ACVP vectors (FIPS 203 final), ML-KEM-768 groups only.
// Source and sha256 of the full files are recorded in acvp/ml-kem-768.json.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { fromHex, toHex, concatBytes } from "./bytes";
import { mlkemPublicKeyValid } from "./hybrid";

type V = Record<string, string | boolean | number>;
const acvp = JSON.parse(readFileSync(new URL("./acvp/ml-kem-768.json", import.meta.url), "utf8")) as Record<string, V[]>;
const hx = (v: unknown) => fromHex(String(v));

test("ACVP keyGen: 25 ML-KEM-768 cases give the exact ek and dk", () => {
  assert.equal(acvp.keyGen.length, 25);
  for (const t of acvp.keyGen) {
    const { publicKey, secretKey } = ml_kem768.keygen(concatBytes(hx(t.d), hx(t.z)));
    assert.equal(toHex(publicKey), toHex(hx(t.ek)), `tc ${t.tcId} ek`);
    assert.equal(toHex(secretKey), toHex(hx(t.dk)), `tc ${t.tcId} dk`);
  }
});

test("ACVP encapsulation: 25 cases give the exact ciphertext and shared secret, and decapsulate back", () => {
  assert.equal(acvp.encapsulation.length, 25);
  for (const t of acvp.encapsulation) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(hx(t.ek), hx(t.m));
    assert.equal(toHex(cipherText), toHex(hx(t.c)), `tc ${t.tcId} c`);
    assert.equal(toHex(sharedSecret), toHex(hx(t.k)), `tc ${t.tcId} k`);
    assert.equal(toHex(ml_kem768.decapsulate(hx(t.c), hx(t.dk))), toHex(hx(t.k)));
  }
});

test("ACVP decapsulation: valid and modified ciphertexts give the expected key (implicit rejection)", () => {
  assert.equal(acvp.decapsulation.length, 10);
  let modified = 0;
  for (const t of acvp.decapsulation) {
    const k = ml_kem768.decapsulate(hx(t.c), hx(t.dk));
    assert.equal(toHex(k), toHex(hx(t.k)), `tc ${t.tcId} (${t.reason})`);
    if (t.reason === "modified ciphertext") modified++;
  }
  assert.ok(modified >= 3, "the set includes modified ciphertexts");
});

test("ACVP encapsulation key check: our FIPS 203 modulus check agrees on all 10 cases", () => {
  assert.equal(acvp.encapsulationKeyCheck.length, 10);
  let rejected = 0;
  for (const t of acvp.encapsulationKeyCheck) {
    const ok = mlkemPublicKeyValid(hx(t.ek));
    assert.equal(ok, t.testPassed, `tc ${t.tcId} (${t.reason})`);
    if (!ok) rejected++;
    // noble itself refuses to encapsulate to the same bad keys.
    if (!t.testPassed) assert.throws(() => ml_kem768.encapsulate(hx(t.ek)));
  }
  assert.ok(rejected >= 3);
});
