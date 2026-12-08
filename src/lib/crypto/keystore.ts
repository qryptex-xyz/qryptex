// Passphrase-wrapped key records. The two secrets of an Identity are encrypted with
// AES-256-GCM under a key derived from the owner's passphrase with Argon2id, then kept in
// IndexedDB (this browser only) and in backup files the owner downloads. The server never
// sees any of it.

import { argon2idAsync } from "@noble/hashes/argon2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { MLKEM_SEED_BYTES, X25519_BYTES } from "./constants";
import { addressBytes, concatBytes, fromHex, plain, toHex, u64be, utf8ToBytes } from "./bytes";
import { deriveKeys, fingerprint, keyHash, type Identity } from "./hybrid";

export type KdfParams = { alg: "argon2id"; m: number; t: number; p: number; salt: string };

/** OWASP's minimum Argon2id profile (19 MiB, 2 passes, 1 lane). Takes about a second in a browser. */
export const DEFAULT_KDF = { m: 19456, t: 2, p: 1 } as const;
export const MIN_PASSPHRASE = 10;

export type WrappedKey = {
  format: "qryptex-key";
  v: 1;
  chainId: number;
  address: `0x${string}`;
  /** Key version in QryptexKeys once registered; 0 while it only exists in this browser. */
  keyVersion: number;
  /** keccak256 of the public bundle (matches QryptexKeys.keyHash). */
  keyHash: `0x${string}`;
  fingerprint: string;
  /** Public bundle hex, so a backup can be checked against the chain without the passphrase. */
  publicBundle: `0x${string}`;
  kdf: KdfParams;
  nonce: `0x${string}`;
  /** AES-GCM(mlkemSeed || x25519Secret). */
  ciphertext: `0x${string}`;
  createdAt: number;
};

export class WrongPassphraseError extends Error {
  constructor() {
    super("Wrong passphrase, or the backup was changed.");
    this.name = "WrongPassphraseError";
  }
}

function wrapAad(w: Pick<WrappedKey, "chainId" | "address" | "keyHash">): Uint8Array {
  return concatBytes(utf8ToBytes("qryptex.keystore.v1"), u64be(w.chainId), addressBytes(w.address), fromHex(w.keyHash));
}

async function kdf(passphrase: string, params: KdfParams): Promise<Uint8Array> {
  return argon2idAsync(utf8ToBytes(passphrase.normalize("NFKC")), fromHex(params.salt), {
    m: params.m,
    t: params.t,
    p: params.p,
    dkLen: 32,
    asyncTick: 10,
  });
}

export function passphraseProblem(passphrase: string): string | null {
  if (passphrase.normalize("NFKC").length < MIN_PASSPHRASE) return `Use at least ${MIN_PASSPHRASE} characters.`;
  return null;
}

export async function wrapIdentity(
  id: Identity,
  passphrase: string,
  meta: { chainId: number; address: `0x${string}`; keyVersion?: number },
  params: { m: number; t: number; p: number } = DEFAULT_KDF,
): Promise<WrappedKey> {
  const problem = passphraseProblem(passphrase);
  if (problem) throw new Error(problem);
  const keys = deriveKeys(id);
  const kdfParams: KdfParams = { alg: "argon2id", ...params, salt: toHex(randomBytes(16)) };
  const base = {
    chainId: meta.chainId,
    address: meta.address.toLowerCase() as `0x${string}`,
    keyHash: keyHash(keys.bundle),
  };
  const wrapKey = await kdf(passphrase, kdfParams);
  const nonce = randomBytes(12);
  const k = await crypto.subtle.importKey("raw", plain(wrapKey), { name: "AES-GCM" }, false, ["encrypt"]);
  wrapKey.fill(0);
  const secret = concatBytes(id.mlkemSeed, id.x25519Secret);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: plain(wrapAad(base)) }, k, secret),
  );
  secret.fill(0);
  return {
    format: "qryptex-key",
    v: 1,
    ...base,
    keyVersion: meta.keyVersion ?? 0,
    fingerprint: fingerprint(keys.bundle),
    publicBundle: toHex(keys.bundle),
    kdf: kdfParams,
    nonce: toHex(nonce),
    ciphertext: toHex(ct),
    createdAt: Date.now(),
  };
}

export async function unwrapIdentity(w: WrappedKey, passphrase: string): Promise<Identity> {
  validateWrapped(w);
  const wrapKey = await kdf(passphrase, w.kdf);
  const k = await crypto.subtle.importKey("raw", plain(wrapKey), { name: "AES-GCM" }, false, ["decrypt"]);
  wrapKey.fill(0);
  let secret: Uint8Array;
  try {
    secret = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: plain(fromHex(w.nonce)), additionalData: plain(wrapAad(w)) },
        k,
        plain(fromHex(w.ciphertext)),
      ),
    );
  } catch {
    throw new WrongPassphraseError();
  }
  const id: Identity = {
    mlkemSeed: secret.slice(0, MLKEM_SEED_BYTES),
    x25519Secret: secret.slice(MLKEM_SEED_BYTES, MLKEM_SEED_BYTES + X25519_BYTES),
  };
  secret.fill(0);
  // The record also carries the public bundle: refuse a record whose secrets do not produce it.
  if (keyHash(deriveKeys(id).bundle) !== w.keyHash) throw new WrongPassphraseError();
  return id;
}

/** Structural check of a record read from IndexedDB or a backup file. Throws with a plain reason. */
export function validateWrapped(w: unknown): asserts w is WrappedKey {
  const r = w as Partial<WrappedKey> | null;
  const hex = (s: unknown) => typeof s === "string" && /^0x[0-9a-fA-F]*$/.test(s);
  if (!r || r.format !== "qryptex-key" || r.v !== 1) throw new Error("not a Qryptex key record");
  if (!Number.isInteger(r.chainId) || !Number.isInteger(r.keyVersion) || (r.keyVersion as number) < 0) {
    throw new Error("bad chain id or key version");
  }
  if (!hex(r.address) || (r.address as string).length !== 42) throw new Error("bad address");
  if (!hex(r.keyHash) || (r.keyHash as string).length !== 66) throw new Error("bad key hash");
  if (!hex(r.publicBundle) || !hex(r.nonce) || !hex(r.ciphertext)) throw new Error("bad hex field");
  if (keyHash(fromHex(r.publicBundle as string)) !== (r.keyHash as string).toLowerCase()) {
    throw new Error("public key does not match its hash");
  }
  const k = r.kdf;
  if (!k || k.alg !== "argon2id" || !hex(k.salt)) throw new Error("bad KDF parameters");
  // Refuse parameters a hostile file could use to freeze the tab or to weaken the wrap.
  if (k.m < 8192 || k.m > 262144 || k.t < 1 || k.t > 10 || k.p < 1 || k.p > 4) throw new Error("KDF parameters out of range");
}

// ---------------------------------------------------------------- backup file

export type BackupFile = {
  format: "qryptex-key-backup";
  v: 1;
  exportedAt: string;
  note: string;
  keys: WrappedKey[];
};

export function makeBackup(keys: WrappedKey[], now = new Date()): BackupFile {
  if (keys.length === 0) throw new Error("no keys to export");
  return {
    format: "qryptex-key-backup",
    v: 1,
    exportedAt: now.toISOString(),
    note: "Encrypted with your passphrase (Argon2id + AES-256-GCM). Without the passphrase this file cannot open your notes.",
    keys,
  };
}

/** Parse a backup file the owner picked. Size-capped and fully validated before anything is stored. */
export function parseBackup(text: string): BackupFile {
  if (text.length > 512 * 1024) throw new Error("file too large for a key backup");
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("not a JSON file");
  }
  const b = data as Partial<BackupFile> | null;
  if (!b || b.format !== "qryptex-key-backup" || b.v !== 1 || !Array.isArray(b.keys)) {
    throw new Error("not a Qryptex key backup");
  }
  if (b.keys.length === 0 || b.keys.length > 64) throw new Error("backup holds no keys or too many");
  b.keys.forEach((k) => validateWrapped(k));
  return b as BackupFile;
}

export function recordId(w: Pick<WrappedKey, "chainId" | "address" | "keyHash">): string {
  return `${w.chainId}:${w.address.toLowerCase()}:${w.keyHash.toLowerCase()}`;
}

