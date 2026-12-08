// Hybrid note encryption: ML-KEM-768 (FIPS 203) + X25519 -> HKDF-SHA256 -> AES-256-GCM.
//
// Everything here runs in the browser (or Node for tests). No key, secret or plaintext
// leaves this module except the two public outputs that go on chain: the KEM part
// (ML-KEM ciphertext || ephemeral X25519 public key) and the sealed part (header || AES-GCM
// ciphertext). The AES key is derived from BOTH shared secrets, so a reader needs to break
// ML-KEM-768 AND X25519 to recover a note; the tests prove a wrong value for either one fails.

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { randomBytes } from "@noble/hashes/utils.js";
import {
  FLAG_SENDER_BOUND,
  FORMAT_VERSION,
  GCM_TAG_BYTES,
  KEM_PART_BYTES,
  KEY_BUNDLE_BYTES,
  LABEL,
  MAX_NOTE_BYTES,
  MAX_SEALED_BYTES,
  MLKEM_CT_BYTES,
  MLKEM_PK_BYTES,
  MLKEM_SEED_BYTES,
  PAD_BLOCK,
  SEALED_HEADER_BYTES,
  X25519_BYTES,
} from "./constants";
import { addressBytes, concatBytes, equalBytes, isAllZero, plain, toHex, u16be, u32be, u64be, utf8ToBytes } from "./bytes";

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

/** The two secrets a wallet owner keeps in this browser. Everything else is derived. */
export type Identity = {
  /** ML-KEM-768 key generation seed d || z (64 bytes). */
  mlkemSeed: Uint8Array;
  /** X25519 secret scalar (32 bytes). */
  x25519Secret: Uint8Array;
};

export type DerivedKeys = {
  /** 1216-byte bundle registered on chain: ML-KEM-768 public key || X25519 public key. */
  bundle: Uint8Array;
  mlkemPublic: Uint8Array;
  mlkemSecret: Uint8Array;
  x25519Public: Uint8Array;
  x25519Secret: Uint8Array;
};

/** Where a note goes and who sends it. All of it is public on chain and bound into AES-GCM. */
export type NoteContext = {
  chainId: number | bigint;
  recipient: string;
  keyVersion: number;
  /** The sending wallet, or null to leave the note unbound to a sender (flag shown to the reader). */
  sender: string | null;
};

export type SealedNote = {
  kemPart: Uint8Array;
  sealed: Uint8Array;
  /** UTF-8 length of the text before padding (stays in this browser; the chain sees only the padded size). */
  textBytes: number;
  /** Bytes the chain will carry for this note (KEM part + sealed part). */
  onChainBytes: number;
};

export type OpenErrorCode =
  | "malformed" // wrong lengths, unknown version, bad framing
  | "low-order" // the ephemeral X25519 key is a low-order point
  | "auth-failed"; // AES-GCM tag mismatch: wrong key, tampered bytes, or different context

export class OpenError extends Error {
  readonly code: OpenErrorCode;
  constructor(code: OpenErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = "OpenError";
  }
}

/** Plain words for each failure, shown in the inbox. */
export const OPEN_ERROR_TEXT: Record<OpenErrorCode, string> = {
  malformed: "The stored bytes are not a Qryptex v1 note (wrong length or format).",
  "low-order": "The note's X25519 part is invalid (low-order point), so it cannot be opened.",
  "auth-failed":
    "Decryption failed: the AES-GCM check did not pass. Either this key version is not the one the note was sealed to, or the bytes were changed after sealing.",
};

// ---------------------------------------------------------------- keys

export function generateIdentity(): Identity {
  return { mlkemSeed: randomBytes(MLKEM_SEED_BYTES), x25519Secret: x25519.utils.randomSecretKey() };
}

export function deriveKeys(id: Identity): DerivedKeys {
  if (id.mlkemSeed.length !== MLKEM_SEED_BYTES || id.x25519Secret.length !== X25519_BYTES) {
    throw new Error("identity has the wrong length");
  }
  // noble reuses a seed buffer passed to keygen: hand it a copy.
  const { publicKey, secretKey } = ml_kem768.keygen(plain(id.mlkemSeed));
  const x25519Public = x25519.getPublicKey(plain(id.x25519Secret));
  return {
    bundle: concatBytes(publicKey, x25519Public),
    mlkemPublic: publicKey,
    mlkemSecret: secretKey,
    x25519Public,
    x25519Secret: plain(id.x25519Secret),
  };
}

export function splitBundle(bundle: Uint8Array): { mlkemPublic: Uint8Array; x25519Public: Uint8Array } {
  if (bundle.length !== KEY_BUNDLE_BYTES) throw new Error(`key bundle must be ${KEY_BUNDLE_BYTES} bytes`);
  return { mlkemPublic: bundle.subarray(0, MLKEM_PK_BYTES), x25519Public: bundle.subarray(MLKEM_PK_BYTES) };
}

/**
 * FIPS 203 section 7.2 "modulus check" on the ML-KEM-768 encapsulation key: every 12-bit
 * coefficient of the encoded vector must be < q = 3329. The same rule runs in
 * QryptexKeyCheck.sol, so the registry and the browser reject the same keys.
 */
export function mlkemPublicKeyValid(pk: Uint8Array): boolean {
  if (pk.length !== MLKEM_PK_BYTES) return false;
  const encoded = MLKEM_PK_BYTES - 32; // 1152 bytes of coefficients, then the 32-byte seed rho
  for (let i = 0; i < encoded; i += 3) {
    const b0 = pk[i];
    const b1 = pk[i + 1];
    const b2 = pk[i + 2];
    const d1 = b0 | ((b1 & 0x0f) << 8);
    const d2 = (b1 >> 4) | (b2 << 4);
    if (d1 >= 3329 || d2 >= 3329) return false;
  }
  return true;
}

export type BundleCheck = { ok: true } | { ok: false; reason: string };

export function checkBundle(bundle: Uint8Array): BundleCheck {
  if (bundle.length !== KEY_BUNDLE_BYTES) return { ok: false, reason: `expected ${KEY_BUNDLE_BYTES} bytes, got ${bundle.length}` };
  const { mlkemPublic, x25519Public } = splitBundle(bundle);
  if (!mlkemPublicKeyValid(mlkemPublic)) return { ok: false, reason: "ML-KEM-768 key fails the FIPS 203 modulus check" };
  if (isAllZero(x25519Public)) return { ok: false, reason: "X25519 key is all zeros" };
  return { ok: true };
}

/** keccak256 of the bundle: the same value QryptexKeys stores as keyHash. */
export function keyHash(bundle: Uint8Array): `0x${string}` {
  return toHex(keccak_256(bundle));
}

/** First 16 bytes of keyHash in 8 groups of 4 hex characters, for people to compare by eye. */
export function fingerprint(bundle: Uint8Array): string {
  const h = keyHash(bundle).slice(2, 34);
  return h.match(/.{4}/g)!.join(" ");
}

// ---------------------------------------------------------------- framing

export function frameText(text: string): Uint8Array {
  const body = utf8ToBytes(text);
  if (body.length === 0) throw new Error("note is empty");
  if (body.length > MAX_NOTE_BYTES) throw new Error(`note is ${body.length} bytes; the limit is ${MAX_NOTE_BYTES}`);
  const framedLen = 2 + body.length;
  const padded = Math.ceil(framedLen / PAD_BLOCK) * PAD_BLOCK;
  const out = new Uint8Array(padded);
  out.set(u16be(body.length), 0);
  out.set(body, 2);
  return out;
}

export function unframeText(framed: Uint8Array): string {
  if (framed.length < 2 || framed.length % PAD_BLOCK !== 0) throw new OpenError("malformed", "bad padding");
  const len = (framed[0] << 8) | framed[1];
  if (len === 0 || len > MAX_NOTE_BYTES || 2 + len > framed.length) throw new OpenError("malformed", "bad length");
  for (let i = 2 + len; i < framed.length; i++) if (framed[i] !== 0) throw new OpenError("malformed", "bad padding");
  return new TextDecoder("utf-8", { fatal: true }).decode(framed.subarray(2, 2 + len));
}

/** Size on chain of a note whose text has this many UTF-8 bytes. */
export function sealedSizeFor(textBytes: number): number {
  const padded = Math.ceil((2 + textBytes) / PAD_BLOCK) * PAD_BLOCK;
  return SEALED_HEADER_BYTES + padded + GCM_TAG_BYTES;
}

// ---------------------------------------------------------------- key schedule

/**
 * The hybrid combiner. ikm = ss_mlkem || ss_x25519, salt = "qryptex.v1",
 * info = label || KEM part || recipient X25519 key || keccak(recipient ML-KEM key).
 * Binding the ciphertexts and keys into info follows the usual hybrid-KEM advice: the key
 * depends on everything an attacker could swap.
 */
export function combineSecrets(
  ssMlkem: Uint8Array,
  ssX25519: Uint8Array,
  kemPart: Uint8Array,
  recipientBundle: Uint8Array,
): Uint8Array {
  if (ssMlkem.length !== 32 || ssX25519.length !== 32) throw new Error("shared secrets must be 32 bytes");
  const { mlkemPublic, x25519Public } = splitBundle(recipientBundle);
  const info = concatBytes(utf8ToBytes(`${LABEL} note key`), kemPart, x25519Public, keccak_256(mlkemPublic));
  return hkdf(sha256, concatBytes(ssMlkem, ssX25519), utf8ToBytes(LABEL), info, 32);
}

export function associatedData(ctx: NoteContext, flags: number): Uint8Array {
  const sender = ctx.sender && flags & FLAG_SENDER_BOUND ? ctx.sender : ZERO_ADDRESS;
  return concatBytes(
    utf8ToBytes(LABEL),
    u64be(BigInt(ctx.chainId)),
    addressBytes(ctx.recipient),
    u32be(ctx.keyVersion),
    addressBytes(sender),
    new Uint8Array([FORMAT_VERSION, flags]),
  );
}

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto is not available in this browser (needs a secure context: https or localhost)");
  return s;
}

async function aesGcm(mode: "encrypt" | "decrypt", key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, data: Uint8Array) {
  const k = await subtle().importKey("raw", plain(key), { name: "AES-GCM" }, false, [mode]);
  const params = { name: "AES-GCM", iv: plain(nonce), additionalData: plain(aad), tagLength: 128 };
  const out = mode === "encrypt" ? await subtle().encrypt(params, k, plain(data)) : await subtle().decrypt(params, k, plain(data));
  return new Uint8Array(out);
}

// ---------------------------------------------------------------- seal / open

export type SealParts = { kemPart: Uint8Array; ssMlkem: Uint8Array; ssX25519: Uint8Array };

/** Step 1 of sealing: both key agreements against the recipient bundle. Exposed for tests. */
export function encapsulateHybrid(recipientBundle: Uint8Array): SealParts {
  const check = checkBundle(recipientBundle);
  if (!check.ok) throw new Error(`recipient key rejected: ${check.reason}`);
  const { mlkemPublic, x25519Public } = splitBundle(recipientBundle);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(plain(mlkemPublic));
  const eph = x25519.utils.randomSecretKey();
  const ephPublic = x25519.getPublicKey(eph);
  // noble rejects low-order peer keys here (throws), so a broken bundle cannot yield a zero secret.
  const ssX25519 = x25519.getSharedSecret(eph, plain(x25519Public));
  eph.fill(0);
  return { kemPart: concatBytes(cipherText, ephPublic), ssMlkem: sharedSecret, ssX25519 };
}

/** Step 1 of opening: both key agreements with the recipient's secrets. Exposed for tests. */
export function decapsulateHybrid(keys: DerivedKeys, kemPart: Uint8Array): { ssMlkem: Uint8Array; ssX25519: Uint8Array } {
  if (kemPart.length !== KEM_PART_BYTES) throw new OpenError("malformed", `KEM part must be ${KEM_PART_BYTES} bytes`);
  const ct = kemPart.subarray(0, MLKEM_CT_BYTES);
  const ephPublic = kemPart.subarray(MLKEM_CT_BYTES);
  // ML-KEM uses implicit rejection: a wrong key or tampered ciphertext gives a pseudo-random
  // secret rather than an error, and AES-GCM then refuses to open.
  const ssMlkem = ml_kem768.decapsulate(plain(ct), plain(keys.mlkemSecret));
  let ssX25519: Uint8Array;
  try {
    ssX25519 = x25519.getSharedSecret(plain(keys.x25519Secret), plain(ephPublic));
  } catch {
    throw new OpenError("low-order", "ephemeral X25519 key is low-order");
  }
  return { ssMlkem, ssX25519 };
}

export async function sealWithSecrets(
  parts: SealParts,
  recipientBundle: Uint8Array,
  ctx: NoteContext,
  text: string,
): Promise<SealedNote> {
  const framed = frameText(text);
  const flags = ctx.sender ? FLAG_SENDER_BOUND : 0;
  const key = combineSecrets(parts.ssMlkem, parts.ssX25519, parts.kemPart, recipientBundle);
  const nonce = randomBytes(12);
  const ct = await aesGcm("encrypt", key, nonce, associatedData(ctx, flags), framed);
  key.fill(0);
  const sealed = concatBytes(new Uint8Array([FORMAT_VERSION, flags]), nonce, ct);
  if (sealed.length > MAX_SEALED_BYTES) throw new Error("note too long");
  return {
    kemPart: parts.kemPart,
    sealed,
    textBytes: framed[0] * 256 + framed[1],
    onChainBytes: parts.kemPart.length + sealed.length,
  };
}

/** Encrypt a note to a registered key bundle. Returns the two byte strings the contract stores. */
export async function sealNote(recipientBundle: Uint8Array, ctx: NoteContext, text: string): Promise<SealedNote> {
  const parts = encapsulateHybrid(recipientBundle);
  try {
    return await sealWithSecrets(parts, recipientBundle, ctx, text);
  } finally {
    parts.ssMlkem.fill(0);
    parts.ssX25519.fill(0);
  }
}

export function parseSealed(sealed: Uint8Array): { version: number; flags: number; nonce: Uint8Array; body: Uint8Array } {
  if (sealed.length < SEALED_HEADER_BYTES + PAD_BLOCK + GCM_TAG_BYTES || sealed.length > MAX_SEALED_BYTES) {
    throw new OpenError("malformed", "sealed part has the wrong size");
  }
  const version = sealed[0];
  const flags = sealed[1];
  if (version !== FORMAT_VERSION) throw new OpenError("malformed", `unknown format version ${version}`);
  if ((flags & ~FLAG_SENDER_BOUND) !== 0) throw new OpenError("malformed", "unknown flags");
  return { version, flags, nonce: sealed.subarray(2, 14), body: sealed.subarray(14) };
}

export async function openWithSecrets(
  secrets: { ssMlkem: Uint8Array; ssX25519: Uint8Array },
  kemPart: Uint8Array,
  sealed: Uint8Array,
  recipientBundle: Uint8Array,
  ctx: NoteContext,
): Promise<{ text: string; senderBound: boolean }> {
  const { flags, nonce, body } = parseSealed(sealed);
  const key = combineSecrets(secrets.ssMlkem, secrets.ssX25519, kemPart, recipientBundle);
  let framed: Uint8Array;
  try {
    framed = await aesGcm("decrypt", key, nonce, associatedData(ctx, flags), body);
  } catch {
    throw new OpenError("auth-failed", "AES-GCM authentication failed");
  } finally {
    key.fill(0);
  }
  return { text: unframeText(framed), senderBound: (flags & FLAG_SENDER_BOUND) !== 0 };
}

/** Decrypt a note with this browser's keys. Throws OpenError with a code the UI explains. */
export async function openNote(
  keys: DerivedKeys,
  kemPart: Uint8Array,
  sealed: Uint8Array,
  ctx: NoteContext,
): Promise<{ text: string; senderBound: boolean }> {
  const secrets = decapsulateHybrid(keys, kemPart);
  try {
    return await openWithSecrets(secrets, kemPart, sealed, keys.bundle, ctx);
  } finally {
    secrets.ssMlkem.fill(0);
    secrets.ssX25519.fill(0);
  }
}

export function sameBundle(a: Uint8Array, b: Uint8Array): boolean {
  return equalBytes(a, b);
}
