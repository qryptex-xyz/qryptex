// Small byte helpers shared by the crypto module (no dependencies beyond noble).
import { bytesToHex as b2h, concatBytes, hexToBytes as h2b, utf8ToBytes } from "@noble/hashes/utils.js";

export { concatBytes, utf8ToBytes };

export function toHex(bytes: Uint8Array): `0x${string}` {
  return `0x${b2h(bytes)}`;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error("not a hex string");
  return h2b(clean);
}

export function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

export function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

export function u64be(n: bigint | number): Uint8Array {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** 20-byte address from a 0x string; throws on anything else. */
export function addressBytes(address: string): Uint8Array {
  const b = fromHex(address);
  if (b.length !== 20) throw new Error("address must be 20 bytes");
  return b;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function isAllZero(a: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= a[i];
  return acc === 0;
}

/** Copy into a fresh ArrayBuffer-backed array (WebCrypto wants a plain BufferSource). */
export function plain(a: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length);
  out.set(a);
  return out;
}
