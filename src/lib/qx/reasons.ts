/*
 * Reason bits of QryptexKeys and QryptexInbox, in plain words. The same values are constants in the contracts
 * (R_* in QryptexKeys.sol / QryptexInbox.sol); reasons.test.ts reads the .sol files and fails if any value drifts.
 */

export type Reason = { bit: bigint; name: string; text: string };

export const KEY_REASONS: Reason[] = [
  { bit: 1n << 0n, name: "R_BAD_LENGTH", text: "The key bundle is not 1,216 bytes" },
  { bit: 1n << 1n, name: "R_BAD_MLKEM", text: "The ML-KEM-768 key fails the FIPS 203 modulus check" },
  { bit: 1n << 2n, name: "R_ZERO_X25519", text: "The X25519 key is all zeros" },
  { bit: 1n << 3n, name: "R_ALREADY_REGISTERED", text: "This wallet already has a key: publish a new version instead" },
  { bit: 1n << 4n, name: "R_NOT_REGISTERED", text: "This wallet has no key yet" },
  { bit: 1n << 5n, name: "R_SAME_KEY", text: "This bundle is already the current key" },
  { bit: 1n << 6n, name: "R_NOT_ACTIVE", text: "The current key is already retired" },
];

export const SEND_REASONS: Reason[] = [
  { bit: 1n << 0n, name: "R_ZERO_RECIPIENT", text: "No receiver address" },
  { bit: 1n << 1n, name: "R_NO_KEY", text: "The receiver has not published a key, so nothing can be sealed to them" },
  { bit: 1n << 2n, name: "R_KEY_RETIRED", text: "The receiver retired their key and accepts no new notes until they publish a new one" },
  { bit: 1n << 3n, name: "R_STALE_VERSION", text: "The note was sealed to an older key version; reload the receiver's key and seal again" },
  { bit: 1n << 4n, name: "R_BAD_KEM", text: "The KEM part is not 1,120 bytes" },
  { bit: 1n << 5n, name: "R_BAD_SEALED", text: "The sealed part has the wrong size or format version" },
  { bit: 1n << 6n, name: "R_BLOCKED", text: "The receiver blocked notes from this wallet" },
];

export const ACK_REASONS: Reason[] = [
  { bit: 1n << 0n, name: "R_NO_NOTE", text: "There is no note with this number" },
  { bit: 1n << 1n, name: "R_NOT_RECIPIENT", text: "Only the receiver of a note can confirm it" },
  { bit: 1n << 2n, name: "R_ALREADY_ACKED", text: "This note was already confirmed" },
];

export function reasonsOf(bits: bigint, table: Reason[]): Reason[] {
  return table.filter((r) => (bits & r.bit) !== 0n);
}

export function reasonText(bits: bigint, table: Reason[]): string {
  const list = reasonsOf(bits, table);
  return list.length ? list.map((r) => r.text).join("; ") : "unknown reason";
}
