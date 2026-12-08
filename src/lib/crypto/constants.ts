// Sizes and labels of the Qryptex note format, version 1.
// One place for every byte length so the browser code, the tests and the
// contract (QryptexKeys / QryptexInbox) agree.

/** ML-KEM-768 encapsulation (public) key, FIPS 203. */
export const MLKEM_PK_BYTES = 1184;
/** ML-KEM-768 ciphertext. */
export const MLKEM_CT_BYTES = 1088;
/** ML-KEM-768 key generation seed (d || z). */
export const MLKEM_SEED_BYTES = 64;
/** X25519 public / secret key. */
export const X25519_BYTES = 32;

/** Registered key bundle: ML-KEM-768 public key || X25519 public key. */
export const KEY_BUNDLE_BYTES = MLKEM_PK_BYTES + X25519_BYTES; // 1216
/** Stored KEM part of a note: ML-KEM ciphertext || ephemeral X25519 public key. */
export const KEM_PART_BYTES = MLKEM_CT_BYTES + X25519_BYTES; // 1120

/** Sealed part header: format version (1) + flags (1) + AES-GCM nonce (12). */
export const SEALED_HEADER_BYTES = 14;
export const GCM_TAG_BYTES = 16;
/** Plaintext is framed as u16 length || UTF-8 || zero padding up to a multiple of this. */
export const PAD_BLOCK = 64;
/** Longest note text in UTF-8 bytes. Keeps one note well under the contract's cap. */
export const MAX_NOTE_BYTES = 2000;
/** Upper bound the contract accepts for the sealed part (header + padded text + tag). */
export const MAX_SEALED_BYTES = 4096;

export const FORMAT_VERSION = 1;
/** Flag bit: the sending wallet's address is part of the authenticated data. */
export const FLAG_SENDER_BOUND = 0x01;

export const LABEL = "qryptex.v1";
