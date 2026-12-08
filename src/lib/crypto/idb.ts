// IndexedDB store for wrapped key records (this browser only).
// Records are already encrypted with the owner's passphrase before they get here.

import { deriveKeys, keyHash } from "./hybrid";
import { toHex } from "./bytes";
import { parseBackup, recordId, unwrapIdentity, validateWrapped, type WrappedKey } from "./keystore";

const DB_NAME = "qryptex";
const STORE = "keys";
const DB_VERSION = 1;

function idb(): IDBFactory {
  const f = globalThis.indexedDB;
  if (!f) throw new Error("IndexedDB is not available in this browser (private mode may block it)");
  return f;
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = idb().open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: "id" });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

async function tx<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const t = db.transaction(STORE, mode);
      const req = run(t.objectStore(STORE));
      t.oncomplete = () => resolve(req.result);
      // The request's own error (e.g. ConstraintError from add()) is more precise than the transaction's.
      t.onerror = () => reject(req.error ?? t.error ?? new Error("IndexedDB transaction failed"));
      t.onabort = () => reject(req.error ?? t.error ?? new Error("IndexedDB transaction aborted"));
    });
  } finally {
    db.close();
  }
}

type Row = WrappedKey & { id: string };

/** A record with this id is already stored; add() never replaces it. */
export class KeyExistsError extends Error {
  constructor() {
    super("This key is already stored in this browser; the stored copy was left as it is.");
    this.name = "KeyExistsError";
  }
}

/**
 * Stores a new wrapped record with add(): an existing record with the same id (chain, address, keyHash) is never
 * overwritten; the attempt throws KeyExistsError instead.
 */
export async function saveKey(w: WrappedKey): Promise<void> {
  validateWrapped(w);
  const row: Row = { ...w, id: recordId(w) };
  try {
    await tx("readwrite", (s) => s.add(row));
  } catch (e) {
    if ((e as { name?: string } | null)?.name === "ConstraintError") throw new KeyExistsError();
    throw e;
  }
}

export async function getKey(w: Pick<WrappedKey, "chainId" | "address" | "keyHash">): Promise<WrappedKey | null> {
  const row = (await tx("readonly", (s) => s.get(recordId(w)))) as Row | undefined;
  if (!row) return null;
  const { id: _id, ...rest } = row;
  return rest as WrappedKey;
}

export type ImportResult = { added: WrappedKey[]; unchanged: WrappedKey[] };

/**
 * Imports a backup file for one wallet. Every record must open with the passphrase and its decrypted ML-KEM seed and X25519
 * secret must derive exactly the public bundle (and keyHash) the record carries; any failure rejects the whole file before
 * anything is written. A record whose key is already stored is never overwritten: it counts as unchanged when the passphrase
 * opens the backup copy to the same public key as the stored one, and the import is refused otherwise.
 */
export async function importBackup(text: string, passphrase: string, scope: { chainId: number; address: string }): Promise<ImportResult> {
  const b = parseBackup(text);
  const mine = b.keys.filter((k) => k.chainId === scope.chainId && k.address.toLowerCase() === scope.address.toLowerCase());
  if (!mine.length) throw new Error("This backup holds no keys for the connected wallet on this chain.");
  const plan: { rec: WrappedKey; exists: boolean }[] = [];
  for (const rec of mine) {
    const id = await unwrapIdentity(rec, passphrase); // throws WrongPassphraseError on a wrong passphrase or edited record
    const bundle = deriveKeys(id).bundle;
    id.mlkemSeed.fill(0);
    id.x25519Secret.fill(0);
    if (toHex(bundle).toLowerCase() !== rec.publicBundle.toLowerCase() || keyHash(bundle) !== rec.keyHash.toLowerCase()) {
      throw new Error("A key in this backup does not match the public key it records. Nothing was imported.");
    }
    const stored = await getKey(rec);
    if (stored) {
      if (stored.publicBundle.toLowerCase() !== rec.publicBundle.toLowerCase()) {
        throw new Error("A different key is stored under the same id in this browser. Nothing was imported.");
      }
      plan.push({ rec, exists: true });
    } else {
      plan.push({ rec, exists: false });
    }
  }
  const out: ImportResult = { added: [], unchanged: [] };
  for (const p of plan) {
    if (p.exists) out.unchanged.push(p.rec);
    else {
      await saveKey(p.rec);
      out.added.push(p.rec);
    }
  }
  return out;
}

export async function listKeys(chainId: number, address: string): Promise<WrappedKey[]> {
  const rows = (await tx("readonly", (s) => s.getAll())) as Row[];
  const a = address.toLowerCase();
  return rows
    .filter((r) => r.chainId === chainId && r.address.toLowerCase() === a)
    .map(({ id: _id, ...rest }) => rest as WrappedKey)
    .sort((x, y) => x.keyVersion - y.keyVersion || x.createdAt - y.createdAt);
}

export async function deleteKey(w: Pick<WrappedKey, "chainId" | "address" | "keyHash">): Promise<void> {
  await tx("readwrite", (s) => s.delete(recordId(w)));
}

/** Records the on-chain version once the registration transaction is mined. */
export async function setKeyVersion(w: WrappedKey, keyVersion: number): Promise<WrappedKey> {
  // Only the version number changes: the stored record must already exist and carry the same public key.
  const stored = await getKey(w);
  if (!stored || stored.publicBundle.toLowerCase() !== w.publicBundle.toLowerCase()) throw new Error("No such key stored in this browser.");
  const next = { ...stored, keyVersion };
  validateWrapped(next);
  await tx("readwrite", (s) => s.put({ ...next, id: recordId(next) } as Row));
  return next;
}
