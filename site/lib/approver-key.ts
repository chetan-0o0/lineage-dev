/**
 * Browser ECDSA P-256 approver key helper (Phase 9 /demo).
 * Generates a non-extractable private key stored in IndexedDB so the private
 * key never leaves the visitor's browser.
 */

import { bytesToBase64, sha256Hex } from "@/lib/verify";

const DB_NAME = "lineage-demo-keys";
const STORE_NAME = "approver";
const KEY_RECORD_ID = "default-p256";

interface StoredKeyRecord {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeySpkiB64: string;
  keyid: string;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_NAME)) {
        req.result.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function readRecord(): Promise<StoredKeyRecord | null> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).get(KEY_RECORD_ID);
    req.onsuccess = () => resolve((req.result as StoredKeyRecord | undefined) ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function writeRecord(record: StoredKeyRecord): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).put(record, KEY_RECORD_ID);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

export async function getOrCreateApproverKey(): Promise<StoredKeyRecord> {
  const existing = await readRecord();
  if (existing) return existing;

  const pair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false, // private key is non-extractable
    ["sign", "verify"],
  );
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", pair.publicKey));
  const raw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey));
  const record: StoredKeyRecord = {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeySpkiB64: bytesToBase64(spki),
    keyid: await sha256Hex(raw),
  };
  await writeRecord(record);
  return record;
}

export async function signApprovalClaimInBrowser(
  claim: Uint8Array,
): Promise<{ publicKeySpkiB64: string; approvalSigB64: string; keyid: string }> {
  const record = await getOrCreateApproverKey();
  const copy = new Uint8Array(claim.byteLength);
  copy.set(claim);
  const sig = new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      record.privateKey,
      copy.buffer,
    ),
  );
  return {
    publicKeySpkiB64: record.publicKeySpkiB64,
    approvalSigB64: bytesToBase64(sig),
    keyid: record.keyid,
  };
}
