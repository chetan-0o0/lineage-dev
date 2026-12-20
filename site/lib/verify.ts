/**
 * Browser-side cryptographic primitives matching Python `src/lineage/`:
 * - DSSEv1 PAE encoding
 * - Base64 and PEM SubjectPublicKeyInfo parsing
 * - Ed25519 keyid calculation (SHA-256 hex of raw 32-byte key)
 * - Ed25519 verification via WebCrypto (fallback `@noble/ed25519`)
 * - ECDSA P-256 IEEE P1363 approval verification via WebCrypto
 */

import * as ed25519 from "@noble/ed25519";
import type { DSSEEnvelope, RiskClass, TrustedKeyEntry } from "@/lib/types";

export const DEFAULT_PAYLOAD_TYPE = "application/vnd.in-toto+json";

// ASN.1 DER prefix for Ed25519 SubjectPublicKeyInfo (RFC 8410)
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

const textEncoder = new TextEncoder();

export class DSSEVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DSSEVerificationError";
  }
}

export function base64ToBytes(b64: string): Uint8Array {
  const cleaned = b64.trim();
  if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    throw new DSSEVerificationError("malformed: invalid base64 string");
  }
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  return bytesToHex(new Uint8Array(digest));
}

export function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  return base64ToBytes(body);
}

export function extractRawEd25519FromSpki(spkiDer: Uint8Array): Uint8Array {
  if (spkiDer.length !== ED25519_SPKI_PREFIX.length + 32) {
    throw new DSSEVerificationError("malformed: invalid Ed25519 SPKI length");
  }
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
    if (spkiDer[i] !== ED25519_SPKI_PREFIX[i]) {
      throw new DSSEVerificationError("malformed: public key is not Ed25519 SPKI");
    }
  }
  return spkiDer.slice(ED25519_SPKI_PREFIX.length);
}

export async function computeEd25519KeyIdFromPem(pem: string): Promise<string> {
  const raw = extractRawEd25519FromSpki(pemToDer(pem));
  return sha256Hex(raw);
}

export async function computeP256KeyIdFromSpkiB64(spkiB64: string): Promise<string> {
  const spkiDer = base64ToBytes(spkiB64);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "spki",
    toArrayBuffer(spkiDer),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  const raw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", cryptoKey));
  return sha256Hex(raw);
}

/** Compute DSSEv1 pre-authentication encoding: `DSSEv1 <len(type)> <type> <len(payload)> <payload>`. */
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const typeBytes = textEncoder.encode(payloadType);
  const prefix = textEncoder.encode(`DSSEv1 ${typeBytes.length} `);
  const middle = textEncoder.encode(` ${payload.length} `);
  const out = new Uint8Array(prefix.length + typeBytes.length + middle.length + payload.length);
  let offset = 0;
  out.set(prefix, offset);
  offset += prefix.length;
  out.set(typeBytes, offset);
  offset += typeBytes.length;
  out.set(middle, offset);
  offset += middle.length;
  out.set(payload, offset);
  return out;
}

async function verifyEd25519Signature(
  spkiDer: Uint8Array,
  rawPub: Uint8Array,
  sig: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  // Prefer WebCrypto Ed25519 when supported by the runtime; fall back to @noble/ed25519.
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      toArrayBuffer(spkiDer),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toArrayBuffer(sig),
      toArrayBuffer(message),
    );
  } catch {
    return ed25519.verifyAsync(sig, message, rawPub);
  }
}

export async function verifyDSSE(
  envelope: DSSEEnvelope,
  trustedKeys: TrustedKeyEntry[],
): Promise<{ payload: Uint8Array; keyid: string; payloadType: string }> {
  if (!envelope || typeof envelope !== "object") {
    throw new DSSEVerificationError("malformed: envelope must be a JSON object");
  }
  if (typeof envelope.payloadType !== "string" || !envelope.payloadType) {
    throw new DSSEVerificationError("malformed: payloadType must be a non-empty string");
  }
  if (typeof envelope.payload !== "string") {
    throw new DSSEVerificationError("malformed: payload must be a base64 string");
  }
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    throw new DSSEVerificationError("malformed: signatures must be a non-empty list");
  }

  const payload = base64ToBytes(envelope.payload);
  const paeBytes = pae(envelope.payloadType, payload);

  const keyMap = new Map<string, { spkiDer: Uint8Array; rawPub: Uint8Array }>();
  for (const entry of trustedKeys) {
    const spkiDer = pemToDer(entry.pem);
    const rawPub = extractRawEd25519FromSpki(spkiDer);
    const computedId = await sha256Hex(rawPub);
    if (entry.keyid && entry.keyid !== computedId) {
      // Never trust a mismatched keyid label; index by the cryptographically derived id.
      continue;
    }
    keyMap.set(computedId, { spkiDer, rawPub });
  }

  let sawTrusted = false;
  for (const sigEntry of envelope.signatures) {
    if (!sigEntry || typeof sigEntry.keyid !== "string" || typeof sigEntry.sig !== "string") {
      throw new DSSEVerificationError("malformed: invalid signature entry");
    }
    const keyInfo = keyMap.get(sigEntry.keyid);
    if (!keyInfo) continue;
    sawTrusted = true;
    const sigBytes = base64ToBytes(sigEntry.sig);
    const ok = await verifyEd25519Signature(keyInfo.spkiDer, keyInfo.rawPub, sigBytes, paeBytes);
    if (ok) {
      return { payload, keyid: sigEntry.keyid, payloadType: envelope.payloadType };
    }
  }

  if (!sawTrusted) {
    throw new DSSEVerificationError("untrusted key: no signature matches a trusted key");
  }
  throw new DSSEVerificationError("bad signature: signature verification failed");
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  if (value && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = canonicalizeValue((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

export function canonicalJsonBytes(obj: unknown): Uint8Array {
  return textEncoder.encode(JSON.stringify(canonicalizeValue(obj)));
}

export function approvalClaimBytes(
  commitSha: string,
  modelId: string,
  riskClass: RiskClass,
  linesAdded: number,
  promptSha256: string | null,
): Uint8Array {
  return canonicalJsonBytes({
    v: 1,
    commit: commitSha,
    model: modelId,
    riskClass,
    linesAdded,
    promptSha256,
  });
}

export async function verifyApprovalSignature(
  claim: Uint8Array,
  approvalSigB64: string,
  publicKeySpkiB64: string,
): Promise<boolean> {
  const sigBytes = base64ToBytes(approvalSigB64);
  if (sigBytes.length !== 64) {
    return false;
  }
  const spkiDer = base64ToBytes(publicKeySpkiB64);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "spki",
    toArrayBuffer(spkiDer),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  return globalThis.crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    cryptoKey,
    toArrayBuffer(sigBytes),
    toArrayBuffer(claim),
  );
}
