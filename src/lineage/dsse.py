"""DSSE pre-authentication encoding, signing, and verification.

Pure functions on bytes and dicts. Only this module handles DSSE signing
signatures.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from lineage.keys import keyid as compute_keyid

DEFAULT_PAYLOAD_TYPE = "application/vnd.in-toto+json"


class DSSEError(ValueError):
    """Raised when a DSSE envelope is malformed, untrusted, or has a bad signature."""


@dataclass(frozen=True)
class VerifiedEnvelope:
    """Result returned by :func:`verify`."""

    payload: bytes
    keyid: str
    payload_type: str


def _b64_decode(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise DSSEError(f"malformed: {field_name} must be a base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise DSSEError(f"malformed: invalid base64 in {field_name}") from exc


def pae(payload_type: str, payload: bytes) -> bytes:
    """Compute DSSEv1 pre-authentication encoding bytes.

    Format: ``DSSEv1 <len(type)> <type> <len(payload)> <payload>``.
    """
    type_bytes = payload_type.encode("utf-8")
    prefix = f"DSSEv1 {len(type_bytes)} ".encode("ascii")
    middle = f" {len(payload)} ".encode("ascii")
    return prefix + type_bytes + middle + payload


def sign(
    payload: bytes,
    private_key: Any,
    payload_type: str = DEFAULT_PAYLOAD_TYPE,
) -> dict[str, Any]:
    """Wrap *payload* in a signed DSSE envelope using an Ed25519 private key."""
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise DSSEError("DSSE signing requires an Ed25519 private key")
    if not isinstance(payload, (bytes, bytearray)):
        raise DSSEError("payload must be bytes")
    if not isinstance(payload_type, str) or not payload_type:
        raise DSSEError("payload_type must be a non-empty string")

    payload_bytes = bytes(payload)
    signature = private_key.sign(pae(payload_type, payload_bytes))
    kid = compute_keyid(private_key.public_key())

    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": kid,
                "sig": base64.b64encode(signature).decode("ascii"),
            }
        ],
    }


def verify(
    envelope: dict[str, Any],
    trusted_keys: dict[str, Any],
) -> VerifiedEnvelope:
    """Verify a DSSE envelope against a mapping of ``{keyid: public_key}``."""
    if not isinstance(envelope, dict):
        raise DSSEError("malformed: envelope must be a JSON object")

    payload_type = envelope.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        raise DSSEError("malformed: payloadType must be a non-empty string")

    payload = _b64_decode(envelope.get("payload"), "payload")

    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) == 0:
        raise DSSEError("malformed: signatures must be a non-empty list")

    pae_bytes = pae(payload_type, payload)
    saw_trusted = False

    for entry in signatures:
        if not isinstance(entry, dict):
            raise DSSEError("malformed: each signature entry must be an object")
        kid = entry.get("keyid")
        if not isinstance(kid, str) or not kid:
            raise DSSEError("malformed: signature keyid must be a non-empty string")
        sig_bytes = _b64_decode(entry.get("sig"), "sig")

        public_key = trusted_keys.get(kid)
        if public_key is None:
            continue

        saw_trusted = True
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            raise DSSEError(f"untrusted key: key {kid} is not an Ed25519 public key")
        try:
            public_key.verify(sig_bytes, pae_bytes)
        except InvalidSignature:
            continue
        return VerifiedEnvelope(payload=payload, keyid=kid, payload_type=payload_type)

    if not saw_trusted:
        raise DSSEError("untrusted key: no signature matches a trusted key")
    raise DSSEError("bad signature: signature verification failed")
