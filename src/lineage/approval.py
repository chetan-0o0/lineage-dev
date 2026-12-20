"""Human approval signing and verification (ECDSA P-256, WebCrypto compatible).

Signatures are stored in IEEE P1363 raw ``r || s`` format (64 bytes for P-256)
so browser WebCrypto and Python ``cryptography`` interoperate seamlessly.
Only this module handles approval signatures.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from lineage.keys import keyid as compute_keyid
from lineage.keys import load_public_key_spki_b64

_P256_COORD_SIZE = 32
_P256_P1363_SIZE = _P256_COORD_SIZE * 2


class ApprovalError(ValueError):
    """Raised when an approval signature is malformed, untrusted, or invalid."""


@dataclass(frozen=True)
class Approval:
    """Approval JSON produced by ``lineage approve`` or the browser demo."""

    name: str
    public_key: str  # base64 DER SPKI
    approval_sig: str  # base64 IEEE P1363 signature
    approved_at: str


def p1363_to_der(signature: bytes) -> bytes:
    """Convert a 64-byte IEEE P1363 ECDSA P-256 signature to ASN.1 DER."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != _P256_P1363_SIZE:
        raise ApprovalError(f"IEEE P1363 P-256 signature must be {_P256_P1363_SIZE} bytes")
    r = int.from_bytes(signature[:_P256_COORD_SIZE], "big")
    s = int.from_bytes(signature[_P256_COORD_SIZE:], "big")
    return encode_dss_signature(r, s)


def der_to_p1363(signature: bytes) -> bytes:
    """Convert an ASN.1 DER ECDSA P-256 signature to 64-byte IEEE P1363."""
    try:
        r, s = decode_dss_signature(signature)
    except Exception as exc:
        raise ApprovalError("Invalid ASN.1 DER ECDSA signature") from exc
    try:
        return r.to_bytes(_P256_COORD_SIZE, "big") + s.to_bytes(_P256_COORD_SIZE, "big")
    except OverflowError as exc:
        raise ApprovalError("ECDSA signature scalar exceeds P-256 field size") from exc


def sign_approval(claim: bytes, private_key: Any) -> str:
    """Sign *claim* with an ECDSA P-256 private key and return base64 IEEE P1363."""
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
        private_key.curve, ec.SECP256R1
    ):
        raise ApprovalError("Approval signing requires an ECDSA P-256 private key")
    der_sig = private_key.sign(claim, ec.ECDSA(hashes.SHA256()))
    p1363_sig = der_to_p1363(der_sig)
    return base64.b64encode(p1363_sig).decode("ascii")


def verify_approval(
    claim: bytes,
    approval_sig_b64: str,
    public_key_spki_b64: str,
    trusted_approvers: dict[str, Any] | None = None,
) -> bool:
    """Verify an IEEE P1363 approval signature and optionally check trusted approvers.

    Returns ``True`` if valid, ``False`` if the cryptographic signature does not
    match *claim*. Raises :class:`ApprovalError` for malformed inputs, wrong key
    types, or untrusted approver keys.
    """
    if not isinstance(approval_sig_b64, str) or not approval_sig_b64:
        raise ApprovalError("malformed: approval signature must be a non-empty base64 string")
    if not isinstance(public_key_spki_b64, str) or not public_key_spki_b64:
        raise ApprovalError("malformed: approver public key must be a non-empty base64 string")

    try:
        p1363_sig = base64.b64decode(approval_sig_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ApprovalError("malformed: invalid base64 in approval signature") from exc

    try:
        public_key = load_public_key_spki_b64(public_key_spki_b64)
    except Exception as exc:
        raise ApprovalError("malformed: invalid approver public key SPKI") from exc

    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        raise ApprovalError("approver public key must be ECDSA P-256")

    if trusted_approvers is not None:
        kid = compute_keyid(public_key)
        if kid not in trusted_approvers:
            raise ApprovalError(f"untrusted approver key: {kid}")

    der_sig = p1363_to_der(p1363_sig)
    try:
        public_key.verify(der_sig, claim, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
