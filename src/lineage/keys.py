"""Ed25519 signing keys and ECDSA P-256 human approver keys.

Key IDs are the lowercase hex SHA-256 digest of the raw public key bytes:
- Ed25519: 32-byte raw public key (matches WebCrypto ``exportKey("raw", key)``).
- ECDSA P-256: 65-byte uncompressed X9.62 point (matches WebCrypto ``exportKey("raw", key)``).
"""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

PublicKey = ed25519.Ed25519PublicKey | ec.EllipticCurvePublicKey
PrivateKey = ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey


def _write_private_pem(path: Path, data: bytes) -> None:
    """Write private key bytes with restrictive permissions (0600 on POSIX)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except Exception:
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Best-effort on filesystems that do not enforce POSIX mode bits.
        pass


def _write_public_pem(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _private_key_pem(private_key: PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def generate_ed25519_keypair(private_path: Path, public_path: Path) -> str:
    """Generate an Ed25519 key pair (private file mode 0600) and return its keyid."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    _write_private_pem(Path(private_path), _private_key_pem(private_key))
    _write_public_pem(Path(public_path), public_key_pem(public_key))
    return keyid(public_key)


def generate_p256_keypair(private_path: Path, public_path: Path) -> str:
    """Generate an ECDSA P-256 approver key pair (private mode 0600) and return its keyid."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    _write_private_pem(Path(private_path), _private_key_pem(private_key))
    _write_public_pem(Path(public_path), public_key_pem(public_key))
    return keyid(public_key)


def load_private_key(path: Path) -> Any:
    """Load a PEM-encoded private key (Ed25519 or ECDSA P-256)."""
    pem = Path(path).read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    raise ValueError(f"Unsupported private key type: {type(key).__name__}")


def load_public_key(path_or_pem: Path | str | bytes) -> Any:
    """Load a PEM-encoded public key from disk or raw PEM bytes/text."""
    if isinstance(path_or_pem, bytes):
        pem = path_or_pem
    elif isinstance(path_or_pem, Path):
        pem = path_or_pem.read_bytes()
    elif "-----BEGIN" in path_or_pem:
        pem = path_or_pem.encode("utf-8")
    else:
        pem = Path(path_or_pem).read_bytes()

    key = serialization.load_pem_public_key(pem)
    if isinstance(key, ed25519.Ed25519PublicKey):
        return key
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    raise ValueError(f"Unsupported public key type: {type(key).__name__}")


def load_public_key_spki_b64(spki_b64: str) -> Any:
    """Load a public key from base64-encoded DER SubjectPublicKeyInfo bytes."""
    try:
        der = base64.b64decode(spki_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 public key SPKI") from exc

    key = serialization.load_der_public_key(der)
    if isinstance(key, ed25519.Ed25519PublicKey):
        return key
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    raise ValueError(f"Unsupported public key type: {type(key).__name__}")


def public_key_pem(public_key: Any) -> bytes:
    """Serialize a public key to SubjectPublicKeyInfo PEM bytes."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_spki_b64(public_key: Any) -> str:
    """Serialize a public key to base64-encoded DER SubjectPublicKeyInfo."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode("ascii")


def raw_public_key_bytes(public_key: Any) -> bytes:
    """Return raw public key bytes matching WebCrypto ``exportKey("raw", key)``."""
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    if isinstance(public_key, ec.EllipticCurvePublicKey) and isinstance(
        public_key.curve, ec.SECP256R1
    ):
        return public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
    raise ValueError(f"Unsupported public key type: {type(public_key).__name__}")


def keyid(public_key: Any) -> str:
    """Return the lowercase hex SHA-256 digest of the raw public key bytes."""
    return hashlib.sha256(raw_public_key_bytes(public_key)).hexdigest()
