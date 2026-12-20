"""Rekor transparency log submission, fetching, and inclusion proof verification.

Implements the Rekor v1 REST API (``/api/v1/log/entries``) for ``dsse`` v0.0.1
entries and RFC 6962 Merkle tree inclusion proof verification using stdlib only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DEFAULT_REKOR_URL = "https://rekor.sigstore.dev"
_DEFAULT_TIMEOUT = 30

PostFn = Callable[[str, dict[str, Any]], dict[str, Any]]
GetFn = Callable[[str], dict[str, Any]]


class TransparencyError(ValueError):
    """Raised when a Rekor request fails or returns a malformed entry."""


@dataclass(frozen=True)
class RekorEntry:
    """Sidecar stored at ``refs/transparency/<commit sha>``."""

    log_url: str
    log_index: int
    uuid: str
    integrated_time: int
    inclusion_proof: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "logUrl": self.log_url,
            "logIndex": self.log_index,
            "uuid": self.uuid,
            "integratedTime": self.integrated_time,
            "inclusionProof": self.inclusion_proof,
        }


def envelope_bytes(envelope: dict[str, Any]) -> bytes:
    """Return canonical JSON bytes for a DSSE envelope."""
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


def envelope_sha256(envelope: dict[str, Any]) -> str:
    """Return lowercase hex SHA-256 of canonical DSSE envelope bytes."""
    return hashlib.sha256(envelope_bytes(envelope)).hexdigest()


def rfc6962_leaf_hash(data: bytes) -> bytes:
    """Compute an RFC 6962 Merkle leaf hash: ``SHA256(0x00 || data)``."""
    return hashlib.sha256(b"\x00" + data).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute an RFC 6962 Merkle interior node hash: ``SHA256(0x01 || left || right)``."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _decode_hash(value: str) -> bytes:
    """Decode a 32-byte digest encoded as either hex (Rekor v1) or base64 (bundle)."""
    if not isinstance(value, str) or not value:
        raise TransparencyError("digest must be a non-empty string")
    if len(value) == 64:
        try:
            raw = bytes.fromhex(value)
            if len(raw) == 32:
                return raw
        except ValueError:
            pass
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise TransparencyError(f"invalid hex or base64 digest: {value!r}") from exc
    if len(raw) != 32:
        raise TransparencyError(f"expected 32-byte SHA-256 digest, got {len(raw)} bytes")
    return raw


def verify_merkle_inclusion(
    leaf_hash: bytes,
    log_index: int,
    tree_size: int,
    hashes: list[bytes],
    root_hash: bytes,
) -> bool:
    """Verify an RFC 6962 §2.1.1 Merkle tree inclusion proof."""
    if not isinstance(log_index, int) or isinstance(log_index, bool):
        return False
    if not isinstance(tree_size, int) or isinstance(tree_size, bool):
        return False
    if tree_size <= 0 or log_index < 0 or log_index >= tree_size:
        return False
    if len(leaf_hash) != 32 or len(root_hash) != 32:
        return False

    fn = log_index
    sn = tree_size - 1
    acc = leaf_hash

    for sibling in hashes:
        if len(sibling) != 32 or sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            acc = rfc6962_node_hash(sibling, acc)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            acc = rfc6962_node_hash(acc, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(acc, root_hash)


def build_proposed_entry(
    envelope: dict[str, Any],
    public_key_pem: bytes | None = None,
) -> dict[str, Any]:
    """Build a Rekor ``dsse`` v0.0.1 proposed entry payload."""
    proposed_content: dict[str, Any] = {
        "envelope": envelope_bytes(envelope).decode("utf-8"),
    }
    if public_key_pem is not None:
        proposed_content["verifiers"] = [
            base64.b64encode(public_key_pem).decode("ascii")
        ]
    return {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "proposedContent": proposed_content,
        },
    }


def _http_post_json(url: str, body: dict[str, Any]) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=_DEFAULT_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TransparencyError(f"Rekor POST {url} failed: {exc}") from exc


def _http_get_json(url: str) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=_DEFAULT_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TransparencyError(f"Rekor GET {url} failed: {exc}") from exc


def _parse_rekor_response(
    response_json: dict[str, Any],
    log_url: str,
    expected_envelope_sha256: str | None = None,
) -> RekorEntry:
    if not isinstance(response_json, dict) or len(response_json) != 1:
        raise TransparencyError("malformed Rekor response: expected single UUID entry")
    uuid, entry_obj = next(iter(response_json.items()))
    if not isinstance(uuid, str) or not uuid or not isinstance(entry_obj, dict):
        raise TransparencyError("malformed Rekor response entry")

    log_index = entry_obj.get("logIndex")
    integrated_time = entry_obj.get("integratedTime")
    body_b64 = entry_obj.get("body")
    verification = entry_obj.get("verification") or {}
    proof = verification.get("inclusionProof")

    if not isinstance(log_index, int) or isinstance(log_index, bool):
        raise TransparencyError("malformed Rekor entry: missing integer logIndex")
    if not isinstance(integrated_time, int) or isinstance(integrated_time, bool):
        raise TransparencyError("malformed Rekor entry: missing integer integratedTime")
    if not isinstance(proof, dict):
        raise TransparencyError("malformed Rekor entry: missing inclusionProof")

    stored_proof = dict(proof)
    if isinstance(body_b64, str) and body_b64:
        stored_proof["body"] = body_b64
    if expected_envelope_sha256 is not None:
        stored_proof["envelopeSha256"] = expected_envelope_sha256

    return RekorEntry(
        log_url=log_url.rstrip("/"),
        log_index=log_index,
        uuid=uuid,
        integrated_time=integrated_time,
        inclusion_proof=stored_proof,
    )


def submit_envelope(
    envelope: dict[str, Any],
    log_url: str = DEFAULT_REKOR_URL,
    *,
    public_key_pem: bytes | None = None,
    post_fn: PostFn | None = None,
) -> RekorEntry:
    """Submit a DSSE envelope to Rekor and return the resulting sidecar entry."""
    endpoint = f"{log_url.rstrip('/')}/api/v1/log/entries"
    proposed = build_proposed_entry(envelope, public_key_pem=public_key_pem)
    sender = post_fn or _http_post_json
    response_json = sender(endpoint, proposed)
    return _parse_rekor_response(
        response_json,
        log_url=log_url,
        expected_envelope_sha256=envelope_sha256(envelope),
    )


def fetch_entry(
    uuid: str,
    log_url: str = DEFAULT_REKOR_URL,
    *,
    get_fn: GetFn | None = None,
) -> RekorEntry:
    """Fetch a transparency log entry by UUID from Rekor."""
    safe_uuid = urllib.parse.quote(uuid, safe="")
    endpoint = f"{log_url.rstrip('/')}/api/v1/log/entries/{safe_uuid}"
    fetcher = get_fn or _http_get_json
    response_json = fetcher(endpoint)
    return _parse_rekor_response(response_json, log_url=log_url)


def _body_matches_envelope(body_bytes: bytes, expected_sha256: str) -> bool:
    """Check whether a decoded Rekor ``dsse`` body references *expected_sha256*."""
    try:
        parsed = json.loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(parsed, dict) or parsed.get("kind") != "dsse":
        return False
    spec = parsed.get("spec")
    if not isinstance(spec, dict):
        return False
    env_hash = spec.get("envelopeHash")
    if isinstance(env_hash, dict):
        val = env_hash.get("value")
        if isinstance(val, str):
            return hmac.compare_digest(val.lower(), expected_sha256.lower())
    return False


def verify_inclusion_proof(
    entry: RekorEntry | dict[str, Any],
    envelope: dict[str, Any],
) -> bool:
    """Verify the stored Rekor inclusion proof against *envelope* offline."""
    data = entry.to_dict() if isinstance(entry, RekorEntry) else entry
    if not isinstance(data, dict):
        return False

    proof = data.get("inclusionProof")
    if not isinstance(proof, dict):
        return False

    log_index = proof.get("logIndex", data.get("logIndex"))
    tree_size = proof.get("treeSize")
    root_hash_str = proof.get("rootHash")
    hashes_raw = proof.get("hashes")

    if not isinstance(hashes_raw, list):
        return False
    if not isinstance(root_hash_str, str):
        return False

    expected_sha = envelope_sha256(envelope)
    recorded_sha = proof.get("envelopeSha256")
    if recorded_sha is not None:
        if not isinstance(recorded_sha, str) or not hmac.compare_digest(
            recorded_sha.lower(), expected_sha.lower()
        ):
            return False

    body_b64 = proof.get("body")
    if isinstance(body_b64, str) and body_b64:
        try:
            leaf_data = base64.b64decode(body_b64.encode("ascii"), validate=True)
        except Exception:
            return False
        if not _body_matches_envelope(leaf_data, expected_sha):
            return False
    else:
        leaf_data = envelope_bytes(envelope)

    try:
        root_hash = _decode_hash(root_hash_str)
        sibling_hashes = [_decode_hash(item) for item in hashes_raw]
    except TransparencyError:
        return False

    return verify_merkle_inclusion(
        leaf_hash=rfc6962_leaf_hash(leaf_data),
        log_index=log_index,
        tree_size=tree_size,
        hashes=sibling_hashes,
        root_hash=root_hash,
    )
