"""Phase 1 tests: keys, DSSE PAE/sign/verify, predicate validation, approval signatures."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from lineage import approval, dsse, keys, predicate

VECTORS_PATH = Path(__file__).parent / "vectors.json"
SAMPLE_SHA = "1111111111111111111111111111111111111111"
SAMPLE_HASH = "a" * 64


def _sample_predicate(**overrides: Any) -> dict[str, Any]:
    pred = predicate.Predicate(
        authorship=predicate.Authorship(
            kind="ai-assisted",
            human_share_percent=25,
            human_approver=predicate.HumanApprover(
                approved=True,
                name="Asha Rao",
                public_key="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest",
                approval_sig="AAAA",
                approved_at="2026-12-19T12:00:00Z",
            ),
        ),
        agent=predicate.AgentInfo(
            model=predicate.ModelInfo(id="claude-sonnet-4", provider="anthropic"),
            mode="provenance-officer",
        ),
        governance=predicate.Governance(
            skills=(predicate.SkillRef(path="skills/sign-on-commit.md", sha256=SAMPLE_HASH),),
            agents_md_sha256=SAMPLE_HASH,
            prompt_sha256=SAMPLE_HASH,
        ),
        scope=predicate.Scope(risk_class="high", lines_added=174, files_changed=3),
        created_at="2026-12-19T12:00:00Z",
        tool="lineage/0.1.0",
    ).to_dict()
    pred.update(overrides)
    return pred


def test_ed25519_keypair_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "keys" / "signer_private.pem"
    pub_path = tmp_path / "keys" / "signer.pem"

    kid = keys.generate_ed25519_keypair(priv_path, pub_path)
    assert len(kid) == 64
    assert priv_path.exists()
    assert pub_path.exists()

    priv = keys.load_private_key(priv_path)
    pub = keys.load_public_key(pub_path)
    pub_from_str = keys.load_public_key(pub_path.read_text(encoding="utf-8"))
    pub_from_spki = keys.load_public_key_spki_b64(keys.public_key_spki_b64(pub))

    assert keys.keyid(priv.public_key()) == kid
    assert keys.keyid(pub) == kid
    assert keys.keyid(pub_from_str) == kid
    assert keys.keyid(pub_from_spki) == kid


def test_p256_keypair_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "approver_private.pem"
    pub_path = tmp_path / "approver.pem"

    kid = keys.generate_p256_keypair(priv_path, pub_path)
    assert len(kid) == 64

    priv = keys.load_private_key(priv_path)
    pub = keys.load_public_key(pub_path)
    assert keys.keyid(priv.public_key()) == kid
    assert keys.keyid(pub) == kid


def test_pae_matches_spec() -> None:
    result = dsse.pae("application/vnd.in-toto+json", b"{}")
    assert result == b"DSSEv1 28 application/vnd.in-toto+json 2 {}"


def test_dsse_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    kid = keys.generate_ed25519_keypair(priv_path, pub_path)

    priv = keys.load_private_key(priv_path)
    pub = keys.load_public_key(pub_path)

    stmt = predicate.build_statement(SAMPLE_SHA, _sample_predicate())
    payload = predicate.statement_bytes(stmt)

    env = dsse.sign(payload, priv)
    verified = dsse.verify(env, {kid: pub})

    assert verified.payload == payload
    assert verified.keyid == kid
    assert verified.payload_type == dsse.DEFAULT_PAYLOAD_TYPE


def test_dsse_tampered_payload_rejected(tmp_path: Path) -> None:
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    kid = keys.generate_ed25519_keypair(priv_path, pub_path)

    priv = keys.load_private_key(priv_path)
    pub = keys.load_public_key(pub_path)

    env = dsse.sign(b'{"hello":"world"}', priv)
    tampered = copy.deepcopy(env)
    tampered["payload"] = base64.b64encode(b'{"hello":"tampered"}').decode("ascii")

    with pytest.raises(dsse.DSSEError, match="bad signature"):
        dsse.verify(tampered, {kid: pub})


def test_dsse_untrusted_key_rejected(tmp_path: Path) -> None:
    signer_priv_path = tmp_path / "s_priv.pem"
    signer_pub_path = tmp_path / "s_pub.pem"
    other_priv_path = tmp_path / "o_priv.pem"
    other_pub_path = tmp_path / "o_pub.pem"

    keys.generate_ed25519_keypair(signer_priv_path, signer_pub_path)
    other_kid = keys.generate_ed25519_keypair(other_priv_path, other_pub_path)

    env = dsse.sign(b"{}", keys.load_private_key(signer_priv_path))
    other_pub = keys.load_public_key(other_pub_path)

    with pytest.raises(dsse.DSSEError, match="untrusted key"):
        dsse.verify(env, {other_kid: other_pub})


@pytest.mark.parametrize(
    "bad_env",
    [
        "not-a-dict",
        {},
        {"payloadType": "", "payload": "e30=", "signatures": [{"keyid": "a", "sig": "AA=="}]},
        {"payloadType": dsse.DEFAULT_PAYLOAD_TYPE, "payload": "!!!", "signatures": [{"keyid": "a", "sig": "AA=="}]},
        {"payloadType": dsse.DEFAULT_PAYLOAD_TYPE, "payload": "e30=", "signatures": []},
    ],
)
def test_dsse_malformed_envelopes_rejected(bad_env: Any) -> None:
    with pytest.raises(dsse.DSSEError, match="malformed"):
        dsse.verify(bad_env, {})


def test_validate_predicate_accepts_valid() -> None:
    data = _sample_predicate()
    predicate.validate_predicate(data)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.pop("scope"),
        lambda d: d["authorship"].update({"kind": "robot"}),
        lambda d: d["authorship"].update({"humanSharePercent": 101}),
        lambda d: d["authorship"].update({"humanSharePercent": True}),
        lambda d: d["authorship"]["humanApprover"].update({"approved": "yes"}),
        lambda d: d["authorship"]["humanApprover"].update({"name": ""}),
        lambda d: d["governance"]["skills"][0].update({"path": r"skills\sign-on-commit.md"}),
        lambda d: d["governance"]["skills"][0].update({"sha256": "not-hex"}),
        lambda d: d["governance"].update({"promptSha256": "1234"}),
        lambda d: d["scope"].update({"riskClass": "critical"}),
        lambda d: d["scope"].update({"linesAdded": -1}),
        lambda d: d["scope"].update({"filesChanged": False}),
    ],
)
def test_validate_predicate_rejects_invalid(mutator: Any) -> None:
    data = _sample_predicate()
    mutator(data)
    with pytest.raises(ValueError):
        predicate.validate_predicate(data)


def test_statement_bytes_canonical() -> None:
    stmt = predicate.build_statement(SAMPLE_SHA, _sample_predicate())
    raw = predicate.statement_bytes(stmt)
    assert raw == json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")


def test_approval_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "approver_private.pem"
    pub_path = tmp_path / "approver.pem"
    kid = keys.generate_p256_keypair(priv_path, pub_path)

    priv = keys.load_private_key(priv_path)
    pub = keys.load_public_key(pub_path)
    spki_b64 = keys.public_key_spki_b64(pub)

    claim = predicate.approval_claim_bytes(SAMPLE_SHA, "claude-sonnet-4", "high", 174, SAMPLE_HASH)
    sig_b64 = approval.sign_approval(claim, priv)

    assert len(base64.b64decode(sig_b64)) == 64
    assert approval.verify_approval(claim, sig_b64, spki_b64, trusted_approvers={kid: pub}) is True

    # Tampered claim fails signature check
    bad_claim = predicate.approval_claim_bytes(SAMPLE_SHA, "claude-sonnet-4", "high", 175, SAMPLE_HASH)
    assert approval.verify_approval(bad_claim, sig_b64, spki_b64, trusted_approvers={kid: pub}) is False

    # Untrusted approver key raises ApprovalError
    with pytest.raises(approval.ApprovalError, match="untrusted approver key"):
        approval.verify_approval(claim, sig_b64, spki_b64, trusted_approvers={})


def test_approval_verifies_webcrypto_vector() -> None:
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    valid_vec = vectors["approvalValid"][0]
    claim = predicate.approval_claim_bytes(
        valid_vec["claim"]["commit"],
        valid_vec["claim"]["model"],
        valid_vec["claim"]["riskClass"],
        valid_vec["claim"]["linesAdded"],
        valid_vec["claim"]["promptSha256"],
    )
    assert claim.decode("utf-8") == valid_vec["claimCanonical"]

    pub = keys.load_public_key_spki_b64(valid_vec["publicKeySpkiB64"])
    assert keys.keyid(pub) == valid_vec["keyid"]
    assert (
        approval.verify_approval(
            claim,
            valid_vec["signatureP1363B64"],
            valid_vec["publicKeySpkiB64"],
            trusted_approvers={valid_vec["keyid"]: pub},
        )
        is True
    )

    invalid_vec = vectors["approvalInvalid"][0]
    bad_claim = predicate.approval_claim_bytes(
        invalid_vec["claim"]["commit"],
        invalid_vec["claim"]["model"],
        invalid_vec["claim"]["riskClass"],
        invalid_vec["claim"]["linesAdded"],
        invalid_vec["claim"]["promptSha256"],
    )
    assert (
        approval.verify_approval(
            bad_claim,
            invalid_vec["signatureP1363B64"],
            invalid_vec["publicKeySpkiB64"],
        )
        is False
    )


def test_p1363_der_roundtrip(tmp_path: Path) -> None:
    priv_path = tmp_path / "approver_private.pem"
    pub_path = tmp_path / "approver.pem"
    keys.generate_p256_keypair(priv_path, pub_path)
    priv = keys.load_private_key(priv_path)

    sig_b64 = approval.sign_approval(b"claim", priv)
    raw = base64.b64decode(sig_b64)
    assert approval.der_to_p1363(approval.p1363_to_der(raw)) == raw

    with pytest.raises(approval.ApprovalError):
        approval.p1363_to_der(b"short")
