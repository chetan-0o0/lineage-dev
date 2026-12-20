"""Phase 6 tests: Rekor transparency log client (mocked + optional network tests)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

import pytest

from lineage import dsse, keys, predicate, transparency, verify
from lineage.store import Repo

POLICY_TEMPLATE = """# AGENTS.md

```lineage-policy
require_approver_for = ["high"]
allowed_models = ["claude-*"]
allowed_modes = []
required_skills = ["skills/sign-on-commit.md"]
require_all_commits = false
require_transparency_log = {req_log}
ai_coauthor_patterns = ["claude"]

[risk]
high_paths = ["auth/**"]
medium_paths = ["src/**"]
high_lines_added = 150
medium_lines_added = 40
```
"""


def _make_rekor_body(envelope: dict[str, Any]) -> bytes:
    env_hash = transparency.envelope_sha256(envelope)
    body_obj = {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "envelopeHash": {"algorithm": "sha256", "value": env_hash},
        },
    }
    return json.dumps(body_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _make_4_leaf_response(
    envelope: dict[str, Any],
    *,
    uuid: str = "entry-uuid-001",
    log_index: int = 2,
    use_base64: bool = False,
) -> dict[str, Any]:
    """Build a valid RFC 6962 inclusion proof for a 4-leaf Merkle tree."""
    body_bytes = _make_rekor_body(envelope)
    leaves = [
        transparency.rfc6962_leaf_hash(b"leaf-0"),
        transparency.rfc6962_leaf_hash(b"leaf-1"),
        transparency.rfc6962_leaf_hash(body_bytes),  # index 2
        transparency.rfc6962_leaf_hash(b"leaf-3"),
    ]
    n01 = transparency.rfc6962_node_hash(leaves[0], leaves[1])
    n23 = transparency.rfc6962_node_hash(leaves[2], leaves[3])
    root = transparency.rfc6962_node_hash(n01, n23)

    enc = (lambda b: base64.b64encode(b).decode("ascii")) if use_base64 else (lambda b: b.hex())
    return {
        uuid: {
            "body": base64.b64encode(body_bytes).decode("ascii"),
            "integratedTime": 1765540800,
            "logIndex": log_index,
            "verification": {
                "inclusionProof": {
                    "logIndex": log_index,
                    "treeSize": 4,
                    "rootHash": enc(root),
                    "hashes": [enc(leaves[3]), enc(n01)],
                    "checkpoint": "rekor.sigstore.dev - 1\n4\n...",
                }
            },
        }
    }


def _signed_envelope(tmp_path: Path, commit_sha: str, repo: Repo) -> tuple[dict[str, Any], Path, Path]:
    priv_path = tmp_path / "signer_private.pem"
    pub_path = tmp_path / "signer.pem"
    keys.generate_ed25519_keypair(priv_path, pub_path)
    stats = repo.diff_stats(commit_sha)
    skill_blob = repo.file_at(commit_sha, "skills/sign-on-commit.md") or b""
    agents_blob = repo.file_at(commit_sha, "AGENTS.md") or b""

    pred = predicate.Predicate(
        authorship=predicate.Authorship(kind="ai-autonomous", human_share_percent=0),
        agent=predicate.AgentInfo(
            model=predicate.ModelInfo(id="claude-sonnet-4", provider="anthropic"),
            mode="provenance-officer",
        ),
        governance=predicate.Governance(
            skills=(predicate.SkillRef(path="skills/sign-on-commit.md", sha256=hashlib.sha256(skill_blob).hexdigest()),),
            agents_md_sha256=hashlib.sha256(agents_blob).hexdigest(),
            prompt_sha256="a" * 64,
        ),
        scope=predicate.Scope(risk_class="low", lines_added=stats.lines_added, files_changed=stats.files_changed),
        created_at="2026-12-19T12:00:00Z",
        tool="lineage/0.1.0",
    )
    stmt = predicate.build_statement(commit_sha, pred)
    env = dsse.sign(predicate.statement_bytes(stmt), keys.load_private_key(priv_path))
    return env, priv_path, pub_path


def test_submit_and_verify_inclusion_proof_hex_and_base64() -> None:
    env = {"payloadType": "application/vnd.in-toto+json", "payload": "e30=", "signatures": []}
    captured: dict[str, Any] = {}

    def fake_post(url: str, body: dict[str, Any]) -> dict[str, Any]:
        captured["url"] = url
        captured["body"] = body
        return _make_4_leaf_response(env, use_base64=False)

    entry = transparency.submit_envelope(env, public_key_pem=b"-----BEGIN PUBLIC KEY-----\nTEST\n", post_fn=fake_post)
    assert captured["url"] == "https://rekor.sigstore.dev/api/v1/log/entries"
    assert captured["body"]["kind"] == "dsse"
    assert "verifiers" in captured["body"]["spec"]["proposedContent"]
    assert entry.log_index == 2
    assert entry.uuid == "entry-uuid-001"
    assert transparency.verify_inclusion_proof(entry, env) is True

    # Also accepts base64-encoded Merkle digests (Sigstore bundle style)
    fetched = transparency.fetch_entry(
        "entry-uuid-001",
        get_fn=lambda _url: _make_4_leaf_response(env, use_base64=True),
    )
    assert transparency.verify_inclusion_proof(fetched, env) is True


def test_tampered_sidecar_or_envelope_fails_proof() -> None:
    env = {"payloadType": "application/vnd.in-toto+json", "payload": "e30=", "signatures": []}
    entry = transparency.submit_envelope(env, post_fn=lambda _u, _b: _make_4_leaf_response(env))
    sidecar = entry.to_dict()

    # Tampered envelope
    bad_env = copy.deepcopy(env)
    bad_env["payload"] = "eyJ4IjoxfQ=="
    assert transparency.verify_inclusion_proof(sidecar, bad_env) is False

    # Tampered rootHash
    bad_root = copy.deepcopy(sidecar)
    bad_root["inclusionProof"]["rootHash"] = "00" * 32
    assert transparency.verify_inclusion_proof(bad_root, env) is False

    # Tampered logIndex
    bad_idx = copy.deepcopy(sidecar)
    bad_idx["inclusionProof"]["logIndex"] = 1
    assert transparency.verify_inclusion_proof(bad_idx, env) is False

    # Tampered sibling hash
    bad_sibling = copy.deepcopy(sidecar)
    bad_sibling["inclusionProof"]["hashes"][0] = "ff" * 32
    assert transparency.verify_inclusion_proof(bad_sibling, env) is False


def test_verify_commit_with_valid_tampered_and_required_rekor(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    repo = Repo(temp_repo)
    base_sha = commit_file(
        {
            "AGENTS.md": POLICY_TEMPLATE.format(req_log="true"),
            "skills/sign-on-commit.md": "# skill\n",
        },
        "chore: bootstrap",
    )
    sha = commit_file({"notes.md": "hello\n"}, "feat: note\n\nAI-Assisted: true")
    env, _priv, pub_path = _signed_envelope(tmp_path, sha, repo)
    repo.write_attestation(sha, env)

    cfg = verify.load_config(repo, ref=base_sha, extra_keys=[pub_path])

    # Missing sidecar fails when require_transparency_log = true
    rep_missing = verify.verify_commit(repo, sha, cfg)
    assert rep_missing.status == "failed"
    checks = {c.name: c for c in rep_missing.checks}
    assert checks[verify.CHECK_TRANSPARENCY_LOG].ok is False

    # Valid sidecar passes
    entry = transparency.submit_envelope(env, post_fn=lambda _u, _b: _make_4_leaf_response(env))
    repo.write_transparency(sha, entry.to_dict())
    rep_ok = verify.verify_commit(repo, sha, cfg)
    assert rep_ok.status == "verified"
    assert {c.name: c for c in rep_ok.checks}[verify.CHECK_TRANSPARENCY_LOG].ok is True

    # Tampered sidecar fails
    bad = entry.to_dict()
    bad["inclusionProof"]["rootHash"] = "11" * 32
    repo.write_transparency(sha, bad)
    rep_bad = verify.verify_commit(repo, sha, cfg)
    assert rep_bad.status == "failed"
    assert {c.name: c for c in rep_bad.checks}[verify.CHECK_TRANSPARENCY_LOG].ok is False


@pytest.mark.network
def test_live_rekor_reachable_placeholder() -> None:
    """Placeholder for live network verification against public Rekor."""
    pytest.skip("Skipped by default; run live Rekor checks explicitly when needed.")
