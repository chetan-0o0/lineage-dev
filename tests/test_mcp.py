"""Phase 7 tests: MCP tool functions (no optional mcp package or shell required)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

import pytest

from lineage import approval, cli, keys, mcp_server, predicate
from lineage.store import Repo

POLICY_TEXT = """# AGENTS.md

```lineage-policy
require_approver_for = ["high"]
allowed_models = ["claude-*"]
allowed_modes = []
required_skills = ["skills/sign-on-commit.md"]
require_all_commits = false
require_transparency_log = false
ai_coauthor_patterns = ["claude", "copilot", "cursor", "codex"]

[risk]
high_paths = ["auth/**"]
medium_paths = ["src/**"]
high_lines_added = 150
medium_lines_added = 40
```
"""


def test_mcp_tools_end_to_end(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    signer_priv = tmp_path / "agent_private.pem"
    signer_pub = tmp_path / "agent.pem"
    keys.generate_ed25519_keypair(signer_priv, signer_pub)

    approver_priv = tmp_path / "approver_private.pem"
    approver_pub = tmp_path / "approver.pem"
    keys.generate_p256_keypair(approver_priv, approver_pub)

    base_sha = commit_file(
        {
            "AGENTS.md": POLICY_TEXT,
            "skills/sign-on-commit.md": "# Sign on commit\n",
            ".lineage/trusted/agent.pem": signer_pub.read_text(encoding="utf-8"),
            ".lineage/approvers/approver.pem": approver_pub.read_text(encoding="utf-8"),
        },
        "chore: bootstrap",
    )

    sha = commit_file(
        {"auth/session.py": "def verify():\n    return True\n"},
        "feat: add session verify\n\nAI-Assisted: true",
    )

    # 1. classify_risk
    risk = mcp_server.classify_risk(sha, repo_path=str(temp_repo), policy_from=base_sha)
    assert risk["riskClass"] == "high"
    assert risk["requiresApproval"] is True

    # 2. verify_chain blocks unattested AI commit
    unattested = mcp_server.verify_chain(
        f"{base_sha}..{sha}",
        repo_path=str(temp_repo),
        policy_from=base_sha,
    )
    assert unattested["passed"] is False

    # 3. attest_commit without approval is gated for high-risk commits
    prompt_text = "implement session verification"
    prompt_hash = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
    gated = mcp_server.attest_commit(
        commit=sha,
        model="claude-sonnet-4",
        provider="anthropic",
        mode="provenance-officer",
        authorship="ai-assisted",
        skills=["skills/sign-on-commit.md"],
        prompt=prompt_text,
        repo_path=str(temp_repo),
        key_path=str(signer_priv),
        policy_from=base_sha,
    )
    assert gated["attested"] is False
    assert gated["status"] == "approval_required"
    assert gated["approvalClaim"]["commit"] == sha
    assert gated["approvalClaim"]["promptSha256"] == prompt_hash
    assert Repo(temp_repo).read_attestation(sha) is None

    # 4. attest_commit with signed human approval succeeds (prompt hashed only)
    claim = predicate.approval_claim_bytes(
        sha,
        "claude-sonnet-4",
        "high",
        risk["linesAdded"],
        prompt_hash,
    )
    approval_obj = {
        "name": "Asha Rao",
        "publicKey": keys.public_key_spki_b64(keys.load_public_key(approver_pub)),
        "approvalSig": approval.sign_approval(claim, keys.load_private_key(approver_priv)),
        "approvedAt": "2026-12-19T12:00:00Z",
    }
    att = mcp_server.attest_commit(
        commit=sha,
        model="claude-sonnet-4",
        provider="anthropic",
        mode="provenance-officer",
        authorship="ai-assisted",
        skills=["skills/sign-on-commit.md"],
        prompt=prompt_text,
        approval=approval_obj,
        repo_path=str(temp_repo),
        key_path=str(signer_priv),
        policy_from=base_sha,
    )
    assert att["attested"] is True
    assert att["status"] == "attested"
    assert att["promptSha256"] == prompt_hash
    assert att["approved"] is True
    assert prompt_text not in str(Repo(temp_repo).read_attestation(sha))

    # 5. verify_chain now passes
    verified = mcp_server.verify_chain(
        f"{base_sha}..{sha}",
        repo_path=str(temp_repo),
        policy_from=base_sha,
    )
    assert verified["passed"] is True
    assert verified["commits"][0]["status"] == "verified"

    # 6. render_passport writes HTML file
    out_html = tmp_path / "passport.html"
    rendered = mcp_server.render_passport(
        sha,
        str(out_html),
        qr_url="https://lineage.dev/p/?src=bundle.json",
        repo_path=str(temp_repo),
        policy_from=base_sha,
    )
    assert rendered["status"] == "verified"
    assert out_html.is_file()
    assert "Asha Rao" in out_html.read_text(encoding="utf-8")


def test_mcp_env_defaults_and_cli_classify_requires_approval(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    signer_priv = tmp_path / "agent_private.pem"
    signer_pub = tmp_path / "agent.pem"
    keys.generate_ed25519_keypair(signer_priv, signer_pub)

    base_sha = commit_file(
        {
            "AGENTS.md": POLICY_TEXT,
            "skills/sign-on-commit.md": "# Sign on commit\n",
            ".lineage/trusted/agent.pem": signer_pub.read_text(encoding="utf-8"),
        },
        "chore: bootstrap",
    )
    low_sha = commit_file({"notes.md": "hello\n"}, "feat: note\n\nAI-Assisted: true")

    assert cli.main(["--repo", str(temp_repo), "classify", low_sha, "--json", "--policy-from", base_sha]) == 0
    cls_low = json.loads(capsys.readouterr().out)
    assert cls_low["riskClass"] == "low"
    assert cls_low["requiresApproval"] is False

    monkeypatch.setenv("LINEAGE_MODEL", "claude-sonnet-4")
    monkeypatch.setenv("LINEAGE_PROVIDER", "anthropic")
    monkeypatch.setenv("LINEAGE_MODE", "provenance-officer")
    monkeypatch.setenv("LINEAGE_AUTHORSHIP", "ai-autonomous")
    monkeypatch.setenv("LINEAGE_KEY", str(signer_priv))

    att = mcp_server.attest_commit(
        commit=low_sha,
        skills=["skills/sign-on-commit.md"],
        repo_path=str(temp_repo),
        policy_from=base_sha,
    )
    assert att["attested"] is True
    assert att["riskClass"] == "low"
    assert att["requiresApproval"] is False

    verified = mcp_server.verify_chain(
        f"{base_sha}..{low_sha}",
        repo_path=str(temp_repo),
        policy_from=base_sha,
    )
    assert verified["passed"] is True

    # High-risk classify reports requiresApproval = True
    high_sha = commit_file({"auth/rbac.py": "pass\n"}, "feat: rbac\n\nAI-Assisted: true")
    assert cli.main(["--repo", str(temp_repo), "classify", high_sha, "--json", "--policy-from", base_sha]) == 0
    cls_high = json.loads(capsys.readouterr().out)
    assert cls_high["riskClass"] == "high"
    assert cls_high["requiresApproval"] is True


def test_mcp_build_server_reports_missing_optional_dep() -> None:
    try:
        server = mcp_server.build_server()
    except RuntimeError as exc:
        assert 'pip install -e ".[mcp]"' in str(exc)
    else:
        assert server is not None
