"""Phase 3 tests: policy parsing, risk classification, and verification checks."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Callable

import pytest

from lineage import approval, dsse, keys, policy, predicate, verify
from lineage.store import Repo

POLICY_TEXT = """# AGENTS.md

```lineage-policy
require_approver_for = ["high"]
allowed_models = ["claude-*"]
allowed_modes = []
required_skills = ["skills/sign-on-commit.md"]
require_all_commits = false
require_transparency_log = false
ai_coauthor_patterns = ["claude", "copilot"]

[risk]
high_paths = ["auth/**"]
medium_paths = ["src/**"]
high_lines_added = 150
medium_lines_added = 40
```
"""

SKILL_CONTENT = "# Skill: Sign on Commit\nFollow the steps.\n"
PROMPT_HASH = hashlib.sha256(b"write login helper").hexdigest()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _check_map(report: verify.Report) -> dict[str, verify.Check]:
    return {c.name: c for c in report.checks}


def _setup_repo(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
    agents_text: str = POLICY_TEXT,
    skill_text: str = SKILL_CONTENT,
) -> dict[str, Any]:
    signer_priv = tmp_path / "signer_private.pem"
    signer_pub = tmp_path / "signer.pem"
    signer_kid = keys.generate_ed25519_keypair(signer_priv, signer_pub)

    approver_priv = tmp_path / "approver_private.pem"
    approver_pub = tmp_path / "approver.pem"
    approver_kid = keys.generate_p256_keypair(approver_priv, approver_pub)

    base_sha = commit_file(
        {
            "AGENTS.md": agents_text,
            "skills/sign-on-commit.md": skill_text,
            ".lineage/trusted/signer.pem": signer_pub.read_text(encoding="utf-8"),
            ".lineage/approvers/asha.pem": approver_pub.read_text(encoding="utf-8"),
        },
        "chore: bootstrap lineage policy and keys",
    )
    return {
        "repo": Repo(temp_repo),
        "base_sha": base_sha,
        "signer_priv": keys.load_private_key(signer_priv),
        "signer_pub": keys.load_public_key(signer_pub),
        "signer_kid": signer_kid,
        "approver_priv": keys.load_private_key(approver_priv),
        "approver_pub": keys.load_public_key(approver_pub),
        "approver_kid": approver_kid,
    }


def _attest(
    repo: Repo,
    commit_sha: str,
    signer_priv: Any,
    *,
    model_id: str = "claude-sonnet-4",
    mode: str = "provenance-officer",
    risk_class: predicate.RiskClass | None = None,
    lines_added: int | None = None,
    files_changed: int | None = None,
    agents_sha: str | None = None,
    skill_sha: str | None = None,
    approver_priv: Any = None,
    approver_pub: Any = None,
    approved: bool = False,
    approver_name: str = "Asha Rao",
    subject_sha: str | None = None,
) -> None:
    stats = repo.diff_stats(commit_sha)
    eff_lines = stats.lines_added if lines_added is None else lines_added
    eff_files = stats.files_changed if files_changed is None else files_changed
    eff_risk: predicate.RiskClass = "low" if risk_class is None else risk_class

    if agents_sha is None:
        blob = repo.file_at(commit_sha, "AGENTS.md")
        agents_sha = hashlib.sha256(blob).hexdigest() if blob is not None else None
    if skill_sha is None:
        blob = repo.file_at(commit_sha, "skills/sign-on-commit.md")
        skill_sha = hashlib.sha256(blob).hexdigest() if blob is not None else _sha256(SKILL_CONTENT)

    if approved and approver_priv is not None and approver_pub is not None:
        claim = predicate.approval_claim_bytes(
            commit_sha, model_id, eff_risk, eff_lines, PROMPT_HASH
        )
        sig_b64 = approval.sign_approval(claim, approver_priv)
        pub_b64 = keys.public_key_spki_b64(approver_pub)
        human_approver = predicate.HumanApprover(
            approved=True,
            name=approver_name,
            public_key=pub_b64,
            approval_sig=sig_b64,
            approved_at="2026-12-19T12:00:00Z",
        )
    elif approved:
        human_approver = predicate.HumanApprover(approved=True, name=approver_name)
    else:
        human_approver = predicate.HumanApprover(approved=False)

    pred = predicate.Predicate(
        authorship=predicate.Authorship(
            kind="ai-assisted",
            human_share_percent=20,
            human_approver=human_approver,
        ),
        agent=predicate.AgentInfo(
            model=predicate.ModelInfo(id=model_id, provider="anthropic"),
            mode=mode,
        ),
        governance=predicate.Governance(
            skills=(predicate.SkillRef(path="skills/sign-on-commit.md", sha256=skill_sha),),
            agents_md_sha256=agents_sha,
            prompt_sha256=PROMPT_HASH,
        ),
        scope=predicate.Scope(
            risk_class=eff_risk,
            lines_added=eff_lines,
            files_changed=eff_files,
        ),
        created_at="2026-12-19T12:00:00Z",
        tool="lineage/0.1.0",
    )
    stmt = predicate.build_statement(subject_sha or commit_sha, pred)
    env = dsse.sign(predicate.statement_bytes(stmt), signer_priv)
    repo.write_attestation(commit_sha, env)


def test_policy_rejects_unknown_keys() -> None:
    bad = "```lineage-policy\nunknown_flag = true\n```\n"
    with pytest.raises(ValueError, match="unknown lineage-policy key"):
        policy.from_text(bad)

    bad_risk = "```lineage-policy\n[risk]\nbad_threshold = 10\n```\n"
    with pytest.raises(ValueError, match="unknown lineage-policy risk key"):
        policy.from_text(bad_risk)


def test_classify_risk_paths_and_thresholds() -> None:
    pol = policy.from_text(POLICY_TEXT)
    assert policy.classify_risk(["docs/readme.md"], 5, pol)[0] == "low"
    assert policy.classify_risk(["src/app.py"], 5, pol)[0] == "medium"
    assert policy.classify_risk(["docs/readme.md"], 40, pol)[0] == "medium"
    assert policy.classify_risk(["auth/login.py"], 1, pol)[0] == "high"
    assert policy.classify_risk(["auth/sub/oauth.py"], 1, pol)[0] == "high"
    assert policy.classify_risk(["docs/big.md"], 150, pol)[0] == "high"


# 1. Attested commit verifies.
def test_1_attested_commit_verifies(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"notes.md": "hello\n"}, "feat: add note\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha, ctx["signer_priv"], risk_class="low")

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "verified"
    assert report.passed is True


# 2. Unattested AI commit fails when required.
def test_2_unattested_ai_commit_fails(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"notes.md": "hello\n"}, "feat: ai note\n\nAI-Assisted: true")

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "unattested"
    assert report.required is True
    assert report.passed is False
    assert _check_map(report)[verify.CHECK_ATTESTATION_PRESENT].ok is False


# 3. Attestation copied to another commit fails subject matches commit.
def test_3_copied_attestation_fails_subject(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha1 = commit_file({"a.txt": "1\n"}, "feat: one\n\nAI-Assisted: true")
    sha2 = commit_file({"b.txt": "2\n"}, "feat: two\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha1, ctx["signer_priv"])
    copied = ctx["repo"].read_attestation(sha1)
    assert copied is not None
    ctx["repo"].write_attestation(sha2, copied)

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha2, cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_SUBJECT_MATCHES_COMMIT].ok is False


# 4. Signature from an untrusted key fails.
def test_4_untrusted_signing_key_fails(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    rogue_priv = tmp_path / "rogue_private.pem"
    rogue_pub = tmp_path / "rogue.pem"
    keys.generate_ed25519_keypair(rogue_priv, rogue_pub)

    sha = commit_file({"a.txt": "1\n"}, "feat: rogue\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha, keys.load_private_key(rogue_priv))

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_SIGNATURE_VALID].ok is False


# 5. Changing a skill file after attestation fails the hash check.
def test_5_changed_skill_file_fails_hash(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"a.txt": "1\n"}, "feat: change\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha, ctx["signer_priv"], skill_sha=_sha256("tampered skill"))

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "failed"
    assert _check_map(report)["skill hash: skills/sign-on-commit.md"].ok is False


# 6. Lying about linesAdded fails scope matches diff.
def test_6_lying_lines_added_fails_scope(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"a.txt": "1\n2\n3\n"}, "feat: three lines\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha, ctx["signer_priv"], lines_added=1)

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_SCOPE_MATCHES_DIFF].ok is False


# 7. High risk without a valid approval signature fails; with a valid one passes.
def test_7_high_risk_approval_required(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"auth/login.py": "def login(): pass\n"}, "feat: auth\n\nAI-Assisted: true")
    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])

    # No approval
    _attest(ctx["repo"], sha, ctx["signer_priv"], risk_class="high", approved=False)
    report_unapproved = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report_unapproved.status == "failed"
    assert _check_map(report_unapproved)[verify.CHECK_POLICY_APPROVAL].ok is False

    # Valid approval
    _attest(
        ctx["repo"],
        sha,
        ctx["signer_priv"],
        risk_class="high",
        approved=True,
        approver_priv=ctx["approver_priv"],
        approver_pub=ctx["approver_pub"],
    )
    report_approved = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report_approved.status == "verified"
    assert _check_map(report_approved)[verify.CHECK_APPROVAL_SIGNATURE].ok is True
    assert _check_map(report_approved)[verify.CHECK_POLICY_APPROVAL].ok is True


# 8. An approval signature from an untrusted approver key fails.
def test_8_untrusted_approver_key_fails(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    other_priv = tmp_path / "other_app_priv.pem"
    other_pub = tmp_path / "other_app_pub.pem"
    keys.generate_p256_keypair(other_priv, other_pub)

    sha = commit_file({"auth/token.py": "pass\n"}, "feat: token\n\nAI-Assisted: true")
    _attest(
        ctx["repo"],
        sha,
        ctx["signer_priv"],
        risk_class="high",
        approved=True,
        approver_priv=keys.load_private_key(other_priv),
        approver_pub=keys.load_public_key(other_pub),
    )

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_APPROVAL_SIGNATURE].ok is False
    assert _check_map(report)[verify.CHECK_POLICY_APPROVAL].ok is False


# 9. Recorded risk lower than computed risk fails.
def test_9_lower_recorded_risk_fails(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"auth/guard.py": "pass\n"}, "feat: guard\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha, ctx["signer_priv"], risk_class="low")

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_POLICY_RISK].ok is False


# 10. Disallowed model fails.
def test_10_disallowed_model_fails(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file({"notes.md": "hi\n"}, "feat: note\n\nAI-Assisted: true")
    _attest(ctx["repo"], sha, ctx["signer_priv"], model_id="gpt-5-unknown")

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_POLICY_MODEL].ok is False


# 11. PR that weakens AGENTS.md cannot change policy when --policy-from <base> is used.
def test_11_policy_from_base_prevents_weakening(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    weak_policy = POLICY_TEXT.replace('allowed_models = ["claude-*"]', "allowed_models = []")
    sha = commit_file(
        {"AGENTS.md": weak_policy, "notes.md": "hi\n"},
        "feat: weaken policy\n\nAI-Assisted: true",
    )
    _attest(
        ctx["repo"],
        sha,
        ctx["signer_priv"],
        model_id="unlisted-model",
        agents_sha=_sha256(weak_policy),
    )

    base_cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, base_cfg)
    assert report.status == "failed"
    assert _check_map(report)[verify.CHECK_POLICY_MODEL].ok is False


# 12. Co-Authored-By trailer flags a commit as AI.
def test_12_coauthor_trailer_flags_ai_commit(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
) -> None:
    ctx = _setup_repo(tmp_path, temp_repo, commit_file)
    sha = commit_file(
        {"notes.md": "pair\n"},
        "feat: pair\n\nCo-Authored-By: GitHub Copilot <copilot@github.com>",
    )

    cfg = verify.load_config(ctx["repo"], ref=ctx["base_sha"])
    report = verify.verify_commit(ctx["repo"], sha, cfg)
    assert report.ai_flagged is True
    assert report.required is True
    assert report.passed is False
