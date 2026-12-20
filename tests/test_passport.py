"""Phase 5 tests: standalone HTML Code Passport renderer."""

from __future__ import annotations

import re

from lineage import passport
from lineage.verify import (
    CHECK_APPROVAL_SIGNATURE,
    CHECK_ATTESTATION_PRESENT,
    CHECK_POLICY_APPROVAL,
    CHECK_POLICY_MODE,
    CHECK_POLICY_MODEL,
    CHECK_POLICY_RISK,
    CHECK_POLICY_SKILLS,
    CHECK_SIGNATURE_VALID,
    CHECK_STATEMENT_WELL_FORMED,
    CHECK_SUBJECT_MATCHES_COMMIT,
    CHECK_TRANSPARENCY_LOG,
    Check,
    Report,
)

SAMPLE_SHA = "2e7aa7178bd280174b49948306ffa9a397e89557"


def _verified_report(*, transparency: dict | None = None, subject: str = "feat: login") -> Report:
    return Report(
        commit_sha=SAMPLE_SHA,
        status="verified",
        ai_flagged=True,
        required=True,
        subject=subject,
        author="Demo Dev <dev@example.com>",
        committed_at="2026-12-19T12:00:00Z",
        predicate={
            "authorship": {
                "kind": "ai-assisted",
                "humanSharePercent": 35,
                "humanApprover": {
                    "approved": True,
                    "name": "Asha Rao",
                    "publicKey": "MFkw...",
                    "approvalSig": "AAAA...",
                    "approvedAt": "2026-12-19T12:05:00Z",
                },
            },
            "agent": {
                "model": {"id": "claude-sonnet-4", "provider": "anthropic"},
                "mode": "provenance-officer",
            },
            "governance": {
                "skills": [{"path": "skills/sign-on-commit.md", "sha256": "a" * 64}],
                "agentsMdSha256": "b" * 64,
                "promptSha256": "c" * 64,
            },
            "scope": {"riskClass": "high", "linesAdded": 12, "filesChanged": 2},
            "createdAt": "2026-12-19T12:06:00Z",
            "tool": "lineage/0.1.0",
        },
        transparency=transparency,
        checks=(
            Check(CHECK_ATTESTATION_PRESENT, True, "attestation ref found"),
            Check(CHECK_SIGNATURE_VALID, True, "signed by trusted key abc"),
            Check(CHECK_STATEMENT_WELL_FORMED, True, "valid"),
            Check(CHECK_SUBJECT_MATCHES_COMMIT, True, "matches"),
            Check(CHECK_APPROVAL_SIGNATURE, True, "approved by Asha Rao"),
            Check(CHECK_TRANSPARENCY_LOG, True, "ok"),
            Check(CHECK_POLICY_MODEL, True, "allowed"),
            Check(CHECK_POLICY_MODE, True, "allowed"),
            Check(CHECK_POLICY_RISK, True, "ok"),
            Check(CHECK_POLICY_APPROVAL, True, "approved"),
            Check(CHECK_POLICY_SKILLS, True, "ok"),
        ),
    )


def test_render_verified_passport_with_qr_and_rekor() -> None:
    report = _verified_report(
        transparency={
            "logUrl": "https://rekor.sigstore.dev",
            "logIndex": 123456,
            "uuid": "deadbeef",
        }
    )
    html_out = passport.render_html(report, qr_url="https://lineage.dev/p/?src=bundle.json")

    assert "<!DOCTYPE html>" in html_out
    assert SAMPLE_SHA[:12] in html_out
    assert "claude-sonnet-4" in html_out
    assert "Asha Rao" in html_out
    assert "35%" in html_out
    assert "https://lineage.dev/CodeProvenance/v1" in html_out
    assert "<svg" in html_out
    assert "https://search.sigstore.dev/?logIndex=123456" in html_out
    assert "Chain of Custody" in html_out
    # No external stylesheet or script assets
    assert not re.search(r"<(script|link)\b", html_out, re.IGNORECASE)


def test_render_unattested_passport() -> None:
    report = Report(
        commit_sha=SAMPLE_SHA,
        status="unattested",
        ai_flagged=True,
        required=True,
        subject="feat: unsigned",
        author="Bot <bot@example.com>",
        committed_at="2026-12-19T12:00:00Z",
        checks=(Check(CHECK_ATTESTATION_PRESENT, False, "missing attestation for required commit"),),
    )
    html_out = passport.render_html(report)
    assert "unattested" in html_out
    assert "missing attestation for required commit" in html_out
    assert "blocks merge" in passport.summary(report)


def test_html_special_characters_are_escaped() -> None:
    xss = '<script>alert("xss")</script>'
    report = _verified_report(subject=xss)
    html_out = passport.render_html(report, qr_url='https://example.com/?x="><script>')
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "prefers-color-scheme: dark" in html_out


def test_summary_deterministic() -> None:
    report = _verified_report()
    s1 = passport.summary(report)
    s2 = passport.summary(report)
    assert s1 == s2
    assert "claude-sonnet-4" in s1
    assert "Asha Rao" in s1
    assert "35% human share" in s1
