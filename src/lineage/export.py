"""Passport JSON bundle exporter for the Lineage website.

Produces version 1 JSON bundles matching PLAN.md section 3.4 and
``site/lib/types.ts`` (``PassportBundle``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lineage import keys, verify
from lineage.store import Repo
from lineage.verify import VerifyConfig

BUNDLE_VERSION = 1


def build_bundle(
    repo: Repo,
    commit: str,
    repo_name: str,
    config: VerifyConfig,
    *,
    online: bool = False,
) -> dict[str, Any]:
    """Build the version 1 JSON bundle consumed by ``/p/?src=<url>``."""
    commit_sha = repo.resolve(commit)
    envelope = repo.read_attestation(commit_sha)
    if envelope is None:
        raise ValueError(f"no attestation found for commit {commit_sha}")

    report = verify.verify_commit(repo, commit_sha, config, online=online)

    trusted_entries = [
        {
            "keyid": kid,
            "pem": keys.public_key_pem(pub).decode("ascii"),
        }
        for kid, pub in sorted(config.trusted_keys.items())
    ]

    approver_entries = [
        {
            "name": config.approver_names.get(kid, kid[:12]),
            "publicKey": keys.public_key_spki_b64(pub),
        }
        for kid, pub in sorted(config.approver_keys.items())
    ]

    return {
        "version": BUNDLE_VERSION,
        "repo": repo_name,
        "commit": {
            "sha": commit_sha,
            "subject": report.subject,
            "author": report.author,
            "committedAt": report.committed_at,
        },
        "envelope": envelope,
        "trustedKeys": trusted_entries,
        "approverKeys": approver_entries,
        "transparency": report.transparency,
        "policy": {
            "require_approver_for": list(config.policy.require_approver_for),
            "allowed_models": list(config.policy.allowed_models),
        },
        "report": {
            "status": report.status,
            "aiFlagged": report.ai_flagged,
            "checks": [
                {"name": c.name, "ok": c.ok, "detail": c.detail}
                for c in report.checks
            ],
        },
    }


def write_bundle(bundle: dict[str, Any], out_path: Path) -> None:
    """Write a JSON bundle to *out_path*."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(bundle, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
