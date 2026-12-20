"""Phase 8 tests: JSON passport bundle exporter and CI check bundle output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

import pytest

from lineage import cli, export, keys, verify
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


def test_export_bundle_schema_and_cli(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"
    assert cli.main(["--repo", str(temp_repo), "keygen", "--out-dir", str(key_dir), "--name", "agent", "--export-trust"]) == 0
    assert cli.main(["--repo", str(temp_repo), "keygen", "--kind", "p256", "--out-dir", str(key_dir), "--name", "asha", "--export-trust"]) == 0
    capsys.readouterr()

    base_sha = commit_file(
        {
            "AGENTS.md": POLICY_TEXT,
            "skills/sign-on-commit.md": "# Sign on commit\n",
            ".lineage/trusted/agent.pem": (temp_repo / ".lineage/trusted/agent.pem").read_text(encoding="utf-8"),
            ".lineage/approvers/asha.pem": (temp_repo / ".lineage/approvers/asha.pem").read_text(encoding="utf-8"),
        },
        "chore: bootstrap",
    )
    sha = commit_file({"notes.md": "hello\n"}, "feat: note\n\nAI-Assisted: true")

    # Exporting an unattested commit fails cleanly
    repo = Repo(temp_repo)
    cfg = verify.load_config(repo, ref=base_sha)
    with pytest.raises(ValueError, match="no attestation found"):
        export.build_bundle(repo, sha, "owner/lineage", cfg)

    # Attest commit
    assert cli.main([
        "--repo", str(temp_repo), "attest", sha,
        "--model", "claude-sonnet-4",
        "--provider", "anthropic",
        "--mode", "provenance-officer",
        "--authorship", "ai-autonomous",
        "--skill", "skills/sign-on-commit.md",
        "--prompt", "add a note",
        "--key", str(key_dir / "agent_private.pem"),
        "--policy-from", base_sha,
    ]) == 0
    capsys.readouterr()

    # Export via CLI
    out_bundle = tmp_path / "bundles" / f"{sha}.json"
    assert cli.main([
        "--repo", str(temp_repo), "export", sha,
        "--repo-name", "owner/lineage",
        "--out", str(out_bundle),
        "--policy-from", base_sha,
    ]) == 0
    capsys.readouterr()

    bundle = json.loads(out_bundle.read_text(encoding="utf-8"))
    assert set(bundle.keys()) == {
        "version",
        "repo",
        "commit",
        "envelope",
        "trustedKeys",
        "approverKeys",
        "transparency",
        "policy",
        "report",
    }
    assert bundle["version"] == 1
    assert bundle["repo"] == "owner/lineage"
    assert bundle["commit"]["sha"] == sha
    assert bundle["commit"]["subject"] == "feat: note"
    assert bundle["envelope"]["payloadType"] == "application/vnd.in-toto+json"

    agent_kid = keys.keyid(keys.load_public_key(key_dir / "agent.pem"))
    assert bundle["trustedKeys"][0]["keyid"] == agent_kid
    assert "BEGIN PUBLIC KEY" in bundle["trustedKeys"][0]["pem"]

    assert bundle["approverKeys"][0]["name"] == "asha"
    assert bundle["approverKeys"][0]["publicKey"] == keys.public_key_spki_b64(
        keys.load_public_key(key_dir / "asha.pem")
    )
    assert bundle["transparency"] is None
    assert bundle["policy"] == {
        "require_approver_for": ["high"],
        "allowed_models": ["claude-*"],
    }
    assert bundle["report"]["status"] == "verified"
    assert bundle["report"]["aiFlagged"] is True
    assert len(bundle["report"]["checks"]) > 0

    # lineage check --passports-dir --bundles-dir writes both outputs
    ci_passports = tmp_path / "ci-passports"
    ci_bundles = tmp_path / "ci-bundles"
    unattested_human = commit_file({"README.md": "# hi\n"}, "docs: update readme")
    assert cli.main([
        "--repo", str(temp_repo), "check", f"{base_sha}..{unattested_human}",
        "--policy-from", base_sha,
        "--passports-dir", str(ci_passports),
        "--bundles-dir", str(ci_bundles),
        "--repo-name", "owner/lineage",
    ]) == cli.EXIT_OK

    assert (ci_passports / f"{sha[:12]}.html").is_file()
    assert (ci_passports / f"{unattested_human[:12]}.html").is_file()
    assert (ci_bundles / f"{sha}.json").is_file()
    assert not (ci_bundles / f"{unattested_human}.json").exists()
