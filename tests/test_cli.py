"""Phase 4 tests: CLI commands via cli.main(argv)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

import pytest

from lineage import cli, keys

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


def test_cli_full_workflow_keygen_approve_attest_verify_check(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"

    # Generate signing and approver keys and export into .lineage/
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

    # keys list
    assert cli.main(["--repo", str(temp_repo), "keys", "list", "--policy-from", base_sha]) == 0
    listed = capsys.readouterr().out
    assert keys.keyid(keys.load_public_key(key_dir / "agent.pem")) in listed
    assert keys.keyid(keys.load_public_key(key_dir / "asha.pem")) in listed

    # Unattested high-risk AI commit blocks
    sha = commit_file(
        {"auth/login.py": "def login():\n    return True\n"},
        "feat: login\n\nAI-Assisted: true",
    )
    assert cli.main(["--repo", str(temp_repo), "classify", sha, "--json", "--policy-from", base_sha]) == 0
    cls_out = json.loads(capsys.readouterr().out)
    assert cls_out["riskClass"] == "high"

    assert cli.main(["--repo", str(temp_repo), "check", f"{base_sha}..{sha}", "--policy-from", base_sha]) == cli.EXIT_BLOCKED
    capsys.readouterr()

    # Approve via CLI
    assert cli.main([
        "--repo", str(temp_repo), "approve", sha,
        "--key", str(key_dir / "asha_private.pem"),
        "--name", "Asha Rao",
        "--model", "claude-sonnet-4",
        "--prompt", "create login function",
        "--policy-from", base_sha,
    ]) == 0
    approval_json = capsys.readouterr().out
    approval_file = tmp_path / "approval.json"
    approval_file.write_text(approval_json, encoding="utf-8")

    # AI output snapshot (1 of 2 added lines matches -> 50% human share)
    ai_snapshot = tmp_path / "ai_out.py"
    ai_snapshot.write_text("def login():\n    return False\n", encoding="utf-8")

    # Attest with approval + snapshot
    assert cli.main([
        "--repo", str(temp_repo), "attest", sha,
        "--model", "claude-sonnet-4",
        "--provider", "anthropic",
        "--mode", "provenance-officer",
        "--authorship", "ai-assisted",
        "--skill", "skills/sign-on-commit.md",
        "--prompt", "create login function",
        "--ai-output", str(ai_snapshot),
        "--approval", str(approval_file),
        "--key", str(key_dir / "agent_private.pem"),
        "--policy-from", base_sha,
    ]) == 0
    capsys.readouterr()

    # Verify passes and outputs JSON report
    assert cli.main(["--repo", str(temp_repo), "verify", sha, "--json", "--policy-from", base_sha]) == cli.EXIT_OK
    rep = json.loads(capsys.readouterr().out)
    assert rep["status"] == "verified"
    assert rep["passed"] is True

    # Range check passes
    assert cli.main(["--repo", str(temp_repo), "check", f"{base_sha}..{sha}", "--policy-from", base_sha]) == cli.EXIT_OK
    capsys.readouterr()

    # Verify human share calculation persisted in envelope
    from lineage.store import Repo
    import base64
    env = Repo(temp_repo).read_attestation(sha)
    assert env is not None
    stmt = json.loads(base64.b64decode(env["payload"]).decode("utf-8"))
    assert stmt["predicate"]["authorship"]["humanSharePercent"] == 50


def test_cli_cannot_lower_risk(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"
    assert cli.main(["--repo", str(temp_repo), "keygen", "--out-dir", str(key_dir), "--name", "agent", "--export-trust"]) == 0
    capsys.readouterr()

    base_sha = commit_file(
        {"AGENTS.md": POLICY_TEXT, "skills/sign-on-commit.md": "# skill\n"},
        "chore: init",
    )
    sha = commit_file({"auth/secret.py": "x = 1\n"}, "feat: secret\n\nAI-Assisted: true")

    rc = cli.main([
        "--repo", str(temp_repo), "attest", sha,
        "--model", "claude-sonnet-4",
        "--key", str(key_dir / "agent_private.pem"),
        "--risk", "low",
        "--policy-from", base_sha,
    ])
    assert rc == cli.EXIT_ERROR
    assert "cannot lower risk" in capsys.readouterr().err


def test_cli_keys_trust_copies_public_key(
    tmp_path: Path,
    temp_repo: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    priv = tmp_path / "ext_private.pem"
    pub = tmp_path / "ext.pem"
    keys.generate_ed25519_keypair(priv, pub)

    assert cli.main(["--repo", str(temp_repo), "keys", "trust", str(pub)]) == 0
    assert (temp_repo / ".lineage/trusted/ext.pem").is_file()
    capsys.readouterr()


def test_cli_reads_env_defaults(
    tmp_path: Path,
    temp_repo: Path,
    commit_file: Callable[[dict[str, str], str], str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"
    assert cli.main(["--repo", str(temp_repo), "keygen", "--out-dir", str(key_dir), "--name", "agent", "--export-trust"]) == 0
    capsys.readouterr()

    base_sha = commit_file(
        {
            "AGENTS.md": POLICY_TEXT,
            "skills/sign-on-commit.md": "# skill\n",
            ".lineage/trusted/agent.pem": (temp_repo / ".lineage/trusted/agent.pem").read_text(encoding="utf-8"),
        },
        "chore: init",
    )
    sha = commit_file({"notes.md": "hello\n"}, "feat: note\n\nAI-Assisted: true")

    monkeypatch.setenv("LINEAGE_MODEL", "claude-sonnet-4")
    monkeypatch.setenv("LINEAGE_MODE", "provenance-officer")
    monkeypatch.setenv("LINEAGE_AUTHORSHIP", "ai-autonomous")

    assert cli.main([
        "--repo", str(temp_repo), "attest", sha,
        "--skill", "skills/sign-on-commit.md",
        "--key", str(key_dir / "agent_private.pem"),
        "--policy-from", base_sha,
    ]) == 0
    assert cli.main(["--repo", str(temp_repo), "verify", sha, "--policy-from", base_sha]) == cli.EXIT_OK


def test_cli_init_bootstraps_repo_and_is_idempotent(
    tmp_path: Path,
    temp_repo: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from lineage import policy

    key_dir = tmp_path / "ext-keys"
    rc = cli.main([
        "--repo", str(temp_repo),
        "init",
        "--key-dir", str(key_dir),
        "--model", "claude-*",
        "--model", "llama-*",
        "--require-all",
        "--action-ref", "my-org/lineage@v1",
        "--install-hooks",
    ])
    assert rc == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Next steps:" in out

    agents_md = (temp_repo / "AGENTS.md").read_text(encoding="utf-8")
    parsed_policy = policy.from_text(agents_md)
    assert parsed_policy.allowed_models == ("claude-*", "llama-*")
    assert parsed_policy.require_all_commits is True
    assert parsed_policy.require_transparency_log is False

    assert (temp_repo / "skills" / "sign-on-commit.md").is_file()
    assert (temp_repo / "skills" / "verify-chain.md").is_file()
    assert (temp_repo / "skills" / "render-passport.md").is_file()
    assert (temp_repo / "agents" / "provenance-officer.md").is_file()
    wf = (temp_repo / ".github" / "workflows" / "lineage.yml").read_text(encoding="utf-8")
    assert "uses: my-org/lineage@v1" in wf

    # Private keys live outside the repo; public keys live inside .lineage/
    assert (key_dir / "agent_private.pem").is_file()
    assert (key_dir / "approver_private.pem").is_file()
    assert (temp_repo / ".lineage" / "trusted" / "agent.pem").is_file()
    assert (temp_repo / ".lineage" / "approvers" / "approver.pem").is_file()
    assert not list(temp_repo.rglob("*_private.pem"))

    # Hooks installed
    assert (temp_repo / ".git" / "hooks" / "pre-push").is_file()
    assert (temp_repo / ".git" / "hooks" / "post-commit").is_file()

    # Re-running without --force preserves existing customized files
    (temp_repo / "AGENTS.md").write_text("# custom\n", encoding="utf-8")
    assert cli.main(["--repo", str(temp_repo), "init", "--key-dir", str(key_dir)]) == cli.EXIT_OK
    assert "[skip]" in capsys.readouterr().out
    assert (temp_repo / "AGENTS.md").read_text(encoding="utf-8") == "# custom\n"
