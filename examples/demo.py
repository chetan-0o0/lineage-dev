"""Cross-platform end-to-end demo script for Lineage.

Runs the full story in a temporary git repository on Windows and Linux, then
writes the generated passport to ``passports/demo-passport.html`` in the current
working directory:
1. Bootstrap AGENTS.md policy, trusted Ed25519 signing key, and ECDSA P-256 approver key.
2. Commit an unattested AI-flagged change -> ``lineage check`` blocks (exit 1).
3. Attest a high-risk commit without human approval -> ``lineage verify`` blocks (exit 1).
4. Approve with the ECDSA P-256 key, re-attest -> ``lineage verify`` passes (exit 0).
5. Attempt to render a standalone Code Passport (available starting Phase 5).
"""

from __future__ import annotations

import contextlib
import io
import subprocess
import tempfile
from pathlib import Path

from lineage import cli

DEMO_POLICY = """# AGENTS.md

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


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout.decode("utf-8").strip()


def _commit(repo_dir: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))
        _git(repo_dir, "add", rel)
    _git(repo_dir, "commit", "-m", message)
    return _git(repo_dir, "rev-parse", "HEAD")


def run_demo() -> int:
    with tempfile.TemporaryDirectory(prefix="lineage-demo-") as tmp:
        root = Path(tmp)
        repo_dir = root / "repo"
        key_dir = root / "keys"
        repo_dir.mkdir()
        _git(repo_dir, "init", "-b", "main")
        _git(repo_dir, "config", "user.name", "Demo Developer")
        _git(repo_dir, "config", "user.email", "dev@example.com")
        _git(repo_dir, "config", "core.autocrlf", "false")

        # 1. Generate signing + approver keys and bootstrap repo policy
        assert cli.main(["--repo", str(repo_dir), "keygen", "--out-dir", str(key_dir), "--name", "agent", "--export-trust"]) == 0
        assert cli.main(["--repo", str(repo_dir), "keygen", "--kind", "p256", "--out-dir", str(key_dir), "--name", "approver", "--export-trust"]) == 0

        base_sha = _commit(
            repo_dir,
            {
                "AGENTS.md": DEMO_POLICY,
                "skills/sign-on-commit.md": "# Sign on commit\n",
                ".lineage/trusted/agent.pem": (repo_dir / ".lineage/trusted/agent.pem").read_text(encoding="utf-8"),
                ".lineage/approvers/approver.pem": (repo_dir / ".lineage/approvers/approver.pem").read_text(encoding="utf-8"),
            },
            "chore: bootstrap lineage policy and keys",
        )

        # 2. Commit an unattested high-risk AI change -> check blocks
        sha = _commit(
            repo_dir,
            {"auth/login.py": "def login(user, pw):\n    return False\n"},
            "feat: add login stub\n\nAI-Assisted: true",
        )
        print("\n--- Step 2: Unattested AI commit ---")
        rc_unattested = cli.main(["--repo", str(repo_dir), "check", f"{base_sha}..HEAD", "--policy-from", base_sha])
        assert rc_unattested == cli.EXIT_BLOCKED

        # 3. Attest high-risk commit WITHOUT human approval -> verify blocks
        print("\n--- Step 3: High-risk commit attested without approval ---")
        assert cli.main([
            "--repo", str(repo_dir), "attest", sha,
            "--model", "claude-sonnet-4",
            "--provider", "anthropic",
            "--mode", "provenance-officer",
            "--authorship", "ai-assisted",
            "--skill", "skills/sign-on-commit.md",
            "--prompt", "add a login stub",
            "--key", str(key_dir / "agent_private.pem"),
            "--policy-from", base_sha,
        ]) == 0
        rc_no_approval = cli.main(["--repo", str(repo_dir), "verify", sha, "--policy-from", base_sha])
        assert rc_no_approval == cli.EXIT_BLOCKED

        # 4. Human signs approval -> re-attest -> verify passes
        print("\n--- Step 4: High-risk commit with ECDSA human approval ---")
        approval_buf = io.StringIO()
        with contextlib.redirect_stdout(approval_buf):
            assert cli.main([
                "--repo", str(repo_dir), "approve", sha,
                "--key", str(key_dir / "approver_private.pem"),
                "--name", "Asha Rao",
                "--model", "claude-sonnet-4",
                "--prompt", "add a login stub",
                "--policy-from", base_sha,
            ]) == 0
        approval_path = root / "approval.json"
        approval_path.write_text(approval_buf.getvalue(), encoding="utf-8")

        assert cli.main([
            "--repo", str(repo_dir), "attest", sha,
            "--model", "claude-sonnet-4",
            "--provider", "anthropic",
            "--mode", "provenance-officer",
            "--authorship", "ai-assisted",
            "--skill", "skills/sign-on-commit.md",
            "--prompt", "add a login stub",
            "--approval", str(approval_path),
            "--key", str(key_dir / "agent_private.pem"),
            "--policy-from", base_sha,
        ]) == 0
        rc_verified = cli.main(["--repo", str(repo_dir), "verify", sha, "--policy-from", base_sha])
        assert rc_verified == cli.EXIT_OK

        # 5. Passport (Phase 5)
        passport_out = Path.cwd() / "passports" / "demo-passport.html"
        passport_out.parent.mkdir(parents=True, exist_ok=True)
        rc_passport = cli.main([
            "--repo", str(repo_dir), "passport", sha,
            "--out", str(passport_out),
            "--policy-from", base_sha,
        ])
        if rc_passport == cli.EXIT_OK:
            print(f"\nPassport written to: {passport_out}")
        else:
            print("\nNote: Code Passport HTML rendering will be enabled in Phase 5.")

    print("\nDemo completed successfully.")
    return 0


def main() -> None:
    raise SystemExit(run_demo())


if __name__ == "__main__":
    main()
