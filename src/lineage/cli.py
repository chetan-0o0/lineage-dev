"""Lineage command-line interface.

Exit codes:
  0 — success
  1 — verification blocked
  2 — usage or runtime error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lineage import __version__, approval, dsse, export, keys, passport, policy, predicate
from lineage import transparency, verify
from lineage.store import GitError, Repo

EXIT_OK = 0
EXIT_BLOCKED = 1
EXIT_ERROR = 2

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2}
_DEFAULT_KEY_DIR = ".lineage/keys"
_TRUSTED_DIR = ".lineage/trusted"
_APPROVERS_DIR = ".lineage/approvers"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _prompt_hash(prompt_text: str | None, prompt_file: str | None) -> str | None:
    if prompt_text is not None:
        return _sha256_bytes(prompt_text.encode("utf-8"))
    if prompt_file is not None:
        return _sha256_bytes(Path(prompt_file).read_bytes())
    return None


def _hash_committed_or_local(repo: Repo, commit_sha: str, rel_path: str) -> str | None:
    norm = rel_path.replace("\\", "/")
    blob = repo.file_at(commit_sha, norm)
    if blob is not None:
        return _sha256_bytes(blob)
    for parent in repo.parents(commit_sha):
        blob = repo.file_at(parent, norm)
        if blob is not None:
            return _sha256_bytes(blob)
    local = repo.path / norm
    if local.is_file():
        return _sha256_bytes(local.read_bytes())
    return None


def _compute_human_share(
    authorship: predicate.AuthorshipKind,
    repo: Repo,
    commit_sha: str,
    ai_output_path: str | None,
) -> int | None:
    if authorship == "human-only":
        return 100
    if authorship == "ai-autonomous":
        return 0
    if ai_output_path is None:
        return None
    ai_lines = {line.strip() for line in Path(ai_output_path).read_text(encoding="utf-8").splitlines()}
    added = repo.added_lines(commit_sha)
    if not added:
        return 100
    human_lines = sum(1 for line in added if line.strip() not in ai_lines)
    return round((human_lines / len(added)) * 100)


def _report_to_dict(report: verify.Report) -> dict[str, Any]:
    return {
        "commit": report.commit_sha,
        "status": report.status,
        "passed": report.passed,
        "aiFlagged": report.ai_flagged,
        "required": report.required,
        "subject": report.subject,
        "author": report.author,
        "committedAt": report.committed_at,
        "checks": [
            {"name": c.name, "ok": c.ok, "detail": c.detail}
            for c in report.checks
        ],
    }


def _print_report(report: verify.Report) -> None:
    badge = "PASS" if report.passed else "FAIL"
    print(f"[{badge}] {report.commit_sha[:12]} ({report.status}) {report.subject}")
    for check in report.checks:
        mark = "ok" if check.ok else "FAIL"
        print(f"  - [{mark}] {check.name}: {check.detail}")


def _cmd_keygen(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo)
    out_dir = Path(args.out_dir) if args.out_dir else repo_root / _DEFAULT_KEY_DIR
    priv_path = out_dir / f"{args.name}_private.pem"
    pub_path = out_dir / f"{args.name}.pem"

    if args.kind == "p256":
        kid = keys.generate_p256_keypair(priv_path, pub_path)
        trust_subdir = _APPROVERS_DIR
    else:
        kid = keys.generate_ed25519_keypair(priv_path, pub_path)
        trust_subdir = _TRUSTED_DIR

    print(f"Generated {args.kind} keypair")
    print(f"  keyid:   {kid}")
    print(f"  private: {priv_path}")
    print(f"  public:  {pub_path}")

    if args.export_trust:
        dest_dir = repo_root / trust_subdir
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{args.name}.pem"
        shutil.copyfile(pub_path, dest)
        print(f"  trusted: {dest}")

    return EXIT_OK


def _cmd_classify(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    commit_sha = repo.resolve(args.commit)
    cfg = verify.load_config(repo, ref=args.policy_from)
    stats = repo.diff_stats(commit_sha)
    changed = repo.changed_paths(commit_sha)
    risk_class, reason = policy.classify_risk(changed, stats.lines_added, cfg.policy)
    requires_approval = risk_class in cfg.policy.require_approver_for
    if args.json:
        print(
            json.dumps(
                {
                    "commit": commit_sha,
                    "riskClass": risk_class,
                    "reason": reason,
                    "requiresApproval": requires_approval,
                    "linesAdded": stats.lines_added,
                    "filesChanged": stats.files_changed,
                },
                indent=2,
            )
        )
    else:
        suffix = " [approval required]" if requires_approval else ""
        print(f"{commit_sha[:12]}: {risk_class}{suffix} ({reason})")
    return EXIT_OK


def _cmd_approve(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    commit_sha = repo.resolve(args.commit)
    cfg = verify.load_config(repo, ref=args.policy_from)
    stats = repo.diff_stats(commit_sha)
    changed = repo.changed_paths(commit_sha)
    computed_risk, _ = policy.classify_risk(changed, stats.lines_added, cfg.policy)

    risk_class: predicate.RiskClass = computed_risk
    if args.risk:
        if _RISK_ORDER[args.risk] < _RISK_ORDER[computed_risk]:
            raise ValueError(
                f"cannot lower risk from computed '{computed_risk}' to '{args.risk}'"
            )
        risk_class = args.risk

    model_id = args.model or os.environ.get("LINEAGE_MODEL")
    if not model_id:
        raise ValueError("--model (or LINEAGE_MODEL) is required")

    prompt_sha = _prompt_hash(args.prompt, args.prompt_file)
    claim = predicate.approval_claim_bytes(
        commit_sha=commit_sha,
        model_id=model_id,
        risk_class=risk_class,
        lines_added=stats.lines_added,
        prompt_sha256=prompt_sha,
    )
    priv = keys.load_private_key(Path(args.key))
    sig_b64 = approval.sign_approval(claim, priv)
    pub_b64 = keys.public_key_spki_b64(priv.public_key())

    approver_name = args.name or repo.author(commit_sha).split("<", 1)[0].strip() or "Human Approver"
    result = {
        "name": approver_name,
        "publicKey": pub_b64,
        "approvalSig": sig_b64,
        "approvedAt": _now_iso(),
    }
    print(json.dumps(result, indent=2))
    return EXIT_OK


def _cmd_attest(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    commit_sha = repo.resolve(args.commit)
    cfg = verify.load_config(repo, ref=args.policy_from)

    model_id = args.model or os.environ.get("LINEAGE_MODEL")
    mode = args.mode or os.environ.get("LINEAGE_MODE") or "provenance-officer"
    authorship_kind = args.authorship or os.environ.get("LINEAGE_AUTHORSHIP") or "ai-assisted"
    if not model_id:
        raise ValueError("--model (or LINEAGE_MODEL) is required")
    if not args.key:
        raise ValueError("--key is required")

    stats = repo.diff_stats(commit_sha)
    changed = repo.changed_paths(commit_sha)
    computed_risk, _ = policy.classify_risk(changed, stats.lines_added, cfg.policy)
    risk_class: predicate.RiskClass = computed_risk
    if args.risk:
        if _RISK_ORDER[args.risk] < _RISK_ORDER[computed_risk]:
            raise ValueError(
                f"cannot lower risk from computed '{computed_risk}' to '{args.risk}'"
            )
        risk_class = args.risk

    skill_refs: list[predicate.SkillRef] = []
    for skill_path in args.skill or []:
        norm = skill_path.replace("\\", "/")
        digest = _hash_committed_or_local(repo, commit_sha, norm)
        if digest is None:
            raise FileNotFoundError(f"skill file not found: {norm}")
        skill_refs.append(predicate.SkillRef(path=norm, sha256=digest))

    agents_sha = _hash_committed_or_local(repo, commit_sha, args.agents_md)
    prompt_sha = _prompt_hash(args.prompt, args.prompt_file)
    human_share = _compute_human_share(authorship_kind, repo, commit_sha, args.ai_output)

    if args.approval:
        raw_approval = json.loads(Path(args.approval).read_text(encoding="utf-8"))
        human_approver = predicate.HumanApprover(
            approved=True,
            name=raw_approval.get("name"),
            public_key=raw_approval.get("publicKey"),
            approval_sig=raw_approval.get("approvalSig"),
            approved_at=raw_approval.get("approvedAt"),
        )
    else:
        human_approver = predicate.HumanApprover(approved=False)

    pred = predicate.Predicate(
        authorship=predicate.Authorship(
            kind=authorship_kind,
            human_share_percent=human_share,
            human_approver=human_approver,
        ),
        agent=predicate.AgentInfo(
            model=predicate.ModelInfo(id=model_id, provider=args.provider),
            mode=mode,
        ),
        governance=predicate.Governance(
            skills=tuple(skill_refs),
            agents_md_sha256=agents_sha,
            prompt_sha256=prompt_sha,
        ),
        scope=predicate.Scope(
            risk_class=risk_class,
            lines_added=stats.lines_added,
            files_changed=stats.files_changed,
        ),
        created_at=_now_iso(),
        tool=f"lineage/{__version__}",
    )

    statement = predicate.build_statement(commit_sha, pred)
    payload = predicate.statement_bytes(statement)
    signer_priv = keys.load_private_key(Path(args.key))
    envelope = dsse.sign(payload, signer_priv)
    blob_sha = repo.write_attestation(commit_sha, envelope)

    if args.rekor:
        print(
            "Warning: submitting to Rekor publishes commit SHA, key ID, and hashes publicly.",
            file=sys.stderr,
        )
        entry = transparency.submit_envelope(
            envelope,
            public_key_pem=keys.public_key_pem(signer_priv.public_key()),
        )
        repo.write_transparency(commit_sha, entry.to_dict())

    print(f"Attested {commit_sha[:12]} (risk={risk_class}, blob={blob_sha[:12]})")
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    extra = [Path(p) for p in args.trusted] if args.trusted else None
    cfg = verify.load_config(repo, ref=args.policy_from, extra_keys=extra)
    report = verify.verify_commit(repo, args.commit, cfg, online=args.online)
    if args.json:
        print(json.dumps(_report_to_dict(report), indent=2))
    else:
        _print_report(report)
    return EXIT_OK if report.passed else EXIT_BLOCKED


def _cmd_check(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    extra = [Path(p) for p in args.trusted] if args.trusted else None
    cfg = verify.load_config(repo, ref=args.policy_from, extra_keys=extra)
    commits = repo.commits_in_range(args.range)
    reports = [verify.verify_commit(repo, sha, cfg, online=args.online) for sha in commits]

    if args.passports_dir:
        out_dir = Path(args.passports_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for rep in reports:
            html = passport.render_html(rep)
            (out_dir / f"{rep.commit_sha[:12]}.html").write_text(html, encoding="utf-8")

    if args.bundles_dir:
        bundles_dir = Path(args.bundles_dir)
        bundles_dir.mkdir(parents=True, exist_ok=True)
        repo_name = args.repo_name or os.environ.get("GITHUB_REPOSITORY") or "local/repo"
        for rep in reports:
            if repo.read_attestation(rep.commit_sha) is None:
                continue
            bundle = export.build_bundle(repo, rep.commit_sha, repo_name, cfg, online=args.online)
            export.write_bundle(bundle, bundles_dir / f"{rep.commit_sha}.json")

    if args.json:
        print(json.dumps([_report_to_dict(rep) for rep in reports], indent=2))
    else:
        if not reports:
            print(f"No commits in range {args.range}")
        for rep in reports:
            _print_report(rep)

    return EXIT_OK if all(rep.passed for rep in reports) else EXIT_BLOCKED


def _cmd_passport(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    cfg = verify.load_config(repo, ref=args.policy_from)
    report = verify.verify_commit(repo, args.commit, cfg)
    html = passport.render_html(report, qr_url=args.url)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    print(f"Wrote passport to {out_path}")
    return EXIT_OK


def _cmd_export(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    cfg = verify.load_config(repo, ref=args.policy_from)
    bundle = export.build_bundle(repo, args.commit, args.repo_name, cfg)
    export.write_bundle(bundle, Path(args.out))
    print(f"Wrote bundle to {args.out}")
    return EXIT_OK


def _cmd_sync(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    if args.action == "push":
        repo.push(args.remote)
        print(f"Pushed attestation and transparency refs to {args.remote}")
    else:
        repo.fetch(args.remote)
        print(f"Fetched attestation and transparency refs from {args.remote}")
    return EXIT_OK


def _write_if_missing(path: Path, content: str, *, force: bool = False) -> bool:
    """Write UTF-8 text to *path* if missing (or when *force* is True)."""
    if path.exists() and not force:
        print(f"  [skip] {path} (already exists)")
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    print(f"  [write] {path}")
    return True


def _default_agents_md(
    *,
    allowed_models: list[str],
    require_all_commits: bool,
    require_transparency_log: bool,
) -> str:
    models_toml = ", ".join(json.dumps(m) for m in allowed_models)
    return (
        "# AGENTS.md — Lineage Policy\n\n"
        "Machine-readable provenance policy parsed by `lineage`.\n\n"
        "```lineage-policy\n"
        'require_approver_for = ["high"]\n'
        f"allowed_models = [{models_toml}]\n"
        "allowed_modes = []\n"
        'required_skills = ["skills/sign-on-commit.md"]\n'
        f"require_all_commits = {'true' if require_all_commits else 'false'}\n"
        f"require_transparency_log = {'true' if require_transparency_log else 'false'}\n"
        'ai_coauthor_patterns = ["claude", "copilot", "cursor", "codex"]\n\n'
        "[risk]\n"
        'high_paths = ["auth/**", "infra/**", ".github/**"]\n'
        'medium_paths = ["src/**"]\n'
        "high_lines_added = 150\n"
        "medium_lines_added = 40\n"
        "```\n"
    )


_INIT_SKILL_SIGN = (
    "# Skill: Sign on Commit\n\n"
    "1. Add `AI-Assisted: true` (or matching `Co-Authored-By:`) trailer on AI commits.\n"
    "2. Run `lineage classify HEAD` and never lower the computed risk class.\n"
    "3. If `requiresApproval` is true, wait for signed ECDSA P-256 approval JSON.\n"
    "4. Run `lineage attest HEAD --skill skills/sign-on-commit.md ...`.\n"
)

_INIT_SKILL_VERIFY = (
    "# Skill: Verify Chain\n\n"
    "Run `lineage check origin/main..HEAD --policy-from origin/main` before pushing or opening a PR.\n"
)

_INIT_SKILL_PASSPORT = (
    "# Skill: Render Passport\n\n"
    "Run `lineage passport HEAD --out passports/head.html` to generate a standalone Code Passport.\n"
)

_INIT_OFFICER_MD = (
    "# Role: Provenance Officer\n\n"
    "1. Read `AGENTS.md` before committing.\n"
    "2. Classify risk with `lineage classify HEAD` (or MCP `classify_risk`).\n"
    "3. Pause for signed human approval when policy requires it.\n"
    "4. Store prompts as SHA-256 hashes only; never commit or log private keys.\n"
    "5. Refuse to push unsigned or failing AI commits.\n"
)

_INIT_PRE_PUSH_HOOK = (
    "#!/usr/bin/env sh\n"
    "set -eu\n"
    'ZERO_SHA="0000000000000000000000000000000000000000"\n'
    'REMOTE_NAME="${1:-origin}"\n'
    'BASE_REF="${LINEAGE_BASE_REF:-${REMOTE_NAME}/main}"\n'
    "status=0\n"
    "while read -r local_ref local_sha remote_ref remote_sha; do\n"
    '  [ "$local_sha" = "$ZERO_SHA" ] && continue\n'
    '  case "$remote_ref" in refs/attestations/*|refs/transparency/*) continue ;; esac\n'
    '  if [ "$remote_sha" = "$ZERO_SHA" ]; then\n'
    '    if git rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then\n'
    '      range="${BASE_REF}..${local_sha}"; policy_ref="${BASE_REF}"\n'
    "    else\n"
    '      range="${local_sha}"; policy_ref="${local_sha}"\n'
    "    fi\n"
    "  else\n"
    '    range="${remote_sha}..${local_sha}"; policy_ref="${remote_sha}"\n'
    "  fi\n"
    '  if ! lineage check "$range" --policy-from "$policy_ref"; then\n'
    '    echo "lineage pre-push: blocked push of $local_ref ($range)" >&2\n'
    "    status=1\n"
    "  fi\n"
    "done\n"
    'exit "$status"\n'
)

_INIT_POST_COMMIT_HOOK = (
    "#!/usr/bin/env sh\n"
    "set -eu\n"
    'if [ -z "${LINEAGE_MODEL:-}" ] || [ -z "${LINEAGE_KEY:-}" ]; then exit 0; fi\n'
    'CLASSIFY_JSON="$(lineage classify HEAD --json)"\n'
    'if printf \'%s\' "$CLASSIFY_JSON" | python -c "import json,sys; sys.exit(0 if json.load(sys.stdin).get(\'requiresApproval\') else 1)"; then\n'
    '  echo "lineage post-commit: HEAD requires human approval before attesting." >&2\n'
    "  exit 0\n"
    "fi\n"
    'lineage attest HEAD --model "$LINEAGE_MODEL" --provider "${LINEAGE_PROVIDER:-unknown}" \\\n'
    '  --mode "${LINEAGE_MODE:-provenance-officer}" --authorship "${LINEAGE_AUTHORSHIP:-ai-assisted}" \\\n'
    '  --skill "${LINEAGE_SKILL:-skills/sign-on-commit.md}" --key "$LINEAGE_KEY"\n'
)


def _default_workflow_yml(action_ref: str) -> str:
    return (
        "name: Lineage Provenance\n\n"
        "on:\n"
        "  pull_request:\n"
        "    branches: [main]\n\n"
        "jobs:\n"
        "  verify:\n"
        "    runs-on: ubuntu-latest\n"
        "    permissions:\n"
        "      contents: read\n"
        "      pull-requests: write\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 0\n\n"
        "      - name: Verify commit provenance\n"
        f"        uses: {action_ref}\n"
        "        with:\n"
        "          base-ref: ${{ github.event.pull_request.base.sha }}\n"
        "          head-ref: ${{ github.event.pull_request.head.sha }}\n"
        "          repo-name: ${{ github.repository }}\n"
    )


def _cmd_init(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo)
    repo_root.mkdir(parents=True, exist_ok=True)
    key_dir = Path(args.key_dir).expanduser() if args.key_dir else Path.home() / ".lineage" / "keys"

    print(f"Initializing Lineage in {repo_root} ...")
    allowed_models = list(args.model) if args.model else []
    _write_if_missing(
        repo_root / "AGENTS.md",
        _default_agents_md(
            allowed_models=allowed_models,
            require_all_commits=args.require_all,
            require_transparency_log=args.require_rekor,
        ),
        force=args.force,
    )
    _write_if_missing(repo_root / "skills" / "sign-on-commit.md", _INIT_SKILL_SIGN, force=args.force)
    _write_if_missing(repo_root / "skills" / "verify-chain.md", _INIT_SKILL_VERIFY, force=args.force)
    _write_if_missing(repo_root / "skills" / "render-passport.md", _INIT_SKILL_PASSPORT, force=args.force)
    _write_if_missing(repo_root / "agents" / "provenance-officer.md", _INIT_OFFICER_MD, force=args.force)
    _write_if_missing(
        repo_root / ".github" / "workflows" / "lineage.yml",
        _default_workflow_yml(args.action_ref),
        force=args.force,
    )

    if not args.no_keys:
        signer_priv = key_dir / f"{args.signer_name}_private.pem"
        signer_pub = key_dir / f"{args.signer_name}.pem"
        if signer_priv.exists() and not args.force:
            print(f"  [skip] {signer_priv} (already exists)")
        else:
            kid = keys.generate_ed25519_keypair(signer_priv, signer_pub)
            print(f"  [key]   ed25519 signing key {kid[:12]} -> {signer_priv}")
        if signer_pub.exists():
            trust_dest = repo_root / _TRUSTED_DIR / f"{args.signer_name}.pem"
            trust_dest.parent.mkdir(parents=True, exist_ok=True)
            if not trust_dest.exists() or args.force:
                shutil.copyfile(signer_pub, trust_dest)
                print(f"  [trust] {trust_dest}")
            else:
                print(f"  [skip] {trust_dest} (already exists)")

        if not args.no_approver:
            app_priv = key_dir / f"{args.approver_name}_private.pem"
            app_pub = key_dir / f"{args.approver_name}.pem"
            if app_priv.exists() and not args.force:
                print(f"  [skip] {app_priv} (already exists)")
            else:
                kid = keys.generate_p256_keypair(app_priv, app_pub)
                print(f"  [key]   p256 approver key {kid[:12]} -> {app_priv}")
            if app_pub.exists():
                app_dest = repo_root / _APPROVERS_DIR / f"{args.approver_name}.pem"
                app_dest.parent.mkdir(parents=True, exist_ok=True)
                if not app_dest.exists() or args.force:
                    shutil.copyfile(app_pub, app_dest)
                    print(f"  [trust] {app_dest}")
                else:
                    print(f"  [skip] {app_dest} (already exists)")

    if args.install_hooks:
        hooks_dir = repo_root / ".git" / "hooks"
        if hooks_dir.is_dir():
            for hook_name, script in (("pre-push", _INIT_PRE_PUSH_HOOK), ("post-commit", _INIT_POST_COMMIT_HOOK)):
                hook_path = hooks_dir / hook_name
                if _write_if_missing(hook_path, script, force=args.force):
                    try:
                        os.chmod(hook_path, 0o755)
                    except OSError:
                        pass
        else:
            print("  [skip] .git/hooks not found (run `git init` first to install hooks)")

    print("\nNext steps:")
    print("  1. Review AGENTS.md and customize risk paths or allowed_models.")
    print("  2. Commit AGENTS.md, skills/, agents/, .github/workflows/lineage.yml, and .lineage/ public keys to main.")
    print(f"  3. Keep private keys in {key_dir} — NEVER commit *_private.pem.")
    return EXIT_OK


def _cmd_keys(args: argparse.Namespace) -> int:
    repo = Repo(args.repo)
    if args.keys_action == "list":
        cfg = verify.load_config(repo, ref=args.policy_from)
        print("Trusted signing keys:")
        for kid in sorted(cfg.trusted_keys):
            print(f"  {kid}")
        print("Trusted approver keys:")
        for kid in sorted(cfg.approver_keys):
            print(f"  {kid}")
        return EXIT_OK

    src = Path(args.pem)
    pub = keys.load_public_key(src)
    kid = keys.keyid(pub)
    subdir = _APPROVERS_DIR if args.approver else _TRUSTED_DIR
    dest_dir = repo.path / subdir
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / src.name
    shutil.copyfile(src, dest)
    print(f"Trusted key {kid} -> {dest}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for all ``lineage`` subcommands."""
    parser = argparse.ArgumentParser(
        prog="lineage",
        description="Cryptographic provenance layer for AI-written code.",
    )
    parser.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Bootstrap Lineage policy, skills, CI workflow, and keys in a repo.")
    p_init.add_argument("--key-dir", help="Where to store private keys (default: ~/.lineage/keys).")
    p_init.add_argument("--signer-name", default="agent", help="Base name for Ed25519 signing key.")
    p_init.add_argument("--approver-name", default="approver", help="Base name for ECDSA P-256 approver key.")
    p_init.add_argument("--model", action="append", help="Allowed model glob pattern (repeatable).")
    p_init.add_argument("--require-all", action="store_true", help="Set require_all_commits = true.")
    p_init.add_argument("--require-rekor", action="store_true", help="Set require_transparency_log = true.")
    p_init.add_argument("--action-ref", default="lineage-dev/lineage@v1", help="GitHub Action ref for lineage.yml.")
    p_init.add_argument("--no-keys", action="store_true", help="Skip generating key pairs.")
    p_init.add_argument("--no-approver", action="store_true", help="Skip generating human approver key pair.")
    p_init.add_argument("--install-hooks", action="store_true", help="Install pre-push and post-commit git hooks.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files and keys.")
    p_init.set_defaults(handler=_cmd_init)

    p_keygen = sub.add_parser("keygen", help="Generate an Ed25519 or ECDSA P-256 key pair.")
    p_keygen.add_argument("--name", default="default", help="Key file base name.")
    p_keygen.add_argument("--kind", choices=("ed25519", "p256"), default="ed25519")
    p_keygen.add_argument("--out-dir", help="Output directory (default: .lineage/keys).")
    p_keygen.add_argument("--export-trust", action="store_true", help="Copy public PEM to trust dir.")
    p_keygen.set_defaults(handler=_cmd_keygen)

    p_attest = sub.add_parser("attest", help="Create and store a DSSE provenance attestation.")
    p_attest.add_argument("commit", nargs="?", default="HEAD")
    p_attest.add_argument("--model", help="Model ID (default: $LINEAGE_MODEL).")
    p_attest.add_argument("--provider", default="unknown", help="Model provider.")
    p_attest.add_argument("--mode", help="Agent mode slug (default: $LINEAGE_MODE).")
    p_attest.add_argument(
        "--authorship",
        choices=("human-only", "ai-assisted", "ai-autonomous"),
        help="Authorship kind (default: $LINEAGE_AUTHORSHIP or ai-assisted).",
    )
    p_attest.add_argument("--skill", action="append", help="Skill path (repeatable).")
    p_attest.add_argument("--agents-md", default="AGENTS.md", help="Path to AGENTS.md.")
    p_attest.add_argument("--prompt", help="Raw prompt text (hashed to SHA-256 only).")
    p_attest.add_argument("--prompt-file", help="Path to prompt file (hashed to SHA-256 only).")
    p_attest.add_argument("--ai-output", help="AI output snapshot file for humanSharePercent.")
    p_attest.add_argument("--approval", help="Approval JSON file.")
    p_attest.add_argument("--key", help="Ed25519 private key PEM path.")
    p_attest.add_argument("--risk", choices=("low", "medium", "high"), help="Override risk (raise only).")
    p_attest.add_argument("--policy-from", help="Git ref to read policy from.")
    p_attest.add_argument("--rekor", action="store_true", help="Submit DSSE envelope to Rekor.")
    p_attest.set_defaults(handler=_cmd_attest)

    p_approve = sub.add_parser("approve", help="Sign an approval claim with an ECDSA P-256 key.")
    p_approve.add_argument("commit", nargs="?", default="HEAD")
    p_approve.add_argument("--key", required=True, help="ECDSA P-256 private key PEM path.")
    p_approve.add_argument("--name", help="Human approver display name.")
    p_approve.add_argument("--model", help="Model ID (default: $LINEAGE_MODEL).")
    p_approve.add_argument("--risk", choices=("low", "medium", "high"), help="Override risk (raise only).")
    p_approve.add_argument("--prompt", help="Raw prompt text (hashed to SHA-256 only).")
    p_approve.add_argument("--prompt-file", help="Path to prompt file (hashed to SHA-256 only).")
    p_approve.add_argument("--policy-from", help="Git ref to read policy from.")
    p_approve.set_defaults(handler=_cmd_approve)

    p_classify = sub.add_parser("classify", help="Classify risk for a commit based on AGENTS.md.")
    p_classify.add_argument("commit", nargs="?", default="HEAD")
    p_classify.add_argument("--policy-from", help="Git ref to read policy from.")
    p_classify.add_argument("--json", action="store_true")
    p_classify.set_defaults(handler=_cmd_classify)

    p_verify = sub.add_parser("verify", help="Verify provenance for a single commit.")
    p_verify.add_argument("commit", nargs="?", default="HEAD")
    p_verify.add_argument("--json", action="store_true")
    p_verify.add_argument("--policy-from", help="Git ref to read policy and keys from.")
    p_verify.add_argument("--trusted", action="append", help="Extra trusted Ed25519 public PEM.")
    p_verify.add_argument("--online", action="store_true", help="Re-query Rekor online.")
    p_verify.set_defaults(handler=_cmd_verify)

    p_check = sub.add_parser("check", help="Verify provenance for a commit range (CI gate).")
    p_check.add_argument("range", help="Git revision range, e.g. main..HEAD.")
    p_check.add_argument("--json", action="store_true")
    p_check.add_argument("--passports-dir", help="Directory to write HTML passports.")
    p_check.add_argument("--bundles-dir", help="Directory to write JSON bundles for attested commits.")
    p_check.add_argument("--repo-name", help="Repository name (owner/name) for exported bundles.")
    p_check.add_argument("--policy-from", help="Git ref to read policy and keys from.")
    p_check.add_argument("--trusted", action="append", help="Extra trusted Ed25519 public PEM.")
    p_check.add_argument("--online", action="store_true", help="Re-query Rekor online.")
    p_check.set_defaults(handler=_cmd_check)

    p_passport = sub.add_parser("passport", help="Render a standalone HTML Code Passport.")
    p_passport.add_argument("commit", nargs="?", default="HEAD")
    p_passport.add_argument("--out", required=True, help="Output HTML file path.")
    p_passport.add_argument("--url", help="Target URL encoded in the QR code.")
    p_passport.add_argument("--policy-from", help="Git ref to read policy and keys from.")
    p_passport.set_defaults(handler=_cmd_passport)

    p_export = sub.add_parser("export", help="Export a browser-verifiable passport JSON bundle.")
    p_export.add_argument("commit", nargs="?", default="HEAD")
    p_export.add_argument("--repo-name", required=True, help="Repository name (owner/name).")
    p_export.add_argument("--out", required=True, help="Output JSON bundle path.")
    p_export.add_argument("--policy-from", help="Git ref to read policy and keys from.")
    p_export.set_defaults(handler=_cmd_export)

    p_sync = sub.add_parser("sync", help="Push or fetch attestation and transparency refs.")
    p_sync.add_argument("action", choices=("push", "fetch"))
    p_sync.add_argument("--remote", default="origin")
    p_sync.set_defaults(handler=_cmd_sync)

    p_keys = sub.add_parser("keys", help="List or trust signing public keys.")
    keys_sub = p_keys.add_subparsers(dest="keys_action", required=True)
    p_keys_list = keys_sub.add_parser("list", help="List trusted signing and approver key IDs.")
    p_keys_list.add_argument("--policy-from", help="Git ref to read keys from.")
    p_keys_trust = keys_sub.add_parser("trust", help="Add a public key PEM to trust directory.")
    p_keys_trust.add_argument("pem", help="Path to public key PEM.")
    p_keys_trust.add_argument("--approver", action="store_true", help="Trust as human approver key.")
    p_keys.set_defaults(handler=_cmd_keys)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry function returning an exit code (0, 1, or 2)."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_ERROR
        return EXIT_OK if code == 0 else EXIT_ERROR

    try:
        return int(args.handler(args))
    except (ValueError, FileNotFoundError, GitError, dsse.DSSEError, approval.ApprovalError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except NotImplementedError as exc:
        print(f"error: not implemented yet: {exc}", file=sys.stderr)
        return EXIT_ERROR


def entrypoint() -> None:
    """Console script entry point registered in ``pyproject.toml``."""
    raise SystemExit(main())
