"""MCP server exposing Lineage tools over stdio via ``FastMCP``.

Install the optional dependency with ``pip install -e ".[mcp]"`` to run the
stdio server via ``lineage-mcp``. The four tool functions are also directly
importable and unit-testable without ``mcp`` installed.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from lineage import __version__, dsse, keys, passport, policy, predicate, verify
from lineage.store import Repo

_DEFAULT_KEY_REL = ".lineage/keys/default_private.pem"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _report_summary_dict(report: verify.Report) -> dict[str, Any]:
    return {
        "commit": report.commit_sha,
        "status": report.status,
        "passed": report.passed,
        "aiFlagged": report.ai_flagged,
        "required": report.required,
        "checks": [
            {"name": c.name, "ok": c.ok, "detail": c.detail}
            for c in report.checks
        ],
    }


def classify_risk(
    commit: str = "HEAD",
    repo_path: str = ".",
    policy_from: str | None = None,
) -> dict[str, Any]:
    """Classify the risk level of *commit* from AGENTS.md."""
    repo = Repo(repo_path)
    commit_sha = repo.resolve(commit)
    cfg = verify.load_config(repo, ref=policy_from)
    stats = repo.diff_stats(commit_sha)
    changed = repo.changed_paths(commit_sha)
    risk_class, reason = policy.classify_risk(changed, stats.lines_added, cfg.policy)
    return {
        "commit": commit_sha,
        "riskClass": risk_class,
        "reason": reason,
        "linesAdded": stats.lines_added,
        "filesChanged": stats.files_changed,
        "requiresApproval": risk_class in cfg.policy.require_approver_for,
    }


def attest_commit(
    commit: str = "HEAD",
    model: str | None = None,
    provider: str = "unknown",
    mode: str | None = None,
    authorship: str | None = None,
    skills: list[str] | None = None,
    prompt: str | None = None,
    approval: dict[str, Any] | None = None,
    *,
    repo_path: str = ".",
    key_path: str | None = None,
    policy_from: str | None = None,
) -> dict[str, Any]:
    """Assemble, sign, and store a provenance attestation for *commit*.

    Prompts are immediately hashed with SHA-256 and never stored raw.
    """
    repo = Repo(repo_path)
    commit_sha = repo.resolve(commit)
    cfg = verify.load_config(repo, ref=policy_from)

    resolved_model = model or os.environ.get("LINEAGE_MODEL")
    resolved_provider = provider if provider != "unknown" else os.environ.get("LINEAGE_PROVIDER", "unknown")
    resolved_mode = mode or os.environ.get("LINEAGE_MODE") or "provenance-officer"
    resolved_authorship = authorship or os.environ.get("LINEAGE_AUTHORSHIP") or "ai-assisted"
    if not resolved_model:
        raise ValueError("model (or LINEAGE_MODEL) is required")

    stats = repo.diff_stats(commit_sha)
    changed = repo.changed_paths(commit_sha)
    risk_class, risk_reason = policy.classify_risk(changed, stats.lines_added, cfg.policy)
    requires_approval = risk_class in cfg.policy.require_approver_for
    prompt_sha = _sha256_bytes(prompt.encode("utf-8")) if prompt is not None else None

    if requires_approval and not approval:
        return {
            "attested": False,
            "status": "approval_required",
            "commit": commit_sha,
            "riskClass": risk_class,
            "riskReason": risk_reason,
            "requiresApproval": True,
            "approved": False,
            "promptSha256": prompt_sha,
            "approvalClaim": {
                "v": 1,
                "commit": commit_sha,
                "model": resolved_model,
                "riskClass": risk_class,
                "linesAdded": stats.lines_added,
                "promptSha256": prompt_sha,
            },
        }

    resolved_key = key_path or os.environ.get("LINEAGE_KEY") or str(repo.path / _DEFAULT_KEY_REL)
    signer_priv = keys.load_private_key(Path(resolved_key))

    skill_refs: list[predicate.SkillRef] = []
    for raw_skill in skills or []:
        norm = raw_skill.replace("\\", "/")
        digest = _hash_committed_or_local(repo, commit_sha, norm)
        if digest is None:
            raise FileNotFoundError(f"skill file not found: {norm}")
        skill_refs.append(predicate.SkillRef(path=norm, sha256=digest))

    agents_sha = _hash_committed_or_local(repo, commit_sha, "AGENTS.md")

    if resolved_authorship == "human-only":
        human_share: int | None = 100
    elif resolved_authorship == "ai-autonomous":
        human_share = 0
    else:
        human_share = None

    if approval:
        human_approver = predicate.HumanApprover(
            approved=True,
            name=approval.get("name"),
            public_key=approval.get("publicKey"),
            approval_sig=approval.get("approvalSig"),
            approved_at=approval.get("approvedAt"),
        )
    else:
        human_approver = predicate.HumanApprover(approved=False)

    pred = predicate.Predicate(
        authorship=predicate.Authorship(
            kind=resolved_authorship,  # type: ignore[arg-type]
            human_share_percent=human_share,
            human_approver=human_approver,
        ),
        agent=predicate.AgentInfo(
            model=predicate.ModelInfo(id=resolved_model, provider=resolved_provider),
            mode=resolved_mode,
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
    envelope = dsse.sign(payload, signer_priv)
    blob_sha = repo.write_attestation(commit_sha, envelope)

    return {
        "attested": True,
        "status": "attested",
        "commit": commit_sha,
        "blobSha": blob_sha,
        "riskClass": risk_class,
        "riskReason": risk_reason,
        "requiresApproval": requires_approval,
        "approved": human_approver.approved,
        "promptSha256": prompt_sha,
    }


def verify_chain(
    rev_range: str,
    repo_path: str = ".",
    policy_from: str | None = None,
    online: bool = False,
) -> dict[str, Any]:
    """Verify every commit in *rev_range* against repository policy."""
    repo = Repo(repo_path)
    cfg = verify.load_config(repo, ref=policy_from)
    commits = repo.commits_in_range(rev_range)
    reports = [verify.verify_commit(repo, sha, cfg, online=online) for sha in commits]
    return {
        "range": rev_range,
        "passed": all(r.passed for r in reports),
        "commits": [_report_summary_dict(r) for r in reports],
    }


def render_passport(
    commit: str,
    out_path: str,
    *,
    qr_url: str | None = None,
    repo_path: str = ".",
    policy_from: str | None = None,
) -> dict[str, Any]:
    """Render a standalone Code Passport HTML file for *commit*."""
    repo = Repo(repo_path)
    cfg = verify.load_config(repo, ref=policy_from)
    report = verify.verify_commit(repo, commit, cfg)
    html_content = passport.render_html(report, qr_url=qr_url)
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html_content, encoding="utf-8")
    return {
        "commit": report.commit_sha,
        "status": report.status,
        "passed": report.passed,
        "outPath": str(target),
        "summary": passport.summary(report),
    }


def build_server() -> Any:
    """Create and configure the ``FastMCP`` server instance."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            "The optional 'mcp' package is required to run lineage-mcp. "
            'Install it with: pip install -e ".[mcp]"'
        ) from exc

    server = FastMCP("lineage")
    server.tool()(attest_commit)
    server.tool()(verify_chain)
    server.tool()(render_passport)
    server.tool()(classify_risk)
    return server


def entrypoint() -> None:
    """Console script entry point (``lineage-mcp``)."""
    build_server().run(transport="stdio")


if __name__ == "__main__":
    entrypoint()
