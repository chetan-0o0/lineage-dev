"""Commit provenance verification pipeline.

Every check returns ``Check(name, ok, detail)`` using the stable names defined
in PLAN.md section 3.5. Tests and the website depend on these names.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from lineage import approval as approval_mod
from lineage import dsse, keys, policy as policy_mod, predicate as predicate_mod
from lineage import transparency as transparency_mod
from lineage.policy import Policy
from lineage.store import Repo

ReportStatus = Literal["verified", "failed", "unattested"]

# Canonical check names (keep in sync with site/lib/checks.ts)
CHECK_ATTESTATION_PRESENT = "attestation present"
CHECK_SIGNATURE_VALID = "signature valid and key trusted"
CHECK_STATEMENT_WELL_FORMED = "statement well formed"
CHECK_SUBJECT_MATCHES_COMMIT = "subject matches commit"
CHECK_AGENTS_MD_HASH = "AGENTS.md hash"
CHECK_SCOPE_MATCHES_DIFF = "scope matches diff"
CHECK_APPROVAL_SIGNATURE = "approval signature valid"
CHECK_TRANSPARENCY_LOG = "transparency log entry"
CHECK_POLICY_MODEL = "policy: model allowed"
CHECK_POLICY_MODE = "policy: mode allowed"
CHECK_POLICY_RISK = "policy: risk class"
CHECK_POLICY_APPROVAL = "policy: human approval"
CHECK_POLICY_SKILLS = "policy: required skills"

_TRUSTED_DIR = ".lineage/trusted"
_APPROVERS_DIR = ".lineage/approvers"


@dataclass(frozen=True)
class Check:
    """Outcome of one verification check."""

    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class Report:
    """Full verification report for one commit."""

    commit_sha: str
    status: ReportStatus
    ai_flagged: bool
    required: bool
    checks: tuple[Check, ...] = ()
    subject: str = ""
    author: str = ""
    committed_at: str = ""
    predicate: dict[str, Any] | None = None
    transparency: dict[str, Any] | None = None

    @property
    def passed(self) -> bool:
        """True when verified, or unattested and not required."""
        return self.status == "verified" or (self.status == "unattested" and not self.required)


@dataclass(frozen=True)
class VerifyConfig:
    """Policy, trusted signing keys, and trusted approver keys loaded from a ref."""

    policy: Policy
    trusted_keys: dict[str, Any] = field(default_factory=dict)
    approver_keys: dict[str, Any] = field(default_factory=dict)
    approver_names: dict[str, str] = field(default_factory=dict)


def _load_keys_from_working_tree(directory: Path) -> tuple[dict[str, Any], dict[str, str]]:
    loaded: dict[str, Any] = {}
    names: dict[str, str] = {}
    if not directory.is_dir():
        return loaded, names
    for pem_file in sorted(directory.glob("*.pem")):
        pub = keys.load_public_key(pem_file)
        kid = keys.keyid(pub)
        loaded[kid] = pub
        names[kid] = pem_file.stem
    return loaded, names


def _load_keys_from_ref(repo: Repo, ref: str, directory: str) -> tuple[dict[str, Any], dict[str, str]]:
    loaded: dict[str, Any] = {}
    names: dict[str, str] = {}
    for name in sorted(repo.list_dir(ref, directory)):
        if not name.endswith(".pem"):
            continue
        blob = repo.file_at(ref, f"{directory}/{name}")
        if blob is None:
            continue
        pub = keys.load_public_key(blob)
        kid = keys.keyid(pub)
        loaded[kid] = pub
        names[kid] = Path(name).stem
    return loaded, names


def load_config(
    repo: Repo,
    ref: str | None = None,
    extra_keys: list[Path] | None = None,
) -> VerifyConfig:
    """Load policy, trusted keys, and approver keys from *ref* (or working tree)."""
    if ref is None:
        agents_path = repo.path / "AGENTS.md"
        if not agents_path.is_file():
            raise FileNotFoundError(f"AGENTS.md not found in {repo.path}")
        agents_text = agents_path.read_text(encoding="utf-8")
        trusted_keys, _ = _load_keys_from_working_tree(repo.path / _TRUSTED_DIR)
        approver_keys, approver_names = _load_keys_from_working_tree(repo.path / _APPROVERS_DIR)
    else:
        agents_bytes = repo.file_at(ref, "AGENTS.md")
        if agents_bytes is None:
            raise FileNotFoundError(f"AGENTS.md not found at ref '{ref}'")
        agents_text = agents_bytes.decode("utf-8")
        trusted_keys, _ = _load_keys_from_ref(repo, ref, _TRUSTED_DIR)
        approver_keys, approver_names = _load_keys_from_ref(repo, ref, _APPROVERS_DIR)

    if extra_keys:
        for key_path in extra_keys:
            pub = keys.load_public_key(key_path)
            trusted_keys[keys.keyid(pub)] = pub

    return VerifyConfig(
        policy=policy_mod.from_text(agents_text),
        trusted_keys=trusted_keys,
        approver_keys=approver_keys,
        approver_names=approver_names,
    )


def _check_committed_file_hash(
    repo: Repo,
    revs: list[str],
    path: str,
    recorded_sha256: str,
    check_name: str,
) -> Check:
    found_hashes: list[str] = []
    for rev in revs:
        blob = repo.file_at(rev, path)
        if blob is not None:
            found_hashes.append(hashlib.sha256(blob).hexdigest())

    if not found_hashes:
        return Check(check_name, True, f"'{path}' not in repo (recorded only)")
    if recorded_sha256 in found_hashes:
        return Check(check_name, True, f"matches committed '{path}'")
    return Check(check_name, False, f"recorded hash does not match '{path}' at commit or parents")


def verify_commit(
    repo: Repo,
    commit: str,
    config: VerifyConfig,
    online: bool = False,
) -> Report:
    """Run all checks from section 3.5 for *commit* and return a :class:`Report`."""
    commit_sha = repo.resolve(commit)
    trailers = repo.trailers(commit_sha)
    subject = repo.subject(commit_sha)
    author = repo.author(commit_sha)
    committed_at = repo.commit_date(commit_sha)

    ai_flagged = policy_mod.is_ai_commit(trailers, config.policy)
    required = ai_flagged or config.policy.require_all_commits
    checks: list[Check] = []

    # 1. attestation present
    envelope = repo.read_attestation(commit_sha)
    if envelope is None:
        detail = (
            "missing attestation for required commit"
            if required
            else "no attestation (commit is not required)"
        )
        checks.append(Check(CHECK_ATTESTATION_PRESENT, not required, detail))
        return Report(
            commit_sha=commit_sha,
            status="unattested",
            ai_flagged=ai_flagged,
            required=required,
            checks=tuple(checks),
            subject=subject,
            author=author,
            committed_at=committed_at,
        )
    checks.append(Check(CHECK_ATTESTATION_PRESENT, True, "attestation ref found"))

    # 2. signature valid and key trusted
    try:
        verified = dsse.verify(envelope, config.trusted_keys)
        checks.append(Check(CHECK_SIGNATURE_VALID, True, f"signed by trusted key {verified.keyid}"))
    except dsse.DSSEError as exc:
        checks.append(Check(CHECK_SIGNATURE_VALID, False, str(exc)))
        return Report(
            commit_sha=commit_sha,
            status="failed",
            ai_flagged=ai_flagged,
            required=required,
            checks=tuple(checks),
            subject=subject,
            author=author,
            committed_at=committed_at,
        )

    # 3. statement well formed
    try:
        if verified.payload_type != dsse.DEFAULT_PAYLOAD_TYPE:
            raise ValueError(f"unexpected payloadType: {verified.payload_type}")
        statement = json.loads(verified.payload.decode("utf-8"))
        if not isinstance(statement, dict):
            raise ValueError("statement payload must be a JSON object")
        if statement.get("_type") != predicate_mod.STATEMENT_TYPE:
            raise ValueError(f"unexpected statement _type: {statement.get('_type')!r}")
        if statement.get("predicateType") != predicate_mod.PREDICATE_TYPE:
            raise ValueError(f"unexpected predicateType: {statement.get('predicateType')!r}")
        subjects = statement.get("subject")
        if not isinstance(subjects, list):
            raise ValueError("statement subject must be a list")
        raw_predicate = statement.get("predicate")
        predicate_mod.validate_predicate(raw_predicate)
        checks.append(Check(CHECK_STATEMENT_WELL_FORMED, True, "in-toto Statement and predicate valid"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        checks.append(Check(CHECK_STATEMENT_WELL_FORMED, False, str(exc)))
        return Report(
            commit_sha=commit_sha,
            status="failed",
            ai_flagged=ai_flagged,
            required=required,
            checks=tuple(checks),
            subject=subject,
            author=author,
            committed_at=committed_at,
        )

    # 4. subject matches commit
    subject_shas = [
        item.get("digest", {}).get("gitCommit")
        for item in subjects
        if isinstance(item, dict) and isinstance(item.get("digest"), dict)
    ]
    if commit_sha in subject_shas:
        checks.append(Check(CHECK_SUBJECT_MATCHES_COMMIT, True, f"matches {commit_sha}"))
    else:
        checks.append(
            Check(
                CHECK_SUBJECT_MATCHES_COMMIT,
                False,
                f"statement subject {subject_shas} does not contain commit {commit_sha}",
            )
        )

    # 5. AGENTS.md hash and skill hashes (commit or any parent)
    revs = [commit_sha, *repo.parents(commit_sha)]
    agents_hash = raw_predicate["governance"]["agentsMdSha256"]
    if agents_hash is not None:
        checks.append(
            _check_committed_file_hash(repo, revs, "AGENTS.md", agents_hash, CHECK_AGENTS_MD_HASH)
        )
    else:
        checks.append(Check(CHECK_AGENTS_MD_HASH, True, "not recorded"))

    for skill in raw_predicate["governance"]["skills"]:
        skill_path = skill["path"]
        checks.append(
            _check_committed_file_hash(
                repo,
                revs,
                skill_path,
                skill["sha256"],
                f"skill hash: {skill_path}",
            )
        )

    # 6. scope matches diff
    stats = repo.diff_stats(commit_sha)
    rec_lines = raw_predicate["scope"]["linesAdded"]
    rec_files = raw_predicate["scope"]["filesChanged"]
    if rec_lines == stats.lines_added and rec_files == stats.files_changed:
        checks.append(
            Check(
                CHECK_SCOPE_MATCHES_DIFF,
                True,
                f"linesAdded={stats.lines_added}, filesChanged={stats.files_changed}",
            )
        )
    else:
        checks.append(
            Check(
                CHECK_SCOPE_MATCHES_DIFF,
                False,
                f"recorded ({rec_lines} lines, {rec_files} files) != git ({stats.lines_added} lines, {stats.files_changed} files)",
            )
        )

    # 7. approval signature valid
    approver = raw_predicate["authorship"]["humanApprover"]
    approval_sig_valid = False
    if approver["approved"]:
        sig_b64 = approver.get("approvalSig")
        pub_b64 = approver.get("publicKey")
        if not sig_b64 or not pub_b64:
            checks.append(
                Check(CHECK_APPROVAL_SIGNATURE, False, "approved=true but publicKey or approvalSig missing")
            )
        else:
            claim = predicate_mod.approval_claim_bytes(
                commit_sha=commit_sha,
                model_id=raw_predicate["agent"]["model"]["id"],
                risk_class=raw_predicate["scope"]["riskClass"],
                lines_added=rec_lines,
                prompt_sha256=raw_predicate["governance"]["promptSha256"],
            )
            try:
                ok = approval_mod.verify_approval(
                    claim,
                    sig_b64,
                    pub_b64,
                    trusted_approvers=config.approver_keys,
                )
                approval_sig_valid = ok
                checks.append(
                    Check(
                        CHECK_APPROVAL_SIGNATURE,
                        ok,
                        f"approved by {approver.get('name')}"
                        if ok
                        else "approval signature verification failed",
                    )
                )
            except approval_mod.ApprovalError as exc:
                checks.append(Check(CHECK_APPROVAL_SIGNATURE, False, str(exc)))
    else:
        checks.append(Check(CHECK_APPROVAL_SIGNATURE, True, "no approval signature claimed"))

    # 8. transparency log entry
    sidecar = repo.read_transparency(commit_sha)
    if sidecar is None:
        log_ok = not config.policy.require_transparency_log
        log_detail = (
            "transparency log entry required by policy but missing"
            if not log_ok
            else "not logged (optional)"
        )
        checks.append(Check(CHECK_TRANSPARENCY_LOG, log_ok, log_detail))
    else:
        proof_ok = transparency_mod.verify_inclusion_proof(sidecar, envelope)
        detail = (
            f"logIndex={sidecar.get('logIndex')} (proof verified)"
            if proof_ok
            else "inclusion proof verification failed"
        )
        if proof_ok and online:
            uuid = sidecar.get("uuid")
            log_url = sidecar.get("logUrl", transparency_mod.DEFAULT_REKOR_URL)
            if not isinstance(uuid, str) or not uuid:
                proof_ok = False
                detail = "cannot re-query Rekor: missing uuid"
            else:
                try:
                    fetched = transparency_mod.fetch_entry(uuid, log_url=log_url)
                    if fetched.log_index != sidecar.get("logIndex"):
                        proof_ok = False
                        detail = "online Rekor entry logIndex does not match stored sidecar"
                    elif not transparency_mod.verify_inclusion_proof(fetched, envelope):
                        proof_ok = False
                        detail = "online Rekor entry proof verification failed"
                    else:
                        detail = f"logIndex={fetched.log_index} (offline + online verified)"
                except transparency_mod.TransparencyError as exc:
                    proof_ok = False
                    detail = f"online Rekor query failed: {exc}"
        checks.append(Check(CHECK_TRANSPARENCY_LOG, proof_ok, detail))

    # 9. policy rules
    changed = repo.changed_paths(commit_sha)
    computed_risk, risk_reason = policy_mod.classify_risk(changed, stats.lines_added, config.policy)
    ev = policy_mod.evaluate(raw_predicate, computed_risk, config.policy)

    checks.append(Check(CHECK_POLICY_MODEL, ev.model_allowed, ev.details[CHECK_POLICY_MODEL]))
    checks.append(Check(CHECK_POLICY_MODE, ev.mode_allowed, ev.details[CHECK_POLICY_MODE]))
    checks.append(
        Check(
            CHECK_POLICY_RISK,
            ev.risk_class_ok,
            f"{ev.details[CHECK_POLICY_RISK]} ({risk_reason})",
        )
    )
    approval_policy_ok = ev.human_approval_ok and (not approver["approved"] or approval_sig_valid)
    checks.append(
        Check(
            CHECK_POLICY_APPROVAL,
            approval_policy_ok,
            ev.details[CHECK_POLICY_APPROVAL]
            if approval_policy_ok or not approver["approved"]
            else "human approval claimed but signature check failed",
        )
    )
    checks.append(Check(CHECK_POLICY_SKILLS, ev.required_skills_ok, ev.details[CHECK_POLICY_SKILLS]))

    status: ReportStatus = "verified" if all(c.ok for c in checks) else "failed"
    return Report(
        commit_sha=commit_sha,
        status=status,
        ai_flagged=ai_flagged,
        required=required,
        checks=tuple(checks),
        subject=subject,
        author=author,
        committed_at=committed_at,
        predicate=raw_predicate,
        transparency=sidecar,
    )
