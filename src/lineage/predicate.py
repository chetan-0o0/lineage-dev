"""Provenance predicate schema, validation, in-toto Statement, and approval claim."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://lineage.dev/CodeProvenance/v1"

AuthorshipKind = Literal["human-only", "ai-assisted", "ai-autonomous"]
RiskClass = Literal["low", "medium", "high"]

_AUTHORSHIP_KINDS = frozenset({"human-only", "ai-assisted", "ai-autonomous"})
_RISK_CLASSES = frozenset({"low", "medium", "high"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


@dataclass(frozen=True)
class HumanApprover:
    """Human approval metadata and optional ECDSA P-256 signature."""

    approved: bool
    name: str | None = None
    public_key: str | None = None  # base64 DER SPKI of ECDSA P-256 key
    approval_sig: str | None = None  # base64 IEEE P1363 signature
    approved_at: str | None = None  # ISO-8601 UTC timestamp

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "name": self.name,
            "publicKey": self.public_key,
            "approvalSig": self.approval_sig,
            "approvedAt": self.approved_at,
        }


@dataclass(frozen=True)
class Authorship:
    """Who authored the commit and how much a human contributed."""

    kind: AuthorshipKind
    human_share_percent: int | None = None
    human_approver: HumanApprover = field(default_factory=lambda: HumanApprover(approved=False))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "humanSharePercent": self.human_share_percent,
            "humanApprover": self.human_approver.to_dict(),
        }


@dataclass(frozen=True)
class ModelInfo:
    """Identifier and provider for the model that generated code."""

    id: str
    provider: str

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "provider": self.provider}


@dataclass(frozen=True)
class AgentInfo:
    """Agent model and operating mode."""

    model: ModelInfo
    mode: str

    def to_dict(self) -> dict[str, Any]:
        return {"model": self.model.to_dict(), "mode": self.mode}


@dataclass(frozen=True)
class SkillRef:
    """Reference to a skill file hashed into the attestation."""

    path: str
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "sha256": self.sha256}


@dataclass(frozen=True)
class Governance:
    """Hashes of governing policy, skills, and prompt."""

    skills: tuple[SkillRef, ...] = ()
    agents_md_sha256: str | None = None
    prompt_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "skills": [skill.to_dict() for skill in self.skills],
            "agentsMdSha256": self.agents_md_sha256,
            "promptSha256": self.prompt_sha256,
        }


@dataclass(frozen=True)
class Scope:
    """Change scope computed from git diff --numstat and risk classification."""

    risk_class: RiskClass
    lines_added: int
    files_changed: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "riskClass": self.risk_class,
            "linesAdded": self.lines_added,
            "filesChanged": self.files_changed,
        }


@dataclass(frozen=True)
class Predicate:
    """Lineage CodeProvenance/v1 predicate."""

    authorship: Authorship
    agent: AgentInfo
    governance: Governance
    scope: Scope
    created_at: str
    tool: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "authorship": self.authorship.to_dict(),
            "agent": self.agent.to_dict(),
            "governance": self.governance.to_dict(),
            "scope": self.scope.to_dict(),
            "createdAt": self.created_at,
            "tool": self.tool,
        }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_non_empty_str(value: Any, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


def _require_optional_sha256(value: Any, field_name: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ValueError(f"{field_name} must be a 64-character lowercase hex SHA-256 or null")


def validate_predicate(data: dict[str, Any]) -> None:
    """Validate a raw predicate dictionary, raising ``ValueError`` on schema errors."""
    if not isinstance(data, dict):
        raise ValueError("predicate must be a dict")

    for required in ("authorship", "agent", "governance", "scope", "createdAt", "tool"):
        if required not in data:
            raise ValueError(f"missing required predicate field: {required}")

    authorship = data["authorship"]
    if not isinstance(authorship, dict):
        raise ValueError("authorship must be a dict")
    kind = authorship.get("kind")
    if kind not in _AUTHORSHIP_KINDS:
        raise ValueError(f"invalid authorship.kind: {kind!r}")

    human_share = authorship.get("humanSharePercent")
    if human_share is not None:
        if not _is_int(human_share) or not (0 <= human_share <= 100):
            raise ValueError("authorship.humanSharePercent must be an integer between 0 and 100")

    approver = authorship.get("humanApprover")
    if not isinstance(approver, dict):
        raise ValueError("authorship.humanApprover must be a dict")
    approved = approver.get("approved")
    if not isinstance(approved, bool):
        raise ValueError("authorship.humanApprover.approved must be a boolean")
    if approved:
        _require_non_empty_str(approver.get("name"), "authorship.humanApprover.name")
    for opt_field in ("name", "publicKey", "approvalSig", "approvedAt"):
        value = approver.get(opt_field)
        if value is not None:
            _require_non_empty_str(value, f"authorship.humanApprover.{opt_field}")

    agent = data["agent"]
    if not isinstance(agent, dict):
        raise ValueError("agent must be a dict")
    model = agent.get("model")
    if not isinstance(model, dict):
        raise ValueError("agent.model must be a dict")
    _require_non_empty_str(model.get("id"), "agent.model.id")
    _require_non_empty_str(model.get("provider"), "agent.model.provider")
    _require_non_empty_str(agent.get("mode"), "agent.mode")

    governance = data["governance"]
    if not isinstance(governance, dict):
        raise ValueError("governance must be a dict")
    skills = governance.get("skills")
    if not isinstance(skills, list):
        raise ValueError("governance.skills must be a list")
    for idx, skill in enumerate(skills):
        if not isinstance(skill, dict):
            raise ValueError(f"governance.skills[{idx}] must be a dict")
        path = skill.get("path")
        _require_non_empty_str(path, f"governance.skills[{idx}].path")
        if "\\" in path:
            raise ValueError(f"governance.skills[{idx}].path must use forward slashes")
        sha = skill.get("sha256")
        if not isinstance(sha, str) or not _SHA256_RE.match(sha):
            raise ValueError(f"governance.skills[{idx}].sha256 must be lowercase hex SHA-256")

    _require_optional_sha256(governance.get("agentsMdSha256"), "governance.agentsMdSha256")
    _require_optional_sha256(governance.get("promptSha256"), "governance.promptSha256")

    scope = data["scope"]
    if not isinstance(scope, dict):
        raise ValueError("scope must be a dict")
    risk_class = scope.get("riskClass")
    if risk_class not in _RISK_CLASSES:
        raise ValueError(f"invalid scope.riskClass: {risk_class!r}")
    for count_field in ("linesAdded", "filesChanged"):
        count = scope.get(count_field)
        if not _is_int(count) or count < 0:
            raise ValueError(f"scope.{count_field} must be a non-negative integer")

    _require_non_empty_str(data.get("createdAt"), "createdAt")
    _require_non_empty_str(data.get("tool"), "tool")


def build_statement(commit_sha: str, predicate: Predicate | dict[str, Any]) -> dict[str, Any]:
    """Build an in-toto Statement v1 dictionary for *commit_sha*."""
    if not isinstance(commit_sha, str) or not _COMMIT_SHA_RE.match(commit_sha):
        raise ValueError("commit_sha must be a full lowercase hex commit SHA")

    raw_predicate = predicate.to_dict() if isinstance(predicate, Predicate) else predicate
    validate_predicate(raw_predicate)

    return {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": "git+commit", "digest": {"gitCommit": commit_sha}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": raw_predicate,
    }


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def statement_bytes(statement: dict[str, Any]) -> bytes:
    """Serialize a Statement as canonical JSON bytes (sorted keys, compact separators)."""
    return _canonical_json_bytes(statement)


def approval_claim_bytes(
    commit_sha: str,
    model_id: str,
    risk_class: RiskClass,
    lines_added: int,
    prompt_sha256: str | None,
) -> bytes:
    """Serialize the canonical JSON approval claim signed by a human approver."""
    if not isinstance(commit_sha, str) or not _COMMIT_SHA_RE.match(commit_sha):
        raise ValueError("commit_sha must be a full lowercase hex commit SHA")
    _require_non_empty_str(model_id, "model_id")
    if risk_class not in _RISK_CLASSES:
        raise ValueError(f"invalid risk_class: {risk_class!r}")
    if not _is_int(lines_added) or lines_added < 0:
        raise ValueError("lines_added must be a non-negative integer")
    _require_optional_sha256(prompt_sha256, "prompt_sha256")

    claim = {
        "v": 1,
        "commit": commit_sha,
        "model": model_id,
        "riskClass": risk_class,
        "linesAdded": lines_added,
        "promptSha256": prompt_sha256,
    }
    return _canonical_json_bytes(claim)
