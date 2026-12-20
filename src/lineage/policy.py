"""Policy parsing, AI-commit detection, risk classification, and rule evaluation.

Parses the fenced ``lineage-policy`` TOML block inside ``AGENTS.md``.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

from lineage.predicate import Predicate, RiskClass

_POLICY_BLOCK_RE = re.compile(
    r"```lineage-policy[ \t]*\r?\n(.*?)```",
    re.DOTALL,
)
_RISK_ORDER: dict[RiskClass, int] = {"low": 0, "medium": 1, "high": 2}
_VALID_RISK_CLASSES = frozenset(_RISK_ORDER.keys())
_ALLOWED_TOP_KEYS = frozenset(
    {
        "require_approver_for",
        "allowed_models",
        "allowed_modes",
        "required_skills",
        "require_all_commits",
        "require_transparency_log",
        "ai_coauthor_patterns",
        "risk",
    }
)
_ALLOWED_RISK_KEYS = frozenset(
    {
        "high_paths",
        "medium_paths",
        "high_lines_added",
        "medium_lines_added",
    }
)


@dataclass(frozen=True)
class RiskRules:
    """Path glob and line-count thresholds for risk classification."""

    high_paths: tuple[str, ...] = ()
    medium_paths: tuple[str, ...] = ()
    high_lines_added: int = 150
    medium_lines_added: int = 40


@dataclass(frozen=True)
class Policy:
    """Parsed ``lineage-policy`` configuration."""

    require_approver_for: tuple[RiskClass, ...] = ()
    allowed_models: tuple[str, ...] = ()
    allowed_modes: tuple[str, ...] = ()
    required_skills: tuple[str, ...] = ()
    require_all_commits: bool = False
    require_transparency_log: bool = False
    ai_coauthor_patterns: tuple[str, ...] = ()
    risk: RiskRules = field(default_factory=RiskRules)


@dataclass(frozen=True)
class PolicyEvaluation:
    """Structured result of evaluating a predicate against a policy."""

    model_allowed: bool
    mode_allowed: bool
    risk_class_ok: bool
    human_approval_ok: bool
    required_skills_ok: bool
    details: dict[str, str]


def _expect_str_tuple(data: dict[str, Any], key: str, *, normalize_paths: bool = False) -> tuple[str, ...]:
    raw = data.get(key, [])
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"policy key '{key}' must be a list of strings")
    if normalize_paths:
        return tuple(item.replace("\\", "/") for item in raw)
    return tuple(raw)


def _expect_bool(data: dict[str, Any], key: str, default: bool = False) -> bool:
    raw = data.get(key, default)
    if not isinstance(raw, bool):
        raise ValueError(f"policy key '{key}' must be a boolean")
    return raw


def _expect_nonneg_int(data: dict[str, Any], key: str, default: int) -> int:
    raw = data.get(key, default)
    if not isinstance(raw, int) or isinstance(raw, bool) or raw < 0:
        raise ValueError(f"policy key 'risk.{key}' must be a non-negative integer")
    return raw


def from_text(agents_md_text: str) -> Policy:
    """Extract and validate the fenced ``lineage-policy`` TOML block from AGENTS.md."""
    match = _POLICY_BLOCK_RE.search(agents_md_text)
    if not match:
        raise ValueError("AGENTS.md does not contain a ```lineage-policy block")

    try:
        raw = tomllib.loads(match.group(1))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid TOML in lineage-policy block: {exc}") from exc

    unknown_keys = set(raw.keys()) - _ALLOWED_TOP_KEYS
    if unknown_keys:
        joined = ", ".join(sorted(unknown_keys))
        raise ValueError(f"unknown lineage-policy key(s): {joined}")

    raw_approver_for = _expect_str_tuple(raw, "require_approver_for")
    for level in raw_approver_for:
        if level not in _VALID_RISK_CLASSES:
            raise ValueError(f"invalid risk class in require_approver_for: {level!r}")

    raw_risk = raw.get("risk", {})
    if not isinstance(raw_risk, dict):
        raise ValueError("policy key 'risk' must be a table")
    unknown_risk_keys = set(raw_risk.keys()) - _ALLOWED_RISK_KEYS
    if unknown_risk_keys:
        joined = ", ".join(sorted(unknown_risk_keys))
        raise ValueError(f"unknown lineage-policy risk key(s): {joined}")

    risk = RiskRules(
        high_paths=_expect_str_tuple(raw_risk, "high_paths", normalize_paths=True),
        medium_paths=_expect_str_tuple(raw_risk, "medium_paths", normalize_paths=True),
        high_lines_added=_expect_nonneg_int(raw_risk, "high_lines_added", 150),
        medium_lines_added=_expect_nonneg_int(raw_risk, "medium_lines_added", 40),
    )

    return Policy(
        require_approver_for=tuple(raw_approver_for),  # type: ignore[arg-type]
        allowed_models=_expect_str_tuple(raw, "allowed_models"),
        allowed_modes=_expect_str_tuple(raw, "allowed_modes"),
        required_skills=_expect_str_tuple(raw, "required_skills", normalize_paths=True),
        require_all_commits=_expect_bool(raw, "require_all_commits", False),
        require_transparency_log=_expect_bool(raw, "require_transparency_log", False),
        ai_coauthor_patterns=_expect_str_tuple(raw, "ai_coauthor_patterns"),
        risk=risk,
    )


def is_ai_commit(trailers: list[tuple[str, str]], policy: Policy) -> bool:
    """Return True if commit trailers mark it as AI-assisted or match co-author patterns."""
    patterns = [pat.lower() for pat in policy.ai_coauthor_patterns if pat]
    for key, value in trailers:
        key_lower = key.strip().lower()
        val_lower = value.strip().lower()
        if key_lower == "ai-assisted" and val_lower == "true":
            return True
        if key_lower == "co-authored-by" and any(pat in val_lower for pat in patterns):
            return True
    return False


def _path_matches(path: str, pattern: str) -> bool:
    norm_path = path.replace("\\", "/").lstrip("/")
    norm_pat = pattern.replace("\\", "/").lstrip("/")
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3]
        return norm_path == prefix or norm_path.startswith(f"{prefix}/")
    return fnmatch.fnmatchcase(norm_path, norm_pat)


def classify_risk(
    changed_paths: list[str],
    lines_added: int,
    policy: Policy,
) -> tuple[RiskClass, str]:
    """Classify commit risk (``low`` | ``medium`` | ``high``) and explain why."""
    reasons: list[str] = []
    level: RiskClass = "low"

    for path in changed_paths:
        for pat in policy.risk.high_paths:
            if _path_matches(path, pat):
                level = "high"
                reasons.append(f"path '{path}' matches high_paths '{pat}'")
                break
        if level == "high":
            break

    if lines_added >= policy.risk.high_lines_added:
        level = "high"
        reasons.append(f"linesAdded {lines_added} >= high_lines_added {policy.risk.high_lines_added}")

    if level == "high":
        return level, "; ".join(reasons)

    for path in changed_paths:
        for pat in policy.risk.medium_paths:
            if _path_matches(path, pat):
                level = "medium"
                reasons.append(f"path '{path}' matches medium_paths '{pat}'")
                break
        if level == "medium":
            break

    if lines_added >= policy.risk.medium_lines_added:
        level = "medium"
        reasons.append(
            f"linesAdded {lines_added} >= medium_lines_added {policy.risk.medium_lines_added}"
        )

    if level == "medium":
        return level, "; ".join(reasons)

    return "low", "no high/medium path or line threshold matched"


def evaluate(
    predicate: Predicate | dict[str, Any],
    computed_risk: RiskClass,
    policy: Policy,
) -> PolicyEvaluation:
    """Evaluate predicate fields against policy rules."""
    data = predicate.to_dict() if isinstance(predicate, Predicate) else predicate
    model_id = str(data["agent"]["model"]["id"])
    mode = str(data["agent"]["mode"])
    recorded_risk: RiskClass = data["scope"]["riskClass"]
    approved = bool(data["authorship"]["humanApprover"]["approved"])
    skill_paths = {
        str(skill["path"]).replace("\\", "/") for skill in data["governance"]["skills"]
    }

    details: dict[str, str] = {}

    if not policy.allowed_models:
        model_allowed = True
        details["policy: model allowed"] = f"all models allowed (recorded: {model_id})"
    else:
        model_allowed = any(fnmatch.fnmatchcase(model_id, pat) for pat in policy.allowed_models)
        details["policy: model allowed"] = (
            f"model '{model_id}' allowed"
            if model_allowed
            else f"model '{model_id}' does not match allowed_models {list(policy.allowed_models)}"
        )

    if not policy.allowed_modes:
        mode_allowed = True
        details["policy: mode allowed"] = f"all modes allowed (recorded: {mode})"
    else:
        mode_allowed = any(fnmatch.fnmatchcase(mode, pat) for pat in policy.allowed_modes)
        details["policy: mode allowed"] = (
            f"mode '{mode}' allowed"
            if mode_allowed
            else f"mode '{mode}' does not match allowed_modes {list(policy.allowed_modes)}"
        )

    risk_class_ok = _RISK_ORDER[recorded_risk] >= _RISK_ORDER[computed_risk]
    details["policy: risk class"] = (
        f"recorded '{recorded_risk}' meets computed '{computed_risk}'"
        if risk_class_ok
        else f"recorded '{recorded_risk}' is lower than computed '{computed_risk}'"
    )

    needs_approver = (
        computed_risk in policy.require_approver_for
        or recorded_risk in policy.require_approver_for
    )
    if needs_approver:
        human_approval_ok = approved
        details["policy: human approval"] = (
            f"human approver recorded for risk '{computed_risk}'"
            if approved
            else f"risk '{computed_risk}' (recorded '{recorded_risk}') requires human approval"
        )
    else:
        human_approval_ok = True
        details["policy: human approval"] = f"approval not required for risk '{computed_risk}'"

    missing_skills = [path for path in policy.required_skills if path not in skill_paths]
    required_skills_ok = len(missing_skills) == 0
    details["policy: required skills"] = (
        "all required skills recorded"
        if required_skills_ok
        else f"missing required skill(s): {', '.join(missing_skills)}"
    )

    return PolicyEvaluation(
        model_allowed=model_allowed,
        mode_allowed=mode_allowed,
        risk_class_ok=risk_class_ok,
        human_approval_ok=human_approval_ok,
        required_skills_ok=required_skills_ok,
        details=details,
    )
