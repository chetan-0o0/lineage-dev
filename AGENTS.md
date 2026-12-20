# AGENTS.md — Lineage Repository Policy

This file defines both working guidelines for coding agents and the machine-readable
`lineage-policy` block parsed by `src/lineage/policy.py`.

## Lineage Policy

```lineage-policy
require_approver_for = ["medium", "high"]
allowed_models = ["claude-*"]
allowed_modes = []
required_skills = ["skills/sign-on-commit.md"]
require_all_commits = false
require_transparency_log = false
ai_coauthor_patterns = ["claude", "copilot", "cursor", "codex"]

[risk]
high_paths = ["auth/**", "infra/**", ".github/**"]
medium_paths = ["src/**"]
high_lines_added = 150
medium_lines_added = 40
```

## Agent Working Rules

1. Respect module boundaries defined in `PLAN.md` section 3.3:
   - Only `src/lineage/store.py` runs `git`.
   - Only `src/lineage/dsse.py` touches DSSE signing signatures.
   - Only `src/lineage/approval.py` touches ECDSA P-256 approval signatures.
2. Python 3.11+, type-annotated, small focused functions.
3. Windows compatibility: use `pathlib`, store paths with forward slashes, no shell scripts in tests.
4. Store prompts as SHA-256 hashes only. Never commit or log private keys or API secrets.
5. Run `pytest -q` (and site tests once implemented) before every commit.
6. Read `agents/provenance-officer.md` and `skills/*.md` before committing AI-authored code.
