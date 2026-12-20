# Skill: Verify Chain

## Purpose

Verify the provenance chain for a range of commits before pushing or opening a
pull request, using the base ref's policy and trusted keys (`--policy-from`).

## Procedure

1. **Identify the commit range.**
   Usually `<base>..HEAD` (for example, `origin/main..HEAD`).
2. **Run verification against the base ref.**
   - Via MCP: call `verify_chain(rev_range="<base>..HEAD", policy_from="<base>")`.
   - Via CLI: run `lineage check <base>..HEAD --policy-from <base>`.
3. **Handle blocked commits.**
   - If `passed` is `false` (CLI exit code `1`), do **not** push or open the PR.
   - Report each failing commit SHA and the exact failing check names (for example:
     `attestation present`, `policy: human approval`, `scope matches diff`).
   - Resolve by following `skills/sign-on-commit.md` and re-running `verify_chain`.
4. **Sync provenance refs before pushing code.**
   Run `lineage sync push` so CI and reviewers receive `refs/attestations/*` and
   `refs/transparency/*`.
