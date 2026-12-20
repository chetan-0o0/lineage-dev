# Skill: Sign on Commit

Hash this file into every AI-authored commit attestation (`skills/sign-on-commit.md`).

## Purpose

Ensure every AI-authored or AI-assisted commit receives a signed DSSE provenance
attestation immediately after the commit is created, with human approval gating
for risk classes listed in `AGENTS.md`.

## Procedure

1. **Declare AI authorship in the commit message.**
   Add the trailer `AI-Assisted: true` (or a `Co-Authored-By:` line matching
   `ai_coauthor_patterns` in `AGENTS.md`).
2. **Classify commit risk.**
   Call MCP tool `classify_risk(commit="HEAD")` (or run `lineage classify HEAD`).
   Never lower the computed risk class.
3. **Gate required human approvals.**
   If `requiresApproval` is `true` (for example, `high` risk commits):
   - Stop before attesting.
   - Show the commit SHA, changed paths, line count, model ID, and risk reason to the human reviewer.
   - Wait for the human to supply signed approval JSON from `lineage approve` or the browser approval flow.
4. **Hash inputs safely.**
   - Pass the raw prompt only to the tool parameter so it is converted to SHA-256 immediately.
   - Never commit or log raw prompts, private keys, or API secrets.
5. **Attest the commit.**
   Call MCP tool `attest_commit(...)` (or run `lineage attest HEAD ...`) with:
   - `model`, `provider`, `mode="provenance-officer"`, `authorship`
   - `skills=["skills/sign-on-commit.md"]` (plus any other active skills)
   - `prompt` (hashed to SHA-256 only)
   - `approval` JSON if required
6. **Confirm storage.**
   Verify the attestation ref `refs/attestations/<sha>` was written and optionally
   push it alongside your branch with `lineage sync push`.
