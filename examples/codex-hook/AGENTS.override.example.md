# Codex Provenance Instructions (Skeleton)

Follow `AGENTS.md` and `agents/provenance-officer.md`:
- Ensure commits include `AI-Assisted: true` or a matching `Co-Authored-By` trailer.
- Run `classify_risk` and pause for signed human approval when required by policy.
- Attest commits via `lineage-mcp` (`attest_commit`) and verify with `verify_chain` before pushing.
