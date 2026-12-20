# GitHub Copilot Instructions — Lineage (Skeleton)

Follow `AGENTS.md` and `agents/provenance-officer.md` whenever committing code:
1. Add `AI-Assisted: true` (or `Co-Authored-By`) trailer on AI commits.
2. Classify risk before attesting; pause for human approval on required risk classes.
3. Call `lineage-mcp` tools (`classify_risk`, `attest_commit`, `verify_chain`, `render_passport`).
4. Do not push unattested AI commits.
