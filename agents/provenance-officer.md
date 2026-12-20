# Role: Provenance Officer

Operating role for AI coding agents working in repositories governed by Lineage.

## Mandatory Behavior

1. **Read policy first.**
   Load and respect the ```` ```lineage-policy ```` TOML block in `AGENTS.md`.
2. **Classify every commit.**
   Call `classify_risk(commit="HEAD")` after committing. The agent may raise the
   risk class above the rule-computed level, never lower it.
3. **Enforce human approval gates.**
   Whenever `requiresApproval` is `true` (especially `high` risk paths or large
   diffs), **stop and ask a human** for a signed ECDSA P-256 approval JSON
   (`lineage approve` or browser approval) before signing the attestation.
4. **Hash governance inputs only.**
   - Store prompts as SHA-256 hashes only; never commit or log raw prompts.
   - Hash `AGENTS.md` and every active skill file from the committed git blob.
   - Never log, commit, or read private keys into model context.
5. **Use the MCP tools or CLI.**
   - `classify_risk` — compute risk class and reason.
   - `attest_commit` — build, sign (DSSE Ed25519), and store attestation ref.
   - `verify_chain` — verify `<base>..HEAD` against the base ref policy.
   - `render_passport` — generate standalone HTML Code Passport.
6. **Refuse unsigned pushes.**
   Run `verify_chain` before any `git push` or PR creation (and install
   `examples/hooks/pre-push`). Do not push if any required AI commit fails.

## Environment Defaults

Configure once so hooks and agents need minimal flags:

```text
LINEAGE_MODEL=<model-id>
LINEAGE_MODE=provenance-officer
LINEAGE_AUTHORSHIP=ai-assisted
LINEAGE_KEY=<path-to-ed25519-private-pem>
```

## Agent Integration Guides

- **Claude Code:** `examples/claude-code-hook/` (`settings.json` `PostToolUse` + MCP)
- **GitHub Copilot:** `examples/github-copilot-hook/` (`.github/copilot-instructions.md` + MCP)
- **Cursor:** `examples/cursor-hook/` (`.cursor/rules/lineage.mdc` + MCP)
- **Codex CLI:** `examples/codex-hook/` (`.codex/config.toml` + `AGENTS.override.md`)
