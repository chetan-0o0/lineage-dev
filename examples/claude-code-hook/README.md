# Claude Code Integration

1. Register `lineage-mcp` and the `PostToolUse` hook from `settings.example.json` in `.claude/settings.json` (or `~/.claude/settings.json`).
   - Uses `"matcher": "Bash"` with `"if": "Bash(git commit*)"` per Claude Code's hook schema.
2. Export environment defaults before starting your session:
   ```text
   LINEAGE_MODEL=claude-sonnet-4
   LINEAGE_MODE=provenance-officer
   LINEAGE_AUTHORSHIP=ai-assisted
   LINEAGE_KEY=/path/to/agent_private.pem
   ```
3. Install `examples/hooks/pre-push` as `.git/hooks/pre-push` so unsigned AI commits cannot be pushed.
4. Reference `agents/provenance-officer.md` and `skills/sign-on-commit.md` in your project instructions or subagent definition.
