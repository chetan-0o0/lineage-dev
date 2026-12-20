# Codex CLI Integration

1. Copy `config.example.toml` into `.codex/config.toml` (or `~/.codex/config.toml`).
   - Uses Codex's TOML `[mcp_servers.lineage]` stdio format.
2. Copy or merge `AGENTS.override.example.md` into your Codex instructions.
3. Export `LINEAGE_KEY` and install `examples/hooks/pre-push` as `.git/hooks/pre-push`.
