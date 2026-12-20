# Cursor Integration

1. Copy `lineage.mdc.example` to `.cursor/rules/lineage.mdc`.
2. Add `mcp.example.json` to `.cursor/mcp.json` to expose `lineage-mcp` over stdio.
3. Export `LINEAGE_MODEL`, `LINEAGE_MODE`, `LINEAGE_AUTHORSHIP`, and `LINEAGE_KEY`, and install `examples/hooks/pre-push` as `.git/hooks/pre-push`.
