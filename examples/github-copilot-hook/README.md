# GitHub Copilot Integration

1. Copy `copilot-instructions.example.md` to `.github/copilot-instructions.md` (or merge its rules into your existing file).
2. Add `mcp.example.json` to `.vscode/mcp.json` to expose `lineage-mcp` over stdio.
3. Export `LINEAGE_MODEL`, `LINEAGE_MODE`, `LINEAGE_AUTHORSHIP`, and `LINEAGE_KEY` in your shell, and install `examples/hooks/pre-push` as `.git/hooks/pre-push`.
