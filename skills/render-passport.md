# Skill: Render Passport

## Purpose

Generate a standalone HTML Code Passport (or export a browser-verifiable JSON
bundle) for any commit so reviewers and auditors can inspect its full chain of
custody.

## Procedure

1. **Generate the standalone HTML passport.**
   - Via MCP: call `render_passport(commit="<sha>", out_path="passports/<short-sha>.html")`.
   - Via CLI: run `lineage passport <sha> --out passports/<short-sha>.html [--url <verifier-url>]`.
2. **Export a JSON bundle for the public verifier (optional, Phase 8+).**
   Run `lineage export <sha> --repo-name <owner/name> --out bundles/<sha>.json`.
3. **Share the result in the PR description.**
   Include the short commit SHA, verification status (`verified`, `failed`, or
   `unattested`), plain-language summary, and passport path or `/p/?src=<url>` link.
