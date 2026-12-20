# Lineage

Provenance layer for AI-written code — C2PA for source code.

> **Status:** Initial architecture skeleton. Module interfaces, schemas, hooks, CI workflows, and website routes are scaffolded with typed stubs raising `NotImplementedError`. Implementation proceeds phase by phase according to [PLAN.md](PLAN.md).

## Deliverables

1. **Python package & CLI (`lineage` / PyPI `lineage-provenance`)** — `src/lineage/`
2. **GitHub Action** — `action.yml` + `.github/workflows/lineage.yml`
3. **Agent integration** — MCP server (`src/lineage/mcp_server.py`), skills (`skills/`), Provenance Officer role (`agents/provenance-officer.md`), and hooks for Claude Code, GitHub Copilot, Cursor, and Codex (`examples/`)
4. **Next.js website** — `site/` (landing, interactive demo, browser verifier, passport viewer, docs)

## Repository Layout

```text
lineage/
  PLAN.md                        Build plan and specification
  README.md                      This file
  AGENTS.md                      Policy and risk rules (lineage-policy TOML block)
  pyproject.toml                 Package metadata, dependencies, console scripts
  action.yml                     Composite GitHub Action
  .gitignore
  .github/workflows/             CI tests and PR provenance check
  .lineage/
    trusted/                     Trusted Ed25519 signing public keys (*.pem)
    approvers/                   Trusted ECDSA P-256 human approver keys (*.pem)
  skills/                        Agent skills hashed into attestations
  agents/                        Provenance Officer role definition
  src/lineage/                   Core Python modules
  tests/                         pytest suite + shared vectors.json
  examples/
    demo.py                      Cross-platform end-to-end demo
    hooks/                       Git post-commit and pre-push hook skeletons
    claude-code-hook/            Claude Code hook example
    github-copilot-hook/         GitHub Copilot integration example
    cursor-hook/                 Cursor rules/hook example
    codex-hook/                  Codex CLI integration example
  site/                          Next.js App Router website (TypeScript)
```

## Module Boundaries

- Only `src/lineage/store.py` invokes `git`.
- Only `src/lineage/dsse.py` handles Ed25519 DSSE signing/verification.
- Only `src/lineage/approval.py` handles ECDSA P-256 human approval signatures.
- Verification checks return `Check(name, ok, detail)` with stable names shared between Python and `site/lib/checks.ts`.

## Local Setup (Planned)

```bash
pip install -e ".[dev]"
pytest -q
```

Website (when Phase 9 begins):

```bash
cd site
npm install
npm run dev
```

## Design Decisions

See Section 8 of [PLAN.md](PLAN.md):

1. Phase 7 agent targets: Claude Code, GitHub Copilot, Cursor, and Codex.
2. Demo Rekor anchoring: off by default, gated by `LINEAGE_DEMO_ENABLE_REKOR=false` and a UI toggle for recordings or trusted demos.
3. Demo LLM access: **\$0 budget** — server-side free-tier API keys (`OPENROUTER_API_KEY` restricted strictly to `:free` models, plus `GROQ_API_KEY` on Groq's free tier; no paid billing), with prompt/token caps and per-IP rate limiting.
