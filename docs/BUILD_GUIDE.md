# Lineage — Detailed Build & Continuation Guide

A practical, self-contained handbook for continuing development of **Lineage** from its current state (Phases 0–4 complete, 51 passing tests) through Phase 10.

Use this guide alongside [PLAN.md](../PLAN.md) (the original specification) and [AGENTS.md](../AGENTS.md) (repo policy and working rules).

---

## 1. Current Project Status

| Phase | Scope | Status | Verification |
| --- | --- | --- | --- |
| **Phase 0** | Repo skeleton, `pyproject.toml`, `.gitignore`, CI, `skills/`, `agents/`, `examples/`, `site/` stubs | **Done** | 68 skeleton files created, `git init` done (no commits yet) |
| **Phase 1** | `keys.py`, `dsse.py`, `predicate.py`, `approval.py` + WebCrypto P-256 vector | **Done** | 28 tests pass (`tests/test_crypto.py`) |
| **Phase 2** | `store.py` (`Repo` git adapter + `added_lines` helper) | **Done** | 5 tests pass (`tests/test_store.py`) |
| **Phase 3** | `policy.py`, `verify.py` (all 12 scenarios + unknown-key rejection) | **Done** | 14 tests pass (`tests/test_policy_verify.py`) |
| **Phase 4** | `cli.py` (all 10 commands), `examples/demo.py` | **Done** | 4 tests pass (`tests/test_cli.py`) + `examples/demo.py` exits `0` |
| **Phase 5** | `passport.py` — standalone HTML Code Passport + inline SVG QR | **Next** | Stub ready |
| **Phase 6** | `transparency.py` — Rekor submission + offline/online proof check | Pending | Stub ready |
| **Phase 7** | `mcp_server.py`, finalized `skills/`, `agents/provenance-officer.md`, hooks for 4 agents | Pending | Stubs & READMEs ready |
| **Phase 8** | `export.py` bundle builder + finalize `action.yml` / `.github/workflows/lineage.yml` | Pending | Stubs ready |
| **Phase 9** | `site/` Next.js App Router website, browser verifier, `/demo` (OpenRouter `:free` + Groq) | Pending | Stubs ready |
| **Phase 10** | Stretch: multi-attestation, keyless Sigstore, LLM summaries, revocation, PR comment, PyPI | Pending | Not started |

**Total passing tests right now:** `51` (`28 + 5 + 14 + 4`).

---

## 2. Locked-In Design Decisions

These decisions are already recorded in [PLAN.md](../PLAN.md) Section 8 and [README.md](../README.md):

1. **Strict \$0 budget:** No credit card or paid billing anywhere.
   - Demo LLM providers (`site/app/api/generate/route.ts`):
     - **OpenRouter** (`OPENROUTER_API_KEY`) — restricted strictly to `:free` models.
     - **Groq** (`GROQ_API_KEY`) — free tier.
     - Enforce prompt length cap, output token cap, and per-IP rate limiting.
   - Hosting/CI/storage: GitHub public repo + GitHub Actions free tier + Vercel Hobby tier + Rekor public log.
2. **Rekor in `/demo`:** Off by default, controlled by `LINEAGE_DEMO_ENABLE_REKOR=false` plus a UI toggle so anonymous traffic never pollutes the permanent public Rekor log.
3. **Target coding agents (Phase 7):** Claude Code, GitHub Copilot, Cursor, and Codex.
4. **Module boundaries (strict rules):**
   - Only `src/lineage/store.py` executes `git`.
   - Only `src/lineage/dsse.py` handles Ed25519 DSSE signing/verification.
   - Only `src/lineage/approval.py` handles ECDSA P-256 human approval signatures.
   - Prompts are stored as **SHA-256 hashes only** — never raw prompts.
   - Never commit or log private keys or API secrets.
   - Use `pathlib` and forward slashes (`/`) for all stored paths (Windows compatibility).

---

## 3. Environment & Running Commands

### Recommended Local Setup

Create an isolated `.venv` so `lineage` and `pytest` run cleanly without touching global user site-packages:

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest -q
```

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

> **Note:** If you do not activate a venv (e.g., running directly with system Python), prefix commands with `PYTHONPATH=src` (`$env:PYTHONPATH="src"` in PowerShell).

### Running Tests & Demo

```powershell
# All tests (excluding network tests once Phase 6 adds them)
pytest -q -m "not network"

# End-to-end demo (creates and cleans up a temporary git repo)
python examples/demo.py
```

### Known Windows Note

On Windows, `git push` / `git fetch` against a local bare repository (`tests/test_store.py::test_push_and_fetch_both_ref_namespaces`) spawns Git's MSYS `sh.exe`. In restricted sandboxes where MSYS shared objects are blocked (`0xC0000022`), that single test requires running in a normal terminal. All other tests run cleanly anywhere.

---

## 4. Implemented Modules & Public Contracts (Phases 1–4)

### `src/lineage/keys.py`
- `generate_ed25519_keypair(private_path, public_path) -> str` (returns `keyid`, writes mode `0600` best-effort)
- `generate_p256_keypair(private_path, public_path) -> str`
- `load_private_key(path)` / `load_public_key(path_or_pem)` / `load_public_key_spki_b64(spki_b64)`
- `public_key_pem(public_key) -> bytes` / `public_key_spki_b64(public_key) -> str`
- `raw_public_key_bytes(public_key) -> bytes` (32 bytes raw for Ed25519, 65-byte uncompressed X9.62 point for P-256 — matches WebCrypto `exportKey("raw", key)`)
- `keyid(public_key) -> str` (lowercase hex SHA-256 of raw public key bytes)

### `src/lineage/dsse.py`
- `DEFAULT_PAYLOAD_TYPE = "application/vnd.in-toto+json"`
- `DSSEError(ValueError)` — reasons prefixed with `malformed:`, `untrusted key:`, or `bad signature:`
- `VerifiedEnvelope(payload, keyid, payload_type)`
- `pae(payload_type, payload) -> bytes` — `DSSEv1 <len(type)> <type> <len(payload)> <payload>`
- `sign(payload, private_key, payload_type=...) -> dict`
- `verify(envelope, trusted_keys) -> VerifiedEnvelope`

### `src/lineage/predicate.py`
- Constants: `STATEMENT_TYPE = "https://in-toto.io/Statement/v1"`, `PREDICATE_TYPE = "https://lineage.dev/CodeProvenance/v1"`
- Dataclasses (all have `.to_dict()` outputting camelCase spec JSON):
  - `HumanApprover`, `Authorship`, `ModelInfo`, `AgentInfo`, `SkillRef`, `Governance`, `Scope`, `Predicate`
- `validate_predicate(data)` — validates all required keys, enums, integer ranges, SHA-256 hex strings, forward-slash skill paths
- `build_statement(commit_sha, predicate) -> dict`
- `statement_bytes(statement) -> bytes` — canonical JSON (`sort_keys=True, separators=(",", ":")`)
- `approval_claim_bytes(commit_sha, model_id, risk_class, lines_added, prompt_sha256) -> bytes`

### `src/lineage/approval.py`
- `ApprovalError(ValueError)`
- `Approval(name, public_key, approval_sig, approved_at)`
- `p1363_to_der(sig)` / `der_to_p1363(sig)` (64-byte IEEE P1363 `r || s` ↔ ASN.1 DER)
- `sign_approval(claim, private_key) -> str` (base64 IEEE P1363)
- `verify_approval(claim, approval_sig_b64, public_key_spki_b64, trusted_approvers=None) -> bool`
  - Returns `True` if valid, `False` if bad signature, raises `ApprovalError` on malformed input / wrong curve / untrusted approver key.
- Verified against a real Node.js v24 WebCrypto vector stored in [tests/vectors.json](../tests/vectors.json).

### `src/lineage/store.py`
- `ATTESTATIONS_REF_PREFIX = "refs/attestations/"`
- `TRANSPARENCY_REF_PREFIX = "refs/transparency/"`
- `DiffStats(lines_added, files_changed)`
- `Repo(path)` methods:
  - `resolve`, `message`, `trailers`, `parents`, `subject`, `author`, `commit_date`, `commits_in_range`
  - `file_at` (raw bytes, no CRLF conversion), `list_dir`, `changed_paths`, `diff_stats`, `added_lines`
  - `write_attestation`, `read_attestation`, `write_transparency`, `read_transparency`, `list_attested`
  - `push(remote="origin")`, `fetch(remote="origin")`

### `src/lineage/policy.py`
- `RiskRules`, `Policy`, `PolicyEvaluation`
- `from_text(agents_md_text) -> Policy` (parses fenced ```` ```lineage-policy ```` TOML; rejects unknown top-level and `[risk]` keys)
- `is_ai_commit(trailers, policy) -> bool` (`AI-Assisted: true` or `Co-Authored-By` matching patterns)
- `classify_risk(changed_paths, lines_added, policy) -> tuple[RiskClass, str]` (handles `dir/**` prefix globs)
- `evaluate(predicate, computed_risk, policy) -> PolicyEvaluation`

### `src/lineage/verify.py`
- Canonical check name constants (must stay identical in `site/lib/checks.ts`):
  - `attestation present`
  - `signature valid and key trusted`
  - `statement well formed`
  - `subject matches commit`
  - `AGENTS.md hash` / `skill hash: <path>`
  - `scope matches diff`
  - `approval signature valid`
  - `transparency log entry`
  - `policy: model allowed`, `policy: mode allowed`, `policy: risk class`, `policy: human approval`, `policy: required skills`
- `load_config(repo, ref=None, extra_keys=None) -> VerifyConfig`
  - Pass `ref=<base>` in CI so PRs cannot weaken `AGENTS.md` or add trusted keys.
- `verify_commit(repo, commit, config, online=False) -> Report`
  - `Report.passed` is `True` when `status == "verified"` or (`status == "unattested"` and not `required`).

### `src/lineage/cli.py`
Exit codes: `0` success, `1` verification blocked, `2` usage/runtime error.
Global flag: `--repo PATH` (default `.`).

```text
lineage keygen [--name NAME] [--kind ed25519|p256] [--out-dir DIR] [--export-trust]
lineage attest [commit] --model ID --provider P --mode SLUG --authorship KIND
               [--skill PATH ...] [--agents-md PATH] [--prompt TEXT | --prompt-file FILE]
               [--ai-output FILE] [--approval FILE] --key PRIV.pem
               [--risk low|medium|high] [--policy-from REF] [--rekor]
lineage approve [commit] --key APPROVER_PRIV.pem [--name NAME] [--model ID]
                [--risk low|medium|high] [--prompt TEXT | --prompt-file FILE] [--policy-from REF]
lineage classify [commit] [--policy-from REF] [--json]
lineage verify [commit] [--policy-from REF] [--trusted PUB.pem ...] [--json] [--online]
lineage check RANGE [--policy-from REF] [--trusted PUB.pem ...] [--passports-dir DIR] [--json] [--online]
lineage passport [commit] --out FILE [--url QR_TARGET] [--policy-from REF]
lineage export [commit] --repo-name OWNER/NAME --out FILE [--policy-from REF]
lineage sync push|fetch [--remote REMOTE]
lineage keys list [--policy-from REF]
lineage keys trust PUB.pem [--approver]
```

Environment defaults supported by `attest` / `approve`: `LINEAGE_MODEL`, `LINEAGE_MODE`, `LINEAGE_AUTHORSHIP`.

---

## 5. Step-by-Step Guide for Remaining Phases

### Phase 5: Code Passport (`src/lineage/passport.py`)
Goal: One self-contained HTML page with **zero external requests**, inline CSS, light/dark mode (`prefers-color-scheme`), mobile-safe at 360px, and inline SVG QR code via `segno`.

- [ ] Implement `summary(report: Report) -> str` (deterministic plain-language sentence describing who/what authored it, risk level, approval status, and pass/fail state).
- [ ] Implement `render_html(report: Report, qr_url: str | None = None) -> str`:
  - Escape **every** dynamic field using `html.escape(..., quote=True)`.
  - Header card: short SHA, status badge (`verified` / `failed` / `unattested`), author, model, authorship kind, `humanSharePercent`, policy result, transparency log status, predicate type.
  - Six-checkpoint timeline (Code written → Detect → Predicate built → DSSE signed → Rekor logged → Passport ready).
  - Full check list showing each `Check(name, ok, detail)`.
  - Inline SVG QR via `segno.make(qr_url).svg_inline(omitsize=True)` (fallback to short SHA or omit when `qr_url` is `None`).
  - If `report.transparency` contains a `uuid` / `logIndex`, link to `https://search.sigstore.dev/?logIndex=<idx>` (or `?uuid=<uuid>`).
- [ ] Write `tests/test_passport.py`: verified report, unattested report, model ID + approver present, HTML `<script>` escaping test, QR SVG present when `qr_url` given.
- [ ] Re-run `python examples/demo.py` — it will automatically generate `passport.html` once `render_html` works.

### Phase 6: Transparency Log (`src/lineage/transparency.py`)
Goal: Anchor signed DSSE envelopes in Rekor and verify inclusion proofs offline.

- [ ] **Check current Sigstore / Rekor REST API docs before coding** (entry types and API versions change across releases).
- [ ] Implement `submit_envelope(envelope, log_url=DEFAULT_REKOR_URL) -> RekorEntry`.
- [ ] Implement `fetch_entry(uuid, log_url=DEFAULT_REKOR_URL) -> RekorEntry`.
- [ ] Implement `verify_inclusion_proof(entry, envelope) -> bool` (verify Merkle inclusion proof + checkpoint/SET + envelope hash matches log entry).
- [ ] Update `verify.py` check #8 to support `online=True` re-querying.
- [ ] Write `tests/test_transparency.py` with mocked HTTP responses (submit, offline verify, tampered sidecar fails). Mark any live-network test with `@pytest.mark.network`.

### Phase 7: Agent Integration & Provenance Officer
Goal: Agents automatically classify, gate high-risk approvals, attest commits, and refuse unsigned pushes.

- [ ] **Check current docs** for the MCP Python SDK (`FastMCP`), Claude Code hooks, GitHub Copilot hooks/instructions, Cursor rules/MCP, and Codex CLI instructions/MCP before finalizing configs.
- [ ] Implement `src/lineage/mcp_server.py` (`lineage-mcp` console script, optional dep `mcp>=1.0`) exposing:
  - `attest_commit(commit, model, provider, mode, authorship, skills, prompt=None, approval=None)`
  - `verify_chain(rev_range)`
  - `render_passport(commit, out_path)`
  - `classify_risk(commit)`
- [ ] Finalize the 3 skills in `skills/` (`sign-on-commit.md`, `verify-chain.md`, `render-passport.md`).
- [ ] Finalize `agents/provenance-officer.md`.
- [ ] Implement `examples/hooks/pre-push` (reads refs from stdin, runs `lineage check`, exits `1` if any required AI commit is unattested) and `examples/hooks/post-commit`.
- [ ] Fill out working configs in:
  - `examples/claude-code-hook/`
  - `examples/github-copilot-hook/`
  - `examples/cursor-hook/`
  - `examples/codex-hook/`

### Phase 8: Bundle Export & GitHub Action
Goal: Produce JSON bundles for the browser verifier and run end-to-end PR gating in CI.

- [ ] Implement `src/lineage/export.py`:
  - `build_bundle(repo, commit, repo_name, config) -> dict` matching `PLAN.md` Section 3.4 schema (`version: 1`, `repo`, `commit`, `envelope`, `trustedKeys`, `approverKeys`, `transparency`, `policy`, `report`).
  - `write_bundle(bundle, out_path)`.
- [ ] Write `tests/test_export.py` validating exact bundle keys and JSON round-trip.
- [ ] Update `action.yml` to also export `bundles/<sha>.json` per attested commit (and optionally upload as artifact or deploy to GitHub Pages).
- [ ] Test `.github/workflows/lineage.yml` on a real GitHub repository (remember to commit `.lineage/trusted/*.pem` to `main` first!).

### Phase 9: Next.js Website (`site/`)
Goal: Public landing page, offline browser verifier, passport viewer, docs, and \$0 interactive demo.

1. **Install dependencies:**
   ```bash
   cd site
   npm install
   ```
2. **Populate `tests/vectors.json`:** Add Python-generated `dsseValid` and `dsseTampered` vectors alongside the existing WebCrypto `approvalValid` / `approvalInvalid` vectors.
3. **Implement crypto & checks:**
   - `site/lib/verify.ts`: `pae`, base64/SPKI helpers, Ed25519 `keyid`, WebCrypto Ed25519 with `@noble/ed25519` fallback, WebCrypto ECDSA P-256 IEEE P1363 verification.
   - `site/lib/checks.ts`: Re-implement checks #2, #3, #4, and #7 in the browser. Label all other checks from `bundle.report` as `"reported by CLI, not re-verified here"`. Never trust `bundle.report` for cryptographic checks!
   - `site/lib/verify.test.ts`: Run Vitest against `../../tests/vectors.json` (`npm test`).
4. **Build UI pages & components:**
   - `site/components/CheckpointTimeline.tsx` and `site/components/PassportView.tsx`
   - `site/app/page.tsx` (`/`) — problem, six checkpoints, sample passport, install command, GitHub link. (Check legal status before making any EU AI Act claim.)
   - `site/app/verify/page.tsx` (`/verify`) — paste/upload bundle JSON or envelope + public key.
   - `site/app/p/page.tsx` (`/p/?src=<bundle url>`) — fetches bundle, verifies client-side, renders passport.
   - `site/app/docs/page.tsx` (`/docs`) — quick start, policy reference, bundle format, threat model, FAQ.
5. **Interactive `/demo` (strict \$0 setup):**
   - `site/app/api/generate/route.ts` (`POST /api/generate`):
     - Support **OpenRouter** (`OPENROUTER_API_KEY`, strictly filter model IDs ending in `:free`) and **Groq** (`GROQ_API_KEY`, free tier).
     - Enforce prompt length cap, output token cap, and per-IP rate limiting.
   - Browser approval: generate a non-extractable ECDSA P-256 key pair in WebCrypto, store handle in IndexedDB, sign canonical claim JSON, send only signature + SPKI public key.
   - `site/app/api/commit/route.ts` (`POST /api/commit`):
     - Commit via GitHub REST API to dedicated public demo repo (`GITHUB_DEMO_REPO`) with `AI-Assisted: true` trailer.
     - Sign attestation with `LINEAGE_DEMO_ED25519_PRIVATE_KEY_PEM`.
     - Only submit to Rekor when `LINEAGE_DEMO_ENABLE_REKOR=true` AND visitor toggles it on.
     - Redirect to `/p/?src=<bundle url>`.
   - Clearly state on `/demo` that it signs with a demo key and publishes commits to a public repository.
6. **Deploy:** Vercel Hobby tier (free), setting env vars from `site/.env.example`.

### Phase 10: Stretch Goals
1. Multiple attestations per commit (agent record + separate later human approval record).
2. Sigstore keyless signing behind a signer interface.
3. Optional LLM summaries behind a `Summarizer` interface (Groq is a great free-tier option; send only structured metadata, never code or prompts).
4. Key revocation list + `lineage audit --since <date>`.
5. PR comment from CI listing each commit status + passport link.
6. Publish `lineage-provenance` to PyPI with a release workflow.

---

## 6. Recommended First Git Commit

If you want to checkpoint Phases 0–4 right now in git:

```bash
git add -A
git status   # double-check no .pem private keys or .env files are staged
git commit -m "feat: scaffold repo and implement phases 1-4 (crypto, store, policy, verify, cli)"
```
