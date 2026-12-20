# Lineage: build plan and architecture

Audience: a coding agent starting from an empty repository. Read this file fully, then build the phases in order. Every task has a definition of done. Do not skip the tests.

## 1. What we are building

Lineage is a provenance layer for AI written code. Every AI authored commit gets a cryptographic attestation that says who or what wrote it, how much a human changed, what risk it carried, and whether a human approved it. The attestation is signed, stored in git, and optionally anchored in a public transparency log. A CI check blocks merges when an AI commit has no valid record. A "Code Passport" shows the full chain of custody for any commit, as a standalone HTML page and on a public website where anyone can verify it in the browser. The website also has an interactive demo that lets a visitor generate code with a model and sign it.

Think of it as C2PA for source code.

### Deliverables

1. A Python package and CLI named `lineage` (PyPI name `lineage-provenance`).
2. A GitHub Action that enforces policy on pull requests.
3. An MCP server, three agent skills, a Provenance Officer role and git hooks so agents sign their own commits and cannot push unsigned ones.
4. A Next.js website with a landing page, a browser side verifier, a passport viewer and an interactive demo.

### Goals

1. Every AI commit can carry a signed, tamper evident record of its origin.
2. Anyone with the repo and the trusted public keys can verify a record offline in seconds.
3. Policy and risk rules live in the repo (AGENTS.md) and are enforced in CI.
4. Agents sign their own commits with no manual steps, and high risk commits wait for a human approval that is itself cryptographically signed.
5. Records can be anchored in a public transparency log (Rekor) so they cannot be silently rewritten.
6. An auditor can open a link, see the chain of custody and re verify the signatures without trusting our server.
7. A visitor can try the whole flow in a demo: pick a model, generate code, approve, sign, see the passport.

### Non goals

1. Detecting AI code by analyzing the code. Lineage trusts declared metadata plus signatures.
2. Proving that a signer told the truth. Lineage proves who signed what and that it was not altered.
3. A long running backend or database. The only server code is stateless serverless route handlers for the demo (Phase 9).

## 2. Tech stack

| Layer | Choice | Reason |
| --- | --- | --- |
| Core and CLI | Python 3.11 or newer | stdlib `tomllib`, strong crypto libraries |
| Crypto | `cryptography` (ed25519 for signing, ECDSA P-256 for human approval) | maintained, simple API |
| QR codes | `segno` | pure Python, SVG output |
| Tests | `pytest` | standard |
| Git access | the `git` binary through `subprocess` | no extra dependency, matches what CI has |
| MCP server | official MCP Python SDK, `FastMCP`, stdio transport | check current docs before coding |
| Transparency log | Rekor via the `sigstore` Python package or the Rekor REST API | check current docs, the API has changed between versions |
| Website | Next.js (App Router) with TypeScript, deployed on Vercel | static pages plus serverless routes for the demo |
| Browser crypto | WebCrypto Ed25519 (fallback `@noble/ed25519`) for verification, WebCrypto ECDSA P-256 for approvals | verify and approve without a backend |
| Demo model access | OpenRouter API, called only from a server route | one key, many models, key stays server side |
| Demo commits | GitHub REST API to a dedicated public demo repo | real commits, real attestations |

## 3. Architecture

### 3.1 The six checkpoints

Every AI commit passes through the same pipeline. The website and passport show these steps.

| # | Checkpoint | What happens | Where |
| --- | --- | --- | --- |
| 1 | Code written | A human or an AI writes the change and commits it | git |
| 2 | Detect | The Provenance Officer notices an AI commit, classifies authorship and risk from AGENTS.md | agent role, `policy.py` |
| 3 | Predicate built | The MCP server assembles the predicate: model, hashes, scope, human share | `mcp_server.py`, `predicate.py` |
| 4 | DSSE signed | The predicate is wrapped in an in toto Statement and signed with ed25519 | `dsse.py` |
| 5 | Rekor logged | The signed envelope is submitted to the public transparency log | `transparency.py` |
| 6 | Passport ready | Anyone can open the passport and verify it | `passport.py`, website |

### 3.2 Data flow

```
agent commits code  (trailer  AI-Assisted: true)
      |
      v
Provenance Officer: classify risk from AGENTS.md, gate HIGH risk on human approval (ECDSA signature)
      |
      v
lineage attest HEAD ...  ->  Predicate  ->  in toto Statement  ->  DSSE envelope (ed25519)
      |                                                                |
      |                                                                v
      |                                       git blob at refs/attestations/<commit sha>
      v                                                                |
optional: submit to Rekor  ->  log entry stored at refs/transparency/<commit sha>
      |                                                                |
      |                              lineage sync push  <-------------+-------------->  lineage sync fetch
      v                                                                |
CI: lineage check <base>..HEAD --policy-from <base>  ->  Report per commit  ->  exit code 0 or 1
      |
      +-->  lineage passport (standalone HTML)
      +-->  lineage export (JSON bundle)  -->  website /p/?src=<bundle url>, verifies in the browser
```

### 3.3 Python modules

Create these under `src/lineage/`.

| Module | Responsibility |
| --- | --- |
| `predicate.py` | Define the provenance record, validate it, build the in toto Statement, build the approval claim |
| `keys.py` | Create, load and identify ed25519 signing keys and ECDSA P-256 approver keys. Key id is the sha256 of the raw public key, hex |
| `dsse.py` | DSSE pre authentication encoding, sign, verify. Pure functions on bytes and dicts |
| `approval.py` | Build and verify the human approval signature (ECDSA P-256, WebCrypto compatible) |
| `store.py` | All git access. Read and write attestation refs, trailers, files at a revision, commit ranges, diff statistics |
| `policy.py` | Parse the `lineage-policy` TOML block in AGENTS.md. Classify risk. Decide if a commit is AI flagged. Evaluate rules |
| `transparency.py` | Submit an envelope to Rekor, fetch and verify the inclusion proof |
| `verify.py` | Run every check for one commit and return a `Report` |
| `passport.py` | Render a `Report` as one self contained HTML page |
| `export.py` | Build the JSON bundle the website consumes |
| `cli.py` | argparse commands and exit codes |
| `mcp_server.py` | MCP tools for agents (Phase 7) |

Rules:

1. Only `store.py` runs git.
2. Only `dsse.py` touches the signing signature and only `approval.py` touches approval signatures.
3. Every verification check returns `Check(name, ok, detail)` with a stable name. Tests and the website depend on the names.

### 3.4 Data formats

Attestation storage: one JSON DSSE envelope per commit, stored as a git blob and referenced by `refs/attestations/<full commit sha>`. Rekor entries live in `refs/transparency/<full commit sha>`. Share both with the refspecs `refs/attestations/*:refs/attestations/*` and `refs/transparency/*:refs/transparency/*`.

DSSE envelope:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 of the Statement JSON>",
  "signatures": [{"keyid": "<sha256 hex of public key>", "sig": "<base64>"}]
}
```

The signature covers PAE: `DSSEv1 <len(type)> <type> <len(payload)> <payload>`.

Statement:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "git+commit", "digest": {"gitCommit": "<sha>"}}],
  "predicateType": "https://lineage.dev/CodeProvenance/v1",
  "predicate": {
    "authorship": {
      "kind": "human-only | ai-assisted | ai-autonomous",
      "humanSharePercent": 15,
      "humanApprover": {
        "approved": true,
        "name": "Asha Rao",
        "publicKey": "<base64 SPKI of ECDSA P-256 key>",
        "approvalSig": "<base64 IEEE P1363 signature>",
        "approvedAt": "2026-12-12T11:00:00Z"
      }
    },
    "agent": {
      "model": {"id": "<model id>", "provider": "<provider>"},
      "mode": "provenance-officer"
    },
    "governance": {
      "skills": [{"path": "skills/sign-on-commit.md", "sha256": "<hex>"}],
      "agentsMdSha256": "<hex or null>",
      "promptSha256": "<hex or null>"
    },
    "scope": {"riskClass": "low | medium | high", "linesAdded": 174, "filesChanged": 3},
    "createdAt": "2026-12-12T11:00:00Z",
    "tool": "lineage/0.1.0"
  }
}
```

Meaning of the new fields:

1. `authorship.kind`: `human-only` means no AI involved, `ai-assisted` means AI generated and a human edited, `ai-autonomous` means the AI wrote it all and a human approves.
2. `humanSharePercent`: percent of added lines that a human wrote or changed. Computed when an AI snapshot is supplied (`--ai-output FILE`): lines in the final change that do not appear in the AI text, divided by lines added. For `human-only` it is 100, for `ai-autonomous` it is 0, for `ai-assisted` without a snapshot it is null.
3. `humanApprover.approvalSig`: an ECDSA P-256 signature made by the human, ideally in the browser with WebCrypto, over the approval claim below. Python must convert between IEEE P1363 (WebCrypto) and DER (the `cryptography` library) using `encode_dss_signature` and `decode_dss_signature`.
4. `scope.linesAdded` and `filesChanged`: computed from `git diff --numstat`, never typed by the agent.

Approval claim (what the human signs), canonical JSON with sorted keys:

```json
{"v": 1, "commit": "<sha>", "model": "<model id>", "riskClass": "high", "linesAdded": 174, "promptSha256": "<hex>"}
```

The commit sha is known before signing because the approval happens after the commit exists. Approver public keys are trusted when listed in `.lineage/approvers/*.pem` (read from the base ref in CI).

Trusted signing keys: PEM public keys in `.lineage/trusted/*.pem`, committed to the repo.

Policy: a fenced block in AGENTS.md with info string `lineage-policy`, written in TOML:

```toml
require_approver_for = ["medium", "high"]
allowed_models = ["claude-*"]
allowed_modes = []
required_skills = ["skills/sign-on-commit.md"]
require_all_commits = false
require_transparency_log = false
ai_coauthor_patterns = ["claude", "copilot"]

[risk]
high_paths = ["auth/**", "infra/**", ".github/**"]
medium_paths = ["src/**"]
high_lines_added = 150
medium_lines_added = 40
```

Risk classification: the risk of a commit is the highest class matched by any changed path or by the lines added threshold. A commit that touches no listed path and is small is `low`. The agent may only raise the class above what the rules compute, never lower it.

A commit is AI flagged when it has an `AI-Assisted: true` trailer, or a `Co-Authored-By` trailer containing one of the patterns.

Rekor entry sidecar (`refs/transparency/<sha>`):

```json
{"logUrl": "https://rekor.sigstore.dev", "logIndex": 123456, "uuid": "<entry id>", "integratedTime": 1765540800, "inclusionProof": {"...": "..."}}
```

Passport bundle (`lineage export`), consumed by the website:

```json
{
  "version": 1,
  "repo": "owner/name",
  "commit": {"sha": "...", "subject": "...", "author": "...", "committedAt": "..."},
  "envelope": { "...DSSE envelope as stored..." },
  "trustedKeys": [{"keyid": "...", "pem": "-----BEGIN PUBLIC KEY-----..."}],
  "approverKeys": [{"name": "...", "publicKey": "<base64 SPKI>"}],
  "transparency": { "...Rekor sidecar or null..." },
  "policy": {"require_approver_for": ["high"], "allowed_models": ["claude-*"]},
  "report": {"status": "verified", "aiFlagged": true, "checks": [{"name": "...", "ok": true, "detail": "..."}]}
}
```

The website must not trust `report`. It recomputes the signature, subject and approval checks itself and shows the rest as "reported by the CLI".

### 3.5 Verification checks (in this order)

1. `attestation present`. A missing attestation fails only when the commit is required (AI flagged, or `require_all_commits`).
2. `signature valid and key trusted`.
3. `statement well formed`: payload type, statement type and predicate type match, and the predicate passes validation.
4. `subject matches commit`: the statement subject contains this exact sha. This stops copying an attestation to another commit.
5. `AGENTS.md hash` and `skill hash: <path>`: recorded hashes match the file at the commit or one of its parents. A file that is not in the repo is recorded only, not failed.
6. `scope matches diff`: `linesAdded` and `filesChanged` equal what git reports for the commit.
7. `approval signature valid`: when `humanApprover.approved` is true, the ECDSA signature verifies over the approval claim and the approver key is trusted.
8. `transparency log entry`: when a Rekor sidecar exists, its inclusion proof verifies and the entry matches the envelope. A missing entry fails only when `require_transparency_log` is true.
9. Policy rules: `policy: model allowed`, `policy: mode allowed`, `policy: risk class`, `policy: human approval`, `policy: required skills`. The risk class recorded must be at least what the risk rules compute.

Status values: `verified`, `failed`, `unattested`. A report passes when it is `verified`, or `unattested` and not required.

### 3.6 Security decisions to implement

1. In CI, read policy, trusted keys and approver keys from the base ref (`--policy-from`). Otherwise a pull request could edit AGENTS.md or add its own key and approve itself.
2. Hash files as committed in git, not as they sit in the working tree, so Windows line ending conversion cannot cause false mismatches. Store paths with forward slashes.
3. The AI flag is declared by trailers and can be omitted by a dishonest agent. Mitigate with `require_all_commits = true`, with hooks that add the trailer automatically, and with the pre push hook in Phase 7.
4. Store prompts as hashes only.
5. Never log or store private keys.
6. Rekor is public. Submitting an entry reveals the commit sha, key id and content hashes. Make it opt in (`--rekor`) and warn for private repositories.
7. Human approval is only as strong as the approver key. The browser generates and keeps the key; the private key never leaves the browser.

## 4. Repository layout

```
lineage/
  PLAN.md
  README.md
  AGENTS.md                      policy and risk rules for this repo itself
  pyproject.toml
  action.yml                     composite GitHub Action
  skills/
    sign-on-commit.md
    verify-chain.md
    render-passport.md
  agents/provenance-officer.md   role definition for the agent
  .lineage/trusted/              signing public keys
  .lineage/approvers/            human approver public keys
  .github/workflows/
  src/lineage/                   modules from section 3.3
  tests/
  examples/
    demo.py                      cross platform end to end demo
    claude-code-hook/
    github-copilot-hook/
    cursor-hook/
    codex-hook/
    hooks/post-commit
    hooks/pre-push
  site/                          Next.js website (Phase 9)
```

## 5. Phases

Work one phase at a time. Run `pytest -q` after each phase. Commit one task at a time.

### Phase 0: Project setup

1. [ ] Create the repo, `pyproject.toml` (setuptools, src layout, console script `lineage = lineage.cli:entrypoint`), `.gitignore`, empty modules.
2. [ ] Dependencies: `cryptography`, `segno`. Dev: `pytest`.
3. [ ] CI workflow that runs `pytest -q` on Linux and Windows for Python 3.11 to 3.13.

Done when: `pip install -e ".[dev]"` and `pytest` run with zero tests collected and no errors.

### Phase 1: Crypto and schema

1. [ ] `keys.py`: generate ed25519 key pair (private key file mode 600), load private and public PEM, `keyid()`. Add ECDSA P-256 helpers for approver keys.
2. [ ] `dsse.py`: `pae`, `sign`, `verify`. Verify returns payload, key id and payload type, or raises `DSSEError` with a clear reason (malformed, untrusted key, bad signature).
3. [ ] `predicate.py`: `Predicate` dataclass matching section 3.4, `validate_predicate`, `build_statement`, `statement_bytes` (sorted keys, compact separators), `approval_claim_bytes`.
4. [ ] `approval.py`: verify an ECDSA P-256 signature in IEEE P1363 form over the approval claim. Include a test vector produced by WebCrypto in a browser or Node so the two sides are proven compatible.

Tests to write: sign and verify round trip, tampered payload rejected, untrusted key rejected, PAE bytes match the spec (`DSSEv1 28 application/vnd.in-toto+json 2 {}` for an empty object), invalid predicates rejected, approval signature valid and invalid cases.

Done when: all of the above pass.

### Phase 2: Git storage

1. [ ] `store.py` with a `Repo` class wrapping `git -C <path>`: `resolve`, `message`, `trailers` (via `git interpret-trailers --parse`), `parents`, `subject`, `author`, `commit_date`, `commits_in_range`, `file_at`, `list_dir`, `changed_paths`, `diff_stats` (lines added, files changed from `git diff --numstat`), `write_attestation`, `read_attestation`, `write_transparency`, `read_transparency`, `list_attested`, `push`, `fetch`.
2. [ ] Attestations are written with `git hash-object -w --stdin` plus `git update-ref refs/attestations/<sha> <blob>`.

Tests to write: write then read an attestation, missing attestation returns None, trailers parsed, `file_at` returns None for missing files, diff stats correct, push to a bare remote carries both ref namespaces.

Done when: tests pass using temporary git repositories.

### Phase 3: Policy, risk and verification

1. [ ] `policy.py`: `Policy` dataclass, `from_text` parsing the fenced TOML block including `[risk]`, reject unknown keys, `is_ai_commit`, `classify_risk(changed_paths, lines_added)`, `evaluate`.
2. [ ] `verify.py`: `load_config(repo, ref, extra_keys)` reads policy, trusted keys and approver keys from a git ref or the working tree. `verify_commit` runs the checks in section 3.5 and returns a `Report`.

Tests to write:

1. Attested commit verifies.
2. Unattested AI commit fails when required.
3. Attestation copied to another commit fails `subject matches commit`.
4. Signature from an untrusted key fails.
5. Changing a skill file after attestation fails the hash check.
6. Lying about `linesAdded` fails `scope matches diff`.
7. High risk without a valid approval signature fails, with a valid one passes.
8. An approval signature from an untrusted approver key fails.
9. Recorded risk lower than the computed risk fails.
10. Disallowed model fails.
11. A pull request that weakens AGENTS.md cannot change the policy when `--policy-from <base>` is used.
12. `Co-Authored-By` trailer flags a commit as AI.

Done when: every test above passes.

### Phase 4: CLI

Commands, all in `cli.py`, each testable through `main(argv)`:

1. [ ] `keygen [--export-trust]`
2. [ ] `attest [commit] --model --provider --mode --authorship human-only|ai-assisted|ai-autonomous --skill (repeatable) --agents-md --prompt or --prompt-file --ai-output FILE --approval FILE --key`. Compute scope and risk from git, hash skills and AGENTS.md from the committed blob, compute human share when `--ai-output` is given. `--approval` takes the approval JSON produced by a human (browser or `lineage approve`).
3. [ ] `approve [commit] --key approver.pem` creates the approval claim signature for CLI users, printing approval JSON. The browser flow in the website produces the same JSON.
4. [ ] `classify [commit]` prints the computed risk class and why.
5. [ ] `verify [commit] [--json] [--policy-from] [--trusted]`
6. [ ] `check <range> [--json] [--passports-dir] [--policy-from]`, exit 1 when any commit blocks.
7. [ ] `passport [commit] --out --url`
8. [ ] `export [commit] --repo-name owner/name --out bundle.json`
9. [ ] `sync push|fetch [--remote]`
10. [ ] `keys list` and `keys trust <pem>`

Exit codes: 0 success, 1 verification blocked, 2 usage or runtime error.

Done when: `examples/demo.py` runs the full story on Windows and Linux: unattested AI commit blocked, high risk without approval fails, with approval passes, passport written.

### Phase 5: Code Passport (standalone HTML)

1. [ ] `passport.py` renders one self contained page: no external requests, inline CSS, inline SVG QR code from `segno`.
2. [ ] Header card: short sha, status badge, author, model, authorship kind, human share, policy result, transparency log status, predicate type.
3. [ ] Sections: plain language summary, chain of custody timeline mapped to the six checkpoints, commit details, full check list.
4. [ ] Escape every value. Support light and dark mode. Works at 360px width.
5. [ ] Deterministic `summary(report)` sentence generator.
6. [ ] When a Rekor entry exists, link to `https://search.sigstore.dev` for that entry.

Tests to write: renders for verified and unattested reports, output contains model id and approver, HTML special characters are escaped.

Done when: opening the page in a browser looks clean in light and dark mode.

### Phase 6: Transparency log (Rekor)

1. [ ] `transparency.py`: submit a DSSE envelope to Rekor and store the sidecar at `refs/transparency/<sha>`. Read the current Rekor and `sigstore` documentation first, the entry types and API versions have changed.
2. [ ] Verify the inclusion proof offline from the stored sidecar, and optionally re query the log online (`verify --online`).
3. [ ] CLI flag `attest --rekor` and policy key `require_transparency_log`.
4. [ ] Tests that mock the log client. Mark any test that needs the network so it can be skipped.

Done when: an attested commit has a sidecar, `verify` reports `transparency log entry` ok, and tampering with the sidecar makes it fail.

### Phase 7: Agent integration and Provenance Officer

1. [ ] `mcp_server.py` using the MCP Python SDK (`FastMCP`, stdio). Read the current SDK documentation first. Tools:
   * `attest_commit(commit, model, provider, mode, authorship, skills, prompt, approval)`
   * `verify_chain(range)`
   * `render_passport(commit, out_path)`
   * `classify_risk(commit)`
   Add console script `lineage-mcp` and an optional dependency group `mcp`.
2. [ ] Three agent skills in `skills/`: `sign-on-commit.md` (attest right after committing), `verify-chain.md` (run `check` before opening a pull request), `render-passport.md` (produce passport data for a commit). Each is hashed into every attestation.
3. [ ] `agents/provenance-officer.md`: the role the agent runs under. Required behavior: read AGENTS.md for risk rules, classify the commit, stop and ask for human approval on HIGH risk, compute SHA 256 hashes, call the MCP tools, and refuse to push unsigned commits. Target Claude Code, GitHub Copilot, Cursor, and Codex.
4. [ ] `examples/hooks/pre-push`: reads the refs being pushed, runs `lineage check` on the new commits, exits 1 if any AI commit is unattested. This enforces "refuses to push unsigned commits".
5. [ ] `examples/hooks/post-commit` and agent integration examples in `examples/claude-code-hook/`, `examples/github-copilot-hook/`, `examples/cursor-hook/`, and `examples/codex-hook/`. Read the current docs for each tool's exact hook/rule format before implementing.
6. [ ] Read defaults from environment variables (`LINEAGE_MODEL`, `LINEAGE_MODE`, `LINEAGE_AUTHORSHIP`) so hooks need no flags.

Done when: in a fresh repo, an agent session that commits code ends with a verified attestation without the user typing any lineage command, a HIGH risk commit waits for approval, and an unsigned push is refused.

### Phase 8: GitHub Action and bundle export

1. [ ] `action.yml`: composite action that installs the package, fetches `refs/attestations/*` and `refs/transparency/*`, runs `lineage check <base>..HEAD --policy-from <base> --passports-dir passports`, uploads the passports as an artifact.
2. [ ] Workflow `.github/workflows/lineage.yml` using the action on pull requests with `fetch-depth: 0`.
3. [ ] `export.py` builds the bundle from section 3.4. CI writes one bundle per attested commit to `bundles/<sha>.json` and publishes them where the website can fetch them.
4. [ ] Document the bootstrap: the base branch must already contain `.lineage/trusted/<key>.pem` before the first protected pull request.

Done when: on a real test repository, a PR with an unattested AI commit fails the check, and after attesting and pushing refs it passes.

### Phase 9: Website

Next.js App Router, TypeScript, deployed on Vercel. Pages are static except the demo routes.

Pages:

| Route | Purpose |
| --- | --- |
| `/` | Landing page: the problem, the six checkpoints, a sample passport card, install command, link to GitHub |
| `/demo` | Interactive demo (below) |
| `/verify` | Paste or upload a bundle JSON, or an envelope plus public key. Verifies in the browser and shows the passport |
| `/p/?src=<url>` | Passport viewer. Fetches a bundle from `src`, verifies it client side, renders the passport. QR codes from the CLI point here |
| `/docs` | Quick start, policy reference, bundle format, threat model, FAQ |

Tasks:

1. [ ] Scaffold with Next.js and TypeScript, a small design system with light and dark themes. Pick a distinct visual direction and avoid template defaults.
2. [ ] `site/lib/verify.ts`: DSSE PAE, base64, Ed25519 verification with WebCrypto (fallback `@noble/ed25519`), key id computed like Python, PEM SubjectPublicKeyInfo parsing.
3. [ ] `site/lib/checks.ts`: re implement checks 2, 3, 4 and 7 from section 3.5 in the browser. Show the other checks from the bundle's `report`, labelled "reported by CLI, not re verified here".
4. [ ] Passport component mirroring the Python page, including the six checkpoint timeline and a Rekor link.
5. [ ] Shared test vectors: write `tests/vectors.json` from Python (signed envelopes, one tampered, approval signatures) and make the site unit tests (Vitest) verify the same vectors.
6. [ ] Landing page with an explainer of the six checkpoints. Source every statistic and verify the claims before publishing. The EU AI Act Article 50 date that the original Pedigree deck cited (August 2, 2026) has already passed, so check the current legal status before making any compliance claim.
7. [ ] Accessibility and performance pass: keyboard navigation, contrast, no layout shift, Lighthouse above 90.

#### Interactive demo (`/demo`)

Three authorship scenarios:

1. Human only: the visitor types code. No approval needed. A `human-only` attestation is signed.
2. AI assisted: a model generates code, the visitor edits it, then approves in the browser. Human share is computed from the diff between the generated and final text.
3. AI autonomous: a model writes everything and the visitor approves. Model identity is recorded.

Flow: choose a scenario, choose a model, enter a prompt, generate, review and optionally edit, approve, commit, view the passport.

Implementation:

1. [ ] Model picker backed by OpenRouter. Fetch the current model list from the OpenRouter API and offer a curated set of about six from different providers. Do not hardcode model ids from the old deck, they go out of date.
2. [ ] `POST /api/generate`: server route that calls OpenRouter with the visitor's prompt. The API key is a server environment variable. Cap prompt length, cap output tokens, rate limit per IP.
3. [ ] Browser approval: generate an ECDSA P-256 key pair with WebCrypto on first use (non extractable private key stored in IndexedDB), sign the approval claim, send only the signature and public key to the server.
4. [ ] `POST /api/commit`: server route that commits the code to a dedicated public demo repository through the GitHub REST API, with the `AI-Assisted: true` trailer, then builds the predicate and signs it with a demo ed25519 key held in a server secret, then optionally logs it to Rekor. The demo repository lists the demo public key and the visitor's approver key so verification passes. Abuse controls: rate limit, size cap, content moderation on the prompt, no secrets in logs.
5. [ ] After commit, redirect to `/p/?src=<bundle url>` so the visitor sees the verified passport and can run the verification themselves.
6. [ ] State clearly on the page that the demo signs with a demo key and publishes commits to a public repository.

Done when: a visitor can complete each of the three scenarios, the resulting passport shows "Verified" after the browser recomputes the signatures, and changing one byte of the bundle makes the page show a failure.

### Phase 10: Stretch

1. [ ] Multiple attestations per commit (agent record plus a later human approval record).
2. [ ] Sigstore keyless signing behind a signer interface, with trusted identities in policy. Read the current `sigstore` docs first.
3. [ ] Natural language summaries from an LLM behind a `Summarizer` interface. Send only structured fields, never code or prompts. Provider is configurable (for example watsonx Granite, Anthropic or Groq). Default stays the deterministic summary.
4. [ ] Key revocation list and `lineage audit --since <date>` coverage report.
5. [ ] PR comment from CI listing each commit's status with a passport link.
6. [ ] Publish to PyPI with a release workflow.

## 6. Working rules for the agent

1. Respect the module boundaries in section 3.3.
2. Python 3.11 or newer, typed, small functions.
3. Windows must work: use `pathlib`, forward slashes in stored paths, no shell scripts in tests.
4. Changing a format in section 3.4 means bumping the predicate type or staying backward compatible, and updating this file.
5. If a library API is uncertain (MCP SDK, Sigstore and Rekor, Claude Code hooks, WebCrypto Ed25519 support, OpenRouter), read the current documentation first. Do not guess signatures.
6. Run `pytest -q` and the site tests before every commit.
7. Secrets (OpenRouter key, GitHub token, demo signing key) live only in environment variables and are never committed or logged.

## 7. CLI reference

```
lineage keygen [--export-trust]
lineage attest [commit] --model ID --mode SLUG --authorship KIND --skill PATH [--ai-output FILE] [--approval FILE] [--rekor]
lineage approve [commit] --key approver.pem
lineage classify [commit]
lineage verify [commit] [--json] [--policy-from REF] [--online]
lineage check RANGE --policy-from BASE [--passports-dir DIR]
lineage passport [commit] --out FILE [--url QR_TARGET]
lineage export [commit] --repo-name OWNER/NAME --out FILE
lineage sync push|fetch
```

## 8. Open questions for the owner

1. Agent targets for Phase 7: **Decided** — Claude Code, GitHub Copilot, Cursor, and Codex.
2. Rekor in `/demo`: **Decided** — Off by default, controlled by a clear checkbox and server env flag (`LINEAGE_DEMO_ENABLE_REKOR=false`) so it can be toggled on for recordings, judged demos, or trusted sessions without polluting the public Rekor log.
3. Demo model providers & funding: **Decided** — **\$0 budget.** Use only free-tier models via server-side API keys: `OPENROUTER_API_KEY` (filtered strictly to `:free` models on OpenRouter) and `GROQ_API_KEY` (Groq free tier). No paid models or billing enabled; keep prompt/output token caps and per-IP rate limiting so free quotas last. Hosting, CI, GitHub demo repo, and Rekor all stay on free tiers.

## 9. Coverage of the Pedigree deck

Every feature in the Pedigree pitch deck and where this plan covers it.

| Deck feature | Plan location |
| --- | --- |
| Signed attestation per AI commit, C2PA for code | Sections 1, 3.4, Phase 1 to 4 |
| in toto Statement v1 and DSSE envelope, ed25519 | Section 3.4, Phase 1 |
| Rekor transparency log and search.sigstore.dev link | Section 3.4 and 3.5 (check 8), Phase 5 and 6 |
| Six checkpoint pipeline | Section 3.1 |
| Predicate fields: authorship kind, human approver, agent model, scope risk and lines added | Section 3.4 |
| Human share percent | Section 3.4, Phase 4 |
| Prompt hash (SHA 256) | Section 3.4 |
| Human approval signed with WebCrypto ECDSA in the browser | Section 3.4, Phase 1 (`approval.py`), Phase 9 demo |
| Code Passport card: author, model, human share, policy, log status, predicate type | Phase 5 |
| Passport with QR code and verification in seconds | Phase 5, Phase 9 |
| Three authorship scenarios (human only, AI assisted, AI autonomous) | Section 3.4, Phase 9 demo |
| Interactive demo with six models via OpenRouter | Phase 9 demo |
| Real GitHub API commits to a public repo | Phase 9 demo |
| Provenance Officer mode (risk from AGENTS.md, HIGH risk approval gate, hashes, MCP, refuses unsigned pushes) | Section 3.4 risk rules, Phase 3, Phase 7 |
| Three skills: sign on commit, verify chain, render passport | Phase 7 |
| FastMCP server over stdio with attest, verify and render tools | Phase 7 |
| CI verification that blocks merges | Phase 3, Phase 8 |
| Natural language summaries (Granite) | Phase 10, provider configurable |
| Next.js on Vercel | Section 2, Phase 9 |
| EU AI Act Article 50 framing | Phase 9 task 6, with a warning to verify the current status |

Deliberately left out: IBM Bob specific tooling, the 14 exported Bob sessions, watsonx as a requirement, and the deck's statistics until they are sourced again.
