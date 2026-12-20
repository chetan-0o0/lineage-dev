/** Documentation (`/docs`) — quick start, policy reference, bundle format, threat model, FAQ. */
export default function DocsPage() {
  return (
    <main className="container container-narrow">
      <div className="stack">
        <div>
          <p className="eyebrow">Documentation</p>
          <h1>Lineage Reference</h1>
          <p className="lead">
            Quick start, policy syntax, passport bundle format, and security boundaries.
          </p>
        </div>

        <section className="card stack">
          <h2>Quick Start</h2>
          <pre>
            <code>{`# 1. Install
pip install lineage-provenance

# 2. Generate signing & approver keys (commit public PEMs only)
lineage keygen --name agent --out-dir ~/.lineage/keys --export-trust
lineage keygen --kind p256 --name maintainer --out-dir ~/.lineage/keys --export-trust

# 3. Attest a commit
lineage attest HEAD \\
  --model claude-sonnet-4 --provider anthropic \\
  --mode provenance-officer --authorship ai-assisted \\
  --skill skills/sign-on-commit.md \\
  --key ~/.lineage/keys/agent_private.pem

# 4. Sync attestation refs & check PR range
lineage sync push
lineage check origin/main..HEAD --policy-from origin/main`}</code>
          </pre>
        </section>

        <section className="card stack">
          <h2>Policy Block (AGENTS.md)</h2>
          <p className="muted" style={{ margin: 0 }}>
            Add a fenced <code>lineage-policy</code> TOML block to <code>AGENTS.md</code>. Unknown
            keys are rejected. In CI, always read policy and keys from the base branch using{" "}
            <code>--policy-from &lt;base&gt;</code>.
          </p>
          <pre>
            <code>{`require_approver_for = ["medium", "high"]
allowed_models = ["claude-*"]
allowed_modes = []
required_skills = ["skills/sign-on-commit.md"]
require_all_commits = false
require_transparency_log = false
ai_coauthor_patterns = ["claude", "copilot", "cursor", "codex"]

[risk]
high_paths = ["auth/**", "infra/**", ".github/**"]
medium_paths = ["src/**"]
high_lines_added = 150
medium_lines_added = 40`}</code>
          </pre>
        </section>

        <section className="card stack">
          <h2>Bundle Format (v1)</h2>
          <p className="muted" style={{ margin: 0 }}>
            Exported by <code>lineage export</code> and consumed by <code>/p/?src=&lt;url&gt;</code>{" "}
            and <code>/verify</code>. The browser never trusts <code>report</code>; it recomputes
            checks 2, 3, 4, and 7 directly using WebCrypto (with <code>@noble/ed25519</code>{" "}
            fallback).
          </p>
          <pre>
            <code>{`{
  "version": 1,
  "repo": "owner/name",
  "commit": { "sha": "...", "subject": "...", "author": "...", "committedAt": "..." },
  "envelope": { "payloadType": "application/vnd.in-toto+json", "payload": "...", "signatures": [...] },
  "trustedKeys": [{ "keyid": "...", "pem": "-----BEGIN PUBLIC KEY-----..." }],
  "approverKeys": [{ "name": "...", "publicKey": "<base64 SPKI>" }],
  "transparency": null,
  "policy": { "require_approver_for": ["high"], "allowed_models": ["claude-*"] },
  "report": { "status": "verified", "aiFlagged": true, "checks": [...] }
}`}</code>
          </pre>
        </section>

        <section className="card stack">
          <h2>Threat Model &amp; Non-Goals</h2>
          <ul style={{ margin: 0, paddingLeft: 20 }}>
            <li>
              <strong>What Lineage proves:</strong> who signed a provenance record, which commit SHA
              it binds to, whether a trusted human approved it, and that it was not altered after
              signing.
            </li>
            <li>
              <strong>What Lineage does not do:</strong> detect AI-written code stylistically, or
              cryptographically prove a signer told the truth about model authorship.
            </li>
            <li>
              <strong>Prompt privacy:</strong> raw prompts are never stored — only their SHA-256
              digest is included in the predicate.
            </li>
            <li>
              <strong>Rekor visibility:</strong> Rekor is a public, permanent log. Anchoring is
              opt-in (<code>--rekor</code>) and off by default in the interactive demo.
            </li>
          </ul>
        </section>

        <section className="card stack">
          <h2>FAQ</h2>
          <div>
            <h3>Why must the base branch be bootstrapped before enabling CI?</h3>
            <p className="muted" style={{ margin: "4px 0 0" }}>
              CI reads <code>AGENTS.md</code> and <code>.lineage/trusted/*.pem</code> from the base
              ref so a pull request cannot edit its own policy or add a rogue signing key.
            </p>
          </div>
          <div>
            <h3>Does Windows line-ending conversion break skill hashes?</h3>
            <p className="muted" style={{ margin: "4px 0 0" }}>
              No. Lineage hashes committed git blobs directly rather than working-tree files, and
              normalizes stored paths to forward slashes.
            </p>
          </div>
        </section>
      </div>
    </main>
  );
}
