import Link from "next/link";
import { CheckpointTimeline } from "@/components/CheckpointTimeline";

/** Landing page (`/`) — problem, six checkpoints, sample passport card, install command. */
export default function HomePage() {
  return (
    <main className="container">
      <section className="hero">
        <div className="stack">
          <div>
            <p className="eyebrow">C2PA for source code</p>
            <h1>Cryptographic provenance for AI-written commits.</h1>
            <p className="lead">
              Lineage attaches a signed in-toto DSSE attestation to every AI-authored commit —
              recording which model wrote it, how much a human changed, what risk it carried, and
              whether a human cryptographically approved it.
            </p>
          </div>
          <div className="btn-row">
            <Link href="/demo" className="btn btn-primary">
              Try Interactive Demo
            </Link>
            <Link href="/verify" className="btn">
              Verify a Bundle
            </Link>
            <Link href="/docs" className="btn">
              Read Docs
            </Link>
          </div>
          <pre aria-label="Install command">
            <code>pip install lineage-provenance{"\n"}lineage keygen --export-trust{"\n"}lineage check origin/main..HEAD --policy-from origin/main</code>
          </pre>
        </div>

        <aside className="card" aria-label="Sample Code Passport">
          <p className="eyebrow">Sample Code Passport</p>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span className="mono" style={{ fontSize: 20, fontWeight: 700 }}>
              2e7aa7178bd2
            </span>
            <span className="badge badge-ok">verified</span>
          </div>
          <p className="muted" style={{ margin: "6px 0 0", fontSize: 13 }}>
            feat: add login validation helper
          </p>
          <div className="meta-grid">
            <div className="meta-cell">
              <div className="meta-label">Authorship</div>
              <div className="meta-value">ai-assisted</div>
            </div>
            <div className="meta-cell">
              <div className="meta-label">Human share</div>
              <div className="meta-value">35%</div>
            </div>
            <div className="meta-cell">
              <div className="meta-label">Risk class</div>
              <div className="meta-value">high</div>
            </div>
            <div className="meta-cell">
              <div className="meta-label">Approval</div>
              <div className="meta-value">ECDSA P-256</div>
            </div>
          </div>
          <p className="muted" style={{ margin: "14px 0 0", fontSize: 12 }}>
            Stored in git at <code className="mono">refs/attestations/&lt;sha&gt;</code>. Verify
            offline with CLI or in the browser without trusting our server.
          </p>
        </aside>
      </section>

      <section className="stack" style={{ marginTop: 12 }}>
        <div>
          <p className="eyebrow">How it works</p>
          <h2>The six checkpoints</h2>
          <p className="muted" style={{ margin: 0 }}>
            Every AI commit travels through the same auditable pipeline from editor to Code
            Passport.
          </p>
        </div>
        <CheckpointTimeline />
      </section>

      <section className="grid-3" style={{ marginTop: 32 }}>
        <div className="card">
          <h3>Zero-trust CI gate</h3>
          <p className="muted" style={{ margin: 0, fontSize: 14 }}>
            Policy and trusted keys live in <code>AGENTS.md</code> and{" "}
            <code>.lineage/trusted/</code>, read from the base ref so pull requests cannot weaken
            their own rules.
          </p>
        </div>
        <div className="card">
          <h3>WebCrypto approvals</h3>
          <p className="muted" style={{ margin: 0, fontSize: 14 }}>
            High-risk commits wait for a human ECDSA P-256 signature. Private keys remain in the
            browser via WebCrypto and IndexedDB.
          </p>
        </div>
        <div className="card">
          <h3>Offline &amp; privacy-first</h3>
          <p className="muted" style={{ margin: 0, fontSize: 14 }}>
            Prompts are stored as SHA-256 hashes only. Anyone with the repo and public keys can
            verify records offline in seconds.
          </p>
        </div>
      </section>
    </main>
  );
}
