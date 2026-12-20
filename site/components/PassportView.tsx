import { CheckpointTimeline, type CheckpointItem } from "@/components/CheckpointTimeline";
import type { PassportBundle, VerificationResult } from "@/lib/types";

export interface PassportViewProps {
  bundle: PassportBundle;
  verification: VerificationResult;
}

/** Shared Code Passport UI mirroring src/lineage/passport.py with browser re-verification badges. */
export function PassportView({ bundle, verification }: PassportViewProps) {
  const shortSha = bundle.commit.sha.slice(0, 12);
  const pred = verification.statement?.predicate;
  const checkMap = new Map(verification.checks.map((c) => [c.name, c]));

  const statusBadgeClass =
    verification.status === "verified"
      ? "badge-ok"
      : verification.status === "failed"
        ? "badge-fail"
        : "badge-neutral";

  const humanShare = pred?.authorship.humanSharePercent;
  const shareLabel = humanShare === null || humanShare === undefined ? "n/a" : `${humanShare}%`;
  const approver = pred?.authorship.humanApprover;

  const sigOk = checkMap.get("signature valid and key trusted")?.ok ?? false;
  const stmtOk = checkMap.get("statement well formed")?.ok ?? false;
  const subjOk = checkMap.get("subject matches commit")?.ok ?? false;
  const appCheck = checkMap.get("approval signature valid");

  const checkpoints: CheckpointItem[] = [
    {
      number: 1,
      title: "Code written",
      state: "ok",
      detail: `Committed by ${bundle.commit.author || "unknown author"}`,
    },
    {
      number: 2,
      title: "Detect",
      state: "ok",
      detail: `${bundle.report.aiFlagged ? "AI-flagged commit" : "Non-AI commit"}; risk ${pred?.scope.riskClass ?? "unknown"}`,
    },
    {
      number: 3,
      title: "Predicate built",
      state: stmtOk && subjOk ? "ok" : "fail",
      detail: pred
        ? `${pred.authorship.kind} (${shareLabel} human), model ${pred.agent.model.id}`
        : "Statement validation failed",
    },
    {
      number: 4,
      title: "DSSE signed",
      state: sigOk && (appCheck?.ok ?? true) ? "ok" : "fail",
      detail: sigOk
        ? approver?.approved
          ? `Ed25519 verified; human approval ${appCheck?.ok ? "verified" : "invalid"} (${approver.name ?? "approver"})`
          : "Ed25519 DSSE signature re-verified in browser"
        : "DSSE signature invalid or signing key untrusted",
    },
    {
      number: 5,
      title: "Rekor logged",
      state: bundle.transparency ? "ok" : "pending",
      detail: bundle.transparency
        ? `Logged at index #${bundle.transparency.logIndex ?? "?"}`
        : "Not anchored in Rekor (optional)",
    },
    {
      number: 6,
      title: "Passport ready",
      state: verification.status === "verified" ? "ok" : "fail",
      detail:
        verification.status === "verified"
          ? "Browser cryptographic checks passed"
          : "One or more verification checks failed",
    },
  ];

  const passedCount = verification.checks.filter((c) => c.ok).length;

  return (
    <div className="stack">
      <section className="card">
        <p className="eyebrow">Lineage Code Passport · {bundle.repo}</p>
        <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <h1 className="mono" style={{ fontSize: 26, margin: 0 }}>
            {shortSha}
          </h1>
          <span className={`badge ${statusBadgeClass}`}>{verification.status}</span>
          <span className={`badge ${verification.browserChecksPassed ? "badge-ok" : "badge-fail"}`}>
            {verification.browserChecksPassed ? "Crypto re-verified" : "Crypto failed"}
          </span>
        </div>
        <p className="muted" style={{ margin: "8px 0 0" }}>
          {bundle.commit.subject || "No commit subject"}
        </p>

        <div className="meta-grid">
          <div className="meta-cell">
            <div className="meta-label">Author</div>
            <div className="meta-value">{bundle.commit.author || "—"}</div>
          </div>
          <div className="meta-cell">
            <div className="meta-label">Model</div>
            <div className="meta-value mono">{pred?.agent.model.id ?? "—"}</div>
          </div>
          <div className="meta-cell">
            <div className="meta-label">Authorship</div>
            <div className="meta-value">{pred?.authorship.kind ?? "—"}</div>
          </div>
          <div className="meta-cell">
            <div className="meta-label">Human share</div>
            <div className="meta-value">{shareLabel}</div>
          </div>
          <div className="meta-cell">
            <div className="meta-label">Risk class</div>
            <div className="meta-value">{pred?.scope.riskClass ?? "—"}</div>
          </div>
          <div className="meta-cell">
            <div className="meta-label">Transparency log</div>
            <div className="meta-value">
              {verification.rekorUrl ? (
                <a href={verification.rekorUrl} target="_blank" rel="noopener noreferrer">
                  Rekor #{bundle.transparency?.logIndex ?? "entry"}
                </a>
              ) : (
                "Not logged"
              )}
            </div>
          </div>
        </div>
      </section>

      <section className="card">
        <h2>Chain of Custody</h2>
        <CheckpointTimeline items={checkpoints} />
      </section>

      {pred && (
        <section className="card">
          <h2>Commit &amp; Governance Details</h2>
          <dl className="details-dl">
            <dt>Full Commit SHA</dt>
            <dd className="mono">{bundle.commit.sha}</dd>
            <dt>Committed At</dt>
            <dd>{bundle.commit.committedAt || "—"}</dd>
            <dt>Predicate Type</dt>
            <dd className="mono">{verification.statement?.predicateType}</dd>
            <dt>Signer Key ID</dt>
            <dd className="mono">{verification.signerKeyId ?? "—"}</dd>
            <dt>Provider / Mode</dt>
            <dd>
              {pred.agent.model.provider} / <span className="mono">{pred.agent.mode}</span>
            </dd>
            <dt>Scope</dt>
            <dd>
              +{pred.scope.linesAdded} lines across {pred.scope.filesChanged} file(s)
            </dd>
            <dt>Human Approver</dt>
            <dd>
              {approver?.approved
                ? `${approver.name ?? "Recorded"} (${approver.approvedAt ?? "timestamp not set"})`
                : "None"}
            </dd>
            <dt>Prompt SHA-256</dt>
            <dd className="mono">{pred.governance.promptSha256 ?? "—"}</dd>
            <dt>AGENTS.md SHA-256</dt>
            <dd className="mono">{pred.governance.agentsMdSha256 ?? "—"}</dd>
            <dt>Tool</dt>
            <dd className="mono">{pred.tool}</dd>
          </dl>
        </section>
      )}

      <section className="card">
        <h2>
          Verification Checks ({passedCount}/{verification.checks.length} passed)
        </h2>
        <p className="muted" style={{ marginTop: -4, fontSize: 13 }}>
          Checks labelled <strong>browser</strong> are cryptographically recomputed right now in
          your browser. All other checks are shown as reported by the CLI.
        </p>
        <ul className="checks-list">
          {verification.checks.map((c) => (
            <li key={c.name} className="check-row">
              <span className={`badge ${c.ok ? "badge-ok" : "badge-fail"}`}>
                {c.ok ? "PASS" : "FAIL"}
              </span>
              <div className="check-content">
                <div className="check-head">
                  <strong>{c.name}</strong>
                  <span className={`badge ${c.browserVerified ? "badge-ok" : "badge-neutral"}`}>
                    {c.browserVerified ? "browser" : "reported by CLI"}
                  </span>
                </div>
                <span className="muted" style={{ fontSize: 13, wordBreak: "break-word" }}>
                  {c.detail}
                </span>
              </div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
