export interface CheckpointItem {
  number: number;
  title: string;
  state: "ok" | "fail" | "pending";
  detail: string;
}

const DEFAULT_CHECKPOINTS: CheckpointItem[] = [
  { number: 1, title: "Code written", state: "ok", detail: "Human or AI writes and commits code in git." },
  { number: 2, title: "Detect", state: "ok", detail: "Provenance Officer flags AI trailers and classifies risk from AGENTS.md." },
  { number: 3, title: "Predicate built", state: "ok", detail: "Assembles model, scope diff, human share, and SHA-256 governance hashes." },
  { number: 4, title: "DSSE signed", state: "ok", detail: "in-toto Statement wrapped in a DSSE envelope signed with Ed25519." },
  { number: 5, title: "Rekor logged", state: "pending", detail: "Optional anchoring in Sigstore Rekor for tamper-evident timestamps." },
  { number: 6, title: "Passport ready", state: "ok", detail: "Anyone can open and re-verify the Code Passport offline or in browser." },
];

/** Six-checkpoint chain of custody timeline component. */
export function CheckpointTimeline({ items = DEFAULT_CHECKPOINTS }: { items?: CheckpointItem[] }) {
  return (
    <ol className="timeline">
      {items.map((item) => (
        <li key={item.number} className={`cp-item cp-${item.state}`}>
          <span className="cp-num" aria-hidden="true">
            {item.number}
          </span>
          <div>
            <strong>{item.title}</strong>
            <div className="muted" style={{ fontSize: 13 }}>
              {item.detail}
            </div>
          </div>
        </li>
      ))}
    </ol>
  );
}
