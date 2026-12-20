"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { signApprovalClaimInBrowser } from "@/lib/approver-key";
import { PassportView } from "@/components/PassportView";
import { verifyBundle } from "@/lib/checks";
import type {
  AuthorshipKind,
  DemoModelOption,
  PassportBundle,
  RiskClass,
  VerificationResult,
} from "@/lib/types";
import { approvalClaimBytes, sha256Hex } from "@/lib/verify";

function computeHumanShare(aiText: string, finalText: string): number {
  const aiSet = new Set(aiText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean));
  const finalLines = finalText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (finalLines.length === 0) return 100;
  const humanCount = finalLines.filter((l) => !aiSet.has(l)).length;
  return Math.round((humanCount / finalLines.length) * 100);
}

/** Interactive demo (`/demo`) — 3 authorship scenarios, free-tier models, browser ECDSA approval. */
export default function DemoPage() {
  const router = useRouter();
  const [scenario, setScenario] = useState<AuthorshipKind>("ai-assisted");
  const [models, setModels] = useState<DemoModelOption[]>([]);
  const [selectedModelKey, setSelectedModelKey] = useState("");
  const [rekorAllowed, setRekorAllowed] = useState(false);
  const [enableRekor, setEnableRekor] = useState(false);

  const [prompt, setPrompt] = useState("Write a TypeScript helper that checks if a string is a valid SHA-256 hex digest.");
  const [generatedCode, setGeneratedCode] = useState("");
  const [finalCode, setFinalCode] = useState("");
  const [approverName, setApproverName] = useState("Demo Reviewer");
  const [riskClass, setRiskClass] = useState<RiskClass>("low");

  const [busyGen, setBusyGen] = useState(false);
  const [busyCommit, setBusyCommit] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resultBundle, setResultBundle] = useState<PassportBundle | null>(null);
  const [resultVerification, setResultVerification] = useState<VerificationResult | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const res = await fetch("/api/models");
        if (!res.ok) return;
        const data = (await res.json()) as {
          models: DemoModelOption[];
          rekorAllowed: boolean;
        };
        setModels(data.models);
        setRekorAllowed(Boolean(data.rekorAllowed));
        if (data.models.length > 0) {
          setSelectedModelKey(`${data.models[0].provider}::${data.models[0].id}`);
        }
      } catch {
        // Leave list empty if offline.
      }
    })();
  }, []);

  const selectedModel = useMemo(
    () => models.find((m) => `${m.provider}::${m.id}` === selectedModelKey) ?? null,
    [models, selectedModelKey],
  );

  const humanSharePercent = useMemo(() => {
    if (scenario === "human-only") return 100;
    if (scenario === "ai-autonomous") return 0;
    if (!generatedCode) return null;
    return computeHumanShare(generatedCode, finalCode);
  }, [scenario, generatedCode, finalCode]);

  async function handleGenerate() {
    if (!selectedModel) return;
    setError(null);
    setBusyGen(true);
    try {
      const res = await fetch("/api/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: selectedModel.provider,
          model: selectedModel.id,
          prompt,
        }),
      });
      const data = (await res.json()) as { code?: string; error?: string };
      if (!res.ok || !data.code) {
        throw new Error(data.error ?? `Generation failed (${res.status})`);
      }
      setGeneratedCode(data.code);
      setFinalCode(data.code);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyGen(false);
    }
  }

  async function handleApproveAndCommit() {
    setError(null);
    setResultBundle(null);
    setResultVerification(null);
    setBusyCommit(true);

    try {
      const promptSha256 = scenario === "human-only" ? null : await sha256Hex(prompt);
      const modelId = scenario === "human-only" ? "human" : (selectedModel?.id ?? "unknown");
      const provider = scenario === "human-only" ? "human" : (selectedModel?.provider ?? "openrouter");

      // Step 1: Create the real GitHub commit first so the approval signature covers the real SHA.
      const createRes = await fetch("/api/commit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "create-commit",
          authorship: scenario,
          modelId,
          provider,
          promptSha256,
          code: finalCode,
          riskClass,
        }),
      });
      const created = (await createRes.json()) as {
        commitSha?: string;
        linesAdded?: number;
        error?: string;
      };
      if (!createRes.ok || !created.commitSha) {
        throw new Error(created.error ?? `Commit step failed (${createRes.status})`);
      }

      const linesAdded = created.linesAdded ?? finalCode.split(/\r?\n/).length;

      let approvalFields: {
        approverPublicKeySpkiB64: string | null;
        approvalSigB64: string | null;
        approvedAt: string | null;
      } = {
        approverPublicKeySpkiB64: null,
        approvalSigB64: null,
        approvedAt: null,
      };

      // Step 2: Browser signs the canonical approval claim containing the real commit SHA.
      if (scenario !== "human-only") {
        const claim = approvalClaimBytes(
          created.commitSha,
          modelId,
          riskClass,
          linesAdded,
          promptSha256,
        );
        const signed = await signApprovalClaimInBrowser(claim);
        approvalFields = {
          approverPublicKeySpkiB64: signed.publicKeySpkiB64,
          approvalSigB64: signed.approvalSigB64,
          approvedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        };
      }

      // Step 3: Attest the commit with the demo Ed25519 key and publish the bundle JSON.
      const res = await fetch("/api/commit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "attest-commit",
          commitSha: created.commitSha,
          authorship: scenario,
          modelId,
          provider,
          promptSha256,
          code: finalCode,
          humanSharePercent,
          riskClass,
          approverName,
          enableRekor: rekorAllowed && enableRekor,
          ...approvalFields,
        }),
      });
      const data = (await res.json()) as {
        bundleUrl?: string | null;
        bundle?: PassportBundle;
        error?: string;
      };
      if (!res.ok || !data.bundle) {
        throw new Error(data.error ?? `Commit failed (${res.status})`);
      }

      if (data.bundleUrl) {
        router.push(`/p/?src=${encodeURIComponent(data.bundleUrl)}`);
        return;
      }

      const verified = await verifyBundle(data.bundle);
      setResultBundle(data.bundle);
      setResultVerification(verified);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyCommit(false);
    }
  }

  return (
    <main className="container container-narrow">
      <div className="stack">
        <div>
          <p className="eyebrow">Interactive Demo · Free-Tier Models</p>
          <h1>Try the Provenance Flow</h1>
          <p className="lead">
            Pick an authorship scenario, generate code with a free-tier model (OpenRouter{" "}
            <code>:free</code> or Groq), approve in your browser with WebCrypto ECDSA P-256, and
            inspect the verified Code Passport.
          </p>
        </div>

        <div className="notice notice-warn">
          <strong>Public demo notice:</strong> Commits are signed with a server-side demo Ed25519
          key and published to a public GitHub demo repository. Never paste secrets or private code.
          Rekor anchoring is <strong>off by default</strong> to avoid polluting the permanent public
          transparency log.
        </div>

        <section className="card stack">
          <div className="field">
            <label>1. Choose authorship scenario</label>
            <div className="step-tabs" role="tablist">
              {(
                [
                  ["human-only", "Human only"],
                  ["ai-assisted", "AI assisted"],
                  ["ai-autonomous", "AI autonomous"],
                ] as Array<[AuthorshipKind, string]>
              ).map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  className={`tab-btn ${scenario === value ? "active" : ""}`}
                  onClick={() => setScenario(value)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {scenario !== "human-only" && (
            <>
              <div className="grid-2">
                <div className="field">
                  <label htmlFor="model-select">2. Free-tier model (OpenRouter :free / Groq)</label>
                  <select
                    id="model-select"
                    value={selectedModelKey}
                    onChange={(e) => setSelectedModelKey(e.target.value)}
                  >
                    {models.map((m) => (
                      <option key={`${m.provider}::${m.id}`} value={`${m.provider}::${m.id}`}>
                        {m.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="risk-select">Risk class</label>
                  <select
                    id="risk-select"
                    value={riskClass}
                    onChange={(e) => setRiskClass(e.target.value as RiskClass)}
                  >
                    <option value="low">low</option>
                    <option value="medium">medium</option>
                    <option value="high">high</option>
                  </select>
                </div>
              </div>

              <div className="field">
                <label htmlFor="prompt-input">3. Prompt (stored as SHA-256 hash only)</label>
                <textarea
                  id="prompt-input"
                  className="code-input"
                  style={{ minHeight: 90 }}
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                />
              </div>

              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busyGen || !selectedModel || !prompt.trim()}
                  onClick={handleGenerate}
                >
                  {busyGen ? "Generating…" : "Generate Code"}
                </button>
              </div>
            </>
          )}

          <div className="field">
            <label htmlFor="code-editor">
              {scenario === "human-only"
                ? "2. Write your code"
                : scenario === "ai-assisted"
                  ? "4. Review & edit code"
                  : "4. Generated code (read-only for autonomous mode)"}{" "}
              {humanSharePercent !== null && (
                <span className="badge badge-neutral" style={{ marginLeft: 6 }}>
                  {humanSharePercent}% human share
                </span>
              )}
            </label>
            <textarea
              id="code-editor"
              className="code-input"
              readOnly={scenario === "ai-autonomous"}
              placeholder="// Your code goes here"
              value={finalCode}
              onChange={(e) => setFinalCode(e.target.value)}
            />
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="approver-name">Approver display name</label>
              <input
                id="approver-name"
                type="text"
                value={approverName}
                onChange={(e) => setApproverName(e.target.value)}
              />
            </div>
            <div className="field" style={{ alignContent: "end" }}>
              <label style={{ display: "flex", gap: 8, alignItems: "center", cursor: rekorAllowed ? "pointer" : "not-allowed" }}>
                <input
                  type="checkbox"
                  checked={enableRekor}
                  disabled={!rekorAllowed}
                  onChange={(e) => setEnableRekor(e.target.checked)}
                />
                <span>
                  Anchor in public Rekor log{" "}
                  <span className="muted" style={{ fontWeight: 400 }}>
                    ({rekorAllowed ? "permanent public entry" : "disabled by server env"})
                  </span>
                </span>
              </label>
            </div>
          </div>

          <div className="btn-row">
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyCommit || !finalCode.trim()}
              onClick={handleApproveAndCommit}
            >
              {busyCommit
                ? "Signing & committing…"
                : scenario === "human-only"
                  ? "Sign & Commit Human Code"
                  : "Approve in Browser & Commit"}
            </button>
          </div>

          {error && (
            <div className="notice notice-fail" role="alert">
              {error}
            </div>
          )}
        </section>

        {resultBundle && resultVerification && (
          <PassportView bundle={resultBundle} verification={resultVerification} />
        )}
      </div>
    </main>
  );
}
