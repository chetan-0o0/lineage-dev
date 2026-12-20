"use client";

import { useState, type ChangeEvent } from "react";
import { PassportView } from "@/components/PassportView";
import { verifyBundle } from "@/lib/checks";
import type { DSSEEnvelope, PassportBundle, VerificationResult } from "@/lib/types";
import { computeEd25519KeyIdFromPem, verifyDSSE } from "@/lib/verify";

type Mode = "bundle" | "envelope";

/** Browser-side verifier (`/verify`) — paste or upload bundle JSON or envelope + public key. */
export default function VerifyPage() {
  const [mode, setMode] = useState<Mode>("bundle");
  const [bundleText, setBundleText] = useState("");
  const [envelopeText, setEnvelopeText] = useState("");
  const [publicKeyPem, setPublicKeyPem] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [verifiedBundle, setVerifiedBundle] = useState<PassportBundle | null>(null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [envelopeMessage, setEnvelopeMessage] = useState<string | null>(null);

  async function handleVerifyBundle(raw: string) {
    setError(null);
    setEnvelopeMessage(null);
    setBusy(true);
    try {
      const parsed = JSON.parse(raw) as PassportBundle;
      const result = await verifyBundle(parsed);
      setVerifiedBundle(parsed);
      setVerification(result);
    } catch (err) {
      setVerifiedBundle(null);
      setVerification(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyEnvelope() {
    setError(null);
    setVerifiedBundle(null);
    setVerification(null);
    setEnvelopeMessage(null);
    setBusy(true);
    try {
      const env = JSON.parse(envelopeText) as DSSEEnvelope;
      const kid = await computeEd25519KeyIdFromPem(publicKeyPem);
      const res = await verifyDSSE(env, [{ keyid: kid, pem: publicKeyPem }]);
      const decoded = new TextDecoder().decode(res.payload);
      setEnvelopeMessage(
        `Valid DSSE signature.\nKey ID: ${res.keyid}\nPayload type: ${res.payloadType}\n\n${decoded}`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleFileUpload(ev: ChangeEvent<HTMLInputElement>) {
    const file = ev.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setBundleText(text);
    await handleVerifyBundle(text);
  }

  return (
    <main className="container container-narrow">
      <div className="stack">
        <div>
          <p className="eyebrow">Offline Browser Verifier</p>
          <h1>Verify a Passport Bundle</h1>
          <p className="lead">
            Nothing leaves your browser. Signatures are recomputed locally with WebCrypto (and{" "}
            <code>@noble/ed25519</code> fallback).
          </p>
        </div>

        <div className="card stack">
          <div className="step-tabs" role="tablist">
            <button
              type="button"
              className={`tab-btn ${mode === "bundle" ? "active" : ""}`}
              onClick={() => setMode("bundle")}
            >
              Passport Bundle JSON
            </button>
            <button
              type="button"
              className={`tab-btn ${mode === "envelope" ? "active" : ""}`}
              onClick={() => setMode("envelope")}
            >
              DSSE Envelope + Public Key
            </button>
          </div>

          {mode === "bundle" ? (
            <div className="stack">
              <div className="field">
                <label htmlFor="bundle-file">Upload bundle JSON file</label>
                <input id="bundle-file" type="file" accept="application/json,.json" onChange={handleFileUpload} />
              </div>
              <div className="field">
                <label htmlFor="bundle-json">Or paste bundle JSON</label>
                <textarea
                  id="bundle-json"
                  className="code-input"
                  placeholder='{"version": 1, "repo": "owner/name", ...}'
                  value={bundleText}
                  onChange={(e) => setBundleText(e.target.value)}
                />
              </div>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy || !bundleText.trim()}
                  onClick={() => handleVerifyBundle(bundleText)}
                >
                  {busy ? "Verifying…" : "Verify Bundle"}
                </button>
              </div>
            </div>
          ) : (
            <div className="stack">
              <div className="field">
                <label htmlFor="env-json">DSSE Envelope JSON</label>
                <textarea
                  id="env-json"
                  className="code-input"
                  placeholder='{"payloadType": "application/vnd.in-toto+json", "payload": "...", "signatures": [...]}'
                  value={envelopeText}
                  onChange={(e) => setEnvelopeText(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="pub-pem">Trusted Ed25519 Public Key (PEM)</label>
                <textarea
                  id="pub-pem"
                  className="code-input"
                  style={{ minHeight: 110 }}
                  placeholder="-----BEGIN PUBLIC KEY-----"
                  value={publicKeyPem}
                  onChange={(e) => setPublicKeyPem(e.target.value)}
                />
              </div>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy || !envelopeText.trim() || !publicKeyPem.trim()}
                  onClick={handleVerifyEnvelope}
                >
                  {busy ? "Verifying…" : "Verify Signature"}
                </button>
              </div>
            </div>
          )}

          {error && (
            <div className="notice notice-fail" role="alert">
              Verification error: {error}
            </div>
          )}
          {envelopeMessage && (
            <pre className="notice-ok" style={{ whiteSpace: "pre-wrap" }}>
              {envelopeMessage}
            </pre>
          )}
        </div>

        {verifiedBundle && verification && (
          <PassportView bundle={verifiedBundle} verification={verification} />
        )}
      </div>
    </main>
  );
}
