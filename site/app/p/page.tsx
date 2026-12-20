"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { PassportView } from "@/components/PassportView";
import { verifyBundle } from "@/lib/checks";
import type { PassportBundle, VerificationResult } from "@/lib/types";

function PassportViewerInner() {
  const params = useSearchParams();
  const src = params.get("src");

  const [bundle, setBundle] = useState<PassportBundle | null>(null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(Boolean(src));

  useEffect(() => {
    let cancelled = false;
    async function load() {
      if (!src) {
        setLoading(false);
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(src, { cache: "no-store" });
        if (!res.ok) {
          throw new Error(`Failed to fetch bundle (HTTP ${res.status})`);
        }
        const data = (await res.json()) as PassportBundle;
        const result = await verifyBundle(data);
        if (!cancelled) {
          setBundle(data);
          setVerification(result);
        }
      } catch (err) {
        if (!cancelled) {
          setBundle(null);
          setVerification(null);
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, [src]);

  if (!src) {
    return (
      <div className="card stack">
        <h1>Code Passport Viewer</h1>
        <p className="muted" style={{ margin: 0 }}>
          Pass a bundle URL via <code>?src=&lt;url&gt;</code>, or paste/upload a bundle directly in
          the verifier.
        </p>
        <div className="btn-row">
          <Link href="/verify" className="btn btn-primary">
            Open Verifier
          </Link>
        </div>
      </div>
    );
  }

  if (loading) {
    return <div className="card">Fetching bundle and re-verifying signatures in browser…</div>;
  }

  if (error) {
    return (
      <div className="card stack">
        <h1>Verification Failed</h1>
        <div className="notice notice-fail" role="alert">
          {error}
        </div>
        <div className="btn-row">
          <Link href="/verify" className="btn">
            Paste Bundle Manually
          </Link>
        </div>
      </div>
    );
  }

  if (!bundle || !verification) return null;

  return <PassportView bundle={bundle} verification={verification} />;
}

/** Passport viewer (`/p/?src=<bundle url>`) — fetches bundle, verifies client side. */
export default function PassportViewerPage() {
  return (
    <main className="container container-narrow">
      <Suspense fallback={<div className="card">Loading passport viewer…</div>}>
        <PassportViewerInner />
      </Suspense>
    </main>
  );
}
