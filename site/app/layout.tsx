import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Lineage — Provenance for AI-Written Code",
  description:
    "Cryptographic attestations, policy gates, and browser-verifiable Code Passports for AI-authored commits.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="site-shell">
          <header className="nav-bar">
            <div className="nav-inner">
              <Link href="/" className="brand">
                <span className="brand-mark">L</span>
                <span>Lineage</span>
              </Link>
              <nav className="nav-links" aria-label="Primary">
                <Link href="/verify">Verify</Link>
                <Link href="/docs">Docs</Link>
                <Link href="/demo" className="nav-cta">
                  Try Demo
                </Link>
              </nav>
            </div>
          </header>
          <div style={{ flex: 1 }}>{children}</div>
          <footer className="site-footer">
            Lineage — C2PA for source code. Signatures are verified directly in your browser using
            WebCrypto.
          </footer>
        </div>
      </body>
    </html>
  );
}
