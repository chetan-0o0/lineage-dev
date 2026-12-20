import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { verifyBundle } from "@/lib/checks";
import type { DSSEEnvelope, PassportBundle } from "@/lib/types";
import {
  approvalClaimBytes,
  computeEd25519KeyIdFromPem,
  computeP256KeyIdFromSpkiB64,
  pae,
  verifyApprovalSignature,
  verifyDSSE,
} from "@/lib/verify";

interface VectorsFile {
  dsseValid: Array<{
    name: string;
    commitSha: string;
    keyid: string;
    publicKeyPem: string;
    envelope: DSSEEnvelope;
  }>;
  dsseTampered: Array<{
    name: string;
    commitSha: string;
    keyid: string;
    publicKeyPem: string;
    envelope: DSSEEnvelope;
  }>;
  approvalValid: Array<{
    name: string;
    claim: {
      v: number;
      commit: string;
      model: string;
      riskClass: "low" | "medium" | "high";
      linesAdded: number;
      promptSha256: string | null;
    };
    claimCanonical: string;
    keyid: string;
    publicKeySpkiB64: string;
    signatureP1363B64: string;
  }>;
  approvalInvalid: Array<{
    name: string;
    claim: {
      v: number;
      commit: string;
      model: string;
      riskClass: "low" | "medium" | "high";
      linesAdded: number;
      promptSha256: string | null;
    };
    keyid: string;
    publicKeySpkiB64: string;
    signatureP1363B64: string;
  }>;
}

const vectorsPath = path.resolve(__dirname, "../../tests/vectors.json");
const vectors: VectorsFile = JSON.parse(fs.readFileSync(vectorsPath, "utf-8"));

describe("shared provenance vectors", () => {
  it("computes exact DSSEv1 PAE bytes", () => {
    const out = pae("application/vnd.in-toto+json", new TextEncoder().encode("{}"));
    expect(new TextDecoder().decode(out)).toBe("DSSEv1 28 application/vnd.in-toto+json 2 {}");
  });

  it("verifies valid DSSE envelopes from tests/vectors.json", async () => {
    expect(vectors.dsseValid.length).toBeGreaterThan(0);
    for (const vec of vectors.dsseValid) {
      const derivedId = await computeEd25519KeyIdFromPem(vec.publicKeyPem);
      expect(derivedId).toBe(vec.keyid);
      const res = await verifyDSSE(vec.envelope, [{ keyid: vec.keyid, pem: vec.publicKeyPem }]);
      expect(res.keyid).toBe(vec.keyid);
      expect(res.payloadType).toBe("application/vnd.in-toto+json");
    }
  });

  it("rejects tampered DSSE envelopes from tests/vectors.json", async () => {
    expect(vectors.dsseTampered.length).toBeGreaterThan(0);
    for (const vec of vectors.dsseTampered) {
      await expect(
        verifyDSSE(vec.envelope, [{ keyid: vec.keyid, pem: vec.publicKeyPem }]),
      ).rejects.toThrow(/bad signature/i);
    }
  });

  it("verifies valid and rejects invalid ECDSA P-256 approval signatures", async () => {
    expect(vectors.approvalValid.length).toBeGreaterThan(0);
    for (const vec of vectors.approvalValid) {
      const claim = approvalClaimBytes(
        vec.claim.commit,
        vec.claim.model,
        vec.claim.riskClass,
        vec.claim.linesAdded,
        vec.claim.promptSha256,
      );
      expect(new TextDecoder().decode(claim)).toBe(vec.claimCanonical);
      expect(await computeP256KeyIdFromSpkiB64(vec.publicKeySpkiB64)).toBe(vec.keyid);
      expect(
        await verifyApprovalSignature(claim, vec.signatureP1363B64, vec.publicKeySpkiB64),
      ).toBe(true);
    }

    for (const vec of vectors.approvalInvalid) {
      const claim = approvalClaimBytes(
        vec.claim.commit,
        vec.claim.model,
        vec.claim.riskClass,
        vec.claim.linesAdded,
        vec.claim.promptSha256,
      );
      expect(
        await verifyApprovalSignature(claim, vec.signatureP1363B64, vec.publicKeySpkiB64),
      ).toBe(false);
    }
  });

  it("does not trust bundle.report when signature is tampered", async () => {
    const valid = vectors.dsseValid[0];
    const tampered = vectors.dsseTampered[0];
    const goodBundle: PassportBundle = {
      version: 1,
      repo: "owner/lineage",
      commit: {
        sha: valid.commitSha,
        subject: "feat: test",
        author: "Dev <dev@example.com>",
        committedAt: "2026-12-19T12:00:00Z",
      },
      envelope: valid.envelope,
      trustedKeys: [{ keyid: valid.keyid, pem: valid.publicKeyPem }],
      approverKeys: [],
      transparency: null,
      policy: { require_approver_for: ["high"], allowed_models: ["claude-*"] },
      report: {
        status: "verified",
        aiFlagged: true,
        checks: [{ name: "scope matches diff", ok: true, detail: "linesAdded=10, filesChanged=1" }],
      },
    };

    const okRes = await verifyBundle(goodBundle);
    expect(okRes.status).toBe("verified");
    expect(okRes.browserChecksPassed).toBe(true);
    expect(okRes.checks.find((c) => c.name === "scope matches diff")?.browserVerified).toBe(false);
    expect(okRes.checks.find((c) => c.name === "scope matches diff")?.detail).toContain(
      "reported by CLI",
    );

    const badRes = await verifyBundle({ ...goodBundle, envelope: tampered.envelope });
    expect(badRes.status).toBe("failed");
    expect(badRes.browserChecksPassed).toBe(false);
  });
});
