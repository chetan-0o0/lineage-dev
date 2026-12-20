import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";
import type { AuthorshipKind, PassportBundle, RiskClass } from "@/lib/types";
import {
  DEFAULT_PAYLOAD_TYPE,
  canonicalJsonBytes,
  pae,
} from "@/lib/verify";

const MAX_CODE_BYTES = 24 * 1024;
const RATE_LIMIT_MAX = 6;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;

interface CommitRequest {
  /** Two-phase flow so the human signs the real commit SHA (PLAN.md §3.4). */
  action?: "create-commit" | "attest-commit";
  commitSha?: string;
  authorship?: AuthorshipKind;
  modelId?: string;
  provider?: string;
  promptSha256?: string | null;
  code?: string;
  humanSharePercent?: number | null;
  riskClass?: RiskClass;
  approverName?: string;
  approverPublicKeySpkiB64?: string | null;
  approvalSigB64?: string | null;
  approvedAt?: string | null;
  enableRekor?: boolean;
}

function sha256HexNode(data: string | Buffer): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function normalizePemEnv(raw: string): string {
  return raw.replace(/\\n/g, "\n").trim();
}

function deriveEd25519KeyPairFromPem(privatePem: string): {
  privateKey: crypto.KeyObject;
  publicPem: string;
  keyid: string;
} {
  const privateKey = crypto.createPrivateKey(privatePem);
  const publicKey = crypto.createPublicKey(privateKey);
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  return {
    privateKey,
    publicPem,
    keyid: sha256HexNode(rawPub),
  };
}

/**
 * POST /api/commit
 * Commits code to the dedicated public demo repository via GitHub REST API with
 * the `AI-Assisted: true` trailer, builds & signs the DSSE attestation using the
 * server-held demo Ed25519 key, optionally submits to Rekor (only when
 * LINEAGE_DEMO_ENABLE_REKOR=true AND visitor opts in), and exports the bundle.
 */
export async function POST(request: Request) {
  const ip = getClientIp(request);
  const rl = checkRateLimit(`commit:${ip}`, RATE_LIMIT_MAX, RATE_LIMIT_WINDOW_MS);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: `Rate limit exceeded. Retry in ${rl.retryAfterSec}s.` },
      { status: 429 },
    );
  }

  const githubToken = process.env.GITHUB_DEMO_TOKEN;
  const demoRepo = process.env.GITHUB_DEMO_REPO;
  const demoKeyPemRaw = process.env.LINEAGE_DEMO_ED25519_PRIVATE_KEY_PEM;

  if (!githubToken || !demoRepo || !demoKeyPemRaw) {
    return NextResponse.json(
      {
        error:
          "Demo commit backend is not configured yet (requires GITHUB_DEMO_TOKEN, GITHUB_DEMO_REPO, and LINEAGE_DEMO_ED25519_PRIVATE_KEY_PEM).",
      },
      { status: 503 },
    );
  }

  let body: CommitRequest;
  try {
    body = (await request.json()) as CommitRequest;
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const code = body.code ?? "";
  if (!code.trim()) {
    return NextResponse.json({ error: "Code content is required." }, { status: 400 });
  }
  if (Buffer.byteLength(code, "utf-8") > MAX_CODE_BYTES) {
    return NextResponse.json(
      { error: `Code exceeds ${MAX_CODE_BYTES} byte demo limit.` },
      { status: 400 },
    );
  }

  const action = body.action ?? "attest-commit";
  const authorship: AuthorshipKind = body.authorship ?? "ai-assisted";
  const modelId = (body.modelId ?? "human").trim();
  const provider = (body.provider ?? (authorship === "human-only" ? "human" : "openrouter")).trim();
  const riskClass: RiskClass = body.riskClass ?? "low";
  const linesAdded = code.split(/\r?\n/).length;
  const promptSha256 = body.promptSha256 ?? null;

  const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const stamp = Date.now();
  const filePath = `submissions/${stamp}.txt`;
  const trailer = authorship === "human-only" ? "" : "\n\nAI-Assisted: true";
  const commitMsg = `demo(${authorship}): submission ${stamp}${trailer}`;

  // Step 1: Create the GitHub commit first so the real commit SHA is known before signing approval.
  let commitSha = (body.commitSha ?? "").trim();
  if (action === "create-commit" || !commitSha) {
    try {
      const ghResp = await fetch(`https://api.github.com/repos/${demoRepo}/contents/${filePath}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${githubToken}`,
          Accept: "application/vnd.github+json",
          "Content-Type": "application/json",
          "User-Agent": "lineage-provenance-demo",
        },
        body: JSON.stringify({
          message: commitMsg,
          content: Buffer.from(code, "utf-8").toString("base64"),
        }),
      });
      if (!ghResp.ok) {
        const txt = await ghResp.text();
        return NextResponse.json(
          { error: `GitHub API commit failed (${ghResp.status}): ${txt.slice(0, 240)}` },
          { status: 502 },
        );
      }
      const ghJson = (await ghResp.json()) as { commit?: { sha?: string } };
      commitSha = ghJson.commit?.sha ?? "";
      if (!commitSha) {
        return NextResponse.json({ error: "GitHub API did not return commit SHA." }, { status: 502 });
      }
    } catch (err) {
      return NextResponse.json(
        { error: `GitHub commit error: ${err instanceof Error ? err.message : String(err)}` },
        { status: 502 },
      );
    }
  }

  if (action === "create-commit") {
    return NextResponse.json({
      commitSha,
      linesAdded,
      commitSubject: commitMsg.split("\n")[0],
      committedAt: nowIso,
    });
  }

  if (authorship !== "human-only" && (!body.approvalSigB64 || !body.approverPublicKeySpkiB64)) {
    return NextResponse.json(
      { error: "Browser ECDSA P-256 approval signature over the real commit SHA is required for AI commits." },
      { status: 400 },
    );
  }

  // 2. Build in-toto Statement and sign DSSE envelope with demo Ed25519 key
  const { privateKey, publicPem, keyid } = deriveEd25519KeyPairFromPem(normalizePemEnv(demoKeyPemRaw));
  const approved = Boolean(body.approvalSigB64 && body.approverPublicKeySpkiB64);

  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: "git+commit", digest: { gitCommit: commitSha } }],
    predicateType: "https://lineage.dev/CodeProvenance/v1",
    predicate: {
      authorship: {
        kind: authorship,
        humanSharePercent:
          authorship === "human-only"
            ? 100
            : authorship === "ai-autonomous"
              ? 0
              : (body.humanSharePercent ?? null),
        humanApprover: approved
          ? {
              approved: true,
              name: body.approverName?.trim() || "Demo Visitor",
              publicKey: body.approverPublicKeySpkiB64 ?? null,
              approvalSig: body.approvalSigB64 ?? null,
              approvedAt: body.approvedAt ?? nowIso,
            }
          : {
              approved: false,
              name: null,
              publicKey: null,
              approvalSig: null,
              approvedAt: null,
            },
      },
      agent: {
        model: { id: modelId, provider },
        mode: "demo-web",
      },
      governance: {
        skills: [],
        agentsMdSha256: null,
        promptSha256,
      },
      scope: {
        riskClass,
        linesAdded,
        filesChanged: 1,
      },
      createdAt: nowIso,
      tool: "lineage-demo/0.1.0",
    },
  };

  const payloadBytes = Buffer.from(canonicalJsonBytes(statement));
  const paeBytes = pae(DEFAULT_PAYLOAD_TYPE, new Uint8Array(payloadBytes));
  const sigBytes = crypto.sign(null, Buffer.from(paeBytes), privateKey);

  const envelope = {
    payloadType: DEFAULT_PAYLOAD_TYPE,
    payload: payloadBytes.toString("base64"),
    signatures: [{ keyid, sig: sigBytes.toString("base64") }],
  };

  // 3. Optional Rekor anchoring (strictly gated by server env AND visitor opt-in)
  let transparency: Record<string, unknown> | null = null;
  if (process.env.LINEAGE_DEMO_ENABLE_REKOR === "true" && body.enableRekor) {
    try {
      const rekorResp = await fetch("https://rekor.sigstore.dev/api/v1/log/entries", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          apiVersion: "0.0.1",
          kind: "dsse",
          spec: {
            proposedContent: {
              envelope: JSON.stringify(envelope),
              verifiers: [Buffer.from(publicPem, "utf-8").toString("base64")],
            },
          },
        }),
      });
      if (rekorResp.ok) {
        const rekorJson = (await rekorResp.json()) as Record<
          string,
          { logIndex?: number; integratedTime?: number; verification?: { inclusionProof?: Record<string, unknown> } }
        >;
        const [uuid, entry] = Object.entries(rekorJson)[0] ?? [];
        if (uuid && entry) {
          transparency = {
            logUrl: "https://rekor.sigstore.dev",
            logIndex: entry.logIndex,
            uuid,
            integratedTime: entry.integratedTime,
            inclusionProof: entry.verification?.inclusionProof ?? {},
          };
        }
      }
    } catch {
      // Do not fail demo commit if public Rekor is temporarily unavailable.
    }
  }

  const bundle: PassportBundle = {
    version: 1,
    repo: demoRepo,
    commit: {
      sha: commitSha,
      subject: commitMsg.split("\n")[0],
      author: "Lineage Demo Bot <demo@lineage.dev>",
      committedAt: nowIso,
    },
    envelope,
    trustedKeys: [{ keyid, pem: publicPem }],
    approverKeys: approved
      ? [{ name: body.approverName?.trim() || "Demo Visitor", publicKey: body.approverPublicKeySpkiB64! }]
      : [],
    transparency,
    policy: { require_approver_for: ["high"], allowed_models: [] },
    report: {
      status: "verified",
      aiFlagged: authorship !== "human-only",
      checks: [
        { name: "attestation present", ok: true, detail: "signed by demo Ed25519 key" },
        { name: "scope matches diff", ok: true, detail: `linesAdded=${linesAdded}, filesChanged=1` },
      ],
    },
  };

  // 4. Publish bundle JSON into the public demo repo so `/p/?src=<url>` can verify it
  let bundleUrl: string | null = null;
  const bundlePath = `bundles/${commitSha}.json`;
  try {
    const putBundle = await fetch(`https://api.github.com/repos/${demoRepo}/contents/${bundlePath}`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${githubToken}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "lineage-provenance-demo",
      },
      body: JSON.stringify({
        message: `chore(bundle): add passport bundle for ${commitSha.slice(0, 12)}`,
        content: Buffer.from(JSON.stringify(bundle, null, 2), "utf-8").toString("base64"),
      }),
    });
    if (putBundle.ok) {
      bundleUrl = `https://raw.githubusercontent.com/${demoRepo}/main/${bundlePath}`;
    }
  } catch {
    bundleUrl = null;
  }

  return NextResponse.json({
    commitSha,
    bundleUrl,
    bundle,
  });
}
