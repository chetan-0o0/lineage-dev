/**
 * Browser verification check runner.
 * Re-implements checks 2, 3, 4, and 7 from PLAN.md section 3.5 directly in the
 * browser. Never trusts bundle.report for cryptographic checks.
 * Remaining checks from bundle.report are labelled "reported by CLI".
 */

import type {
  Check,
  InTotoStatement,
  PassportBundle,
  RekorSidecar,
  ReportStatus,
  VerificationResult,
} from "@/lib/types";
import {
  DEFAULT_PAYLOAD_TYPE,
  DSSEVerificationError,
  approvalClaimBytes,
  computeP256KeyIdFromSpkiB64,
  verifyApprovalSignature,
  verifyDSSE,
} from "@/lib/verify";

export const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const PREDICATE_TYPE = "https://lineage.dev/CodeProvenance/v1";

export const BROWSER_REVERIFIED_CHECKS = [
  "signature valid and key trusted",
  "statement well formed",
  "subject matches commit",
  "approval signature valid",
] as const;

const AUTHORSHIP_KINDS = new Set(["human-only", "ai-assisted", "ai-autonomous"]);
const RISK_CLASSES = new Set(["low", "medium", "high"]);
const SHA256_RE = /^[0-9a-f]{64}$/;

const textDecoder = new TextDecoder();

function isNonEmptyStr(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

function isOptSha256(v: unknown): boolean {
  return v === null || v === undefined || (typeof v === "string" && SHA256_RE.test(v));
}

function validatePredicateShape(pred: unknown): string | null {
  if (!pred || typeof pred !== "object") return "predicate must be an object";
  const p = pred as Record<string, unknown>;
  for (const field of ["authorship", "agent", "governance", "scope", "createdAt", "tool"]) {
    if (!(field in p)) return `missing predicate field: ${field}`;
  }
  const authorship = p.authorship as Record<string, unknown>;
  if (!authorship || !AUTHORSHIP_KINDS.has(String(authorship.kind))) {
    return `invalid authorship.kind: ${String(authorship?.kind)}`;
  }
  const share = authorship.humanSharePercent;
  if (share !== null && share !== undefined) {
    if (typeof share !== "number" || !Number.isInteger(share) || share < 0 || share > 100) {
      return "invalid authorship.humanSharePercent";
    }
  }
  const approver = authorship.humanApprover as Record<string, unknown>;
  if (!approver || typeof approver.approved !== "boolean") {
    return "invalid authorship.humanApprover.approved";
  }
  if (approver.approved && !isNonEmptyStr(approver.name)) {
    return "approved=true requires humanApprover.name";
  }

  const agent = p.agent as Record<string, unknown>;
  const model = agent?.model as Record<string, unknown>;
  if (!isNonEmptyStr(model?.id) || !isNonEmptyStr(model?.provider) || !isNonEmptyStr(agent?.mode)) {
    return "invalid agent.model or agent.mode";
  }

  const gov = p.governance as Record<string, unknown>;
  if (!gov || !Array.isArray(gov.skills)) return "governance.skills must be an array";
  for (const skill of gov.skills) {
    const s = skill as Record<string, unknown>;
    if (!isNonEmptyStr(s?.path) || String(s.path).includes("\\") || !SHA256_RE.test(String(s?.sha256))) {
      return "invalid entry in governance.skills";
    }
  }
  if (!isOptSha256(gov.agentsMdSha256) || !isOptSha256(gov.promptSha256)) {
    return "invalid governance SHA-256 hash";
  }

  const scope = p.scope as Record<string, unknown>;
  if (!scope || !RISK_CLASSES.has(String(scope.riskClass))) {
    return `invalid scope.riskClass: ${String(scope?.riskClass)}`;
  }
  if (
    typeof scope.linesAdded !== "number" ||
    !Number.isInteger(scope.linesAdded) ||
    scope.linesAdded < 0 ||
    typeof scope.filesChanged !== "number" ||
    !Number.isInteger(scope.filesChanged) ||
    scope.filesChanged < 0
  ) {
    return "invalid scope counts";
  }

  if (!isNonEmptyStr(p.createdAt) || !isNonEmptyStr(p.tool)) {
    return "missing createdAt or tool";
  }
  return null;
}

export function getRekorSearchUrl(transparency: RekorSidecar | null | undefined): string | null {
  if (!transparency) return null;
  if (typeof transparency.logIndex === "number" && Number.isInteger(transparency.logIndex)) {
    return `https://search.sigstore.dev/?logIndex=${transparency.logIndex}`;
  }
  if (typeof transparency.uuid === "string" && transparency.uuid) {
    return `https://search.sigstore.dev/?uuid=${encodeURIComponent(transparency.uuid)}`;
  }
  return null;
}

export async function verifyBundle(bundle: PassportBundle): Promise<VerificationResult> {
  const checks: Check[] = [];
  const rekorUrl = getRekorSearchUrl(bundle.transparency);

  // Check 2: signature valid and key trusted (recomputed in browser)
  let verifiedEnvelope: { payload: Uint8Array; keyid: string; payloadType: string };
  try {
    verifiedEnvelope = await verifyDSSE(bundle.envelope, bundle.trustedKeys ?? []);
    checks.push({
      name: "signature valid and key trusted",
      ok: true,
      detail: `Re-verified in browser — signed by trusted key ${verifiedEnvelope.keyid}`,
      browserVerified: true,
    });
  } catch (err) {
    const detail =
      err instanceof DSSEVerificationError ? err.message : `verification error: ${String(err)}`;
    checks.push({
      name: "signature valid and key trusted",
      ok: false,
      detail,
      browserVerified: true,
    });
    return {
      status: "failed",
      checks: appendCliReportedChecks(checks, bundle),
      browserChecksPassed: false,
      statement: null,
      signerKeyId: null,
      rekorUrl,
    };
  }

  // Check 3: statement well formed (recomputed in browser)
  let statement: InTotoStatement;
  try {
    if (verifiedEnvelope.payloadType !== DEFAULT_PAYLOAD_TYPE) {
      throw new Error(`unexpected payloadType: ${verifiedEnvelope.payloadType}`);
    }
    const parsed = JSON.parse(textDecoder.decode(verifiedEnvelope.payload)) as InTotoStatement;
    if (!parsed || typeof parsed !== "object") throw new Error("statement must be an object");
    if (parsed._type !== STATEMENT_TYPE) throw new Error(`unexpected _type: ${String(parsed._type)}`);
    if (parsed.predicateType !== PREDICATE_TYPE) {
      throw new Error(`unexpected predicateType: ${String(parsed.predicateType)}`);
    }
    if (!Array.isArray(parsed.subject)) throw new Error("subject must be an array");
    const shapeErr = validatePredicateShape(parsed.predicate);
    if (shapeErr) throw new Error(shapeErr);
    statement = parsed;
    checks.push({
      name: "statement well formed",
      ok: true,
      detail: "Re-verified in browser — in-toto Statement v1 and predicate valid",
      browserVerified: true,
    });
  } catch (err) {
    checks.push({
      name: "statement well formed",
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
      browserVerified: true,
    });
    return {
      status: "failed",
      checks: appendCliReportedChecks(checks, bundle),
      browserChecksPassed: false,
      statement: null,
      signerKeyId: verifiedEnvelope.keyid,
      rekorUrl,
    };
  }

  // Check 4: subject matches commit (recomputed in browser)
  const commitSha = bundle.commit?.sha ?? "";
  const subjectShas = statement.subject
    .map((s) => s?.digest?.gitCommit)
    .filter((v): v is string => typeof v === "string");
  const subjectOk = Boolean(commitSha) && subjectShas.includes(commitSha);
  checks.push({
    name: "subject matches commit",
    ok: subjectOk,
    detail: subjectOk
      ? `Re-verified in browser — matches ${commitSha}`
      : `Statement subject [${subjectShas.join(", ")}] does not match commit ${commitSha}`,
    browserVerified: true,
  });

  // Check 7: approval signature valid (recomputed in browser)
  const approver = statement.predicate.authorship.humanApprover;
  if (approver.approved) {
    if (!approver.approvalSig || !approver.publicKey) {
      checks.push({
        name: "approval signature valid",
        ok: false,
        detail: "approved=true but publicKey or approvalSig is missing",
        browserVerified: true,
      });
    } else {
      try {
        const approverKid = await computeP256KeyIdFromSpkiB64(approver.publicKey);
        const trustedKids = new Set<string>();
        for (const entry of bundle.approverKeys ?? []) {
          trustedKids.add(await computeP256KeyIdFromSpkiB64(entry.publicKey));
        }
        if (!trustedKids.has(approverKid)) {
          checks.push({
            name: "approval signature valid",
            ok: false,
            detail: `untrusted approver key: ${approverKid}`,
            browserVerified: true,
          });
        } else {
          const claim = approvalClaimBytes(
            commitSha,
            statement.predicate.agent.model.id,
            statement.predicate.scope.riskClass,
            statement.predicate.scope.linesAdded,
            statement.predicate.governance.promptSha256 ?? null,
          );
          const ok = await verifyApprovalSignature(claim, approver.approvalSig, approver.publicKey);
          checks.push({
            name: "approval signature valid",
            ok,
            detail: ok
              ? `Re-verified in browser — approved by ${approver.name ?? "trusted approver"}`
              : "ECDSA P-256 approval signature verification failed",
            browserVerified: true,
          });
        }
      } catch (err) {
        checks.push({
          name: "approval signature valid",
          ok: false,
          detail: `approval check error: ${err instanceof Error ? err.message : String(err)}`,
          browserVerified: true,
        });
      }
    }
  } else {
    checks.push({
      name: "approval signature valid",
      ok: true,
      detail: "No approval signature claimed",
      browserVerified: true,
    });
  }

  const browserChecksPassed = checks.every((c) => c.ok);
  const allChecks = appendCliReportedChecks(checks, bundle);
  const allPassed = browserChecksPassed && allChecks.every((c) => c.ok);

  const status: ReportStatus = !browserChecksPassed
    ? "failed"
    : allPassed
      ? "verified"
      : bundle.report?.status === "unattested"
        ? "unattested"
        : "failed";

  return {
    status,
    checks: allChecks,
    browserChecksPassed,
    statement,
    signerKeyId: verifiedEnvelope.keyid,
    rekorUrl,
  };
}

function appendCliReportedChecks(browserChecks: Check[], bundle: PassportBundle): Check[] {
  const reverifiedSet = new Set<string>(BROWSER_REVERIFIED_CHECKS);
  const cliChecks = (bundle.report?.checks ?? [])
    .filter((c) => !reverifiedSet.has(c.name))
    .map<Check>((c) => ({
      name: c.name,
      ok: c.ok,
      detail: `${c.detail} (reported by CLI, not re-verified here)`,
      browserVerified: false,
    }));
  return [...browserChecks, ...cliChecks];
}
