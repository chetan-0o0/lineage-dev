/** Shared TypeScript types matching PLAN.md section 3.4 data formats. */

export type AuthorshipKind = "human-only" | "ai-assisted" | "ai-autonomous";
export type RiskClass = "low" | "medium" | "high";
export type ReportStatus = "verified" | "failed" | "unattested";

export interface Check {
  name: string;
  ok: boolean;
  detail: string;
  /** True when recomputed in the browser; false when shown as reported by CLI. */
  browserVerified?: boolean;
}

export interface DSSEEnvelope {
  payloadType: string;
  payload: string;
  signatures: Array<{ keyid: string; sig: string }>;
}

export interface HumanApprover {
  approved: boolean;
  name: string | null;
  publicKey: string | null;
  approvalSig: string | null;
  approvedAt: string | null;
}

export interface SkillRef {
  path: string;
  sha256: string;
}

export interface Predicate {
  authorship: {
    kind: AuthorshipKind;
    humanSharePercent: number | null;
    humanApprover: HumanApprover;
  };
  agent: {
    model: { id: string; provider: string };
    mode: string;
  };
  governance: {
    skills: SkillRef[];
    agentsMdSha256: string | null;
    promptSha256: string | null;
  };
  scope: {
    riskClass: RiskClass;
    linesAdded: number;
    filesChanged: number;
  };
  createdAt: string;
  tool: string;
}

export interface InTotoStatement {
  _type: string;
  subject: Array<{ name: string; digest: { gitCommit?: string; [k: string]: string | undefined } }>;
  predicateType: string;
  predicate: Predicate;
}

export interface TrustedKeyEntry {
  keyid: string;
  pem: string;
}

export interface ApproverKeyEntry {
  name: string;
  publicKey: string;
}

export interface RekorSidecar {
  logUrl?: string;
  logIndex?: number;
  uuid?: string;
  integratedTime?: number;
  inclusionProof?: Record<string, unknown>;
}

export interface PassportBundle {
  version: number;
  repo: string;
  commit: {
    sha: string;
    subject: string;
    author: string;
    committedAt: string;
  };
  envelope: DSSEEnvelope;
  trustedKeys: TrustedKeyEntry[];
  approverKeys: ApproverKeyEntry[];
  transparency: RekorSidecar | null;
  policy: {
    require_approver_for?: RiskClass[];
    allowed_models?: string[];
  };
  report: {
    status: ReportStatus;
    aiFlagged: boolean;
    checks: Check[];
  };
}

export interface VerificationResult {
  status: ReportStatus;
  checks: Check[];
  browserChecksPassed: boolean;
  statement: InTotoStatement | null;
  signerKeyId: string | null;
  rekorUrl: string | null;
}

export interface DemoModelOption {
  id: string;
  label: string;
  provider: "openrouter" | "groq";
  vendor: string;
  freeTier: true;
}
