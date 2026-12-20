"""Standalone HTML Code Passport renderer.

Produces one self-contained HTML page with no external requests, inline CSS,
escaped values, light/dark mode support, an inline SVG QR code via ``segno``,
and the six-checkpoint chain of custody timeline.
"""

from __future__ import annotations

import html
from typing import Any
from urllib.parse import quote

import segno

from lineage.predicate import PREDICATE_TYPE
from lineage.verify import (
    CHECK_APPROVAL_SIGNATURE,
    CHECK_ATTESTATION_PRESENT,
    CHECK_POLICY_APPROVAL,
    CHECK_POLICY_MODE,
    CHECK_POLICY_MODEL,
    CHECK_POLICY_RISK,
    CHECK_POLICY_SKILLS,
    CHECK_SIGNATURE_VALID,
    CHECK_STATEMENT_WELL_FORMED,
    CHECK_SUBJECT_MATCHES_COMMIT,
    CHECK_TRANSPARENCY_LOG,
    Report,
)


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _check_map(report: Report) -> dict[str, bool]:
    return {check.name: check.ok for check in report.checks}


def _extract_fields(report: Report) -> dict[str, Any]:
    pred = report.predicate or {}
    authorship = pred.get("authorship", {}) if isinstance(pred, dict) else {}
    approver = authorship.get("humanApprover", {}) if isinstance(authorship, dict) else {}
    agent = pred.get("agent", {}) if isinstance(pred, dict) else {}
    model = agent.get("model", {}) if isinstance(agent, dict) else {}
    governance = pred.get("governance", {}) if isinstance(pred, dict) else {}
    scope = pred.get("scope", {}) if isinstance(pred, dict) else {}

    human_share = authorship.get("humanSharePercent")
    share_display = f"{human_share}%" if human_share is not None else "n/a"

    return {
        "kind": authorship.get("kind") or "unattested",
        "human_share": human_share,
        "human_share_display": share_display,
        "approved": bool(approver.get("approved")),
        "approver_name": approver.get("name"),
        "approved_at": approver.get("approvedAt"),
        "model_id": model.get("id") or "—",
        "model_provider": model.get("provider") or "—",
        "mode": agent.get("mode") or "—",
        "risk_class": scope.get("riskClass") or "—",
        "lines_added": scope.get("linesAdded"),
        "files_changed": scope.get("filesChanged"),
        "prompt_sha256": governance.get("promptSha256") or "—",
        "agents_md_sha256": governance.get("agentsMdSha256") or "—",
        "skills": governance.get("skills") or [],
        "created_at": pred.get("createdAt") or "—",
        "tool": pred.get("tool") or "—",
    }


def _rekor_link(transparency: dict[str, Any] | None) -> str | None:
    if not isinstance(transparency, dict):
        return None
    log_index = transparency.get("logIndex")
    if isinstance(log_index, int) and not isinstance(log_index, bool):
        return f"https://search.sigstore.dev/?logIndex={log_index}"
    uuid = transparency.get("uuid")
    if isinstance(uuid, str) and uuid:
        return f"https://search.sigstore.dev/?uuid={quote(uuid, safe='')}"
    return None


def _policy_result(report: Report) -> tuple[str, bool]:
    cmap = _check_map(report)
    policy_names = [
        CHECK_POLICY_MODEL,
        CHECK_POLICY_MODE,
        CHECK_POLICY_RISK,
        CHECK_POLICY_APPROVAL,
        CHECK_POLICY_SKILLS,
    ]
    present = [cmap[name] for name in policy_names if name in cmap]
    if not present:
        return ("Not evaluated", not report.required)
    if all(present):
        return ("Compliant", True)
    return ("Blocked", False)


def _transparency_label(report: Report) -> str:
    if report.transparency:
        idx = report.transparency.get("logIndex")
        if idx is not None:
            return f"Logged (#{idx})"
        return "Logged"
    cmap = _check_map(report)
    if cmap.get(CHECK_TRANSPARENCY_LOG) is False:
        return "Missing (required)"
    return "Not logged"


def _status_class(report: Report) -> str:
    if report.status == "verified":
        return "verified"
    if report.status == "failed" or report.required:
        return "failed"
    return "neutral"


def _build_checkpoints(report: Report, fields: dict[str, Any]) -> list[tuple[int, str, str, str]]:
    cmap = _check_map(report)
    has_att = cmap.get(CHECK_ATTESTATION_PRESENT, False)

    # 1. Code written
    cp1 = ("ok", f"Committed by {report.author or 'unknown author'}")
    # 2. Detect
    ai_note = "AI-flagged commit" if report.ai_flagged else "Non-AI commit"
    risk_note = f"risk {fields['risk_class']}" if fields["risk_class"] != "—" else "risk not attested"
    cp2 = ("ok", f"{ai_note}; {risk_note}")
    # 3. Predicate built
    if not has_att:
        cp3 = ("pending", "No provenance predicate recorded")
    elif cmap.get(CHECK_STATEMENT_WELL_FORMED) and cmap.get(CHECK_SUBJECT_MATCHES_COMMIT):
        cp3 = ("ok", f"{fields['kind']} ({fields['human_share_display']} human), model {fields['model_id']}")
    else:
        cp3 = ("fail", "Predicate schema or subject commit check failed")
    # 4. DSSE signed
    if not has_att:
        cp4 = ("pending", "Not signed")
    elif cmap.get(CHECK_SIGNATURE_VALID):
        if fields["approved"]:
            app_ok = cmap.get(CHECK_APPROVAL_SIGNATURE, False)
            who = fields["approver_name"] or "approver"
            cp4 = (
                "ok" if app_ok else "fail",
                f"DSSE verified; human approval {'verified' if app_ok else 'invalid'} ({who})",
            )
        else:
            cp4 = ("ok", "DSSE Ed25519 signature verified against trusted key")
    else:
        cp4 = ("fail", "DSSE signature invalid or signing key untrusted")
    # 5. Rekor logged
    if report.transparency:
        log_ok = cmap.get(CHECK_TRANSPARENCY_LOG, False)
        cp5 = (
            "ok" if log_ok else "fail",
            _transparency_label(report) + (" (proof verified)" if log_ok else " (proof check failed)"),
        )
    else:
        req = cmap.get(CHECK_TRANSPARENCY_LOG) is False
        cp5 = ("fail" if req else "pending", "Required by policy but missing" if req else "Not anchored in Rekor (optional)")
    # 6. Passport ready
    if report.passed:
        cp6 = ("ok", "Ready for audit and offline verification")
    else:
        cp6 = ("fail", "Verification blocked — resolve failing checks")

    return [
        (1, "Code written", cp1[0], cp1[1]),
        (2, "Detect", cp2[0], cp2[1]),
        (3, "Predicate built", cp3[0], cp3[1]),
        (4, "DSSE signed", cp4[0], cp4[1]),
        (5, "Rekor logged", cp5[0], cp5[1]),
        (6, "Passport ready", cp6[0], cp6[1]),
    ]


def summary(report: Report) -> str:
    """Return a deterministic plain-language summary sentence for *report*."""
    short_sha = report.commit_sha[:12]
    fields = _extract_fields(report)

    if report.status == "unattested":
        if report.required:
            return (
                f"Commit {short_sha} is flagged as requiring provenance but has no attestation, "
                "so verification blocks merge."
            )
        return (
            f"Commit {short_sha} has no provenance attestation and is not required to carry one "
            "under the current policy."
        )

    parts = [f"Commit {short_sha}"]
    if report.status == "verified":
        parts.append(f"is verified as {fields['kind']}")
    else:
        parts.append(f"failed provenance verification as {fields['kind']}")

    if fields["model_id"] != "—":
        parts.append(f"using model {fields['model_id']}")
    if fields["human_share"] is not None:
        parts.append(f"with {fields['human_share']}% human share")
    if fields["risk_class"] != "—":
        parts.append(f"({fields['risk_class']} risk)")

    sentence = " ".join(parts)
    if fields["approved"] and fields["approver_name"]:
        sentence += f", approved by {fields['approver_name']}."
    elif fields["approved"]:
        sentence += ", with a claimed human approval."
    else:
        sentence += "."

    if report.status == "failed":
        failed_names = [c.name for c in report.checks if not c.ok]
        if failed_names:
            sentence += f" Failed checks: {', '.join(failed_names)}."
    return sentence


def _qr_svg(qr_url: str | None) -> str:
    if not qr_url:
        return ""
    qr = segno.make(qr_url, error="m")
    return qr.svg_inline(scale=3, dark="#111827", light="#ffffff", border=2)


def render_html(report: Report, qr_url: str | None = None) -> str:
    """Render *report* as a self-contained HTML Code Passport document."""
    short_sha = report.commit_sha[:12]
    fields = _extract_fields(report)
    policy_label, policy_ok = _policy_result(report)
    status_cls = _status_class(report)
    rekor_href = _rekor_link(report.transparency)
    qr_markup = _qr_svg(qr_url)
    checkpoints = _build_checkpoints(report, fields)
    plain_summary = summary(report)

    qr_block = ""
    if qr_markup:
        qr_block = (
            '<div class="qr-box">'
            f"{qr_markup}"
            f'<div class="qr-caption"><a href="{_esc(qr_url)}">Open verifier</a></div>'
            "</div>"
        )

    transparency_html = _esc(_transparency_label(report))
    if rekor_href:
        transparency_html = (
            f'<a href="{_esc(rekor_href)}" target="_blank" rel="noopener noreferrer">'
            f"{transparency_html}</a>"
        )

    approver_display = "None"
    if fields["approved"]:
        approver_display = _esc(fields["approver_name"] or "Recorded")
        if fields["approved_at"]:
            approver_display += f' <span class="muted">({_esc(fields["approved_at"])})</span>'

    skills_html = "<span class=\"muted\">None recorded</span>"
    if fields["skills"]:
        items = [
            f'<li><code>{_esc(s.get("path", ""))}</code> '
            f'<span class="mono muted">{_esc(str(s.get("sha256", ""))[:16])}…</span></li>'
            for s in fields["skills"]
            if isinstance(s, dict)
        ]
        skills_html = '<ul class="skill-list">' + "".join(items) + "</ul>"

    timeline_items = "".join(
        f'<li class="cp cp-{state}">'
        f'<span class="cp-num">{num}</span>'
        f'<div class="cp-body"><strong>{_esc(title)}</strong>'
        f'<span class="cp-detail">{_esc(detail)}</span></div>'
        "</li>"
        for num, title, state, detail in checkpoints
    )

    check_rows = "".join(
        f'<li class="check {"check-ok" if c.ok else "check-fail"}">'
        f'<span class="check-badge">{"PASS" if c.ok else "FAIL"}</span>'
        f'<div class="check-text"><strong>{_esc(c.name)}</strong>'
        f'<span class="check-detail">{_esc(c.detail)}</span></div>'
        "</li>"
        for c in report.checks
    )

    scope_str = "—"
    if fields["lines_added"] is not None or fields["files_changed"] is not None:
        scope_str = f"+{fields['lines_added']} lines across {fields['files_changed']} file(s)"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Code Passport · {_esc(short_sha)} · Lineage</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f6f7f9;
    --surface: #ffffff;
    --surface-2: #f0f2f5;
    --border: #d8dde6;
    --text: #141923;
    --muted: #5a6577;
    --accent: #1d4ed8;
    --ok: #0f766e;
    --ok-bg: #e6f6f4;
    --fail: #b91c1c;
    --fail-bg: #fdecec;
    --neutral: #475569;
    --neutral-bg: #eef2f6;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0c1017;
      --surface: #141a24;
      --surface-2: #1b2331;
      --border: #2a3447;
      --text: #eef2f7;
      --muted: #98a4b8;
      --accent: #60a5fa;
      --ok: #2dd4bf;
      --ok-bg: #0f2d2a;
      --fail: #f87171;
      --fail-bg: #321618;
      --neutral: #cbd5e1;
      --neutral-bg: #1e2636;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 16px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 820px; margin: 0 auto; display: grid; gap: 16px; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px;
  }}
  .header-top {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
  }}
  .eyebrow {{
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
    margin: 0 0 6px;
  }}
  h1 {{ margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.01em; }}
  h2 {{ margin: 0 0 12px; font-size: 15px; font-weight: 700; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .muted {{ color: var(--muted); }}
  .subject {{ margin: 8px 0 0; color: var(--muted); word-break: break-word; }}
  .badge {{
    display: inline-block;
    margin-left: 8px;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    vertical-align: middle;
  }}
  .badge-verified {{ color: var(--ok); background: var(--ok-bg); }}
  .badge-failed {{ color: var(--fail); background: var(--fail-bg); }}
  .badge-neutral {{ color: var(--neutral); background: var(--neutral-bg); }}
  .qr-box {{
    background: #ffffff;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 6px;
    text-align: center;
    flex-shrink: 0;
  }}
  .qr-box svg {{ display: block; margin: 0 auto; }}
  .qr-caption {{ font-size: 11px; margin-top: 2px; }}
  .qr-caption a {{ color: #1d4ed8; text-decoration: none; font-weight: 600; }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px;
    margin-top: 16px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
  }}
  .meta-item {{ background: var(--surface-2); border-radius: 8px; padding: 9px 11px; min-width: 0; }}
  .meta-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .meta-val {{ margin-top: 2px; font-weight: 600; word-break: break-word; }}
  .meta-val.ok {{ color: var(--ok); }}
  .meta-val.fail {{ color: var(--fail); }}
  a {{ color: var(--accent); }}
  .summary {{ margin: 0; font-size: 15px; }}
  .timeline {{ list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }}
  .cp {{
    display: flex;
    gap: 12px;
    align-items: flex-start;
    padding: 10px 12px;
    border-radius: 8px;
    background: var(--surface-2);
  }}
  .cp-num {{
    width: 24px;
    height: 24px;
    border-radius: 999px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 700;
    flex-shrink: 0;
  }}
  .cp-ok .cp-num {{ color: var(--ok); background: var(--ok-bg); }}
  .cp-fail .cp-num {{ color: var(--fail); background: var(--fail-bg); }}
  .cp-pending .cp-num {{ color: var(--neutral); background: var(--neutral-bg); }}
  .cp-body {{ display: flex; flex-direction: column; min-width: 0; }}
  .cp-detail {{ color: var(--muted); font-size: 13px; word-break: break-word; }}
  dl {{ margin: 0; display: grid; grid-template-columns: 160px 1fr; gap: 8px 12px; }}
  dt {{ color: var(--muted); font-size: 13px; }}
  dd {{ margin: 0; min-width: 0; word-break: break-all; }}
  .skill-list {{ margin: 0; padding-left: 18px; }}
  .checks {{ list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }}
  .check {{
    display: flex;
    gap: 10px;
    align-items: flex-start;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }}
  .check-badge {{
    font-size: 10px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: 6px;
    flex-shrink: 0;
    margin-top: 2px;
  }}
  .check-ok .check-badge {{ color: var(--ok); background: var(--ok-bg); }}
  .check-fail .check-badge {{ color: var(--fail); background: var(--fail-bg); }}
  .check-text {{ display: flex; flex-direction: column; min-width: 0; }}
  .check-detail {{ color: var(--muted); font-size: 13px; word-break: break-word; }}
  footer {{ text-align: center; color: var(--muted); font-size: 12px; padding: 4px 0 8px; }}
  @media (max-width: 480px) {{
    body {{ padding: 10px; }}
    .card {{ padding: 14px; }}
    dl {{ grid-template-columns: 1fr; gap: 2px; }}
    dt {{ margin-top: 8px; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header class="card">
    <div class="header-top">
      <div>
        <p class="eyebrow">Lineage Code Passport</p>
        <h1>
          <span class="mono">{_esc(short_sha)}</span>
          <span class="badge badge-{status_cls}">{_esc(report.status)}</span>
        </h1>
        <p class="subject">{_esc(report.subject or "No commit subject")}</p>
      </div>
      {qr_block}
    </div>
    <div class="meta-grid">
      <div class="meta-item">
        <div class="meta-label">Author</div>
        <div class="meta-val">{_esc(report.author or "—")}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Model</div>
        <div class="meta-val mono">{_esc(fields["model_id"])}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Authorship</div>
        <div class="meta-val">{_esc(fields["kind"])}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Human share</div>
        <div class="meta-val">{_esc(fields["human_share_display"])}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Policy result</div>
        <div class="meta-val {"ok" if policy_ok else "fail"}">{_esc(policy_label)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">Transparency log</div>
        <div class="meta-val">{transparency_html}</div>
      </div>
    </div>
  </header>

  <section class="card">
    <h2>Summary</h2>
    <p class="summary">{_esc(plain_summary)}</p>
  </section>

  <section class="card">
    <h2>Chain of Custody</h2>
    <ol class="timeline">
      {timeline_items}
    </ol>
  </section>

  <section class="card">
    <h2>Commit Details</h2>
    <dl>
      <dt>Full Commit SHA</dt><dd class="mono">{_esc(report.commit_sha)}</dd>
      <dt>Committed At</dt><dd>{_esc(report.committed_at or "—")}</dd>
      <dt>Predicate Type</dt><dd class="mono">{_esc(PREDICATE_TYPE)}</dd>
      <dt>Provider / Mode</dt><dd>{_esc(fields["model_provider"])} / <span class="mono">{_esc(fields["mode"])}</span></dd>
      <dt>Risk Class</dt><dd>{_esc(fields["risk_class"])}</dd>
      <dt>Scope</dt><dd>{_esc(scope_str)}</dd>
      <dt>Human Approver</dt><dd>{approver_display}</dd>
      <dt>Prompt SHA-256</dt><dd class="mono">{_esc(fields["prompt_sha256"])}</dd>
      <dt>AGENTS.md SHA-256</dt><dd class="mono">{_esc(fields["agents_md_sha256"])}</dd>
      <dt>Skills</dt><dd>{skills_html}</dd>
      <dt>Tool</dt><dd class="mono">{_esc(fields["tool"])}</dd>
    </dl>
  </section>

  <section class="card">
    <h2>Verification Checks ({sum(1 for c in report.checks if c.ok)}/{len(report.checks)} passed)</h2>
    <ul class="checks">
      {check_rows}
    </ul>
  </section>

  <footer>Generated by Lineage · Self-contained offline Code Passport</footer>
</div>
</body>
</html>
"""
