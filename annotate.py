#!/usr/bin/env python3
"""Read-only Annotated View (HTML) generator for Evidence Explainer.

Usage:
    python3 annotate.py [--overwrite] <logfile> <out.html>

Reads an existing log file (or a values.json containing RAW_JSON) without
modifying it and writes one self-contained HTML page with:
  1. Raw log lines with line numbers
  2. Field highlights: green=CONFIRMED, amber=INFERRED, red=suspicious;
     normal/benign lines also marked
  3. Callout box next to each highlight citing exact Line N + field + value,
     what it proves, and what it can't prove
  4. Inline SVG flow diagram built strictly from log fields
  5. 2-line Plain-English impact box for non-technical staff
  6. "What this can't prove" section

No external dependencies, no network calls, no containment directives.
"""

from __future__ import annotations

import html
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from email_parser import (
    build_email_cant_prove_extra,
    build_email_impact,
    build_email_triage_card,
    is_email_document,
    parse_email_document,
)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class FieldHighlight:
    line_no: int
    field_name: str
    value: str
    start: int
    end: int
    hl_kind: str        # "confirmed" | "inferred" | "suspicious"
    claim_label: str    # "CONFIRMED" | "INFERRED" | "UNVERIFIED"
    proves: str
    cant_prove: str


@dataclass
class ParsedLine:
    line_no: int
    raw: str
    fmt: str
    highlights: List[FieldHighlight] = field(default_factory=list)
    source_ip: Optional[str] = None
    source_ip_field: Optional[str] = None
    source_port: Optional[str] = None
    dest_host: Optional[str] = None
    dest_host_field: Optional[str] = None
    account: Optional[str] = None
    account_field: Optional[str] = None
    outcome: Optional[str] = None
    outcome_field: Optional[str] = None
    outcome_kind: str = "unknown"  # "success" | "failure" | "action" | "unknown"
    status: str = "normal"         # "normal" | "suspicious"
    summary: str = ""
    has_workstation_name: bool = False
    has_missing_process: bool = False


# ---------------------------------------------------------------------------
# Badge rendering helper
# ---------------------------------------------------------------------------

BADGE_MAP = {
    "[CONFIRMED]": '<span class="badge badge-confirmed">CONFIRMED</span>',
    "[INFERRED]": '<span class="badge badge-inferred">INFERRED</span>',
    "[UNVERIFIED]": '<span class="badge badge-unverified">UNVERIFIED</span>',
    "[UNKNOWN]": '<span class="badge badge-unknown">UNKNOWN</span>',
}


def render_badges(text: str) -> str:
    escaped = html.escape(text, quote=True)
    for tag, badge in BADGE_MAP.items():
        escaped = escaped.replace(html.escape(tag, quote=True), badge)
    return escaped


def esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def render_verdict_banner(
    verdict_data: Optional[Dict] = None,
    suggested: Optional[str] = None,
) -> str:
    """Render Section 1: Verdict Banner (server-side escaped, no innerHTML).
    Never invents a verdict: defaults to 'UNVERIFIED - analyst to decide' (amber).
    Colour is applied ONLY to this banner (green / amber / red).
    """
    v_obj = verdict_data if isinstance(verdict_data, dict) else {}
    raw_verdict = str(v_obj.get("verdict") or "").strip()
    confidence = str(v_obj.get("confidence") or "").strip()
    reason = str(v_obj.get("reason") or "").strip()

    if not raw_verdict:
        verdict_text = "UNVERIFIED - analyst to decide"
        tone = "verdict-amber"
        conf_html = ""
        reason_text = reason or "No analyst verdict supplied in input; review evidence below before deciding."
    else:
        verdict_text = raw_verdict
        low = raw_verdict.lower()
        if "false positive" in low or "benign" in low:
            tone = "verdict-green"
        elif "true positive" in low or "malicious" in low:
            tone = "verdict-red"
        else:
            tone = "verdict-amber"
        conf_html = (
            f'<span class="verdict-conf">Confidence: {esc(confidence)}</span>'
            if confidence
            else ""
        )
        reason_text = reason or "Analyst-supplied verdict."

    suggested_html = (
        f'<span class="verdict-suggested">Suggested: {esc(suggested)} (tool)</span>'
        if suggested
        else ""
    )

    return (
        f'<section class="verdict-banner {tone}" id="section-verdict" aria-label="Verdict">'
        f'<div class="verdict-row">'
        f'<span class="verdict-label">{esc(verdict_text)}</span>'
        f'{conf_html}'
        f'{suggested_html}'
        f'</div>'
        f'<p class="verdict-reason">{esc(reason_text)}</p>'
        f'</section>'
    )


def render_action_bar(
    action_data: Optional[Dict] = None,
    default_do_now: str = "Review the Evidence and Next Pivots below to confirm whether this activity was expected.",
) -> str:
    """Render Section 2: Action Bar (Close / Monitor / Escalate + one 'Do this now' line).
    Greyscale only, server-side escaped, never issues containment commands by default.
    """
    a_obj = action_data if isinstance(action_data, dict) else {}
    action_val = str(a_obj.get("action") or "").strip() or "Monitor"
    do_now = str(a_obj.get("do_now") or "").strip() or default_do_now

    pills = []
    for opt in ("Close", "Monitor", "Escalate"):
        active = " active" if opt.lower() == action_val.lower() else ""
        pills.append(f'<span class="action-pill{active}">{esc(opt)}</span>')

    return (
        f'<section class="action-bar" id="section-action" aria-label="Action">'
        f'<div class="action-left">'
        f'<span class="action-tag">Action</span>'
        f'<div class="action-pills">{"".join(pills)}</div>'
        f'</div>'
        f'<div class="action-now"><span class="action-tag">Do this now</span> {esc(do_now)}</div>'
        f'</section>'
    )


TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|"
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[+-]\d{4})"
)


def derive_summary_from_values(vals: Dict) -> Dict[str, str]:
    """Derive Who/What/Where/When strictly from existing values.json fields."""
    ents = (vals.get("ENTITIES_JSON") or {}).get("entities") or []
    users = [e["value"] for e in ents if str(e.get("type", "")).lower() == "user" and e.get("value")]
    hosts = [e["value"] for e in ents if str(e.get("type", "")).lower() == "host" and e.get("label") == "CONFIRMED"]
    ips = [e["value"] for e in ents if str(e.get("type", "")).lower() == "ip" and e.get("value")]
    raw_str = str(vals.get("RAW_JSON") or "")
    m_ts = TS_RE.search(raw_str)

    where_parts = []
    if hosts:
        where_parts.append(hosts[0])
    if ips:
        where_parts.append(f"from {ips[0]}")

    return {
        "who": ", ".join(users[:3]) if users else "UNKNOWN",
        "what": str(vals.get("TITLE") or vals.get("EVENT_ID") or "UNKNOWN"),
        "where": " ".join(where_parts) if where_parts else "UNKNOWN",
        "when": m_ts.group(1) if m_ts else "UNKNOWN",
    }


def derive_summary_from_lines(lines: List[ParsedLine], email_meta: Optional[Dict] = None) -> Dict[str, str]:
    """Derive Who/What/Where/When strictly from parsed log/email lines."""
    if email_meta is not None:
        who = email_meta.get("from_addr") or "UNKNOWN"
        what = f"Email: {email_meta.get('subject_decoded') or 'no subject'}"
        ip = email_meta["sending_ips"][0][0] if email_meta.get("sending_ips") else ""
        mta = email_meta.get("receiving_mta") or ""
        where = " · ".join(p for p in (mta, f"from {ip}" if ip else "") if p) or "UNKNOWN"
        m_ts = next((TS_RE.search(ln.raw) for ln in lines if ln.raw.lower().startswith("date:")), None)
        if not m_ts:
            m_ts = next((TS_RE.search(ln.raw) for ln in lines if TS_RE.search(ln.raw)), None)
        return {"who": who, "what": what[:90], "where": where, "when": m_ts.group(1) if m_ts else "UNKNOWN"}

    accts = sorted({ln.account for ln in lines if ln.account})
    hosts = sorted({ln.dest_host for ln in lines if ln.dest_host})
    ips = sorted({ln.source_ip for ln in lines if ln.source_ip})
    outcomes = []
    for ln in lines:
        if ln.outcome and ln.outcome not in outcomes:
            outcomes.append(ln.outcome)
    timestamps = [m.group(1) for ln in lines for m in [TS_RE.search(ln.raw)] if m]
    when_str = (
        f"{timestamps[0]} → {timestamps[-1]}"
        if len(timestamps) >= 2 and timestamps[0] != timestamps[-1]
        else (timestamps[0] if timestamps else "UNKNOWN")
    )
    where_parts = []
    if hosts:
        where_parts.append(", ".join(hosts[:2]))
    if ips:
        where_parts.append(f"from {', '.join(ips[:2])}")

    return {
        "who": ", ".join(accts[:3]) if accts else "UNKNOWN",
        "what": "; ".join(outcomes[:2]) if outcomes else f"{len(lines)} log line(s)",
        "where": " ".join(where_parts) if where_parts else "UNKNOWN",
        "when": when_str,
    }


def render_summary_4w(summary_data: Optional[Dict] = None) -> str:
    """Render Section 3: Compact 4W Summary (Who / What / Where / When). Greyscale, escaped."""
    s = summary_data if isinstance(summary_data, dict) else {}
    cells = [
        ("Who", str(s.get("who") or "UNKNOWN")),
        ("What", str(s.get("what") or "UNKNOWN")),
        ("Where", str(s.get("where") or "UNKNOWN")),
        ("When", str(s.get("when") or "UNKNOWN")),
    ]
    inner = "".join(
        f'<div class="sum-cell"><span class="sum-k">{esc(k)}</span><span class="sum-v">{esc(v)}</span></div>'
        for k, v in cells
    )
    return f'<section class="summary-4w" id="section-summary" aria-label="Summary">{inner}</section>'


def render_context_baseline(baseline_data: Optional[Dict] = None) -> str:
    """Render Section 5: Context (Is this normal for this user/host? Baseline & Last-seen).
    Greyscale, server-side escaped, explicit UNKNOWN placeholder if no data provided.
    """
    b = baseline_data if isinstance(baseline_data, dict) else {}
    normal_txt = str(b.get("normal_for_entity") or "").strip() or "No baseline data provided [UNKNOWN]"
    baseline_txt = str(b.get("baseline") or "").strip() or "No historical baseline supplied [UNKNOWN]"
    last_seen_txt = str(b.get("last_seen") or "").strip() or "Not recorded in this log [UNKNOWN]"

    return (
        '<section class="card" id="section-context" aria-label="Context">'
        '<h2>Context · Is this normal for this user/host?</h2>'
        '<div class="ctx-grid">'
        f'<div class="sum-cell"><span class="sum-k">Normal for user / host?</span><span class="sum-v">{render_badges(normal_txt)}</span></div>'
        f'<div class="sum-cell"><span class="sum-k">Baseline</span><span class="sum-v">{render_badges(baseline_txt)}</span></div>'
        f'<div class="sum-cell"><span class="sum-k">Last-seen</span><span class="sum-v">{render_badges(last_seen_txt)}</span></div>'
        '</div>'
        '</section>'
    )


def render_severity_impact(
    severity_data: Optional[Dict] = None,
    default_impact: str = "Impact not supplied in input [UNKNOWN]; confirm asset criticality and scope before rating.",
) -> str:
    """Render Section 6: Severity & Impact (Low/Med/High/UNKNOWN + 'What breaks if it's real').
    Greyscale, server-side escaped, never invents severity.
    """
    s = severity_data if isinstance(severity_data, dict) else {}
    level = str(s.get("level") or "").strip() or "UNKNOWN"
    impact = str(s.get("impact") or "").strip() or default_impact

    pills = []
    for opt in ("Low", "Med", "High"):
        active = " active" if opt.lower() == level.lower() else ""
        pills.append(f'<span class="action-pill{active}">{esc(opt)}</span>')
    if level.upper() == "UNKNOWN":
        pills.append('<span class="action-pill active">UNKNOWN</span>')

    return (
        '<section class="card" id="section-severity" aria-label="Severity and impact">'
        '<h2>Severity &amp; Impact · What breaks if it\'s real</h2>'
        '<div class="sev-row">'
        f'<div class="action-pills">{"".join(pills)}</div>'
        f'<p class="sev-impact">{render_badges(impact)}</p>'
        '</div>'
        '</section>'
    )


def quote_kql(val: str) -> str:
    """Safely quote and escape a log-derived value for KQL string literals."""
    cleaned = str(val).replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{cleaned}"'


def quote_splunk(val: str) -> str:
    """Safely quote and escape a log-derived value for Splunk SPL string literals."""
    cleaned = str(val).replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{cleaned}"'


def build_pivot_queries_from_values(vals: Dict) -> List[Dict[str, str]]:
    """Build 2-3 KQL + Splunk pivot queries from values.json (injection-safe)."""
    if isinstance(vals.get("PIVOT_QUERIES_JSON"), list) and vals["PIVOT_QUERIES_JSON"]:
        return vals["PIVOT_QUERIES_JSON"]

    ents = (vals.get("ENTITIES_JSON") or {}).get("entities") or []
    user = next((e["value"] for e in ents if str(e.get("type", "")).lower() == "user" and e.get("value")), "")
    ip = next((e["value"] for e in ents if str(e.get("type", "")).lower() == "ip" and e.get("value")), "")
    host = next((e["value"] for e in ents if str(e.get("type", "")).lower() == "host" and e.get("label") == "CONFIRMED"), "")

    queries: List[Dict[str, str]] = []
    if vals.get("KQL"):
        # Unescape HTML entities if KQL was pre-escaped in values.json
        raw_kql = html.unescape(str(vals["KQL"]))
        spl_parts = ["index=*"]
        if host:
            spl_parts.append(f"host={quote_splunk(host)}")
        if user:
            spl_parts.append(f"TargetUserName={quote_splunk(user)}")
        if ip:
            spl_parts.append(f"IpAddress={quote_splunk(ip)}")
        spl_parts.append("| stats count by EventCode, host, TargetUserName, IpAddress")
        queries.append({
            "title": "Primary event & session pivot",
            "kql": raw_kql,
            "splunk": " ".join(spl_parts),
            "draft": True,
        })
    if ip:
        queries.append({
            "title": f"All activity from source IP {ip}",
            "kql": f"SecurityEvent\n| where IpAddress == {quote_kql(ip)}\n| summarize count() by EventID, Computer, TargetUserName",
            "splunk": f"index=* src_ip={quote_splunk(ip)} OR IpAddress={quote_splunk(ip)}\n| stats count by sourcetype, host, user",
            "draft": True,
        })
    if user:
        queries.append({
            "title": f"Recent activity for account {user}",
            "kql": f"SecurityEvent\n| where TargetUserName =~ {quote_kql(user)}\n| summarize count() by EventID, Computer, IpAddress",
            "splunk": f"index=* user={quote_splunk(user)} OR TargetUserName={quote_splunk(user)}\n| stats count by sourcetype, host, EventCode",
            "draft": True,
        })
    return queries[:3]


def build_pivot_queries_from_lines(lines: List[ParsedLine], email_meta: Optional[Dict] = None) -> List[Dict[str, str]]:
    """Auto-generate 2-3 injection-safe KQL & Splunk draft pivots strictly from observed fields."""
    queries: List[Dict[str, str]] = []
    if email_meta is not None:
        sender = email_meta.get("from_addr") or ""
        ip = email_meta["sending_ips"][0][0] if email_meta.get("sending_ips") else ""
        ext_dom = next((u[2] for u in email_meta.get("urls", []) if u[4]), "")
        if sender:
            queries.append({
                "title": f"Other recipients of sender {sender}",
                "kql": f"EmailEvents\n| where SenderFromAddress =~ {quote_kql(sender)}\n| project Timestamp, RecipientEmailAddress, Subject, DeliveryAction",
                "splunk": f"index=mail sender={quote_splunk(sender)}\n| stats count by recipient, subject, action",
                "draft": True,
            })
        if ip:
            queries.append({
                "title": f"Mail & network traffic from IP {ip}",
                "kql": f"EmailEvents\n| where SenderIPv4 == {quote_kql(ip)}\n| summarize count() by SenderFromDomain, RecipientEmailAddress",
                "splunk": f"index=mail src_ip={quote_splunk(ip)}\n| stats count by sender, recipient",
                "draft": True,
            })
        if ext_dom:
            queries.append({
                "title": f"Clicks or proxy hits to domain {ext_dom}",
                "kql": f"UrlClickEvents\n| where Url has {quote_kql(ext_dom)}\n| project Timestamp, AccountUpn, Url, ActionType",
                "splunk": f"index=proxy url={quote_splunk('*' + ext_dom + '*')}\n| stats count by src_ip, user, url",
                "draft": True,
            })
        return queries[:3]

    ip = next((ln.source_ip for ln in lines if ln.source_ip), "")
    user = next((ln.account for ln in lines if ln.account), "")
    host = next((ln.dest_host for ln in lines if ln.dest_host), "")

    if ip:
        queries.append({
            "title": f"All events involving source IP {ip}",
            "kql": f"union SecurityEvent, Syslog, SigninLogs\n| where IpAddress == {quote_kql(ip)} or IPAddress == {quote_kql(ip)} or SyslogMessage has {quote_kql(ip)}\n| summarize count() by Type, Computer",
            "splunk": f"index=* (src_ip={quote_splunk(ip)} OR IpAddress={quote_splunk(ip)} OR {quote_splunk(ip)})\n| stats count by sourcetype, host",
            "draft": True,
        })
    if user:
        queries.append({
            "title": f"Recent activity for account {user}",
            "kql": f"union SecurityEvent, Syslog, SigninLogs\n| where TargetUserName =~ {quote_kql(user)} or UserPrincipalName =~ {quote_kql(user)} or SyslogMessage has {quote_kql(user)}\n| summarize count() by Type, Computer",
            "splunk": f"index=* (user={quote_splunk(user)} OR TargetUserName={quote_splunk(user)})\n| stats count by sourcetype, host, action",
            "draft": True,
        })
    if host:
        queries.append({
            "title": f"Follow-up activity on host {host}",
            "kql": f"union SecurityEvent, Syslog\n| where Computer =~ {quote_kql(host)}\n| summarize count() by Type, EventID",
            "splunk": f"index=* host={quote_splunk(host)}\n| stats count by sourcetype, EventCode",
            "draft": True,
        })
    return queries[:3]


def render_next_pivots(queries: List[Dict[str, str]]) -> str:
    """Render Section 7: Next Pivots (copy-ready KQL & Splunk, greyscale, server-side escaped)."""
    if not queries:
        body = '<p class="dim" style="margin:0">No pivotable IP, user, or host fields extracted from this input [UNKNOWN].</p>'
    else:
        blocks = []
        for idx, q in enumerate(queries):
            title = str(q.get("title") or f"Pivot {idx + 1}")
            kql_txt = str(q.get("kql") or "")
            spl_txt = str(q.get("splunk") or "")
            draft_tag = '<span class="badge badge-unverified">draft – verify before running</span>'
            parts = [f'<div class="pivot-card"><div class="pivot-head"><strong>{esc(title)}</strong> {draft_tag}</div>']
            if kql_txt:
                kid = f"piv-kql-{idx}"
                parts.append(
                    f'<div class="pivot-qbar"><span class="sum-k">KQL</span>'
                    f'<button class="copy-btn" style="padding:2px 10px;font-size:11px" onclick="copyTextById(\'{kid}\',this)">Copy KQL</button></div>'
                    f'<pre class="pivot-pre" id="{kid}"><code>{esc(kql_txt)}</code></pre>'
                )
            if spl_txt:
                sid = f"piv-spl-{idx}"
                parts.append(
                    f'<div class="pivot-qbar"><span class="sum-k">Splunk (SPL)</span>'
                    f'<button class="copy-btn" style="padding:2px 10px;font-size:11px" onclick="copyTextById(\'{sid}\',this)">Copy Splunk</button></div>'
                    f'<pre class="pivot-pre" id="{sid}"><code>{esc(spl_txt)}</code></pre>'
                )
            parts.append("</div>")
            blocks.append("".join(parts))
        body = '<div class="pivot-grid">' + "".join(blocks) + "</div>"

    return (
        '<section class="card" id="section-pivots" aria-label="Next pivots">'
        '<h2>Next Pivots · Copy-ready KQL &amp; Splunk</h2>'
        f'{body}'
        '</section>'
    )


def render_raw_log_collapsed(raw_val) -> str:
    """Render Section 8: Raw log shown once, collapsed by default (<details>), server-side escaped."""
    if isinstance(raw_val, list):
        raw_text = "\n".join(str(x) for x in raw_val)
    else:
        raw_text = str(raw_val or "")
    return (
        '<details class="card collapse-card" id="section-raw">'
        '<summary class="collapse-summary">Raw log (click to expand)</summary>'
        f'<pre class="raw" id="raw"><code>{esc(raw_text)}</code></pre>'
        '</details>'
    )


def render_attack_collapsed(attack_data=None) -> str:
    """Render Section 9: MITRE ATT&CK mapping, server-side escaped, collapsed by default."""
    items = attack_data if isinstance(attack_data, list) else (
        attack_data.get("candidates", []) if isinstance(attack_data, dict) else []
    )
    if not items:
        body = (
            '<p class="dim" style="margin:0">'
            f'{render_badges("[UNVERIFIED] No ATT&CK technique confirmed from this log alone; corroborate with surrounding telemetry.")}'
            '</p>'
        )
    else:
        cards = []
        for a in items:
            if not isinstance(a, dict):
                continue
            aid = esc(a.get("id", "UNKNOWN"))
            name = esc(a.get("name", ""))
            raw_lbl = str(a.get("label") or "UNVERIFIED")
            # Strip any pre-rendered badge HTML if values.json already ran replace_badges
            lbl_clean = re.sub(r"<[^>]+>", "", raw_lbl).strip() or "UNVERIFIED"
            fields = esc(a.get("fields", ""))
            confirm = esc(a.get("confirm", ""))
            rule_out = esc(a.get("rule_out", ""))
            cards.append(
                '<div class="attack-item">'
                '<div class="attack-head">'
                f'<div class="attack-title"><span class="attack-id">{aid}</span> {name}</div>'
                f'<span class="badge badge-{esc(lbl_clean.lower())}">{esc(lbl_clean)}</span>'
                '</div>'
                + (f'<div class="attack-fields"><span class="dim">Fields cited:</span> <code>{fields}</code></div>' if fields else '')
                + (
                    '<div class="attack-criteria">'
                    f'<div class="crit-box"><span class="tag">What would confirm it</span><div>{confirm}</div></div>'
                    f'<div class="crit-box"><span class="tag">What would rule it out</span><div>{rule_out}</div></div>'
                    '</div>'
                    if (confirm or rule_out) else ''
                )
                + '</div>'
            )
        body = '<div class="attack-grid">' + "".join(cards) + "</div>"

    return (
        '<details class="card collapse-card" id="section-attack">'
        '<summary class="collapse-summary">ATT&amp;CK mapping · candidate techniques (click to expand)</summary>'
        f'{body}'
        '</details>'
    )


def render_detection_collapsed(det_data=None) -> str:
    """Render Section 10: Draft Detection, server-side escaped, collapsed by default."""
    d = det_data if isinstance(det_data, dict) else {}
    if not d.get("behaviour"):
        body = (
            '<p class="dim" style="margin:0">'
            f'{render_badges("[UNVERIFIED] No draft detection supplied for this log; validate logic and false positives against baseline telemetry before deploying.")}'
            '</p>'
        )
    else:
        body = (
            '<div class="det-block">'
            f'<div class="draft-badge"><span class="badge badge-unverified">UNVERIFIED</span> Draft idea · untested</div>'
            f'<div class="det-title">{esc(d.get("behaviour", ""))}</div>'
            f'<div class="det-desc">{esc(d.get("description", ""))}</div>'
            '<div class="tag" style="margin-bottom:6px">Pseudo-query (SIEM-agnostic logic)</div>'
            f'<pre class="det-pseudo"><code>{esc(d.get("query", ""))}</code></pre>'
            '<dl class="det-meta">'
            f'<div><dt>Events &amp; Fields Used</dt><dd>{esc(d.get("events_fields", ""))}</dd></div>'
            f'<div><dt>Likely False Positives</dt><dd>{esc(d.get("false_positives", ""))}</dd></div>'
            '</dl>'
            '<div style="font-size:13px;border-top:1px dashed var(--line);padding-top:10px;margin-top:10px">'
            '<span class="tag">Data required that this log lacks</span>'
            f'<div style="margin-top:4px;color:var(--dim)">{esc(d.get("missing_data", ""))}</div>'
            '</div>'
            '</div>'
        )
    return (
        '<details class="card collapse-card" id="section-detection">'
        '<summary class="collapse-summary">Draft detection · untested rule idea (click to expand)</summary>'
        f'{body}'
        '</details>'
    )


def render_escalation_note_collapsed(
    explicit_note: Optional[str] = None,
    verdict_data: Optional[Dict] = None,
    action_data: Optional[Dict] = None,
    summary_data: Optional[Dict] = None,
    severity_data: Optional[Dict] = None,
) -> str:
    """Render Section 11: Copy-paste Escalation Note draft, collapsed by default, server-side escaped."""
    if explicit_note and str(explicit_note).strip():
        note_text = str(explicit_note).strip()
    else:
        v = verdict_data if isinstance(verdict_data, dict) else {}
        a = action_data if isinstance(action_data, dict) else {}
        s = summary_data if isinstance(summary_data, dict) else {}
        sv = severity_data if isinstance(severity_data, dict) else {}
        verdict_txt = str(v.get("verdict") or "").strip() or "UNVERIFIED - analyst to decide"
        action_txt = str(a.get("action") or "").strip() or "Monitor"
        sev_txt = str(sv.get("level") or "").strip() or "UNKNOWN"
        note_text = "\n".join([
            "## SOC Escalation Note (Draft — Verify Before Sending)",
            f"- Verdict: {verdict_txt}",
            f"- Action: {action_txt}",
            f"- Severity: {sev_txt}",
            f"- Who: {s.get('who', 'UNKNOWN')}",
            f"- What: {s.get('what', 'UNKNOWN')}",
            f"- Where: {s.get('where', 'UNKNOWN')}",
            f"- When: {s.get('when', 'UNKNOWN')}",
            "- Analyst notes: Verify corroborating telemetry in Next Pivots before closing or escalating.",
        ])

    return (
        '<details class="card collapse-card" id="section-escalation">'
        '<summary class="collapse-summary">Escalation note · copy-paste draft (click to expand)</summary>'
        '<div class="pivot-qbar" style="margin-top:0">'
        '<span class="sum-k">Draft ticket / escalation text</span>'
        '<button class="copy-btn" style="padding:2px 10px;font-size:11px" onclick="copyTextById(\'esc-note-body\',this)">Copy Escalation Note</button>'
        '</div>'
        f'<pre class="pivot-pre" id="esc-note-body"><code>{esc(note_text)}</code></pre>'
        '</details>'
    )


# ---------------------------------------------------------------------------
# Input loader (strictly read-only)
# ---------------------------------------------------------------------------

def load_log_lines(path: str) -> Tuple[List[str], bool]:
    """Return (lines, is_example_data). Never modifies the input file."""
    raw_text = open(path, "r", encoding="utf-8", errors="replace").read()
    base = os.path.basename(path).lower()
    is_example = any(tok in base for tok in ("example", "sample", "demo"))

    stripped = raw_text.strip()
    if path.lower().endswith(".json") and stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict) and "RAW_JSON" in data:
                if data.get("EXAMPLE_BADGE"):
                    is_example = True
                raw_val = data["RAW_JSON"]
                if isinstance(raw_val, list):
                    return [str(x) for x in raw_val if str(x).strip()], is_example
                return [ln for ln in str(raw_val).splitlines() if ln.strip()], is_example
            if isinstance(data, dict) and isinstance(data.get("Records"), list):
                return [json.dumps(r, ensure_ascii=False) for r in data["Records"]], is_example
            if isinstance(data, list) and data and all(isinstance(x, dict) for x in data):
                return [json.dumps(r, ensure_ascii=False) for r in data], is_example
            if isinstance(data, dict):
                return [json.dumps(data, ensure_ascii=False)], is_example
        except json.JSONDecodeError:
            pass

    lines = [ln for ln in raw_text.splitlines() if ln.strip()]
    return lines, is_example


# ---------------------------------------------------------------------------
# Span & highlight helpers
# ---------------------------------------------------------------------------

def add_highlight(
    parsed: ParsedLine,
    field_name: str,
    value: str,
    start: int,
    end: int,
    hl_kind: str,
    claim_label: str,
    proves: str,
    cant_prove: str,
) -> None:
    if start < 0 or end <= start or end > len(parsed.raw):
        return
    # Prevent overlapping spans so raw line markup stays exact
    for existing in parsed.highlights:
        if not (end <= existing.start or start >= existing.end):
            return
    parsed.highlights.append(
        FieldHighlight(
            line_no=parsed.line_no,
            field_name=field_name,
            value=value,
            start=start,
            end=end,
            hl_kind=hl_kind,
            claim_label=claim_label,
            proves=proves,
            cant_prove=cant_prove,
        )
    )


# ---------------------------------------------------------------------------
# Format parsers
# ---------------------------------------------------------------------------

SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\S+))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

SSHD_ACCEPTED_RE = re.compile(
    r"(?P<outcome>Accepted\s+(?P<method>\S+))\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
SSHD_FAILED_RE = re.compile(
    r"(?P<outcome>Failed\s+(?P<method>\S+))\s+for\s+(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
SSHD_INVALID_RE = re.compile(
    r"(?P<outcome>Invalid user)\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
SUDO_CMD_RE = re.compile(
    r"^\s*(?P<actor>\S+)\s*:.*?\bUSER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
PAM_SESSION_RE = re.compile(
    r"session\s+(?P<pam_state>opened|closed)\s+for\s+user\s+(?P<user>[^\s(]+)"
)


def parse_syslog_line(line_no: int, raw: str, m: re.Match) -> ParsedLine:
    parsed = ParsedLine(line_no=line_no, raw=raw, fmt="Linux auth.log / syslog")
    host = m.group("host")
    proc = m.group("proc")
    msg = m.group("msg")
    msg_off = m.start("msg")

    parsed.dest_host = host
    parsed.dest_host_field = "host"

    add_highlight(
        parsed, "host", host, m.start("host"), m.end("host"),
        "confirmed", "CONFIRMED",
        f"[CONFIRMED] The syslog record names '{host}' as the reporting host.",
        "[UNVERIFIED] Does not prove whether other hosts were involved or if logs were forwarded.",
    )

    # sshd Accepted
    ma = SSHD_ACCEPTED_RE.search(msg)
    if ma and proc.lower().startswith("sshd"):
        outcome_txt = ma.group("outcome")
        method = ma.group("method")
        user = ma.group("user")
        ip = ma.group("ip")
        port = ma.group("port")

        parsed.account = user
        parsed.account_field = "user"
        parsed.source_ip = ip
        parsed.source_ip_field = "from"
        parsed.source_port = port
        parsed.outcome = outcome_txt
        parsed.outcome_field = "sshd_result"
        parsed.outcome_kind = "success"
        parsed.status = "normal"
        parsed.summary = f"SSH {outcome_txt} for {user} from {ip}"

        add_highlight(
            parsed, "sshd_result", outcome_txt,
            msg_off + ma.start("outcome"), msg_off + ma.end("outcome"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] sshd on {host} accepted {method} authentication.",
            "[UNKNOWN] Does not prove the login was authorized by the account owner or what commands ran next.",
        )
        add_highlight(
            parsed, "user", user,
            msg_off + ma.start("user"), msg_off + ma.end("user"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] The target account authenticated was '{user}'.",
            "[UNKNOWN] Does not prove which human was physically operating the client.",
        )
        add_highlight(
            parsed, "from", ip,
            msg_off + ma.start("ip"), msg_off + ma.end("ip"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] The TCP connection arrived from source IP {ip} (port {port}).",
            "[UNVERIFIED] Does not prove the IP's owner, reputation, or whether traffic passed through a proxy/NAT.",
        )
        if user == "root":
            parsed.status = "suspicious"
            parsed.highlights[-2].hl_kind = "suspicious"
            parsed.highlights[-2].claim_label = "INFERRED"
            parsed.highlights[-2].proves = (
                f"[CONFIRMED] Direct SSH login succeeded for privileged account '{user}'. "
                "[INFERRED] Direct root SSH access is elevated-risk compared to non-privileged accounts."
            )
        return parsed

    # sshd Failed
    mf = SSHD_FAILED_RE.search(msg)
    if mf and proc.lower().startswith("sshd"):
        outcome_txt = mf.group("outcome")
        user = mf.group("user")
        ip = mf.group("ip")
        port = mf.group("port")
        is_invalid = bool(mf.group("invalid"))

        parsed.account = user
        parsed.account_field = "user"
        parsed.source_ip = ip
        parsed.source_ip_field = "from"
        parsed.source_port = port
        parsed.outcome = f"{outcome_txt} (invalid user)" if is_invalid else outcome_txt
        parsed.outcome_field = "sshd_result"
        parsed.outcome_kind = "failure"
        parsed.status = "suspicious"
        parsed.summary = f"SSH {parsed.outcome} for {user} from {ip}"

        add_highlight(
            parsed, "sshd_result", outcome_txt,
            msg_off + mf.start("outcome"), msg_off + mf.end("outcome"),
            "suspicious", "CONFIRMED",
            f"[CONFIRMED] sshd rejected authentication ({outcome_txt}).",
            "[UNVERIFIED] Does not prove malicious intent; a mistyped password or misconfigured script can produce the same failure.",
        )
        add_highlight(
            parsed, "user", user,
            msg_off + mf.start("user"), msg_off + mf.end("user"),
            "suspicious" if is_invalid else "confirmed",
            "CONFIRMED",
            f"[CONFIRMED] Authentication was attempted for account name '{user}'"
            + (" (not a valid local user on this host)." if is_invalid else "."),
            "[UNKNOWN] Does not prove who supplied this username or whether it was automated.",
        )
        add_highlight(
            parsed, "from", ip,
            msg_off + mf.start("ip"), msg_off + mf.end("ip"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] The failed connection originated from IP {ip} (ephemeral port {port}).",
            "[UNVERIFIED] Does not prove the source machine's owner or whether the IP is shared/NATed.",
        )
        return parsed

    # sshd Invalid user
    mi = SSHD_INVALID_RE.search(msg)
    if mi and proc.lower().startswith("sshd"):
        user = mi.group("user")
        ip = mi.group("ip")
        parsed.account = user
        parsed.account_field = "invalid_user"
        parsed.source_ip = ip
        parsed.source_ip_field = "from"
        parsed.source_port = mi.group("port")
        parsed.outcome = "Invalid user"
        parsed.outcome_field = "sshd_result"
        parsed.outcome_kind = "failure"
        parsed.status = "suspicious"
        parsed.summary = f"SSH invalid user '{user}' from {ip}"

        add_highlight(
            parsed, "sshd_result", "Invalid user",
            msg_off + mi.start("outcome"), msg_off + mi.end("outcome"),
            "suspicious", "CONFIRMED",
            f"[CONFIRMED] sshd recorded a login attempt for a non-existent username '{user}'.",
            "[UNVERIFIED] Does not prove automated scanning vs a user mistyping their username.",
        )
        add_highlight(
            parsed, "from", ip,
            msg_off + mi.start("ip"), msg_off + mi.end("ip"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] The connection came from IP {ip}.",
            "[UNVERIFIED] Does not prove attribution or attacker intent.",
        )
        return parsed

    # sudo command
    ms = SUDO_CMD_RE.search(msg)
    if ms and proc.lower() == "sudo":
        actor = ms.group("actor")
        target_user = ms.group("target_user")
        cmd = ms.group("cmd").strip()
        parsed.account = actor
        parsed.account_field = "sudo_actor"
        parsed.outcome = f"sudo -> {target_user}"
        parsed.outcome_field = "COMMAND"
        parsed.outcome_kind = "action"
        is_priv = target_user == "root"
        parsed.status = "suspicious" if is_priv else "normal"
        parsed.summary = f"sudo by {actor} as {target_user}: {cmd}"

        add_highlight(
            parsed, "sudo_actor", actor,
            msg_off + ms.start("actor"), msg_off + ms.end("actor"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Account '{actor}' invoked sudo on {host}.",
            "[UNKNOWN] Does not prove which human was controlling that session.",
        )
        add_highlight(
            parsed, "USER", target_user,
            msg_off + ms.start("target_user"), msg_off + ms.end("target_user"),
            "inferred" if is_priv else "confirmed",
            "CONFIRMED",
            f"[CONFIRMED] sudo targeted execution under account '{target_user}'."
            + (" [INFERRED] Running commands as root crosses a privilege boundary." if is_priv else ""),
            "[UNVERIFIED] Does not prove whether this elevation was part of approved maintenance.",
        )
        add_highlight(
            parsed, "COMMAND", cmd,
            msg_off + ms.start("cmd"), msg_off + ms.end("cmd"),
            "suspicious" if is_priv else "confirmed",
            "CONFIRMED",
            f"[CONFIRMED] sudo logged command string '{cmd}'.",
            "[UNKNOWN] Does not show the command's stdout/exit status or child processes it spawned.",
        )
        return parsed

    # pam_unix session opened/closed
    mp = PAM_SESSION_RE.search(msg)
    if mp:
        state = mp.group("pam_state")
        user = mp.group("user")
        parsed.account = user
        parsed.account_field = "user"
        parsed.outcome = f"PAM session {state}"
        parsed.outcome_field = "pam_session"
        parsed.outcome_kind = "action"
        parsed.status = "normal"
        parsed.summary = f"PAM session {state} for {user}"
        add_highlight(
            parsed, "pam_session", f"session {state}",
            msg_off + mp.start(0), msg_off + mp.end("pam_state"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] PAM recorded session {state} for account '{user}' on {host}.",
            "[UNKNOWN] Does not show what actions occurred inside the session.",
        )
        add_highlight(
            parsed, "user", user,
            msg_off + mp.start("user"), msg_off + mp.end("user"),
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Session lifecycle event applies to account '{user}'.",
            "[UNKNOWN] Does not prove the human behind the session.",
        )
        return parsed

    # Generic syslog fallback
    parsed.summary = f"{proc} event on {host}"
    add_highlight(
        parsed, "process", proc, m.start("proc"), m.end("proc"),
        "confirmed", "CONFIRMED",
        f"[CONFIRMED] Process '{proc}' emitted this syslog line on {host}.",
        "[UNVERIFIED] Without structured event fields, security relevance cannot be confirmed from this line alone.",
    )
    return parsed


# Windows / key=value parser
KV_TOKEN_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_.-]*)=((?:(?!\s{2,}|\s+[A-Za-z][A-Za-z0-9_.-]*=).)+)")

WIN_EVENT_DESC = {
    "4624": ("Successful logon (4624)", "success", False),
    "4625": ("Failed logon (4625)", "failure", True),
    "4634": ("Account logoff (4634)", "action", False),
    "4648": ("Logon with explicit credentials (4648)", "action", True),
    "4672": ("Special privileges assigned (4672)", "action", True),
    "4688": ("Process created (4688)", "action", False),
    "4720": ("User account created (4720)", "action", True),
    "4728": ("Member added to global group (4728)", "action", True),
    "4732": ("Member added to local group (4732)", "action", True),
    "4776": ("NTLM credential validation (4776)", "action", False),
}

LOGON_TYPES = {
    "2": "Interactive (console)",
    "3": "Network (e.g. SMB/RPC)",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}


def parse_windows_kv_line(line_no: int, raw: str, kvs: List[Tuple[str, str, int, int]]) -> ParsedLine:
    parsed = ParsedLine(line_no=line_no, raw=raw, fmt="Windows Security / Sysmon")
    kv_map = {k: (v.strip(), s, e) for k, v, s, e in kvs}

    ev_id = kv_map.get("EventID", ("", -1, -1))[0]
    comp = kv_map.get("Computer", ("", -1, -1))[0]
    user = kv_map.get("TargetUserName", ("", -1, -1))[0]
    domain = kv_map.get("TargetDomainName", ("", -1, -1))[0]
    ip = kv_map.get("IpAddress", ("", -1, -1))[0]
    port = kv_map.get("IpPort", ("", -1, -1))[0]
    logon_type = kv_map.get("LogonType", ("", -1, -1))[0]
    auth_pkg = kv_map.get("AuthenticationPackageName", ("", -1, -1))[0]
    lm_pkg = kv_map.get("LmPackageName", ("", -1, -1))[0]
    ws_name = kv_map.get("WorkstationName", ("", -1, -1))[0]
    proc_name = kv_map.get("ProcessName", ("", -1, -1))[0]

    if comp and comp != "-":
        parsed.dest_host = comp
        parsed.dest_host_field = "Computer"
    if user and user != "-":
        parsed.account = f"{domain}\\{user}" if domain and domain != "-" else user
        parsed.account_field = "TargetUserName"
    if ip and ip not in ("-", "::1", "127.0.0.1"):
        parsed.source_ip = ip
        parsed.source_ip_field = "IpAddress"
    elif ip and ip != "-":
        parsed.source_ip = ip
        parsed.source_ip_field = "IpAddress"
    if port and port != "-":
        parsed.source_port = port

    if ev_id in WIN_EVENT_DESC:
        desc, okind, is_susp = WIN_EVENT_DESC[ev_id]
        parsed.outcome = desc + (f" · Type {logon_type}" if logon_type else "")
        parsed.outcome_field = "EventID"
        parsed.outcome_kind = okind
        if is_susp:
            parsed.status = "suspicious"
    elif ev_id:
        parsed.outcome = f"EventID {ev_id}"
        parsed.outcome_field = "EventID"

    # EventID
    if "EventID" in kv_map:
        v, s, e = kv_map["EventID"]
        is_susp_ev = v in ("4625", "4648", "4672", "4720", "4728", "4732")
        desc = WIN_EVENT_DESC.get(v, (f"Windows event {v}", "unknown", False))[0]
        add_highlight(
            parsed, "EventID", v, s, e,
            "suspicious" if is_susp_ev else "confirmed",
            "CONFIRMED",
            f"[CONFIRMED] The destination Security log recorded EventID={v} ({desc}).",
            "[UNKNOWN] Does not prove attacker intent or what actions occurred before/after this event.",
        )

    # Computer
    if "Computer" in kv_map:
        v, s, e = kv_map["Computer"]
        add_highlight(
            parsed, "Computer", v, s, e,
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Host '{v}' is the destination sensor that wrote this event.",
            "[UNKNOWN] Does not show what ran on the remote source host.",
        )

    # TargetUserName
    if "TargetUserName" in kv_map and kv_map["TargetUserName"][0] != "-":
        v, s, e = kv_map["TargetUserName"]
        add_highlight(
            parsed, "TargetUserName", v, s, e,
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Event targeted account '{v}'"
            + (f" in domain '{domain}'." if domain and domain != "-" else "."),
            "[UNKNOWN] Proves the account was named in the event, not which human was behind the keyboard.",
        )

    # LogonType
    if "LogonType" in kv_map:
        v, s, e = kv_map["LogonType"]
        lt_desc = LOGON_TYPES.get(v, f"type {v}")
        is_remote = v in ("3", "8", "10")
        add_highlight(
            parsed, "LogonType", v, s, e,
            "inferred" if is_remote else "confirmed",
            "INFERRED" if is_remote else "CONFIRMED",
            f"[CONFIRMED] LogonType={v} ({lt_desc})."
            + (" [INFERRED] Authentication crossed a network boundary rather than the local console." if is_remote else ""),
            "[UNKNOWN] Does not identify which remote application or protocol (e.g. SMB vs WinRM) initiated the logon.",
        )

    # AuthenticationPackageName / LmPackageName
    if "AuthenticationPackageName" in kv_map:
        v, s, e = kv_map["AuthenticationPackageName"]
        is_ntlm = "NTLM" in v.upper()
        if is_ntlm and logon_type == "3":
            parsed.status = "suspicious"
        add_highlight(
            parsed, "AuthenticationPackageName", v, s, e,
            "suspicious" if (is_ntlm and logon_type == "3") else "confirmed",
            "INFERRED" if (is_ntlm and logon_type == "3") else "CONFIRMED",
            f"[CONFIRMED] Authentication used package '{v}'."
            + (" [INFERRED] NTLM on a network logon instead of Kerberos is notable (e.g. IP-based access, legacy client, or relay/pass-the-hash candidate)." if (is_ntlm and logon_type == "3") else ""),
            "[UNVERIFIED] Does not prove credential theft or pass-the-hash; legitimate tools accessing by IP also use NTLM.",
        )

    if "LmPackageName" in kv_map and kv_map["LmPackageName"][0] not in ("-", ""):
        v, s, e = kv_map["LmPackageName"]
        is_v1 = "V1" in v.upper()
        if is_v1:
            parsed.status = "suspicious"
        add_highlight(
            parsed, "LmPackageName", v, s, e,
            "suspicious" if is_v1 else "confirmed",
            "CONFIRMED",
            f"[CONFIRMED] Negotiated NTLM package was '{v}'.",
            "[UNKNOWN] Does not prove how the credential or hash was obtained on the client.",
        )

    # IpAddress
    if "IpAddress" in kv_map and kv_map["IpAddress"][0] not in ("-", ""):
        v, s, e = kv_map["IpAddress"]
        add_highlight(
            parsed, "IpAddress", v, s, e,
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Destination host recorded source IP {v}"
            + (f" (port {port})." if port and port != "-" else "."),
            "[UNVERIFIED] Does not prove which asset owns this IP without DHCP/CMDB lookup, nor whether it was NATed.",
        )

    # WorkstationName (client-supplied!)
    if "WorkstationName" in kv_map and kv_map["WorkstationName"][0] not in ("-", ""):
        v, s, e = kv_map["WorkstationName"]
        parsed.has_workstation_name = True
        add_highlight(
            parsed, "WorkstationName", v, s, e,
            "inferred", "UNVERIFIED",
            f"[CONFIRMED] The client reported workstation name '{v}'. [UNVERIFIED] Client-supplied strings can be spoofed under NTLM.",
            "[UNVERIFIED] Does not prove the connecting host is genuinely that machine without DHCP/EDR corroboration.",
        )

    # ProcessName if missing
    if proc_name == "-":
        parsed.has_missing_process = True
        v, s, e = kv_map["ProcessName"]
        add_highlight(
            parsed, "ProcessName", v, s, e,
            "inferred", "UNVERIFIED",
            "[CONFIRMED] Sensor recorded ProcessName=- (empty).",
            "[UNKNOWN] Destination LSASS cannot see which process on the remote source host initiated a network logon.",
        )
    elif "Image" in kv_map:
        v, s, e = kv_map["Image"]
        add_highlight(
            parsed, "Image", v, s, e,
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Endpoint sensor recorded executing image '{v}'.",
            "[UNVERIFIED] Does not by itself prove whether the binary execution was authorized.",
        )

    # Status / SubStatus (on 4625)
    for st_key in ("Status", "SubStatus"):
        if st_key in kv_map and kv_map[st_key][0] not in ("-", "0x0"):
            v, s, e = kv_map[st_key]
            parsed.status = "suspicious"
            add_highlight(
                parsed, st_key, v, s, e,
                "suspicious", "CONFIRMED",
                f"[CONFIRMED] Logon failure carried {st_key}={v}.",
                "[UNVERIFIED] Failure status alone does not distinguish a mistyped password from a brute-force attempt.",
            )

    # TargetLogonId
    if "TargetLogonId" in kv_map and kv_map["TargetLogonId"][0] not in ("-", "0x0"):
        v, s, e = kv_map["TargetLogonId"]
        add_highlight(
            parsed, "TargetLogonId", v, s, e,
            "confirmed", "CONFIRMED",
            f"[CONFIRMED] Destination host assigned logon session ID {v} (pivot key for same-host follow-up logs).",
            "[UNKNOWN] Does not show what files, shares, or commands were used inside this session.",
        )

    parsed.summary = f"EventID {ev_id or '?'} · {parsed.account or 'unknown account'} -> {parsed.dest_host or 'unknown host'}"
    return parsed


def _find_json_field_span(raw: str, key: str, val: str) -> Tuple[int, int]:
    """Locate the substring for a JSON key/value pair inside raw."""
    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:\s*"?' + re.escape(str(val)) + r'"?')
    m = pattern.search(raw)
    if m:
        return m.start(), m.end()
    idx = raw.find(str(val))
    if idx >= 0:
        return idx, idx + len(str(val))
    return -1, -1


def parse_json_line(line_no: int, raw: str, obj: dict) -> ParsedLine:
    # Detect CloudTrail vs Entra ID vs Generic JSON
    is_cloudtrail = "eventName" in obj or "userIdentity" in obj
    is_entra = "userPrincipalName" in obj or "ResultType" in obj or "resultType" in obj
    fmt = "AWS CloudTrail (JSON)" if is_cloudtrail else ("Entra ID Sign-in (JSON)" if is_entra else "Structured JSON Log")
    parsed = ParsedLine(line_no=line_no, raw=raw, fmt=fmt)

    if is_cloudtrail:
        ev_name = str(obj.get("eventName", ""))
        src_ip = str(obj.get("sourceIPAddress", ""))
        err = str(obj.get("errorCode", ""))
        region = str(obj.get("awsRegion", ""))
        ev_src = str(obj.get("eventSource", ""))
        uid = obj.get("userIdentity") if isinstance(obj.get("userIdentity"), dict) else {}
        acct = str(uid.get("userName") or uid.get("arn") or uid.get("principalId") or "")

        if src_ip:
            parsed.source_ip = src_ip
            parsed.source_ip_field = "sourceIPAddress"
            s, e = _find_json_field_span(raw, "sourceIPAddress", src_ip)
            add_highlight(
                parsed, "sourceIPAddress", src_ip, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] CloudTrail recorded API request from IP {src_ip}.",
                "[UNVERIFIED] Does not prove who controlled that IP or whether it was a VPN/proxy.",
            )
        if ev_src or region:
            host_val = ev_src or region
            host_key = "eventSource" if ev_src else "awsRegion"
            parsed.dest_host = host_val
            parsed.dest_host_field = host_key
            s, e = _find_json_field_span(raw, host_key, host_val)
            add_highlight(
                parsed, host_key, host_val, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] Request targeted AWS service/region '{host_val}'.",
                "[UNKNOWN] Does not show data-plane actions not logged by CloudTrail management events.",
            )
        if acct:
            acct_key = "userName" if uid.get("userName") else ("arn" if uid.get("arn") else "principalId")
            parsed.account = acct
            parsed.account_field = f"userIdentity.{acct_key}"
            s, e = _find_json_field_span(raw, acct_key, acct)
            add_highlight(
                parsed, f"userIdentity.{acct_key}", acct, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] AWS API call authenticated as '{acct}'.",
                "[UNKNOWN] Does not prove which human held the access key or session token.",
            )
        if ev_name:
            parsed.outcome = f"{ev_name} ({err})" if err else f"{ev_name} (OK)"
            parsed.outcome_field = "eventName"
            parsed.outcome_kind = "failure" if err else "success"
            s, e = _find_json_field_span(raw, "eventName", ev_name)
            add_highlight(
                parsed, "eventName", ev_name, s, e,
                "suspicious" if err else "confirmed",
                "CONFIRMED",
                f"[CONFIRMED] CloudTrail logged API action '{ev_name}'.",
                "[UNVERIFIED] Does not prove whether this API call was part of an authorized change.",
            )
        if err:
            parsed.status = "suspicious"
            s, e = _find_json_field_span(raw, "errorCode", err)
            add_highlight(
                parsed, "errorCode", err, s, e,
                "suspicious", "CONFIRMED",
                f"[CONFIRMED] AWS returned errorCode='{err}'.",
                "[UNVERIFIED] Access denied errors can result from misconfigured IAM roles as well as unauthorized probing.",
            )
        parsed.summary = f"CloudTrail {ev_name or '?'} by {acct or 'unknown'}"
        return parsed

    if is_entra:
        upn = str(obj.get("userPrincipalName") or obj.get("UserPrincipalName") or "")
        ip = str(obj.get("ipAddress") or obj.get("IPAddress") or "")
        app = str(obj.get("appDisplayName") or obj.get("AppDisplayName") or "")
        res = obj.get("resultType", obj.get("ResultType", ""))
        if res == "" and isinstance(obj.get("status"), dict):
            res = obj["status"].get("errorCode", "")
        res_s = str(res)
        ca = str(obj.get("conditionalAccessStatus") or obj.get("ConditionalAccessStatus") or "")

        if ip:
            parsed.source_ip = ip
            parsed.source_ip_field = "ipAddress"
            key_used = "ipAddress" if "ipAddress" in obj else "IPAddress"
            s, e = _find_json_field_span(raw, key_used, ip)
            add_highlight(
                parsed, key_used, ip, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] Entra ID recorded sign-in from IP {ip}.",
                "[UNVERIFIED] Does not prove device ownership or physical user identity.",
            )
        if app:
            parsed.dest_host = app
            parsed.dest_host_field = "appDisplayName"
            key_used = "appDisplayName" if "appDisplayName" in obj else "AppDisplayName"
            s, e = _find_json_field_span(raw, key_used, app)
            add_highlight(
                parsed, key_used, app, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] Sign-in targeted application '{app}'.",
                "[UNKNOWN] Does not show what data was accessed inside the application after sign-in.",
            )
        if upn:
            parsed.account = upn
            parsed.account_field = "userPrincipalName"
            key_used = "userPrincipalName" if "userPrincipalName" in obj else "UserPrincipalName"
            s, e = _find_json_field_span(raw, key_used, upn)
            add_highlight(
                parsed, key_used, upn, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] Sign-in targeted account '{upn}'.",
                "[UNKNOWN] Does not prove the account owner was the person signing in.",
            )
        if res_s != "":
            is_fail = res_s != "0"
            parsed.outcome = f"ResultType {res_s} ({'Failed' if is_fail else 'Success'})"
            parsed.outcome_field = "ResultType"
            parsed.outcome_kind = "failure" if is_fail else "success"
            if is_fail:
                parsed.status = "suspicious"
            key_used = "ResultType" if "ResultType" in obj else ("resultType" if "resultType" in obj else "errorCode")
            s, e = _find_json_field_span(raw, key_used, res_s)
            add_highlight(
                parsed, key_used, res_s, s, e,
                "suspicious" if is_fail else "confirmed",
                "CONFIRMED",
                f"[CONFIRMED] Entra ID recorded {key_used}={res_s} ({'sign-in failed' if is_fail else 'sign-in succeeded'}).",
                "[UNVERIFIED] Does not prove attacker intent or how the credential was obtained.",
            )
        if ca:
            is_ca_fail = ca.lower() == "failure"
            if is_ca_fail:
                parsed.status = "suspicious"
            key_used = "conditionalAccessStatus" if "conditionalAccessStatus" in obj else "ConditionalAccessStatus"
            s, e = _find_json_field_span(raw, key_used, ca)
            add_highlight(
                parsed, key_used, ca, s, e,
                "suspicious" if is_ca_fail else "confirmed",
                "CONFIRMED",
                f"[CONFIRMED] Conditional Access status recorded as '{ca}'.",
                "[UNKNOWN] Does not show which specific policy rules were configured unless listed in appliedPolicies.",
            )
        parsed.summary = f"Entra sign-in for {upn or 'unknown'} -> {app or 'unknown app'}"
        return parsed

    # Generic JSON fallback
    for k, v in list(obj.items())[:6]:
        if isinstance(v, (str, int, float, bool)):
            vs = str(v)
            s, e = _find_json_field_span(raw, k, vs)
            add_highlight(
                parsed, k, vs, s, e,
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] Log field '{k}' was recorded as '{vs}'.",
                "[UNVERIFIED] Requires surrounding context to establish security impact.",
            )
    parsed.summary = "Structured JSON event"
    return parsed


def parse_generic_kv_line(line_no: int, raw: str, kvs: List[Tuple[str, str, int, int]]) -> ParsedLine:
    parsed = ParsedLine(line_no=line_no, raw=raw, fmt="Key=Value / Firewall Log")
    kv_map = {k.lower(): (k, v.strip(), s, e) for k, v, s, e in kvs}

    for src_key in ("src", "src_ip", "source_ip", "client_ip", "ip"):
        if src_key in kv_map:
            orig_k, v, s, e = kv_map[src_key]
            parsed.source_ip = v
            parsed.source_ip_field = orig_k
            add_highlight(
                parsed, orig_k, v, s, e, "confirmed", "CONFIRMED",
                f"[CONFIRMED] Sensor recorded source IP {v}.",
                "[UNVERIFIED] Does not prove attribution or asset owner without inventory/DHCP logs.",
            )
            break

    for dst_key in ("dst", "dst_ip", "dest", "host", "hostname"):
        if dst_key in kv_map:
            orig_k, v, s, e = kv_map[dst_key]
            parsed.dest_host = v
            parsed.dest_host_field = orig_k
            add_highlight(
                parsed, orig_k, v, s, e, "confirmed", "CONFIRMED",
                f"[CONFIRMED] Sensor recorded destination '{v}'.",
                "[UNKNOWN] Does not show what happened inside the destination host.",
            )
            break

    for u_key in ("user", "username", "account"):
        if u_key in kv_map:
            orig_k, v, s, e = kv_map[u_key]
            parsed.account = v
            parsed.account_field = orig_k
            add_highlight(
                parsed, orig_k, v, s, e, "confirmed", "CONFIRMED",
                f"[CONFIRMED] Event references account '{v}'.",
                "[UNKNOWN] Does not prove the human behind the account.",
            )
            break

    for act_key in ("action", "status", "result", "outcome"):
        if act_key in kv_map:
            orig_k, v, s, e = kv_map[act_key]
            vl = v.lower()
            is_deny = vl in ("deny", "drop", "block", "blocked", "reject", "failed", "fail", "error")
            parsed.outcome = f"{orig_k}={v}"
            parsed.outcome_field = orig_k
            parsed.outcome_kind = "failure" if is_deny else "success"
            if is_deny:
                parsed.status = "suspicious"
            add_highlight(
                parsed, orig_k, v, s, e,
                "suspicious" if is_deny else "confirmed",
                "CONFIRMED",
                f"[CONFIRMED] Sensor recorded {orig_k}={v}.",
                "[UNVERIFIED] Does not prove malicious intent; policy denials can also come from misconfiguration.",
            )
            break

    parsed.summary = f"Key-value log event ({parsed.outcome or 'recorded'})"
    return parsed


def parse_line(line_no: int, raw: str) -> ParsedLine:
    stripped = raw.strip()
    # 1. JSON line
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return parse_json_line(line_no, raw, obj)
        except json.JSONDecodeError:
            pass

    # 2. Windows Security / Sysmon key=value
    kvs = [(m.group(1), m.group(2), m.start(), m.end()) for m in KV_TOKEN_RE.finditer(raw)]
    kv_keys = {k for k, _, _, _ in kvs}
    if kv_keys & {"EventID", "TargetUserName", "LogonType", "Provider", "ProcessGuid"}:
        return parse_windows_kv_line(line_no, raw, kvs)

    # 3. Linux syslog / auth.log
    ms = SYSLOG_RE.match(raw)
    if ms:
        return parse_syslog_line(line_no, raw, ms)

    # 4. Generic key=value / firewall
    if len(kvs) >= 2:
        return parse_generic_kv_line(line_no, raw, kvs)

    # 5. Unstructured fallback
    parsed = ParsedLine(line_no=line_no, raw=raw, fmt="Plain-text log", summary="Unstructured log line")
    return parsed


# ---------------------------------------------------------------------------
# Cross-line pattern correlation (strictly from parsed fields)
# ---------------------------------------------------------------------------

def correlate_lines(lines: List[ParsedLine]) -> None:
    """Flag objective multi-line patterns (e.g. failed attempts then success from same IP)."""
    failures_by_ip: Dict[str, List[int]] = {}
    for ln in lines:
        if ln.source_ip and ln.outcome_kind == "failure":
            failures_by_ip.setdefault(ln.source_ip, []).append(ln.line_no)

    for ln in lines:
        if ln.source_ip and ln.outcome_kind == "success":
            prior_fails = [n for n in failures_by_ip.get(ln.source_ip, []) if n < ln.line_no]
            if prior_fails:
                ln.status = "suspicious"
                fail_refs = ", ".join(f"L{n}" for n in prior_fails[:5])
                if len(prior_fails) > 5:
                    fail_refs += f" (+{len(prior_fails) - 5} more)"
                # Upgrade the source IP highlight on this line to amber/inferred or add context
                for hl in ln.highlights:
                    if hl.field_name == ln.source_ip_field:
                        hl.hl_kind = "inferred"
                        hl.claim_label = "INFERRED"
                        hl.proves = (
                            f"[CONFIRMED] Connection succeeded from {ln.source_ip}. "
                            f"[INFERRED] The same IP appeared in {len(prior_fails)} earlier failed attempt(s) ({fail_refs}), "
                            "forming a failure-then-success sequence."
                        )
                        hl.cant_prove = (
                            "[UNVERIFIED] Does not prove brute-force or unauthorized access; "
                            "a legitimate user mistyping a password before succeeding produces the same pattern."
                        )
                        break


# ---------------------------------------------------------------------------
# HTML builders for each required section
# ---------------------------------------------------------------------------

def render_highlighted_raw(parsed: ParsedLine) -> str:
    """Wrap exact character spans in <mark> tags, preserving raw text verbatim."""
    ordered = sorted(parsed.highlights, key=lambda h: h.start)
    out: List[str] = []
    cursor = 0
    for idx, hl in enumerate(ordered):
        if hl.start > cursor:
            out.append(esc(parsed.raw[cursor:hl.start]))
        hid = f"l{parsed.line_no}-h{idx}"
        out.append(
            f'<mark class="hl hl-{hl.hl_kind}" data-hl="{hid}" '
            f'title="Line {parsed.line_no} · {esc(hl.field_name)} = {esc(hl.value)}">'
            f'{esc(parsed.raw[hl.start:hl.end])}</mark>'
        )
        cursor = hl.end
    if cursor < len(parsed.raw):
        out.append(esc(parsed.raw[cursor:]))
    return "".join(out)


def render_annotated_rows(lines: List[ParsedLine]) -> str:
    rows: List[str] = []
    for ln in lines:
        status_badge = (
            '<span class="badge badge-suspicious">SUSPICIOUS</span>'
            if ln.status == "suspicious"
            else '<span class="badge badge-normal">NORMAL</span>'
        )
        raw_html = render_highlighted_raw(ln)
        ordered = sorted(ln.highlights, key=lambda h: h.start)

        callouts_html: List[str] = []
        for idx, hl in enumerate(ordered):
            hid = f"l{ln.line_no}-h{idx}"
            hl_pill = {
                "confirmed": '<span class="badge badge-confirmed">CONFIRMED</span>',
                "inferred": '<span class="badge badge-inferred">INFERRED</span>',
                "suspicious": '<span class="badge badge-suspicious">SUSPICIOUS</span>',
            }[hl.hl_kind]
            claim_pill = (
                f'<span class="badge badge-{hl.claim_label.lower()}">{hl.claim_label}</span>'
                if hl.claim_label.lower() != hl.hl_kind
                else ""
            )
            callouts_html.append(
                f'<div class="callout hl-{hl.hl_kind}" data-hl="{hid}">'
                f'<div class="callout-head">'
                f'<span class="callout-cite">Line {hl.line_no} · {esc(hl.field_name)} = {esc(hl.value)}</span>'
                f'<span>{hl_pill} {claim_pill}</span>'
                f'</div>'
                f'<div class="callout-body">'
                f'<div class="callout-row"><span class="callout-k">Proves:</span>{render_badges(hl.proves)}</div>'
                f'<div class="callout-row"><span class="callout-k">Can\'t prove:</span>{render_badges(hl.cant_prove)}</div>'
                f'</div>'
                f'</div>'
            )

        if not callouts_html:
            callouts_html.append(
                '<div class="no-callouts">'
                '<span class="badge badge-unknown">UNKNOWN</span> '
                f'Line {ln.line_no}: No structured fields matched; raw text preserved for analyst review.'
                '</div>'
            )

        rows.append(
            f'<div class="log-row status-{ln.status}">'
            f'<div class="log-left">'
            f'<div class="line-head">'
            f'<span class="lnum">L{ln.line_no}</span>'
            f'{status_badge}'
            f'<span class="line-summary">{esc(ln.summary)}</span>'
            f'</div>'
            f'<pre class="raw-line">{raw_html}</pre>'
            f'</div>'
            f'<div class="callouts">{"".join(callouts_html)}</div>'
            f'</div>'
        )
    return "\n".join(rows)


def build_flow_svg(lines: List[ParsedLine]) -> Tuple[str, str]:
    """Build a compact inline SVG chain diagram strictly from parsed log fields."""
    # Collect unique nodes per column with line numbers and field names
    def collect(attr: str, field_attr: str) -> List[Dict]:
        bucket: Dict[str, Dict] = {}
        for ln in lines:
            val = getattr(ln, attr)
            fname = getattr(ln, field_attr)
            if not val:
                continue
            entry = bucket.setdefault(val, {"label": val, "field": fname or attr, "lines": [], "suspicious": False})
            entry["lines"].append(ln.line_no)
            if ln.status == "suspicious":
                entry["suspicious"] = True
        return list(bucket.values())[:6]

    col_src = collect("source_ip", "source_ip_field")
    col_host = collect("dest_host", "dest_host_field")
    col_acct = collect("account", "account_field")
    col_out = collect("outcome", "outcome_field")

    columns = [
        ("Source IP", col_src),
        ("Host / Sensor", col_host),
        ("Account(s)", col_acct),
        ("Outcome", col_out),
    ]

    col_w = 240
    col_gap = 60
    box_h = 56
    box_gap = 14
    pad_x = 20
    pad_top = 42
    max_items = max(1, max(len(c[1]) for c in columns))
    svg_w = pad_x * 2 + col_w * 4 + col_gap * 3
    svg_h = pad_top + max_items * (box_h + box_gap) + 16

    # Compute node positions
    pos: Dict[Tuple[int, str], Tuple[float, float]] = {}
    svg_parts: List[str] = [
        f'<svg class="flow-svg" viewBox="0 0 {svg_w} {svg_h}" width="{svg_w}" height="{svg_h}" '
        'xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Observed log chain diagram">',
        '<defs>'
        '<marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#8b8b96"/>'
        '</marker>'
        '<marker id="arr-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e"/>'
        '</marker>'
        '</defs>',
    ]

    # Column headers
    for ci, (title, _) in enumerate(columns):
        cx = pad_x + ci * (col_w + col_gap) + col_w / 2
        svg_parts.append(
            f'<text x="{cx}" y="22" text-anchor="middle" fill="#e6b84f" '
            'font-family="JetBrains Mono,monospace" font-size="11" font-weight="700" '
            f'letter-spacing="1.4">{esc(title.upper())}</text>'
        )

    # Record positions first so edges draw behind boxes
    for ci, (_, items) in enumerate(columns):
        x = pad_x + ci * (col_w + col_gap)
        if not items:
            pos[(ci, "__UNKNOWN__")] = (x, pad_top)
        else:
            for ri, item in enumerate(items):
                y = pad_top + ri * (box_h + box_gap)
                pos[(ci, item["label"])] = (x, y)

    # Draw edges strictly where values co-occur on the same log line
    drawn_edges = set()
    for ln in lines:
        chain_vals = [
            (0, ln.source_ip),
            (1, ln.dest_host),
            (2, ln.account),
            (3, ln.outcome),
        ]
        present = [(ci, v) for ci, v in chain_vals if v and (ci, v) in pos]
        for (c1, v1), (c2, v2) in zip(present, present[1:]):
            edge_key = (c1, v1, c2, v2, ln.status == "suspicious")
            if edge_key in drawn_edges:
                continue
            drawn_edges.add(edge_key)
            x1, y1 = pos[(c1, v1)]
            x2, y2 = pos[(c2, v2)]
            sx, sy = x1 + col_w, y1 + box_h / 2
            ex, ey = x2, y2 + box_h / 2
            mx = (sx + ex) / 2
            stroke = "#f43f5e" if ln.status == "suspicious" else "#52525b"
            marker = "url(#arr-red)" if ln.status == "suspicious" else "url(#arr)"
            svg_parts.append(
                f'<path d="M {sx:.1f} {sy:.1f} C {mx:.1f} {sy:.1f}, {mx:.1f} {ey:.1f}, {ex:.1f} {ey:.1f}" '
                f'fill="none" stroke="{stroke}" stroke-width="1.8" marker-end="{marker}" opacity="0.85"/>'
            )

    # Draw node boxes
    for ci, (_, items) in enumerate(columns):
        x = pad_x + ci * (col_w + col_gap)
        if not items:
            y = pad_top
            svg_parts.append(
                f'<rect x="{x}" y="{y}" width="{col_w}" height="{box_h}" rx="12" '
                'fill="#0c0c10" stroke="#3f3f46" stroke-dasharray="5 4" stroke-width="1.2"/>'
                f'<text x="{x + 12}" y="{y + 24}" fill="#8b8b96" font-family="JetBrains Mono,monospace" '
                'font-size="11.5">Not recorded in log</text>'
                f'<text x="{x + 12}" y="{y + 42}" fill="#a1a1aa" font-family="JetBrains Mono,monospace" '
                'font-size="10">[UNKNOWN]</text>'
            )
            continue

        for ri, item in enumerate(items):
            y = pad_top + ri * (box_h + box_gap)
            border = "#f43f5e" if item["suspicious"] else "#4ade80"
            fill = "#190d11" if item["suspicious"] else "#0d1612"
            label = item["label"]
            if len(label) > 28:
                label = label[:26] + "…"
            lrefs = ",".join(f"L{n}" for n in item["lines"][:4])
            if len(item["lines"]) > 4:
                lrefs += f"+{len(item['lines']) - 4}"
            cite = f"{item['field']} · {lrefs} · CONFIRMED"
            if len(cite) > 34:
                cite = cite[:32] + "…"
            svg_parts.append(
                f'<rect x="{x}" y="{y}" width="{col_w}" height="{box_h}" rx="12" '
                f'fill="{fill}" stroke="{border}" stroke-width="1.4"/>'
                f'<text x="{x + 12}" y="{y + 24}" fill="#e8e8ec" font-family="JetBrains Mono,monospace" '
                f'font-size="12" font-weight="600">{esc(label)}</text>'
                f'<text x="{x + 12}" y="{y + 42}" fill="#9494a0" font-family="JetBrains Mono,monospace" '
                f'font-size="10">{esc(cite)}</text>'
            )

    svg_parts.append("</svg>")
    note = (
        "[CONFIRMED] Every box and arrow above comes directly from fields recorded in the input log. "
        "[UNKNOWN] Any dashed box marks a column not recorded by this sensor; nothing was invented."
    )
    return "\n".join(svg_parts), render_badges(note)


def build_plain_english_impact(lines: List[ParsedLine]) -> Tuple[str, str]:
    """Return exactly 2 plain-English lines for non-technical staff, labeled, with no containment directives."""
    total = len(lines)
    susp = [ln for ln in lines if ln.status == "suspicious"]
    norm = [ln for ln in lines if ln.status == "normal"]
    ips = sorted({ln.source_ip for ln in lines if ln.source_ip})
    accts = sorted({ln.account for ln in lines if ln.account})
    hosts = sorted({ln.dest_host for ln in lines if ln.dest_host})
    fails = [ln for ln in lines if ln.outcome_kind == "failure"]
    succs = [ln for ln in lines if ln.outcome_kind == "success"]

    parts_1: List[str] = [
        f"[CONFIRMED] This log contains {total} recorded event(s) ({len(norm)} normal, {len(susp)} flagged as suspicious)"
    ]
    if hosts:
        parts_1.append(f"on {', '.join(hosts[:3])}")
    if accts:
        acct_str = ", ".join(accts[:3]) + (f" (+{len(accts) - 3} more)" if len(accts) > 3 else "")
        parts_1.append(f"involving account(s) {acct_str}")
    if ips:
        ip_str = ", ".join(ips[:3]) + (f" (+{len(ips) - 3} more)" if len(ips) > 3 else "")
        parts_1.append(f"from IP address(es) {ip_str}")
    line1 = " ".join(parts_1) + "."

    if fails and succs:
        line2 = (
            f"[INFERRED] The log shows both failed attempt(s) ({len(fails)}) and successful sign-in(s) ({len(succs)}), "
            "which warrants verifying whether the activity was expected. "
            "[UNVERIFIED] This log alone cannot confirm unauthorized access or whether any data was affected."
        )
    elif susp:
        line2 = (
            f"[INFERRED] {len(susp)} line(s) contain unusual or failed-access indicators that need context from other systems. "
            "[UNVERIFIED] This log alone cannot confirm a security incident or impact on business data."
        )
    else:
        line2 = (
            "[INFERRED] All recorded lines match routine event patterns with no obvious failure indicators in this file. "
            "[UNVERIFIED] Routine-looking log lines still require surrounding context to confirm the activity was authorized."
        )
    return render_badges(line1), render_badges(line2)


def build_proves_items(lines: List[ParsedLine]) -> str:
    """Build concise greyscale 'Proves' bullet list strictly from CONFIRMED parsed highlights."""
    items: List[str] = []
    seen = set()
    for ln in lines:
        for hl in ln.highlights:
            if hl.claim_label == "CONFIRMED":
                key = (hl.field_name, hl.value)
                if key in seen:
                    continue
                seen.add(key)
                items.append(
                    f'<li class="ev-item"><code>L{hl.line_no} · {esc(hl.field_name)}={esc(hl.value)}</code> — {render_badges(hl.proves)}</li>'
                )
                if len(items) >= 8:
                    break
        if len(items) >= 8:
            break
    if not items:
        items.append(
            f'<li class="ev-item">{render_badges(f"[CONFIRMED] {len(lines)} raw log line(s) recorded by this sensor.")}</li>'
        )
    return "\n".join(items)


def build_cant_prove_items(lines: List[ParsedLine], extra_items: Optional[List[Tuple[str, str]]] = None) -> str:
    items: List[Tuple[str, str]] = [
        (
            "Who was physically at the keyboard",
            "[UNKNOWN] A username or valid credential in a log proves which account was used, not which human operated it.",
        ),
        (
            "How credentials were obtained",
            "[UNKNOWN] These log lines cannot show whether a password, key, or token was entered normally, reused, phished, or stolen.",
        ),
        (
            "Intent or business authorization",
            "[UNVERIFIED] Failed logins, NTLM use, or elevated commands can be caused by mistyped passwords, legacy scripts, or approved admin work as well as unauthorized activity.",
        ),
        (
            "What happened before or after these lines",
            "[UNKNOWN] This file only reflects what this sensor saw during these lines; it cannot show files accessed, commands run inside a session, or activity on other hosts.",
        ),
    ]

    if any(ln.has_workstation_name for ln in lines):
        items.append((
            "Authenticity of client-reported workstation names",
            "[UNVERIFIED] Fields such as WorkstationName are supplied by the connecting client and can be spoofed; corroborating DHCP or endpoint logs are required.",
        ))
    if any(ln.has_missing_process for ln in lines):
        items.append((
            "Which process initiated the remote connection",
            "[UNKNOWN] Destination logs recorded ProcessName=- because the receiving host cannot observe processes running on the remote client.",
        ))
    if extra_items:
        items.extend(extra_items)

    return "\n".join(
        f'<li class="cant-item"><strong>{esc(title)}:</strong> {render_badges(body)}</li>'
        for title, body in items
    )


# ---------------------------------------------------------------------------
# Main generator
# ---------------------------------------------------------------------------

def generate_annotated_html(log_path: str, out_path: str, allow_overwrite: bool = False) -> str:
    if os.path.exists(out_path) and not allow_overwrite:
        sys.exit(f"{out_path} exists - pick a new name (add -2) or pass --overwrite")

    lines_raw, is_example = load_log_lines(log_path)
    if not lines_raw:
        sys.exit(f"No log lines found in {log_path}")

    email_meta = None
    suggested_verdict = None
    if is_email_document(lines_raw):
        parsed_lines, email_meta = parse_email_document(lines_raw, ParsedLine, add_highlight)
        from email_parser import compute_verdict
        suggested_verdict = compute_verdict(email_meta)["verdict"]
    else:
        parsed_lines = [parse_line(i + 1, raw) for i, raw in enumerate(lines_raw)]
        correlate_lines(parsed_lines)

    # Read explicit VERDICT_JSON / ACTION_JSON / SUMMARY_JSON / BASELINE_JSON / SEVERITY_JSON only if input is a values.json dict
    explicit_verdict = None
    explicit_action = None
    explicit_summary = None
    explicit_baseline = None
    explicit_severity = None
    if log_path.lower().endswith(".json"):
        try:
            raw_json = json.loads(open(log_path, "r", encoding="utf-8", errors="replace").read())
            if isinstance(raw_json, dict):
                if isinstance(raw_json.get("VERDICT_JSON"), dict):
                    explicit_verdict = raw_json["VERDICT_JSON"]
                if isinstance(raw_json.get("ACTION_JSON"), dict):
                    explicit_action = raw_json["ACTION_JSON"]
                if isinstance(raw_json.get("SUMMARY_JSON"), dict):
                    explicit_summary = raw_json["SUMMARY_JSON"]
                if isinstance(raw_json.get("BASELINE_JSON"), dict):
                    explicit_baseline = raw_json["BASELINE_JSON"]
                if isinstance(raw_json.get("SEVERITY_JSON"), dict):
                    explicit_severity = raw_json["SEVERITY_JSON"]
        except Exception:
            pass
    verdict_banner = render_verdict_banner(explicit_verdict, suggested=suggested_verdict)
    default_do_now = (
        "Check the defanged URLs/IPs in URLScan & VirusTotal (manual lookup) before deciding."
        if email_meta is not None
        else "Review the Evidence and Next Pivots below to confirm whether this activity was expected."
    )
    action_bar = render_action_bar(explicit_action, default_do_now=default_do_now)
    summary_4w = render_summary_4w(explicit_summary or derive_summary_from_lines(parsed_lines, email_meta))
    context_baseline = render_context_baseline(explicit_baseline)
    severity_impact = render_severity_impact(explicit_severity)
    next_pivots = render_next_pivots(build_pivot_queries_from_lines(parsed_lines, email_meta))

    attack_items = []
    if email_meta is not None:
        from email_parser import compute_verdict
        v_em = compute_verdict(email_meta)
        attack_items = [{
            "id": v_em["mitre_id"],
            "name": v_em["mitre_name"],
            "label": "INFERRED",
            "fields": v_em["mitre_basis"],
            "confirm": "Confirm malicious landing page or payload via URLScan / VirusTotal.",
            "rule_out": "Verified legitimate sender and benign destination page.",
        }]
    elif log_path.lower().endswith(".json"):
        try:
            rj = json.loads(open(log_path, "r", encoding="utf-8", errors="replace").read())
            if isinstance(rj, dict) and rj.get("ATTACK_JSON"):
                attack_items = rj["ATTACK_JSON"]
        except Exception:
            pass
    attack_collapsed = render_attack_collapsed(attack_items)

    det_data = {}
    explicit_esc_note = None
    if log_path.lower().endswith(".json"):
        try:
            rj = json.loads(open(log_path, "r", encoding="utf-8", errors="replace").read())
            if isinstance(rj, dict):
                if isinstance(rj.get("DETECTION_JSON"), dict):
                    det_data = rj["DETECTION_JSON"]
                if rj.get("ESCALATION_NOTE"):
                    explicit_esc_note = str(rj["ESCALATION_NOTE"])
        except Exception:
            pass
    detection_collapsed = render_detection_collapsed(det_data)
    summary_dict = explicit_summary or derive_summary_from_lines(parsed_lines, email_meta)
    escalation_collapsed = render_escalation_note_collapsed(
        explicit_note=explicit_esc_note,
        verdict_data=explicit_verdict,
        action_data=explicit_action,
        summary_data=summary_dict,
        severity_data=explicit_severity,
    )

    fmts = sorted({ln.fmt for ln in parsed_lines})
    fmt_label = " + ".join(fmts)
    normal_count = sum(1 for ln in parsed_lines if ln.status == "normal")
    suspicious_count = sum(1 for ln in parsed_lines if ln.status == "suspicious")

    if email_meta is not None:
        impact_1, impact_2 = build_email_impact(email_meta, parsed_lines, render_badges)
        email_triage_card = build_email_triage_card(email_meta, parsed_lines, render_badges)
        cant_prove = build_cant_prove_items(parsed_lines, build_email_cant_prove_extra(email_meta))
    else:
        impact_1, impact_2 = build_plain_english_impact(parsed_lines)
        email_triage_card = ""
        cant_prove = build_cant_prove_items(parsed_lines)

    flow_svg, flow_note = build_flow_svg(parsed_lines)
    annotated_rows = render_annotated_rows(parsed_lines)
    proves_items = build_proves_items(parsed_lines)

    example_badge = (
        '<span class="chip" style="color:#9494a0;border-color:#3a3a44">Example data: synthetic / redacted</span>'
        if is_example
        else ""
    )

    here = os.path.dirname(os.path.abspath(__file__))
    tpl = open(os.path.join(here, "template_annotated.html"), "r", encoding="utf-8").read()

    replacements = {
        "VERDICT_BANNER": verdict_banner,
        "ACTION_BAR": action_bar,
        "SUMMARY_BAR": summary_4w,
        "CONTEXT_BASELINE": context_baseline,
        "SEVERITY_IMPACT": severity_impact,
        "NEXT_PIVOTS": next_pivots,
        "ATTACK_COLLAPSED": attack_collapsed,
        "DETECTION_COLLAPSED": detection_collapsed,
        "ESCALATION_COLLAPSED": escalation_collapsed,
        "TITLE": esc(os.path.basename(log_path)),
        "LOG_FORMAT": esc(fmt_label),
        "SUBTITLE": render_badges(
            f"[CONFIRMED] Read-only annotated view of {os.path.basename(log_path)} "
            f"({len(parsed_lines)} lines). Click any highlighted field or callout to cross-highlight."
        ),
        "LINE_COUNT": str(len(parsed_lines)),
        "NORMAL_COUNT": str(normal_count),
        "SUSPICIOUS_COUNT": str(suspicious_count),
        "EXAMPLE_BADGE": example_badge,
        "IMPACT_LINE_1": impact_1,
        "IMPACT_LINE_2": impact_2,
        "FLOW_SVG": flow_svg,
        "FLOW_NOTE": flow_note,
        "ANNOTATED_ROWS": annotated_rows,
        "EMAIL_TRIAGE_CARD": email_triage_card,
        "PROVES_ITEMS": proves_items,
        "CANT_PROVE_ITEMS": cant_prove,
    }

    for k, v in replacements.items():
        tpl = tpl.replace("{{" + k + "}}", v)

    leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", tpl)
    assert not leftover, f"Leftover placeholders: {leftover}"

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(tpl)
    return out_path


def main(argv: Optional[List[str]] = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    allow_overwrite = "--overwrite" in argv or "-f" in argv or os.environ.get("OVERWRITE") == "1"
    positional = [a for a in argv if not a.startswith("-")]
    if len(positional) < 2:
        sys.exit("Usage: python3 annotate.py [--overwrite] <logfile> <out.html>")
    out = generate_annotated_html(positional[0], positional[1], allow_overwrite=allow_overwrite)
    print("wrote", out)


if __name__ == "__main__":
    main()
