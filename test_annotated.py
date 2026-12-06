#!/usr/bin/env python3
"""Verification tests for Evidence Explainer's Annotated View mode.

Checks:
1. Existing default mode (fill.py example.json) produces byte-identical output to examples/windows-4624-type3.html.
2. Annotated mode works on:
   - Linux auth.log (multi-line mixed normal + suspicious)
   - Existing example.json (Windows 4624 via RAW_JSON)
   - AWS CloudTrail JSONL
   - Entra ID sign-in JSONL
   - Firewall key=value log
3. Output HTML is self-contained (no external CDN/script/link tags), has no leftover {{PLACEHOLDERS}},
   shows raw lines with line numbers, has green/amber/red highlights and normal/suspicious markers,
   includes exact Line N · field = value callouts, inline SVG flow diagram, 2-line Plain-English impact,
   "What this can't prove" section, and ZERO containment directives.
4. Input log files are never modified (read-only).
"""

import hashlib
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FILL_PY = os.path.join(HERE, "fill.py")
ANNOTATE_PY = os.path.join(HERE, "annotate.py")

CONTAINMENT_TERMS = [
    "block the ip",
    "block ip",
    "isolate host",
    "isolate the host",
    "reset password",
    "reset the password",
    "disable account",
    "disable the account",
    "quarantine",
    "revoke token",
    "revoke session",
    "kill process",
]


def sha256(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def run_cmd(args):
    res = subprocess.run([sys.executable] + args, capture_output=True, text=True)
    assert res.returncode == 0, f"Command failed: {args}\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    return res


def assert_common_html_invariants(html_text: str, label: str) -> None:
    # No leftover placeholders
    leftovers = re.findall(r"\{\{[A-Z0-9_]+\}\}", html_text)
    assert not leftovers, f"[{label}] Leftover placeholders: {leftovers}"

    # Self-contained: no external scripts/stylesheets, and no clickable links except safe manual URLScan/VirusTotal lookups
    assert not re.search(r'<script[^>]+src=["\']https?://', html_text, re.IGNORECASE), (
        f"[{label}] External script found in self-contained HTML"
    )
    assert not re.search(r'<link[^>]+href=["\']https?://', html_text, re.IGNORECASE), (
        f"[{label}] External stylesheet found in self-contained HTML"
    )
    for href in re.findall(r'<a[^>]+href=["\'](https?://[^"\']+)["\']', html_text, re.IGNORECASE):
        assert href.startswith(("https://urlscan.io/", "https://www.virustotal.com/")), (
            f"[{label}] Unsafe clickable external link found in HTML: {href}"
        )

    # Required sections
    assert "Plain-English impact" in html_text, f"[{label}] Missing Plain-English impact section"
    assert "What this can't prove" in html_text, f"[{label}] Missing 'What this can't prove' section"
    assert "<svg " in html_text and "</svg>" in html_text, f"[{label}] Missing inline SVG flow diagram"

    # Exactly 2 impact lines
    impact_lines = re.findall(r'class="impact-line"', html_text)
    assert len(impact_lines) == 2, f"[{label}] Expected 2 Plain-English impact lines, got {len(impact_lines)}"

    # Evidence labels present
    assert "badge-confirmed" in html_text, f"[{label}] Missing CONFIRMED badge"
    assert "badge-inferred" in html_text or "badge-unverified" in html_text, f"[{label}] Missing INFERRED/UNVERIFIED badge"

    # Exact citation format in callouts
    assert re.search(r"Line \d+ · [^=]+ = ", html_text), f"[{label}] Missing 'Line N · field = value' callout citation"

    # No containment directives
    lower = html_text.lower()
    for term in CONTAINMENT_TERMS:
        assert term not in lower, f"[{label}] Containment directive found: {term!r}"


def test_default_mode_unchanged(tmp: str) -> None:
    out_default = os.path.join(tmp, "default-4624.html")
    run_cmd([FILL_PY, os.path.join(HERE, "example.json"), out_default])
    existing = os.path.join(HERE, "examples", "windows-4624-type3.html")
    assert open(out_default, encoding="utf-8").read() == open(existing, encoding="utf-8").read(), (
        "Default fill.py output changed compared to examples/windows-4624-type3.html!"
    )
    print("PASS: default fill.py mode unchanged")


def test_sample_auth_log(tmp: str) -> None:
    sample_log = os.path.join(HERE, "examples", "sample-auth.log")
    before_hash = sha256(sample_log)
    out_html = os.path.join(tmp, "auth-annotated.html")
    run_cmd([FILL_PY, "--mode", "annotated", sample_log, out_html])
    assert sha256(sample_log) == before_hash, "Input log file was modified!"

    text = open(out_html, encoding="utf-8").read()
    assert_common_html_invariants(text, "sample-auth.log")
    # Line numbers L1..L8
    for n in range(1, 9):
        assert f">L{n}<" in text, f"Missing line number L{n}"
    # Normal AND suspicious lines both marked
    assert "status-normal" in text and "status-suspicious" in text
    # All 3 highlight classes present (green=confirmed, amber=inferred, red=suspicious)
    assert "hl-confirmed" in text and "hl-inferred" in text and "hl-suspicious" in text
    # Exact values from log present
    assert "198.51.100.44" in text and "10.20.4.12" in text and "j.okafor" in text and "m.chen" in text
    print("PASS: Linux auth.log annotated view")


def test_windows_example_json(tmp: str) -> None:
    ex_json = os.path.join(HERE, "example.json")
    out_html = os.path.join(tmp, "win-annotated.html")
    run_cmd([ANNOTATE_PY, ex_json, out_html])
    text = open(out_html, encoding="utf-8").read()
    assert_common_html_invariants(text, "example.json")
    assert "FS01.corp.example.local" in text
    assert "10.20.4.37" in text
    assert "WorkstationName" in text
    assert "ProcessName" in text
    print("PASS: Windows Security example.json annotated view")


def test_cloudtrail_entra_firewall(tmp: str) -> None:
    # CloudTrail JSONL
    ct_log = os.path.join(tmp, "cloudtrail.jsonl")
    with open(ct_log, "w", encoding="utf-8") as f:
        f.write('{"eventName":"GetCallerIdentity","sourceIPAddress":"203.0.113.10","eventSource":"sts.amazonaws.com","userIdentity":{"userName":"ci-bot"}}\n')
        f.write('{"eventName":"ListSecrets","sourceIPAddress":"203.0.113.10","eventSource":"secretsmanager.amazonaws.com","userIdentity":{"userName":"ci-bot"},"errorCode":"AccessDenied"}\n')
    ct_out = os.path.join(tmp, "ct.html")
    run_cmd([FILL_PY, "--annotated", ct_log, ct_out])
    assert_common_html_invariants(open(ct_out, encoding="utf-8").read(), "cloudtrail")

    # Entra ID JSONL
    entra_log = os.path.join(tmp, "entra.jsonl")
    with open(entra_log, "w", encoding="utf-8") as f:
        f.write('{"userPrincipalName":"a.patel@example.local","ipAddress":"192.0.2.55","appDisplayName":"Microsoft 365","resultType":"50126","conditionalAccessStatus":"notApplied"}\n')
        f.write('{"userPrincipalName":"a.patel@example.local","ipAddress":"192.0.2.55","appDisplayName":"Microsoft 365","resultType":"0","conditionalAccessStatus":"success"}\n')
    entra_out = os.path.join(tmp, "entra.html")
    run_cmd([ANNOTATE_PY, entra_log, entra_out])
    assert_common_html_invariants(open(entra_out, encoding="utf-8").read(), "entra")

    # Firewall key=value
    fw_log = os.path.join(tmp, "fw.log")
    with open(fw_log, "w", encoding="utf-8") as f:
        f.write("2026-10-21T14:00:00Z action=allow src=10.20.1.5 dst=10.20.2.8 dpt=443 proto=TCP\n")
        f.write("2026-10-21T14:01:00Z action=deny src=10.20.1.5 dst=10.20.2.9 dpt=445 proto=TCP\n")
    fw_out = os.path.join(tmp, "fw.html")
    run_cmd([ANNOTATE_PY, fw_log, fw_out])
    assert_common_html_invariants(open(fw_out, encoding="utf-8").read(), "firewall")
    print("PASS: CloudTrail, Entra ID, and Firewall annotated views")


def test_phishing_email_eml(tmp: str) -> None:
    eml_path = os.path.join(HERE, "examples", "sample-phish-email.eml")
    before_hash = sha256(eml_path)
    out_html = os.path.join(tmp, "phish-annotated.html")
    run_cmd([FILL_PY, "--mode", "annotated", eml_path, out_html])
    assert sha256(eml_path) == before_hash, "Input .eml file was modified!"

    text = open(out_html, encoding="utf-8").read()
    assert_common_html_invariants(text, "sample-phish-email.eml")
    # 1. Sender alignment check
    assert "Sender Alignment Check" in text
    assert "DKIM d=" in text and "MISMATCH" in text and "ABSENT" in text
    # 2. Defanged IOCs + manual URLScan/VirusTotal lookups
    assert "hxxps[://]te[.]legra[.]ph/NSM-801222-10-25?riapresm9" in text
    assert "163[.]44[.]185[.]72" in text
    assert "https://urlscan.io/" in text and "https://www.virustotal.com/" in text
    assert "Copy all IOCs" in text
    # 3. Verdict banner stays UNVERIFIED + tool suggestion + MITRE + cited evidence lines
    assert "UNVERIFIED - analyst to decide" in text
    assert "Suggested: SUSPICIOUS (tool)" in text
    assert "T1566.002" in text
    assert "Cited evidence lines:" in text
    # Nice-to-haves
    assert "Lookalike / High-Risk Domain Flags" in text
    assert "Urgency &amp; Credential-Lure Wording" in text
    assert "Recommended Next Steps (Advisory" in text
    assert "Copy Markdown" in text

    # Quick check of lookalike detector on paypa1.com and punycode
    sys.path.insert(0, HERE)
    from email_parser import detect_lookalike_domain
    assert detect_lookalike_domain("paypa1.com") is not None
    assert detect_lookalike_domain("xn--pypal-4ve.com") is not None
    print("PASS: Phishing email (.eml) alignment, IOCs, verdict, lookalikes & advisory next steps")


def test_verdict_defaults_unverified(tmp: str) -> None:
    import json
    # 1. Missing VERDICT_JSON -> defaults to UNVERIFIED - analyst to decide (amber)
    ex_json = os.path.join(HERE, "example.json")
    out_default = os.path.join(tmp, "v-default.html")
    run_cmd([FILL_PY, ex_json, out_default])
    txt_def = open(out_default, encoding="utf-8").read()
    assert 'id="section-verdict"' in txt_def
    assert "verdict-amber" in txt_def
    assert "UNVERIFIED - analyst to decide" in txt_def

    # 2. Explicit True Positive with XSS payload in reason -> red + escaped
    data = json.load(open(ex_json, encoding="utf-8"))
    data["VERDICT_JSON"] = {
        "verdict": "True Positive",
        "confidence": "high",
        "reason": "Confirmed <script>alert(1)</script> lateral movement",
    }
    tp_json = os.path.join(tmp, "tp.json")
    json.dump(data, open(tp_json, "w", encoding="utf-8"))
    out_tp = os.path.join(tmp, "v-tp.html")
    run_cmd([FILL_PY, tp_json, out_tp])
    txt_tp = open(out_tp, encoding="utf-8").read()
    assert "verdict-red" in txt_tp
    assert "True Positive" in txt_tp
    assert "Confidence: high" in txt_tp
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in txt_tp
    assert "<script>alert(1)</script>" not in txt_tp

    # 3. Explicit Benign True Positive -> green
    data["VERDICT_JSON"] = {"verdict": "Benign True Positive", "confidence": "med", "reason": "Scheduled backup"}
    btp_json = os.path.join(tmp, "btp.json")
    json.dump(data, open(btp_json, "w", encoding="utf-8"))
    out_btp = os.path.join(tmp, "v-btp.html")
    run_cmd([FILL_PY, btp_json, out_btp])
    assert "verdict-green" in open(out_btp, encoding="utf-8").read()
    print("PASS: Section 1 Verdict Banner defaults UNVERIFIED and renders explicit verdicts safely")


def test_action_section(tmp: str) -> None:
    import json
    ex_json = os.path.join(HERE, "example.json")
    out_def = os.path.join(tmp, "act-def.html")
    run_cmd([FILL_PY, ex_json, out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert 'id="section-action"' in txt
    assert txt.index('id="section-verdict"') < txt.index('id="section-action"')
    assert '<span class="action-pill active">Monitor</span>' in txt

    data = json.load(open(ex_json, encoding="utf-8"))
    data["ACTION_JSON"] = {
        "action": "Escalate",
        "do_now": "Check <b>session</b> <script>alert(1)</script> on FS01",
    }
    esc_json = os.path.join(tmp, "act-esc.json")
    json.dump(data, open(esc_json, "w", encoding="utf-8"))
    out_esc = os.path.join(tmp, "act-esc.html")
    run_cmd([FILL_PY, esc_json, out_esc])
    txt_esc = open(out_esc, encoding="utf-8").read()
    assert '<span class="action-pill active">Escalate</span>' in txt_esc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in txt_esc
    assert "<script>alert(1)</script>" not in txt_esc
    print("PASS: Section 2 Action Bar renders after Verdict and escapes do_now safely")


def test_summary_4w_above_fold(tmp: str) -> None:
    import json
    ex_json = os.path.join(HERE, "example.json")
    out_def = os.path.join(tmp, "sum-def.html")
    run_cmd([FILL_PY, ex_json, out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert 'id="section-summary"' in txt
    assert txt.index('id="section-verdict"') < txt.index('id="section-action"') < txt.index('id="section-summary"')
    for label in (">Who<", ">What<", ">Where<", ">When<"):
        assert label in txt, f"Missing 4W cell {label}"
    assert "j.okafor" in txt and "10.20.4.37" in txt and "2026-10-21T14:32:07.512Z" in txt

    # Explicit SUMMARY_JSON with XSS payload -> escaped
    data = json.load(open(ex_json, encoding="utf-8"))
    data["SUMMARY_JSON"] = {"who": "alice<script>x</script>", "what": "logon", "where": "SRV01", "when": "now"}
    s_json = os.path.join(tmp, "sum-xss.json")
    json.dump(data, open(s_json, "w", encoding="utf-8"))
    out_xss = os.path.join(tmp, "sum-xss.html")
    run_cmd([FILL_PY, s_json, out_xss])
    txt_xss = open(out_xss, encoding="utf-8").read()
    assert "alice&lt;script&gt;x&lt;/script&gt;" in txt_xss
    assert "alice<script>x</script>" not in txt_xss
    print("PASS: Section 3 Summary 4W renders above the fold in order and escapes values")


def test_evidence_two_columns(tmp: str) -> None:
    # Check fill.py (default mode)
    out_def = os.path.join(tmp, "ev-def.html")
    run_cmd([FILL_PY, os.path.join(HERE, "example.json"), out_def])
    txt_def = open(out_def, encoding="utf-8").read()
    assert 'id="section-evidence"' in txt_def
    assert txt_def.index('id="section-summary"') < txt_def.index('id="section-evidence"')
    assert "<h3>Proves</h3>" in txt_def and "<h3>Does NOT prove</h3>" in txt_def

    # Check annotate.py (annotated mode)
    out_ann = os.path.join(tmp, "ev-ann.html")
    run_cmd([ANNOTATE_PY, os.path.join(HERE, "examples", "sample-auth.log"), out_ann])
    txt_ann = open(out_ann, encoding="utf-8").read()
    assert 'id="section-evidence"' in txt_ann
    assert txt_ann.index('id="section-summary"') < txt_ann.index('id="section-evidence"')
    assert "<h3>Proves</h3>" in txt_ann and "Does NOT prove" in txt_ann
    print("PASS: Section 4 Evidence two-column Proves | Does NOT prove renders after Summary")


def test_context_baseline_placeholder(tmp: str) -> None:
    import json
    ex_json = os.path.join(HERE, "example.json")
    out_def = os.path.join(tmp, "ctx-def.html")
    run_cmd([FILL_PY, ex_json, out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert 'id="section-context"' in txt
    assert txt.index('id="section-evidence"') < txt.index('id="section-context"')
    assert "No baseline data provided" in txt and "UNKNOWN" in txt

    data = json.load(open(ex_json, encoding="utf-8"))
    data["BASELINE_JSON"] = {
        "normal_for_entity": "Unusual — first NTLM logon from this subnet",
        "baseline": "Typically Kerberos from 10.20.4.0/24 <script>x</script>",
        "last_seen": "2026-10-20T09:15:00Z",
    }
    b_json = os.path.join(tmp, "ctx-val.json")
    json.dump(data, open(b_json, "w", encoding="utf-8"))
    out_val = os.path.join(tmp, "ctx-val.html")
    run_cmd([FILL_PY, b_json, out_val])
    txt_val = open(out_val, encoding="utf-8").read()
    assert "2026-10-20T09:15:00Z" in txt_val
    assert "&lt;script&gt;x&lt;/script&gt;" in txt_val
    assert "<script>x</script>" not in txt_val
    print("PASS: Section 5 Context baseline shows UNKNOWN placeholder by default and escapes explicit data")


def test_severity_and_impact(tmp: str) -> None:
    import json
    ex_json = os.path.join(HERE, "example.json")
    out_def = os.path.join(tmp, "sev-def.html")
    run_cmd([FILL_PY, ex_json, out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert 'id="section-severity"' in txt
    assert txt.index('id="section-context"') < txt.index('id="section-severity"')
    assert '<span class="action-pill active">UNKNOWN</span>' in txt

    data = json.load(open(ex_json, encoding="utf-8"))
    data["SEVERITY_JSON"] = {
        "level": "High",
        "impact": "File server shares exposed <script>alert(1)</script> if account compromised.",
    }
    s_json = os.path.join(tmp, "sev-hi.json")
    json.dump(data, open(s_json, "w", encoding="utf-8"))
    out_hi = os.path.join(tmp, "sev-hi.html")
    run_cmd([FILL_PY, s_json, out_hi])
    txt_hi = open(out_hi, encoding="utf-8").read()
    assert '<span class="action-pill active">High</span>' in txt_hi
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in txt_hi
    assert "<script>alert(1)</script>" not in txt_hi
    print("PASS: Section 6 Severity & Impact defaults UNKNOWN and escapes explicit impact")


def test_next_pivots_kql_and_splunk(tmp: str) -> None:
    # 1. Default fill.py mode
    out_def = os.path.join(tmp, "piv-def.html")
    run_cmd([FILL_PY, os.path.join(HERE, "example.json"), out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert 'id="section-pivots"' in txt
    assert txt.index('id="section-severity"') < txt.index('id="section-pivots"')
    assert "Copy KQL" in txt and "Copy Splunk" in txt
    assert "draft – verify before running" in txt

    # 2. Injection-safety check on quote_kql / quote_splunk and crafted log
    sys.path.insert(0, HERE)
    from annotate import quote_kql, quote_splunk
    payload = 'alice" | delete\nfoo'
    qk = quote_kql(payload)
    qs = quote_splunk(payload)
    assert qk.startswith('"') and qk.endswith('"') and '\\"' in qk and "\n" not in qk
    assert qs.startswith('"') and qs.endswith('"') and '\\"' in qs and "\n" not in qs

    # 3. Annotated mode generates both KQL & Splunk for sample-auth.log
    out_ann = os.path.join(tmp, "piv-ann.html")
    run_cmd([ANNOTATE_PY, os.path.join(HERE, "examples", "sample-auth.log"), out_ann])
    txt_ann = open(out_ann, encoding="utf-8").read()
    assert 'id="section-pivots"' in txt_ann
    assert "Copy KQL" in txt_ann and "Copy Splunk" in txt_ann
    assert "draft – verify before running" in txt_ann
    print("PASS: Section 7 Next Pivots renders injection-safe draft KQL & Splunk with copy buttons")


def test_raw_log_once_and_collapsed(tmp: str) -> None:
    import json
    # 1. Default fill.py mode: collapsed <details id="section-raw">, appears once, escapes XSS
    ex_json = os.path.join(HERE, "example.json")
    data = json.load(open(ex_json, encoding="utf-8"))
    data["RAW_JSON"] = "2026-10-21T14:32:07Z Computer=FS01 EventID=4624 <script>alert(1)</script>"
    x_json = os.path.join(tmp, "raw-xss.json")
    json.dump(data, open(x_json, "w", encoding="utf-8"))
    out_def = os.path.join(tmp, "raw-def.html")
    run_cmd([FILL_PY, x_json, out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-raw">' in txt
    assert txt.count('id="section-raw"') == 1
    assert txt.index('id="section-pivots"') < txt.index('id="section-raw"')
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in txt
    assert "<script>alert(1)</script>" not in txt

    # 2. Annotated mode: collapsed <details id="section-raw">, appears once, escapes XSS
    xss_log = os.path.join(tmp, "xss.log")
    open(xss_log, "w", encoding="utf-8").write(
        "Oct 21 14:10:02 app01 sshd[4102]: Failed password for <script>alert(1)</script> from 198.51.100.9 port 51204 ssh2\n"
    )
    out_ann = os.path.join(tmp, "raw-ann.html")
    run_cmd([ANNOTATE_PY, xss_log, out_ann])
    txt_ann = open(out_ann, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-raw">' in txt_ann
    assert txt_ann.count('id="section-raw"') == 1
    assert txt_ann.index('id="section-pivots"') < txt_ann.index('id="section-raw"')
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in txt_ann
    assert "<script>alert(1)</script>" not in txt_ann
    print("PASS: Section 8 Raw log appears once, collapsed by default, and escapes XSS")


def test_attack_collapsed_server_rendered(tmp: str) -> None:
    out_def = os.path.join(tmp, "att-def.html")
    run_cmd([FILL_PY, os.path.join(HERE, "example.json"), out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-attack">' in txt
    assert txt.index('id="section-raw"') < txt.index('id="section-attack"')
    assert "attack-list" not in txt  # no innerHTML attack rendering
    assert "T1078" in txt

    out_em = os.path.join(tmp, "att-em.html")
    run_cmd([ANNOTATE_PY, os.path.join(HERE, "examples", "sample-phish-email.eml"), out_em])
    txt_em = open(out_em, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-attack">' in txt_em
    assert txt_em.index('id="section-raw"') < txt_em.index('id="section-attack"')
    assert "T1566.002" in txt_em
    print("PASS: Section 9 ATT&CK mapping is collapsed and server-rendered without innerHTML")


def test_detection_collapsed_server_rendered(tmp: str) -> None:
    out_def = os.path.join(tmp, "det-def.html")
    run_cmd([FILL_PY, os.path.join(HERE, "example.json"), out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-detection">' in txt
    assert txt.index('id="section-attack"') < txt.index('id="section-detection"')
    assert "detection-body" not in txt  # no innerHTML detection rendering

    out_ann = os.path.join(tmp, "det-ann.html")
    run_cmd([ANNOTATE_PY, os.path.join(HERE, "examples", "sample-auth.log"), out_ann])
    txt_ann = open(out_ann, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-detection">' in txt_ann
    assert txt_ann.index('id="section-attack"') < txt_ann.index('id="section-detection"')
    print("PASS: Section 10 Draft Detection is collapsed and server-rendered without innerHTML")


def test_escalation_note_collapsed_and_copyable(tmp: str) -> None:
    import json
    ordered_ids = [
        'id="section-verdict"',
        'id="section-action"',
        'id="section-summary"',
        'id="section-evidence"',
        'id="section-context"',
        'id="section-severity"',
        'id="section-pivots"',
        'id="section-raw"',
        'id="section-attack"',
        'id="section-detection"',
        'id="section-escalation"',
    ]

    # 1. Verify full 1->11 DOM order in fill.py + Copy button + XSS escaping
    ex_json = os.path.join(HERE, "example.json")
    data = json.load(open(ex_json, encoding="utf-8"))
    data["ESCALATION_NOTE"] = "Escalate to Tier 2: <script>alert(1)</script>"
    e_json = os.path.join(tmp, "esc.json")
    json.dump(data, open(e_json, "w", encoding="utf-8"))
    out_def = os.path.join(tmp, "esc-def.html")
    run_cmd([FILL_PY, e_json, out_def])
    txt = open(out_def, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-escalation">' in txt
    assert "Copy Escalation Note" in txt
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in txt
    assert "<script>alert(1)</script>" not in txt
    positions = [txt.index(sec) for sec in ordered_ids]
    assert positions == sorted(positions), f"fill.py 1->11 DOM order broken: {positions}"

    # 2. Verify full 1->11 DOM order in annotate.py
    out_ann = os.path.join(tmp, "esc-ann.html")
    run_cmd([ANNOTATE_PY, os.path.join(HERE, "examples", "sample-phish-email.eml"), out_ann])
    txt_ann = open(out_ann, encoding="utf-8").read()
    assert '<details class="card collapse-card" id="section-escalation">' in txt_ann
    assert "Copy Escalation Note" in txt_ann
    pos_ann = [txt_ann.index(sec) for sec in ordered_ids]
    assert pos_ann == sorted(pos_ann), f"annotate.py 1->11 DOM order broken: {pos_ann}"
    print("PASS: Section 11 Escalation Note collapsed/copyable and full 1->11 DOM order verified")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        test_default_mode_unchanged(tmp)
        test_sample_auth_log(tmp)
        test_windows_example_json(tmp)
        test_cloudtrail_entra_firewall(tmp)
        test_phishing_email_eml(tmp)
        test_verdict_defaults_unverified(tmp)
        test_action_section(tmp)
        test_summary_4w_above_fold(tmp)
        test_evidence_two_columns(tmp)
        test_context_baseline_placeholder(tmp)
        test_severity_and_impact(tmp)
        test_next_pivots_kql_and_splunk(tmp)
        test_raw_log_once_and_collapsed(tmp)
        test_attack_collapsed_server_rendered(tmp)
        test_detection_collapsed_server_rendered(tmp)
        test_escalation_note_collapsed_and_copyable(tmp)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
