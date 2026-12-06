#!/usr/bin/env python3
"""Raw email (.eml / Gmail 'Show original') parser & 5-step phishing triage helper
for Evidence Explainer's Annotated View mode.

Strictly read-only, pure Python stdlib, defangs all IOCs (hxxp[://]evil[.]com,
evil[.]com, 1[.]2[.]3[.]4), never fetches URLs live, never renders clickable links
to extracted IOCs, and words all next steps as recommendations (not commands).
"""

from __future__ import annotations

import email
import email.header
import hashlib
import html
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse


EMAIL_HEADER_PREFIXES = (
    "delivered-to:",
    "received:",
    "x-received:",
    "return-path:",
    "authentication-results:",
    "arc-authentication-results:",
    "received-spf:",
    "from:",
    "to:",
    "reply-to:",
    "subject:",
    "message-id:",
    "dkim-signature:",
    "x-mailer:",
    "x-php-originating-script:",
    "mime-version:",
    "content-type:",
)

URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
IPV4_BRACKET_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
CLIENT_IP_RE = re.compile(r"\bclient-ip=(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)
EMAIL_ADDR_RE = re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")

LURE_PATTERNS: List[Tuple[str, str]] = [
    ("confirm receive funds", "financial lure"),
    ("receive funds", "financial lure"),
    ("withdraw your earned funds", "financial urgency lure"),
    ("withdraw", "financial action lure"),
    ("earned funds", "financial lure"),
    ("usdt", "cryptocurrency lure"),
    ("cryptocurrency", "cryptocurrency lure"),
    ("more than 12 months", "inactivity urgency lure"),
    ("verify your account", "credential lure"),
    ("confirm your identity", "credential lure"),
    ("password expire", "credential urgency lure"),
    ("account suspended", "urgency / fear lure"),
    ("urgent", "urgency wording"),
    ("immediately", "urgency wording"),
    ("within 24 hours", "time-pressure urgency"),
    ("wire transfer", "financial lure"),
    ("code receipts", "transaction lure"),
]

PASTE_OR_REDIRECT_DOMAINS = (
    "te.legra.ph",
    "telegra.ph",
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "forms.gle",
    "linktr.ee",
)


def esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def defang_domain(domain: str) -> str:
    return domain.strip().lower().replace(".", "[.]")


def defang_ip(ip: str) -> str:
    return ip.strip().replace(".", "[.]")


def defang_url(url: str) -> str:
    """Defang URL as hxxp[://]evil[.]com/path so it can never be accidentally clicked."""
    u = url.strip().rstrip(".,;)")
    if re.match(r"^https://", u, re.IGNORECASE):
        rest = u[8:]
        scheme = "hxxps[://]"
    elif re.match(r"^http://", u, re.IGNORECASE):
        rest = u[7:]
        scheme = "hxxp[://]"
    else:
        return u.replace(".", "[.]")

    slash = rest.find("/")
    qmark = rest.find("?")
    cut = min(x for x in (slash, qmark, len(rest)) if x >= 0)
    host = rest[:cut]
    tail = rest[cut:]
    return scheme + host.replace(".", "[.]") + tail


def url_domain(url: str) -> str:
    try:
        return (urlparse(url.strip()).hostname or "").lower()
    except Exception:
        return ""


def email_domain(addr: str) -> str:
    if "@" in addr:
        return addr.split("@", 1)[1].strip().lower()
    return ""


def decode_mime_header(raw_val: str) -> str:
    """Decode RFC 2047 encoded-words safely."""
    try:
        parts = email.header.decode_header(raw_val)
        decoded_chunks: List[str] = []
        for chunk, charset in parts:
            if isinstance(chunk, bytes):
                decoded_chunks.append(chunk.decode(charset or "utf-8", errors="replace"))
            else:
                decoded_chunks.append(str(chunk))
        return "".join(decoded_chunks).strip()
    except Exception:
        return raw_val.strip()


def detect_lookalike_domain(domain: str) -> Optional[str]:
    """Flag punycode, digit-for-letter homoglyphs (e.g. paypa1.com), or paste/redirect hosts."""
    d = domain.strip().lower()
    if not d:
        return None
    if "xn--" in d:
        return "Punycode / IDN domain (xn--) — potential homograph lookalike"
    if any(d == p or d.endswith("." + p) for p in PASTE_OR_REDIRECT_DOMAINS):
        return "Public paste/redirect hosting domain frequently abused in phishing"
    labels = d.split(".")
    for lbl in labels[:-1]:
        # Digit embedded inside letters (e.g. paypa1, micros0ft, g00gle, amaz0n)
        if re.search(r"[a-z]{2,}[01357][a-z]*$|[a-z]+[01357][a-z]+", lbl) and not re.match(r"^(std|srv|mx|ns|mail|web|app|node)\d+$", lbl):
            return f"Digit-for-letter pattern in label '{lbl}' — possible lookalike domain"
    return None


def extract_attachment_hashes(raw_full: str) -> List[Dict[str, str]]:
    """Compute SHA-256 of any MIME attachment payloads locally (never executes or writes files)."""
    attachments: List[Dict[str, str]] = []
    try:
        msg = email.message_from_string(raw_full)
        if msg.is_multipart():
            for part in msg.walk():
                disp = str(part.get("Content-Disposition") or "")
                fname = part.get_filename()
                if fname or "attachment" in disp.lower():
                    payload = part.get_payload(decode=True) or b""
                    sha256 = hashlib.sha256(payload).hexdigest()
                    attachments.append({
                        "filename": decode_mime_header(fname) if fname else "(unnamed attachment)",
                        "content_type": part.get_content_type(),
                        "sha256": sha256,
                        "size": str(len(payload)),
                    })
    except Exception:
        pass
    return attachments


def is_email_document(lines_raw: List[str]) -> bool:
    """Return True if the input looks like raw email headers (.eml / Show original)."""
    hits = 0
    for ln in lines_raw[:40]:
        low = ln.lstrip().lower()
        if any(low.startswith(p) for p in EMAIL_HEADER_PREFIXES):
            hits += 1
    return hits >= 3


def parse_email_document(lines_raw: List[str], ParsedLine, add_highlight) -> Tuple[List, Dict]:
    """Parse raw email lines into ParsedLine objects + structured triage metadata."""
    meta: Dict = {
        "from_addr": "",
        "from_domain": "",
        "from_line": None,
        "from_decoded": "",
        "return_path": "",
        "return_path_domain": "",
        "return_path_line": None,
        "reply_to": "",
        "reply_to_domain": "",
        "reply_to_line": None,
        "to_addr": "",
        "subject_raw": "",
        "subject_decoded": "",
        "subject_line": None,
        "sending_ips": [],       # list of (ip, line_no, field_name)
        "sending_hosts": [],     # list of (host, line_no)
        "receiving_mta": "",
        "spf_result": "",
        "spf_line": None,
        "dkim_result": "",
        "dkim_domain": "",
        "dkim_line": None,
        "dmarc_result": "",
        "dmarc_policy": "",
        "dmarc_line": None,
        "mailer": "",
        "mailer_line": None,
        "php_script": "",
        "php_script_line": None,
        "content_type": "",
        "has_attachment": False,
        "attachments": [],       # list of {filename, content_type, sha256, size}
        "urls": [],              # list of (raw_url, defanged, domain, line_no, mismatch)
        "domains": {},           # domain -> {lines: [int], roles: [str]}
        "lookalikes": [],        # list of (domain, reason, line_no)
        "lures": [],             # list of (phrase, category, line_no)
        "contact_form_footer": False,
        "contact_form_line": None,
    }

    def record_domain(dom: str, line_no: int, role: str) -> None:
        d = dom.strip().lower()
        if not d or "." not in d:
            return
        entry = meta["domains"].setdefault(d, {"lines": [], "roles": []})
        if line_no not in entry["lines"]:
            entry["lines"].append(line_no)
        if role not in entry["roles"]:
            entry["roles"].append(role)

    # Check MIME attachments safely
    meta["attachments"] = extract_attachment_hashes("\n".join(lines_raw))
    if meta["attachments"]:
        meta["has_attachment"] = True

    # First pass: collect key header metadata
    header_end_idx = len(lines_raw)
    in_subject = False
    subject_parts: List[str] = []

    for idx, raw in enumerate(lines_raw):
        line_no = idx + 1
        low = raw.lower()

        if in_subject and (raw.startswith(" ") or raw.startswith("\t")):
            subject_parts.append(raw.strip())
            continue
        else:
            in_subject = False

        if low.startswith("from:"):
            val = raw.split(":", 1)[1].strip()
            m_addr = EMAIL_ADDR_RE.search(val)
            if m_addr:
                meta["from_addr"] = m_addr.group(1)
                meta["from_domain"] = email_domain(m_addr.group(1))
                record_domain(meta["from_domain"], line_no, "From")
            meta["from_line"] = line_no
            meta["from_decoded"] = decode_mime_header(val)
        elif low.startswith("return-path:"):
            val = raw.split(":", 1)[1].strip()
            m_addr = EMAIL_ADDR_RE.search(val)
            if m_addr:
                meta["return_path"] = m_addr.group(1)
                meta["return_path_domain"] = email_domain(m_addr.group(1))
                record_domain(meta["return_path_domain"], line_no, "Return-Path")
            meta["return_path_line"] = line_no
        elif low.startswith("reply-to:"):
            val = raw.split(":", 1)[1].strip()
            m_addr = EMAIL_ADDR_RE.search(val)
            if m_addr:
                meta["reply_to"] = m_addr.group(1)
                meta["reply_to_domain"] = email_domain(m_addr.group(1))
                record_domain(meta["reply_to_domain"], line_no, "Reply-To")
            meta["reply_to_line"] = line_no
        elif low.startswith("to:") and not meta["to_addr"]:
            val = raw.split(":", 1)[1].strip()
            m_addr = EMAIL_ADDR_RE.search(val)
            meta["to_addr"] = m_addr.group(1) if m_addr else val
        elif low.startswith("subject:"):
            val = raw.split(":", 1)[1].strip()
            meta["subject_line"] = line_no
            subject_parts = [val]
            in_subject = True
        elif low.startswith("x-mailer:"):
            meta["mailer"] = raw.split(":", 1)[1].strip()
            meta["mailer_line"] = line_no
        elif low.startswith("x-php-originating-script:"):
            meta["php_script"] = raw.split(":", 1)[1].strip()
            meta["php_script_line"] = line_no
        elif low.startswith("content-type:"):
            ct = raw.split(":", 1)[1].strip()
            if not meta["content_type"]:
                meta["content_type"] = ct
            if "multipart/mixed" in ct.lower():
                meta["has_attachment"] = True
        elif low.startswith("content-disposition:") and "attachment" in low:
            meta["has_attachment"] = True
        elif low.startswith("dkim-signature:"):
            meta["dkim_result"] = meta["dkim_result"] or "present"
            meta["dkim_line"] = line_no
            m_d = re.search(r"\bd=([A-Za-z0-9.-]+)", raw, re.IGNORECASE)
            if m_d:
                meta["dkim_domain"] = m_d.group(1).lower()
                record_domain(meta["dkim_domain"], line_no, "DKIM d=")
        elif low.startswith(("authentication-results:", "arc-authentication-results:")):
            m_hd = re.search(r"\bheader\.d=([A-Za-z0-9.-]+)", raw, re.IGNORECASE)
            if m_hd and not meta["dkim_domain"]:
                meta["dkim_domain"] = m_hd.group(1).lower()
                record_domain(meta["dkim_domain"], line_no, "DKIM header.d=")
        elif not re.match(r"^[A-Za-z0-9-]+:\s", raw) and not raw.startswith((" ", "\t")) and idx > 3:
            if header_end_idx == len(lines_raw):
                header_end_idx = idx

    if subject_parts:
        meta["subject_raw"] = " ".join(subject_parts)
        meta["subject_decoded"] = decode_mime_header(meta["subject_raw"])

    # Second pass: build ParsedLine for every line
    parsed_lines = []
    for idx, raw in enumerate(lines_raw):
        line_no = idx + 1
        low = raw.lower()
        parsed = ParsedLine(line_no=line_no, raw=raw, fmt="Email Headers / Body (.eml)")
        in_body = idx >= header_end_idx

        if low.startswith("received:"):
            m_ip = IPV4_BRACKET_RE.search(raw)
            m_from = re.search(r"\bfrom\s+([A-Za-z0-9.-]+)", raw, re.IGNORECASE)
            m_by = re.search(r"\bby\s+([A-Za-z0-9.:-]+)", raw, re.IGNORECASE)
            if m_ip:
                ip = m_ip.group(1)
                parsed.source_ip = ip
                parsed.source_ip_field = "Received.ip"
                meta["sending_ips"].append((ip, line_no, "Received"))
                add_highlight(
                    parsed, "Received.ip", ip, m_ip.start(1), m_ip.end(1),
                    "confirmed", "CONFIRMED",
                    f"[CONFIRMED] Receiving MTA recorded connecting server IP {ip} in this Received hop.",
                    "[UNVERIFIED] Does not prove who controlled the server or whether a web form/account on it was abused.",
                )
            if m_from:
                shost = m_from.group(1)
                meta["sending_hosts"].append((shost, line_no))
                record_domain(shost, line_no, "Received.from")
                add_highlight(
                    parsed, "Received.from", shost, m_from.start(1), m_from.end(1),
                    "confirmed", "CONFIRMED",
                    f"[CONFIRMED] Hop records sending host '{shost}'.",
                    "[UNVERIFIED] HELO/EHLO names can be configured by the sender; trust only the receiving MTA's recorded IP.",
                )
            if m_by:
                rhost = m_by.group(1)
                parsed.dest_host = rhost
                parsed.dest_host_field = "Received.by"
                if not meta["receiving_mta"] and "." in rhost:
                    meta["receiving_mta"] = rhost
                add_highlight(
                    parsed, "Received.by", rhost, m_by.start(1), m_by.end(1),
                    "confirmed", "CONFIRMED",
                    f"[CONFIRMED] Mail server '{rhost}' recorded receiving this hop.",
                    "[UNKNOWN] Does not show upstream activity before this server accepted the message.",
                )
            parsed.summary = "SMTP Received hop"

        elif low.startswith("received-spf:"):
            m_spf = re.search(r"Received-SPF:\s*(\w+)", raw, re.IGNORECASE)
            m_cip = CLIENT_IP_RE.search(raw)
            if m_spf:
                res = m_spf.group(1).lower()
                if not meta["spf_result"]:
                    meta["spf_result"] = res
                    meta["spf_line"] = line_no
                is_fail = res in ("fail", "softfail")
                parsed.outcome = f"SPF={res}"
                parsed.outcome_field = "Received-SPF"
                parsed.outcome_kind = "failure" if is_fail else "success"
                if is_fail:
                    parsed.status = "suspicious"
                add_highlight(
                    parsed, "Received-SPF", res, m_spf.start(1), m_spf.end(1),
                    "suspicious" if is_fail else "inferred",
                    "CONFIRMED" if is_fail else "INFERRED",
                    f"[CONFIRMED] Receiving MTA evaluated SPF as '{res}'."
                    + (" [INFERRED] SPF pass only confirms the sending IP is authorised for the envelope domain—not that the message is benign." if res == "pass" else ""),
                    "[UNVERIFIED] SPF pass does not prevent contact-form abuse or compromised legitimate servers from sending phishing.",
                )
            if m_cip:
                ip = m_cip.group(1)
                parsed.source_ip = ip
                parsed.source_ip_field = "client-ip"
                if all(x[0] != ip for x in meta["sending_ips"]):
                    meta["sending_ips"].append((ip, line_no, "Received-SPF"))
                add_highlight(
                    parsed, "client-ip", ip, m_cip.start(1), m_cip.end(1),
                    "confirmed", "CONFIRMED",
                    f"[CONFIRMED] SPF check evaluated connecting client IP {ip}.",
                    "[UNVERIFIED] Does not prove the IP's reputation or who triggered the email on that server.",
                )
            parsed.summary = f"SPF evaluation ({meta['spf_result'] or 'recorded'})"

        elif low.startswith("authentication-results:") or low.startswith("arc-authentication-results:"):
            hdr_name = "Authentication-Results" if low.startswith("authentication-results:") else "ARC-Authentication-Results"
            m_spf = re.search(r"\bspf=(\w+)", raw, re.IGNORECASE)
            m_dkim = re.search(r"\bdkim=(\w+)", raw, re.IGNORECASE)
            m_dmarc = re.search(r"\bdmarc=(\w+)", raw, re.IGNORECASE)
            m_pol = re.search(r"\bp=([A-Za-z]+)", raw)
            if m_spf:
                res = m_spf.group(1).lower()
                meta["spf_result"] = res
                meta["spf_line"] = line_no
                add_highlight(
                    parsed, f"{hdr_name}.spf", res, m_spf.start(), m_spf.end(),
                    "suspicious" if res in ("fail", "softfail") else "confirmed",
                    "CONFIRMED",
                    f"[CONFIRMED] {hdr_name} recorded spf={res}.",
                    "[UNVERIFIED] SPF checks the Return-Path server authorisation, not whether the email content is legitimate.",
                )
            if m_dkim:
                res = m_dkim.group(1).lower()
                meta["dkim_result"] = res
                meta["dkim_line"] = line_no
                add_highlight(
                    parsed, f"{hdr_name}.dkim", res, m_dkim.start(), m_dkim.end(),
                    "suspicious" if res == "fail" else "confirmed",
                    "CONFIRMED",
                    f"[CONFIRMED] {hdr_name} recorded dkim={res}.",
                    "[UNVERIFIED] DKIM confirms domain signing integrity, not that the message is benign.",
                )
            if m_dmarc:
                res = m_dmarc.group(1).lower()
                meta["dmarc_result"] = res
                meta["dmarc_line"] = line_no
                parsed.outcome = f"DMARC={res}" + (f" (p={m_pol.group(1)})" if m_pol else "")
                parsed.outcome_field = "dmarc"
                parsed.outcome_kind = "failure" if res == "fail" else "success"
                if res == "fail":
                    parsed.status = "suspicious"
                add_highlight(
                    parsed, f"{hdr_name}.dmarc", res, m_dmarc.start(), m_dmarc.end(),
                    "suspicious" if res == "fail" else "inferred",
                    "CONFIRMED" if res == "fail" else "INFERRED",
                    f"[CONFIRMED] {hdr_name} recorded dmarc={res}."
                    + (" [INFERRED] Passing DMARC via SPF alone (with no DKIM) only confirms alignment with the From domain—not that a claimed third-party brand sent it." if res == "pass" else ""),
                    "[UNVERIFIED] DMARC pass does not rule out phishing sent through a legitimate domain's web form or compromised host.",
                )
            if m_pol:
                pol = m_pol.group(1)
                meta["dmarc_policy"] = pol
                if pol.upper() == "NONE":
                    add_highlight(
                        parsed, "dmarc.policy", f"p={pol}", m_pol.start(), m_pol.end(),
                        "inferred", "INFERRED",
                        f"[CONFIRMED] Sender domain publishes DMARC policy p={pol}. [INFERRED] p=NONE is monitor-only and does not enforce rejection of unaligned mail.",
                        "[UNKNOWN] Does not show whether the domain owner actively reviews DMARC reports.",
                    )
            parsed.summary = f"{hdr_name} (SPF/DKIM/DMARC)"

        elif low.startswith("dkim-signature:"):
            m_d = re.search(r"\bd=([A-Za-z0-9.-]+)", raw, re.IGNORECASE)
            if m_d:
                ddom = m_d.group(1).lower()
                mismatch = bool(meta["from_domain"] and ddom != meta["from_domain"])
                if mismatch:
                    parsed.status = "suspicious"
                add_highlight(
                    parsed, "DKIM-Signature.d", ddom, m_d.start(), m_d.end(),
                    "suspicious" if mismatch else "confirmed",
                    "INFERRED" if mismatch else "CONFIRMED",
                    f"[CONFIRMED] DKIM signing domain is d={ddom}."
                    + (f" [INFERRED] Signing domain differs from From domain '{meta['from_domain']}'." if mismatch else " [CONFIRMED] Signing domain aligns with From domain."),
                    "[UNVERIFIED] Presence of a DKIM-Signature header does not prove signature validity without Authentication-Results.",
                )
            parsed.summary = "DKIM-Signature header"

        elif low.startswith("return-path:"):
            m_addr = EMAIL_ADDR_RE.search(raw)
            if m_addr:
                rp = m_addr.group(1)
                parsed.account = rp
                parsed.account_field = "Return-Path"
                aligned = (email_domain(rp) == meta["from_domain"]) if meta["from_domain"] else True
                if not aligned:
                    parsed.status = "suspicious"
                add_highlight(
                    parsed, "Return-Path", rp, m_addr.start(1), m_addr.end(1),
                    "confirmed" if aligned else "suspicious",
                    "CONFIRMED",
                    f"[CONFIRMED] Envelope bounce address (Return-Path) is '{rp}'."
                    + (" [CONFIRMED] Domain aligns with From header." if aligned else f" [INFERRED] Domain mismatches From domain '{meta['from_domain']}'."),
                    "[UNVERIFIED] Matching Return-Path and From does not prove the email body is legitimate.",
                )
            parsed.summary = f"Return-Path: {meta['return_path'] or 'recorded'}"

        elif low.startswith("from:"):
            m_addr = EMAIL_ADDR_RE.search(raw)
            if m_addr:
                addr = m_addr.group(1)
                parsed.account = addr
                parsed.account_field = "From"
                dec_note = f" (decoded display: '{meta['from_decoded']}')" if meta["from_decoded"] and "=?" in raw else ""
                add_highlight(
                    parsed, "From", addr, m_addr.start(1), m_addr.end(1),
                    "confirmed", "CONFIRMED",
                    f"[CONFIRMED] Visible From header address is '{addr}'{dec_note}.",
                    "[UNVERIFIED] Does not prove the message was intentionally sent by that organisation or matches any brand named in the body.",
                )
            parsed.summary = f"From: {meta['from_addr'] or 'recorded'}"

        elif low.startswith("reply-to:"):
            m_addr = EMAIL_ADDR_RE.search(raw)
            if m_addr:
                rto = m_addr.group(1)
                rdom = email_domain(rto)
                mismatch = bool(meta["from_domain"] and rdom and rdom != meta["from_domain"])
                parsed.account = rto
                parsed.account_field = "Reply-To"
                if mismatch:
                    parsed.status = "suspicious"
                add_highlight(
                    parsed, "Reply-To", rto, m_addr.start(1), m_addr.end(1),
                    "suspicious" if mismatch else "confirmed",
                    "INFERRED" if mismatch else "CONFIRMED",
                    f"[CONFIRMED] Replies are directed to '{rto}'."
                    + (f" [INFERRED] Reply-To domain '{rdom}' mismatches From domain '{meta['from_domain']}'." if mismatch else ""),
                    "[UNVERIFIED] A different Reply-To (such as a personal Gmail address) is common in small-business contact forms as well as phishing; verify in context.",
                )
            parsed.summary = f"Reply-To: {meta['reply_to'] or 'recorded'}"

        elif low.startswith("subject:"):
            val = raw.split(":", 1)[1].strip()
            s_idx = raw.find(val)
            dec = meta["subject_decoded"] or val
            matched_lures = [(kw, cat) for kw, cat in LURE_PATTERNS if kw in dec.lower()]
            for kw, cat in matched_lures:
                meta["lures"].append((kw, cat, line_no))
            if matched_lures:
                parsed.status = "suspicious"
            add_highlight(
                parsed, "Subject", dec if len(dec) <= 90 else dec[:88] + "…",
                s_idx, len(raw),
                "suspicious" if matched_lures else "confirmed",
                "INFERRED" if matched_lures else "CONFIRMED",
                f"[CONFIRMED] Subject header decodes to: '{dec}'."
                + (f" [INFERRED] Contains {matched_lures[0][1]} phrasing ('{matched_lures[0][0]}')." if matched_lures else ""),
                "[UNVERIFIED] Subject text alone is not proof of malice without checking headers and links.",
            )
            parsed.summary = f"Subject: {dec[:60]}"

        elif low.startswith("x-php-originating-script:"):
            val = raw.split(":", 1)[1].strip()
            s_idx = raw.find(val)
            parsed.status = "suspicious"
            add_highlight(
                parsed, "X-PHP-Originating-Script", val, s_idx, len(raw),
                "inferred", "INFERRED",
                f"[CONFIRMED] Mail was generated by PHP script '{val}' on the sending server. [INFERRED] Frequently seen in abused website contact forms.",
                "[UNVERIFIED] Does not prove whether the script was abused via a public form or compromised server-side.",
            )
            parsed.summary = f"PHP script origin: {val}"

        elif low.startswith("x-mailer:"):
            val = raw.split(":", 1)[1].strip()
            s_idx = raw.find(val)
            add_highlight(
                parsed, "X-Mailer", val, s_idx, len(raw),
                "inferred", "CONFIRMED",
                f"[CONFIRMED] Message header identifies mailer library '{val}'.",
                "[UNVERIFIED] X-Mailer is a client-set header and does not by itself prove malicious intent.",
            )
            parsed.summary = f"X-Mailer: {val[:50]}"

        elif low.startswith("content-type:"):
            val = raw.split(":", 1)[1].strip()
            s_idx = raw.find(val)
            add_highlight(
                parsed, "Content-Type", val, s_idx, len(raw),
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] Message Content-Type is '{val}'.",
                "[UNKNOWN] Plain-text body excludes embedded HTML forms, but can still contain malicious links.",
            )
            parsed.summary = f"Content-Type: {val}"

        elif low.startswith("to:") or low.startswith("delivered-to:"):
            hdr = raw.split(":", 1)[0]
            val = raw.split(":", 1)[1].strip()
            s_idx = raw.find(val)
            add_highlight(
                parsed, hdr, val, s_idx, len(raw),
                "confirmed", "CONFIRMED",
                f"[CONFIRMED] {hdr} records recipient '{val}'.",
                "[UNKNOWN] Does not show whether the recipient interacted with the message.",
            )
            parsed.summary = f"{hdr}: {val}"

        else:
            parsed.summary = "Email body line" if in_body else "Email header / continuation line"

        # Body checks: URLs, urgency/credential lures, contact-form footer
        if in_body:
            for um in URL_RE.finditer(raw):
                raw_u = um.group(0).rstrip(".,;)")
                defanged = defang_url(raw_u)
                udom = url_domain(raw_u)
                record_domain(udom, line_no, "Body URL")
                mismatch = bool(meta["from_domain"] and udom and not udom.endswith(meta["from_domain"]))
                meta["urls"].append((raw_u, defanged, udom, line_no, mismatch))
                if mismatch:
                    parsed.status = "suspicious"
                    parsed.outcome = f"External URL ({defang_domain(udom)})"
                    parsed.outcome_field = "body.url"
                    parsed.outcome_kind = "failure"
                add_highlight(
                    parsed, "body.url", defanged, um.start(), um.start() + len(raw_u),
                    "suspicious" if mismatch else "confirmed",
                    "INFERRED" if mismatch else "CONFIRMED",
                    f"[CONFIRMED] Body contains URL {defanged} (domain: {defang_domain(udom)})."
                    + (f" [INFERRED] URL domain mismatches From domain '{defang_domain(meta['from_domain'])}'." if mismatch else ""),
                    "[UNKNOWN] Without checking URLScan/VirusTotal, the destination page content and final redirect target are unverified. Never click the link.",
                )

            if any(tok in raw for tok in ("お問い合わせフォーム", "contact form")):
                meta["contact_form_footer"] = True
                meta["contact_form_line"] = line_no
                parsed.status = "suspicious"
                parsed.summary = "Contact-form auto-footer (possible form abuse clue)"

            body_lures = [(kw, cat) for kw, cat in LURE_PATTERNS if kw in low]
            for kw, cat in body_lures:
                meta["lures"].append((kw, cat, line_no))
            if body_lures and parsed.status != "suspicious":
                parsed.status = "suspicious"
                parsed.summary = f"Body contains {body_lures[0][1]} phrasing"

        # Connect chain fields for SVG flow diagram
        if parsed.source_ip and not parsed.dest_host and meta["receiving_mta"]:
            parsed.dest_host = meta["receiving_mta"]
            parsed.dest_host_field = "Received.by"
        if parsed.source_ip and not parsed.account and meta["from_addr"]:
            parsed.account = meta["from_addr"]
            parsed.account_field = "From"
        if parsed.outcome and not parsed.account and meta["from_addr"]:
            parsed.account = meta["from_addr"]
            parsed.account_field = "From"
        if parsed.outcome and not parsed.source_ip and meta["sending_ips"]:
            parsed.source_ip = meta["sending_ips"][0][0]
            parsed.source_ip_field = "Received.ip"
        if parsed.outcome and not parsed.dest_host and meta["receiving_mta"]:
            parsed.dest_host = meta["receiving_mta"]
            parsed.dest_host_field = "Received.by"

        parsed_lines.append(parsed)

    # Lookalike domain scan across all extracted domains
    for dom, info in meta["domains"].items():
        reason = detect_lookalike_domain(dom)
        if reason:
            meta["lookalikes"].append((dom, reason, info["lines"][0]))

    return parsed_lines, meta


def compute_verdict(meta: Dict) -> Dict:
    """Compute evidence-grounded verdict (MALICIOUS / SUSPICIOUS / BENIGN), escalation, and MITRE line."""
    ext_urls = [u for u in meta["urls"] if u[4]]
    evidence_cites: List[str] = []
    score = 0

    # Alignment checks
    if meta["return_path_domain"] and meta["from_domain"] and meta["return_path_domain"] != meta["from_domain"]:
        score += 2
        evidence_cites.append(f"L{meta['return_path_line']} Return-Path domain mismatch")
    if meta["reply_to_domain"] and meta["from_domain"] and meta["reply_to_domain"] != meta["from_domain"]:
        score += 2
        evidence_cites.append(f"L{meta['reply_to_line']} Reply-To domain mismatch ({meta['reply_to']})")
    if meta["dkim_domain"] and meta["from_domain"] and meta["dkim_domain"] != meta["from_domain"]:
        score += 2
        evidence_cites.append(f"L{meta['dkim_line']} DKIM d= domain mismatch ({meta['dkim_domain']})")
    elif not meta["dkim_domain"] and not meta["dkim_result"]:
        score += 1
        evidence_cites.append("Headers: DKIM signature absent")

    # Auth failures
    if meta["spf_result"] in ("fail", "softfail"):
        score += 2
        evidence_cites.append(f"L{meta['spf_line']} SPF={meta['spf_result']}")
    if meta["dmarc_result"] == "fail":
        score += 2
        evidence_cites.append(f"L{meta['dmarc_line']} DMARC=fail")
    if meta["dmarc_policy"].upper() == "NONE":
        evidence_cites.append(f"L{meta['dmarc_line']} DMARC p=NONE (monitor-only)")

    # External URLs / lookalikes / lures / contact-form abuse
    if ext_urls:
        score += 2
        evidence_cites.append(f"L{ext_urls[0][3]} external URL ({ext_urls[0][1]})")
    if meta["lookalikes"]:
        score += 1
        dom, _, lno = meta["lookalikes"][0]
        evidence_cites.append(f"L{lno} flagged domain ({defang_domain(dom)})")
    if meta["php_script"]:
        score += 1
        evidence_cites.append(f"L{meta['php_script_line']} X-PHP-Originating-Script ({meta['php_script']})")
    if meta["contact_form_footer"]:
        score += 1
        evidence_cites.append(f"L{meta['contact_form_line']} contact-form footer")
    if meta["lures"]:
        score += 1
        kw, _, lno = meta["lures"][0]
        evidence_cites.append(f"L{lno} lure wording ('{kw}')")

    # MITRE ATT&CK sub-technique
    if meta["has_attachment"]:
        mitre_id = "T1566.001"
        mitre_name = "Phishing: Spearphishing Attachment"
        mitre_basis = f"attachment detected ({len(meta['attachments'])} MIME part(s))"
    elif meta["urls"]:
        mitre_id = "T1566.002"
        mitre_name = "Phishing: Spearphishing Link"
        mitre_basis = f"body URL on L{meta['urls'][0][3]} with no attachment"
    else:
        mitre_id = "T1566"
        mitre_name = "Phishing (sub-technique UNVERIFIED)"
        mitre_basis = "no URL or attachment parsed from sample"

    # Verdict classification (never claims confirmed malicious without external URL/hash verdict unless auth spoof + payload)
    if score >= 6:
        verdict = "SUSPICIOUS"
        v_class = "v-suspicious"
        escalation = "Recommend escalating for Tier-2 / URLScan & VirusTotal verification"
        rationale = (
            "[INFERRED] Multiple phishing/contact-form abuse indicators align in this sample; "
            "[UNVERIFIED] confirm the defanged URL/hash in URLScan & VirusTotal before upgrading to MALICIOUS."
        )
    elif score >= 3:
        verdict = "SUSPICIOUS"
        v_class = "v-suspicious"
        escalation = "Recommend verifying defanged IOCs in URLScan & VirusTotal before escalating"
        rationale = (
            "[INFERRED] Notable header or link anomalies warrant safe IOC checks; "
            "[UNVERIFIED] headers alone do not confirm malicious payload."
        )
    else:
        verdict = "BENIGN"
        v_class = "v-benign"
        escalation = "No escalation indicated from headers alone (confirm with user if unexpected)"
        rationale = "[INFERRED] No header misalignment or suspicious links observed in the provided text."

    return {
        "verdict": verdict,
        "v_class": v_class,
        "escalation": escalation,
        "rationale": rationale,
        "mitre_id": mitre_id,
        "mitre_name": mitre_name,
        "mitre_basis": mitre_basis,
        "cites": evidence_cites,
    }


def build_email_impact(meta: Dict, lines: List, render_badges) -> Tuple[str, str]:
    """2-line Plain-English impact for non-technical staff, labeled, zero containment directives."""
    sender = meta["from_addr"] or "an unverified sender"
    ip_txt = defang_ip(meta["sending_ips"][0][0]) if meta["sending_ips"] else "an unrecorded IP"
    ext_urls = [u for u in meta["urls"] if u[4]]

    l1 = (
        f"[CONFIRMED] This email was sent from {sender} (server IP {ip_txt}) "
        f"with SPF={meta['spf_result'] or 'unknown'}, DMARC={meta['dmarc_result'] or 'unknown'}, "
        f"and {len(ext_urls)} external link(s) pointing to a different website"
        + (f" ({ext_urls[0][1]})." if ext_urls else ".")
    )

    reasons: List[str] = []
    if ext_urls:
        reasons.append("links to an unrelated external site")
    if meta["reply_to_domain"] and meta["from_domain"] and meta["reply_to_domain"] != meta["from_domain"]:
        reasons.append(f"replies go to a different domain ({meta['reply_to']})")
    if meta["php_script"] or meta["contact_form_footer"]:
        reasons.append("headers/footer indicate a website contact form (PHPMailer) rather than the brand named in the body")

    reason_str = "; ".join(reasons) if reasons else "suspicious header or lure indicators"
    l2 = (
        f"[INFERRED] The message shows classic phishing/contact-form abuse signs ({reason_str}). "
        "[UNVERIFIED] These headers alone cannot prove whether anyone clicked the link or what the destination page hosts until checked in URLScan/VirusTotal."
    )
    return render_badges(l1), render_badges(l2)


def _alignment_badge(from_dom: str, other_dom: str) -> Tuple[str, str]:
    if not other_dom:
        return '<span class="badge badge-unknown">ABSENT</span>', "Not present in headers"
    if not from_dom:
        return '<span class="badge badge-unverified">UNVERIFIED</span>', "From domain missing"
    if other_dom == from_dom:
        return '<span class="badge badge-confirmed">ALIGNED</span>', "Matches From domain"
    return '<span class="badge badge-suspicious">MISMATCH</span>', f"Differs from From ({defang_domain(from_dom)})"


def build_email_triage_card(meta: Dict, lines: List, render_badges) -> str:
    """Render the SOC Phishing Triage Assistant with all 3 must-haves + 3 nice-to-haves."""
    v = compute_verdict(meta)
    from_dom = meta["from_domain"]

    # 1. Sender alignment rows
    rp_badge, rp_note = _alignment_badge(from_dom, meta["return_path_domain"])
    rt_badge, rt_note = _alignment_badge(from_dom, meta["reply_to_domain"])
    dk_badge, dk_note = _alignment_badge(from_dom, meta["dkim_domain"])

    align_rows = f"""
      <tr>
        <td><code>From</code> (baseline)</td>
        <td><code>{esc(defang_domain(from_dom) if from_dom else 'UNKNOWN')}</code></td>
        <td>{f'L{meta["from_line"]}' if meta["from_line"] else '—'}</td>
        <td><span class="badge badge-confirmed">BASELINE</span></td>
        <td class="dim">{esc(meta['from_addr'] or 'Not recorded')}</td>
      </tr>
      <tr>
        <td><code>Return-Path</code></td>
        <td><code>{esc(defang_domain(meta['return_path_domain']) if meta['return_path_domain'] else 'ABSENT')}</code></td>
        <td>{f'L{meta["return_path_line"]}' if meta["return_path_line"] else '—'}</td>
        <td>{rp_badge}</td>
        <td class="dim">{esc(rp_note)}</td>
      </tr>
      <tr>
        <td><code>Reply-To</code></td>
        <td><code>{esc(defang_domain(meta['reply_to_domain']) if meta['reply_to_domain'] else 'ABSENT')}</code></td>
        <td>{f'L{meta["reply_to_line"]}' if meta["reply_to_line"] else '—'}</td>
        <td>{rt_badge}</td>
        <td class="dim">{esc(rt_note)}</td>
      </tr>
      <tr>
        <td><code>DKIM d=</code></td>
        <td><code>{esc(defang_domain(meta['dkim_domain']) if meta['dkim_domain'] else 'ABSENT')}</code></td>
        <td>{f'L{meta["dkim_line"]}' if meta["dkim_line"] else '—'}</td>
        <td>{dk_badge}</td>
        <td class="dim">{esc(dk_note)}</td>
      </tr>
    """

    # 2. IOC extraction table + manual one-click URLScan & VirusTotal links
    ioc_rows: List[str] = []
    ioc_plain_list: List[str] = []
    ioc_idx = 0

    # URLs
    seen_urls = set()
    for raw_u, defanged, udom, lno, mismatch in meta["urls"]:
        if defanged in seen_urls:
            continue
        seen_urls.add(defanged)
        ioc_idx += 1
        ioc_plain_list.append(f"URL (L{lno}): {defanged}")
        us_href = f"https://urlscan.io/search/#{quote(udom, safe='')}"
        vt_href = f"https://www.virustotal.com/gui/search/{quote(raw_u, safe='')}"
        ioc_rows.append(
            f'<tr>'
            f'<td><span class="badge badge-suspicious">URL</span></td>'
            f'<td><code id="ioc-{ioc_idx}">{esc(defanged)}</code></td>'
            f'<td>L{lno}</td>'
            f'<td class="ioc-actions">'
            f'<button class="copy-btn" style="padding:2px 9px;font-size:11px" onclick="copyTextById(\'ioc-{ioc_idx}\',this)">Copy</button>'
            f'<a class="lookup-link" href="{esc(us_href)}" target="_blank" rel="noopener noreferrer">URLScan ↗</a>'
            f'<a class="lookup-link" href="{esc(vt_href)}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>'
            f'</td></tr>'
        )

    # IPs
    seen_ips = set()
    for ip, lno, _ in meta["sending_ips"]:
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        ioc_idx += 1
        def_ip = defang_ip(ip)
        ioc_plain_list.append(f"IP (L{lno}): {def_ip}")
        us_href = f"https://urlscan.io/ip/{quote(ip, safe='')}"
        vt_href = f"https://www.virustotal.com/gui/ip-address/{quote(ip, safe='')}"
        ioc_rows.append(
            f'<tr>'
            f'<td><span class="badge badge-confirmed">IP</span></td>'
            f'<td><code id="ioc-{ioc_idx}">{esc(def_ip)}</code></td>'
            f'<td>L{lno}</td>'
            f'<td class="ioc-actions">'
            f'<button class="copy-btn" style="padding:2px 9px;font-size:11px" onclick="copyTextById(\'ioc-{ioc_idx}\',this)">Copy</button>'
            f'<a class="lookup-link" href="{esc(us_href)}" target="_blank" rel="noopener noreferrer">URLScan ↗</a>'
            f'<a class="lookup-link" href="{esc(vt_href)}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>'
            f'</td></tr>'
        )

    # Domains
    for dom, info in meta["domains"].items():
        ioc_idx += 1
        def_d = defang_domain(dom)
        lrefs = ",".join(f"L{n}" for n in info["lines"][:3])
        ioc_plain_list.append(f"Domain ({lrefs}, {'/'.join(info['roles'])}): {def_d}")
        us_href = f"https://urlscan.io/search/#domain:{quote(dom, safe='')}"
        vt_href = f"https://www.virustotal.com/gui/domain/{quote(dom, safe='')}"
        ioc_rows.append(
            f'<tr>'
            f'<td><span class="badge badge-inferred">DOMAIN</span></td>'
            f'<td><code id="ioc-{ioc_idx}">{esc(def_d)}</code> <span class="dim" style="font-size:11.5px">({esc(", ".join(info["roles"]))})</span></td>'
            f'<td>{esc(lrefs)}</td>'
            f'<td class="ioc-actions">'
            f'<button class="copy-btn" style="padding:2px 9px;font-size:11px" onclick="copyTextById(\'ioc-{ioc_idx}\',this)">Copy</button>'
            f'<a class="lookup-link" href="{esc(us_href)}" target="_blank" rel="noopener noreferrer">URLScan ↗</a>'
            f'<a class="lookup-link" href="{esc(vt_href)}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>'
            f'</td></tr>'
        )

    # Attachment hashes
    if meta["attachments"]:
        for att in meta["attachments"]:
            ioc_idx += 1
            sha = att["sha256"]
            ioc_plain_list.append(f"Attachment SHA-256 ({att['filename']}): {sha}")
            vt_href = f"https://www.virustotal.com/gui/file/{quote(sha, safe='')}"
            ioc_rows.append(
                f'<tr>'
                f'<td><span class="badge badge-suspicious">SHA-256</span></td>'
                f'<td><code id="ioc-{ioc_idx}">{esc(sha)}</code> <span class="dim" style="font-size:11.5px">({esc(att["filename"])})</span></td>'
                f'<td>MIME</td>'
                f'<td class="ioc-actions">'
                f'<button class="copy-btn" style="padding:2px 9px;font-size:11px" onclick="copyTextById(\'ioc-{ioc_idx}\',this)">Copy</button>'
                f'<a class="lookup-link" href="{esc(vt_href)}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>'
                f'</td></tr>'
            )
    else:
        ioc_rows.append(
            '<tr><td><span class="badge badge-confirmed">ATTACH</span></td>'
            '<td colspan="3" class="dim">None observed in this .eml (Content-Type: '
            f'<code>{esc(meta["content_type"] or "not recorded")}</code>)</td></tr>'
        )

    # 4. Nice-to-have: Lookalike domains + Urgency/Credential lures
    lookalike_html = (
        "<ul>" + "".join(
            f"<li>{render_badges(f'[INFERRED] Line {lno} · {defang_domain(d)}: {reason}')}</li>"
            for d, reason, lno in meta["lookalikes"]
        ) + "</ul>"
        if meta["lookalikes"]
        else f'<p class="dim" style="margin:4px 0 0">{render_badges("[CONFIRMED] No punycode (xn--) or digit-homoglyph lookalike domains detected in extracted domains.")}</p>'
    )

    seen_lures = set()
    lure_items = []
    for kw, cat, lno in meta["lures"]:
        if (kw, lno) in seen_lures:
            continue
        seen_lures.add((kw, lno))
        lure_items.append(f"<li>{render_badges(f'[INFERRED] Line {lno} · \"{kw}\" ({cat})')}</li>")
    lure_html = (
        "<ul>" + "".join(lure_items) + "</ul>"
        if lure_items
        else f'<p class="dim" style="margin:4px 0 0">{render_badges("[CONFIRMED] No urgency or credential-lure phrases matched.")}</p>'
    )

    # 5. Copyable Markdown write-up
    cites_str = "; ".join(v["cites"]) if v["cites"] else "See annotated lines"
    md_lines = [
        "# Phishing Triage Write-Up (Evidence-Backed)",
        "",
        "## Verdict & MITRE ATT&CK",
        f"- [INFERRED] **Verdict:** `{v['verdict']}` — {v['escalation']}",
        f"- [INFERRED] **MITRE ATT&CK:** `{v['mitre_id']}` ({v['mitre_name']}) — basis: {v['mitre_basis']}",
        f"- [CONFIRMED] **Evidence cited:** {cites_str}",
        "",
        "## Plain-English Summary (2 Lines)",
        f"1. [CONFIRMED] An email from `{meta['from_addr'] or 'unknown'}` (sending IP `{defang_ip(meta['sending_ips'][0][0]) if meta['sending_ips'] else 'unknown'}`, L{meta['sending_ips'][0][1] if meta['sending_ips'] else '?'}) passed SPF (`{meta['spf_result'] or 'unknown'}`) and DMARC (`{meta['dmarc_result'] or 'unknown'}`) with DKIM `{meta['dkim_result'] or 'absent'}`.",
        f"2. [INFERRED] Alignment and content clues ({cites_str}) indicate likely phishing; [UNVERIFIED] verify the defanged IOCs in URLScan/VirusTotal before finalising.",
        "",
        "## 1. Sender Alignment Check",
        f"- [CONFIRMED] **From (baseline):** `{defang_domain(from_dom) if from_dom else 'UNKNOWN'}` (L{meta['from_line'] or '?'})",
        f"- [CONFIRMED] **Return-Path:** `{defang_domain(meta['return_path_domain']) if meta['return_path_domain'] else 'ABSENT'}` (L{meta['return_path_line'] or '?'}) — {rp_note}",
        f"- [CONFIRMED] **Reply-To:** `{defang_domain(meta['reply_to_domain']) if meta['reply_to_domain'] else 'ABSENT'}` (L{meta['reply_to_line'] or '?'}) — {rt_note}",
        f"- [CONFIRMED] **DKIM d=:** `{defang_domain(meta['dkim_domain']) if meta['dkim_domain'] else 'ABSENT'}` (L{meta['dkim_line'] or '?'}) — {dk_note}",
        "",
        "## 2. Extracted IOCs (Defanged — Never Click)",
    ] + [f"- [CONFIRMED] `{line}`" for line in ioc_plain_list] + [
        "",
        "## 3. Recommended Next Steps (Advisory)",
        "- Verify defanged URLs, domains, and IPs in URLScan and VirusTotal (manual lookup only).",
        "- Consider notifying the recipient not to interact with the email if confirmed malicious.",
        "- Consider reviewing sender/domain filtering options with email administrators if confirmed abusive.",
    ]
    md_text = "\n".join(md_lines)
    all_iocs_text = "\n".join(ioc_plain_list)

    return f"""
  <div class="card">
    <h2>Phishing Triage Assistant · Alignment, IOCs &amp; Tool Suggestion</h2>
    <div class="safe-rule"><strong>Rule:</strong> Only uses data inside this <code>.eml</code>. Never fetches URLs live. All IOCs are defanged; lookup buttons open URLScan / VirusTotal manually only when you click them.</div>

    <div class="triage-step" style="margin-bottom:14px">
      <div class="verdict-top">
        <span class="badge badge-inferred">INFERRED</span>
        <span class="verdict-title">Suggested: {esc(v['verdict'])} (tool)</span>
        <span class="chip">MITRE: {esc(v['mitre_id'])} · {esc(v['mitre_name'])}</span>
      </div>
      <div style="font-size:13.5px;margin-bottom:6px"><strong>Escalation:</strong> {esc(v['escalation'])}</div>
      <div style="font-size:13px;color:#d4d4dc;margin-bottom:6px">{render_badges(v['rationale'])}</div>
      <div style="font-size:12.5px;color:var(--dim)"><strong>Cited evidence lines:</strong> {esc(cites_str)}</div>
    </div>

    <div class="triage-step" style="margin-bottom:12px">
      <h3>1 · Sender Alignment Check (From vs Return-Path · Reply-To · DKIM d=)</h3>
      <div style="overflow-x:auto">
        <table class="align-table">
          <thead><tr><th>Header</th><th>Domain (defanged)</th><th>Line</th><th>Alignment</th><th>Detail</th></tr></thead>
          <tbody>{align_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="triage-step" style="margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">
        <h3 style="margin:0">2 · Extracted IOCs (Defanged) &amp; Manual Lookups</h3>
        <button class="copy-btn" style="padding:3px 10px;font-size:11px" onclick="copyTextById('all-iocs-raw',this)">Copy all IOCs</button>
      </div>
      <pre id="all-iocs-raw" style="display:none">{esc(all_iocs_text)}</pre>
      <div style="overflow-x:auto">
        <table class="ioc-table">
          <thead><tr><th>Type</th><th>Defanged IOC</th><th>Line</th><th>Copy / Manual Lookup</th></tr></thead>
          <tbody>{"".join(ioc_rows)}</tbody>
        </table>
      </div>
    </div>

    <div class="triage-grid">
      <div class="triage-step">
        <h3>Lookalike / High-Risk Domain Flags</h3>
        {lookalike_html}
      </div>
      <div class="triage-step">
        <h3>Urgency &amp; Credential-Lure Wording</h3>
        {lure_html}
      </div>
    </div>

    <div class="next-steps">
      <h3>Recommended Next Steps (Advisory — Analyst Decides)</h3>
      <ul>
        <li>Verify the defanged URLs, domains, and sending IP in <strong>URLScan</strong> and <strong>VirusTotal</strong> using the manual lookup links above before finalising the verdict.</li>
        <li>If confirmed phishing, consider advising the recipient not to reply or interact with the message, and check whether other mailboxes received the same sender or URL.</li>
        <li>If confirmed abusive, consider recommending sender/domain filtering review to the email administrator (noting that this sender may be an abused legitimate website contact form).</li>
      </ul>
    </div>

    <div class="md-bar">
      <span class="dim" style="font:600 11.5px var(--mono);text-transform:uppercase;letter-spacing:.1em">Copyable Markdown Write-Up (CV / Ticket Ready)</span>
      <button class="copy-btn" onclick="copyTextById('md-writeup',this)">Copy Markdown</button>
    </div>
    <pre class="md-out" id="md-writeup">{esc(md_text)}</pre>
  </div>
"""


def build_email_cant_prove_extra(meta: Dict) -> List[Tuple[str, str]]:
    extra: List[Tuple[str, str]] = [
        (
            "What the external link hosts (until checked safely)",
            "[UNKNOWN] Raw email headers and body show the URL string only; the live landing page, redirects, and reputation must be checked in URLScan and VirusTotal without clicking.",
        ),
    ]
    if meta.get("spf_result") == "pass" or meta.get("dmarc_result") == "pass":
        extra.append((
            "That SPF/DMARC pass equals a legitimate email",
            "[UNVERIFIED] SPF and DMARC pass only prove the From domain's authorised server sent the message—abused web contact forms and compromised mailboxes also pass SPF/DMARC.",
        ))
    return extra
