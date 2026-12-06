# LogSense

An analyst-in-the-loop log and phishing evidence explainer that turns a single log event, a multi-line log file, or a raw phishing `.eml` into a self-contained SOC-ticket triage HTML page, separating what the evidence proves from what it doesn't.

![LogSense Preview](assets/screenshot.png)

## Why It Exists

AI log explanations often treat alert labels as proof. This tool keeps evidence, interpretation, and next steps separate.

## The Four Evidence Labels

Every claim and extracted entity carries an explicit evidence tag:

- **CONFIRMED**: Directly stated in a field in the log line.
- **INFERRED**: Follows logically from fields, but is not directly recorded.
- **UNVERIFIED**: A possible explanation or hypothesis that needs checking outside this log.
- **UNKNOWN**: Cannot be determined from this log line or sensor position.

Inferred, unverified, and unknown claims may never appear in the field anatomy or evidence ("This line proves") sections. Action items carry no labels.

## SOC-Ticket Triage Layout (11 Sections)

Every generated standalone HTML page follows the same top-to-bottom triage order (Sections 1–3 above the fold; colour only on the Verdict banner; everything else greyscale; Sections 8–11 collapsed via `<details>`):

1. **Verdict Banner**: `True Positive` / `False Positive` / `Benign True Positive`, confidence, and one-line reason. Defaults to `UNVERIFIED - analyst to decide` if not supplied in input JSON.
2. **Action**: `Close` / `Monitor` / `Escalate` plus one `"Do this now"` line.
3. **Summary (4W)**: `Who` / `What` / `Where` / `When` (user, action/event, host + source IP, timestamp).
4. **Evidence**: Two columns — **Proves** | **Does NOT prove**.
5. **Context**: Baseline & last-seen (explicit `[UNKNOWN]` placeholder when no baseline data is supplied).
6. **Severity & Impact**: `Low` / `Med` / `High` / `UNKNOWN` plus *"What breaks if it's real"*.
7. **Next Pivots**: 2–3 copy-ready, injection-safe **KQL** and **Splunk (SPL)** draft queries (`draft – verify before running`).
8. **Raw Log** *(collapsed)*: Shown once, server-side HTML-escaped (no `innerHTML` on log data).
9. **ATT&CK Mapping** *(collapsed)*: Candidate MITRE ATT&CK techniques with confirmation and rule-out criteria.
10. **Draft Detection** *(collapsed)*: Untested SIEM-agnostic detection idea, false positives, and missing telemetry.
11. **Escalation Note** *(collapsed)*: Copy-paste draft ticket / escalation summary.

## How to Run

Generate an evidence page from a JSON values file:

```bash
python3 fill.py example.json output.html
```

To overwrite an existing output file during iteration:

```bash
python3 fill.py --overwrite example.json output.html
```

A generated sample is available at `examples/windows-4624-type3.html`.

### Annotated View Mode (Read-Only HTML)

Generate a self-contained, offline-ready annotated HTML page directly from a raw log file (Linux `auth.log`/`sshd`/`sudo`, Windows Security/Sysmon key=value, AWS CloudTrail JSON/JSONL, Entra ID JSON/JSONL, firewall key=value, raw email headers/body `.eml` from Gmail "Show original" / Outlook "View message source", or an existing `values.json`):

```bash
python3 fill.py --mode annotated examples/sample-auth.log output-annotated.html
```

Or run `annotate.py` directly (supports `--overwrite` / `-f`):

```bash
python3 annotate.py examples/sample-auth.log output-annotated.html
```

Each annotated page includes:
- Numbered raw log lines with normal vs suspicious line markers and filter controls
- Colour-coded field highlights (green = `CONFIRMED`, amber = `INFERRED`, red = suspicious)
- Side-by-side callout boxes citing `Line N · field = value`, what the field proves, and what it cannot prove
- An inline SVG flow diagram built strictly from log fields
- A 2-line Plain-English impact box for non-technical staff (no containment directives)
- A dedicated "What this can't prove" section

A generated sample is available at `examples/sample-auth-annotated.html`.

## Limits

- Single-event JSON mode (`fill.py`) analyses one structured event; use `--mode annotated` (`annotate.py`) for multi-line logs and raw `.eml` emails.
- ATT&CK mappings are candidates, never confirmed from one log alone.
- Detection ideas and auto-generated KQL/Splunk pivots are untested drafts (`draft – verify before running`).
- Sample data is synthetic or redacted.
- The analyst makes every decision; LogSense never invents a verdict (`UNVERIFIED - analyst to decide` by default).
- Never fetches URLs live; all extracted email IOCs are defanged.

## Security Pipeline (Forge Guard CI)

Every push and pull request runs `.github/workflows/forge-guard.yml` with least-privilege `contents: read` permissions and four automated gates:

```mermaid
flowchart LR
  A["Push / Pull Request"] --> B["Python Unit Tests<br/>(test_annotated.py)"]
  A --> C["Gitleaks<br/>(Secret Detection)"]
  A --> D["Semgrep SAST<br/>(Python + OWASP Top 10)"]
  A --> E["Trivy FS<br/>(Vulns, Secrets, Misconfig)"]
  B --> F{"All Gates Green?"}
  C --> F
  D --> F
  E --> F
  F -- "Yes" --> G["Merge Ready"]
  F -- "No (Finding Caught)" --> H["Build Blocked — Fix Required"]
```

## Roadmap

- Cross-source timeline correlation across multiple log files
- Baseline / CMDB enrichment hooks
