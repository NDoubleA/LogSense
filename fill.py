#!/usr/bin/env python3
"""Fill the /evidence template. Usage:
  python3 fill.py [--overwrite] values.json out.html
  python3 fill.py --mode annotated [--overwrite] logfile out.html
values.json: keys = placeholder names. *_JSON keys hold real JSON (lists/objects/strings);
all other keys hold HTML strings. Refuses to overwrite unless --overwrite/-f is passed,
and fails on any leftover {{PLACEHOLDER}}."""
import json, os, re, sys

BADGE_MAP = {
    "[CONFIRMED]": '<span class="badge badge-confirmed">CONFIRMED</span>',
    "[INFERRED]": '<span class="badge badge-inferred">INFERRED</span>',
    "[UNVERIFIED]": '<span class="badge badge-unverified">UNVERIFIED</span>',
    "[UNKNOWN]": '<span class="badge badge-unknown">UNKNOWN</span>',
}

def replace_badges(obj):
    if isinstance(obj, str):
        for tag, badge in BADGE_MAP.items():
            obj = obj.replace(tag, badge)
        return obj
    elif isinstance(obj, list):
        return [replace_badges(x) for x in obj]
    elif isinstance(obj, dict):
        return {k: replace_badges(v) for k, v in obj.items()}
    return obj

here = os.path.dirname(os.path.abspath(__file__))
raw_argv = sys.argv[1:]
allow_overwrite = "--overwrite" in raw_argv or "-f" in raw_argv or os.environ.get("OVERWRITE") == "1"

mode = "default"
positional = []
i = 0
while i < len(raw_argv):
    tok = raw_argv[i]
    if tok == "--annotated":
        mode = "annotated"
    elif tok.startswith("--mode="):
        mode = tok.split("=", 1)[1].strip().lower()
    elif tok == "--mode" and i + 1 < len(raw_argv):
        mode = raw_argv[i + 1].strip().lower()
        i += 1
    elif not tok.startswith("-"):
        positional.append(tok)
    i += 1

if mode == "annotated":
    if len(positional) < 2:
        sys.exit("Usage: python3 fill.py --mode annotated [--overwrite] <logfile> <out.html>")
    from annotate import generate_annotated_html
    out = generate_annotated_html(positional[0], positional[1], allow_overwrite=allow_overwrite)
    print("wrote", out)
    sys.exit(0)
elif mode != "default":
    sys.exit(f"Unknown mode: {mode} (supported: default, annotated)")

args = positional
if len(args) < 2:
    sys.exit("Usage: python3 fill.py [--overwrite] values.json out.html")
vals_path, out = args[0], args[1]

tpl = open(os.path.join(here, "template.html"), encoding="utf-8").read()
vals = json.load(open(vals_path, encoding="utf-8"))

# Backwards compatibility: default optional JSON placeholders if absent
vals.setdefault("CHALLENGE_JSON", [])
vals.setdefault("ENTITIES_JSON", {"entities": [], "relationships": []})
vals.setdefault("DECISION_TREE_JSON", {})
vals.setdefault("ATTACK_JSON", [])
vals.setdefault("DETECTION_JSON", {})

from annotate import (
    build_pivot_queries_from_values,
    derive_summary_from_values,
    render_action_bar,
    render_attack_collapsed,
    render_context_baseline,
    render_detection_collapsed,
    render_escalation_note_collapsed,
    render_next_pivots,
    render_raw_log_collapsed,
    render_severity_impact,
    render_summary_4w,
    render_verdict_banner,
)
_summary_dict = vals.get("SUMMARY_JSON") or derive_summary_from_values(vals)
vals["VERDICT_BANNER"] = render_verdict_banner(vals.get("VERDICT_JSON"))
vals["ACTION_BAR"] = render_action_bar(vals.get("ACTION_JSON"))
vals["SUMMARY_BAR"] = render_summary_4w(_summary_dict)
vals["CONTEXT_BASELINE"] = render_context_baseline(vals.get("BASELINE_JSON"))
vals["SEVERITY_IMPACT"] = render_severity_impact(vals.get("SEVERITY_JSON"))
vals["NEXT_PIVOTS"] = render_next_pivots(build_pivot_queries_from_values(vals))
vals["RAW_LOG_COLLAPSED"] = render_raw_log_collapsed(vals.get("RAW_JSON"))
vals["ATTACK_COLLAPSED"] = render_attack_collapsed(vals.get("ATTACK_JSON"))
vals["DETECTION_COLLAPSED"] = render_detection_collapsed(vals.get("DETECTION_JSON"))
vals["ESCALATION_COLLAPSED"] = render_escalation_note_collapsed(
    explicit_note=vals.get("ESCALATION_NOTE"),
    verdict_data=vals.get("VERDICT_JSON"),
    action_data=vals.get("ACTION_JSON"),
    summary_data=_summary_dict,
    severity_data=vals.get("SEVERITY_JSON"),
)

vals = replace_badges(vals)

needed = set(re.findall(r"\{\{([A-Z_]+)\}\}", tpl))
missing = needed - set(vals)
if missing:
    sys.exit(f"Missing values for: {sorted(missing)}")
for k in needed:
    v = vals[k]
    if k.endswith("_JSON"):
        v = json.dumps(v, ensure_ascii=False).replace("</", "<\\/")
    tpl = tpl.replace("{{" + k + "}}", v)
left = re.findall(r"\{\{[A-Z_]+\}\}", tpl)
assert not left, f"Leftover placeholders: {left}"
if os.path.exists(out) and not allow_overwrite:
    sys.exit(f"{out} exists - pick a new name (add -2), never overwrite")
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
open(out, "w", encoding="utf-8").write(tpl)
print("wrote", out)
