"""Turn an analysis into a report a person can read or a machine can parse."""
from __future__ import annotations

import json
from typing import Dict

from . import stride

_SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def to_json(result: Dict) -> str:
    return json.dumps(result, indent=2)


def to_text(result: Dict, color: bool = False) -> str:
    C = {"b": "\x1b[1m", "d": "\x1b[2m", "r": "\x1b[91m", "y": "\x1b[93m",
         "g": "\x1b[92m", "c": "\x1b[96m", "x": "\x1b[0m"} if color else {k: "" for k in "bdrygcx"}
    s = result["summary"]
    out = []
    out.append(f"\n{C['b']}Mimar threat model: {result['name']}{C['x']}")
    grade_color = C['g'] if s["grade"] in ("A", "B") else (C['y'] if s["grade"] == "C" else C['r'])
    out.append(f"  score {grade_color}{s['score']}/100  grade {s['grade']}{C['x']}")
    out.append(f"  {s['zones']} zones, {s['elements']} components "
               f"({s['entities']} entities, {s['processes']} processes, {s['stores']} stores), {s['flows']} flows")
    out.append(f"  {s['weaknesses']} architecture weaknesses, {s['threats']} STRIDE threats")

    if result["problems"]:
        out.append(f"\n{C['y']}Model problems:{C['x']}")
        for p in result["problems"]:
            out.append("  - " + p)

    out.append(f"\n{C['b']}Architecture weaknesses{C['x']}  (most serious first)")
    if not result["weaknesses"]:
        out.append("  none found")
    for f in result["weaknesses"]:
        col = C['r'] if f["severity"] in ("critical", "high") else (C['y'] if f["severity"] == "medium" else C['d'])
        out.append(f"  {col}[{_SEV_LABEL[f['severity']]}]{C['x']} {f['title']}")
        out.append(f"      {f['why']}")
        out.append(f"      {C['c']}control:{C['x']} {f['control']}")

    out.append(f"\n{C['b']}STRIDE threat counts{C['x']}")
    for cat, count in result["stride_counts"].items():
        name = stride.CATEGORIES[cat][0]
        out.append(f"  {name:<24} {count}")
    out.append("")
    return "\n".join(out)


def to_markdown(result: Dict) -> str:
    s = result["summary"]
    out = []
    out.append("# Mimar threat model: " + result["name"])
    out.append("")
    out.append("**Score " + str(s["score"]) + " of 100, grade " + s["grade"] + ".** " +
               str(s["zones"]) + " zones, " + str(s["elements"]) + " components, " +
               str(s["flows"]) + " flows, " + str(s["weaknesses"]) + " architecture weaknesses, " +
               str(s["threats"]) + " STRIDE threats.")
    out.append("")
    out.append("## Architecture weaknesses")
    out.append("")
    if not result["weaknesses"]:
        out.append("None found.")
    for f in result["weaknesses"]:
        out.append("### " + _SEV_LABEL[f["severity"]] + ": " + f["title"])
        out.append("")
        out.append(f["why"])
        out.append("")
        out.append("**Control.** " + f["control"])
        out.append("")
    out.append("## STRIDE threat register")
    out.append("")
    out.append("| Category | Component | Threat | First mitigation |")
    out.append("| --- | --- | --- | --- |")
    for t in result["threats"]:
        out.append("| " + t["category_name"] + " | " + t["target_name"] + " | " +
                   t["description"] + " | " + t["mitigation"] + " |")
    out.append("")
    return "\n".join(out)


def to_html(result: Dict) -> str:
    s = result["summary"]
    grade_class = "good" if s["grade"] in ("A", "B") else ("warn" if s["grade"] == "C" else "bad")
    rows = []
    for f in result["weaknesses"]:
        rows.append('<tr><td class="sev ' + f["severity"] + '">' + f["severity"].capitalize() + '</td><td><strong>' +
                    _esc(f["title"]) + '</strong><br>' + _esc(f["why"]) + '</td><td>' + _esc(f["control"]) + '</td></tr>')
    trows = []
    for t in result["threats"]:
        trows.append("<tr><td>" + _esc(t["category_name"]) + "</td><td>" + _esc(t["target_name"]) +
                     "</td><td>" + _esc(t["description"]) + "</td><td>" + _esc(t["mitigation"]) + "</td></tr>")
    return _HTML.replace("{{name}}", _esc(result["name"])).replace("{{score}}", str(s["score"])) \
        .replace("{{grade}}", s["grade"]).replace("{{grade_class}}", grade_class) \
        .replace("{{zones}}", str(s["zones"])).replace("{{elements}}", str(s["elements"])) \
        .replace("{{flows}}", str(s["flows"])).replace("{{weaknesses}}", str(s["weaknesses"])) \
        .replace("{{threats}}", str(s["threats"])).replace("{{wrows}}", _WEAK.replace("{{rows}}", "\n".join(rows)) if rows else "<p>None found.</p>") \
        .replace("{{trows}}", "\n".join(trows))


def _esc(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


_WEAK = "<table><tr><th>Severity</th><th>Weakness</th><th>Control</th></tr>{{rows}}</table>"

_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Mimar: {{name}}</title>
<style>
:root{--paper:#fdfbf5;--ink:#14262e;--soft:#4d666f;--rule:#d3d6cc;--pen:#17404f;--bad:#b3261e;--mid:#8f5300;--good:#1d6b45}
body{margin:0;padding:40px 24px 64px;background:var(--paper);color:var(--ink);font:16px/1.6 system-ui,'Segoe UI',Roboto,Arial,sans-serif}
main{max-width:1080px;margin:0 auto}h1,h2{color:var(--pen);line-height:1.3}h1{margin:0;font-size:30px}h2{margin:48px 0 0;font-size:22px}
.grade{font-weight:700}.good{color:var(--good)}.warn{color:var(--mid)}.bad{color:var(--bad)}
table{width:100%;margin-top:16px;border-collapse:collapse;font-size:15px}
th,td{padding:12px 24px 12px 0;border-bottom:1px solid var(--rule);text-align:left;vertical-align:top}
th{color:var(--soft);font-weight:400}.sev{font-weight:700}.critical,.high{color:var(--bad)}.medium{color:var(--mid)}
tr{break-inside:avoid}
</style></head><body><main>
<h1>Mimar threat model: {{name}}</h1>
<p><span class="grade {{grade_class}}">Score {{score}} of 100, grade {{grade}}.</span>
{{zones}} zones, {{elements}} components, {{flows}} flows, {{weaknesses}} architecture weaknesses, {{threats}} STRIDE threats.</p>
<h2>Architecture weaknesses</h2>{{wrows}}
<h2>STRIDE threat register</h2>
<table><tr><th>Category</th><th>Component</th><th>Threat</th><th>First mitigation</th></tr>{{trows}}</table>
</main></body></html>"""
