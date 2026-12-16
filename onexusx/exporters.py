from __future__ import annotations

from typing import Any, Dict, Tuple
import csv
import io
import json
import re

from .identity_constants import __edition__, __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# Exporters (TXT / MD / JSON / CSV / SARIF)
# ═══════════════════════════════════════════════════════════════


def report_to_txt(result: Dict[str, Any]) -> str:
    L = ["ONexusX " + __edition__ + " — Nexus Repository Manager configuration audit",
         "Generated : " + result["generated"], "Website   : " + __website__, ""]
    for rep in result["reports"]:
        sc = rep["score"]
        L.append("=" * 70)
        L.append("Target: " + rep["target"] + "   score " + str(sc["score"]) + "/100  grade " + sc["grade"])
        L.append("Files : " + str(len(rep["files"])))
        L.append("-" * 70)
        for f in rep["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("[" + f["severity"].upper() + "] " + f["id"] + "  " + f["title"])
            if f["detail"]:
                L.append("    detail   : " + f["detail"])
            if loc:
                L.append("    location : " + loc)
            if f["evidence"]:
                L.append("    evidence : " + f["evidence"])
            L.append("    refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
            L.append("    fix      : " + f["remediation"])
        L.append("")
    ov = result["overall"]
    L.append("Overall: " + str(ov["score"]) + "/100 grade " + ov["grade"] + "  " +
             " ".join(k + "=" + str(v) for k, v in ov["counts"].items() if k != "pass"))
    return "\n".join(L) + "\n"

def _md_esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(result: Dict[str, Any]) -> str:
    ov = result["overall"]
    L = ["# ONexusX — Nexus Repository Manager Audit", "",
         "*" + __edition__ + " · " + result["generated"] + " · " + __website__ + "*", "",
         "**Overall score:** " + str(ov["score"]) + "/100 — grade **" + ov["grade"] + "**", "",
         "| Severity | Count |", "|---|---|"]
    for s in SEVERITIES[:5]:
        L.append("| " + s + " | " + str(ov["counts"].get(s, 0)) + " |")
    for rep in result["reports"]:
        L += ["", "## " + _md_esc(rep["target"]), "",
              "Score " + str(rep["score"]["score"]) + "/100 (" + rep["score"]["grade"] + ") · " +
              str(len(rep["files"])) + " files", "",
              "| Sev | ID | Title | Location | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for f in rep["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + " | ".join([f["severity"], f["id"], _md_esc(f["title"]), _md_esc(loc),
                                        f["cwe"], f["mitre"]]) + " |")
        if rep["findings"]:
            L += ["", "### Details", ""]
            for f in rep["findings"]:
                L.append("- **" + f["id"] + "** " + _md_esc(f["title"]) +
                         ((" — " + _md_esc(f["detail"])) if f["detail"] else ""))
                if f["evidence"]:
                    L.append("  - evidence: `" + f["evidence"].replace("`", "'") + "`")
                L.append("  - fix: " + _md_esc(f["remediation"]))
    return "\n".join(L) + "\n"

def report_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False)

def report_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "severity", "id", "category", "title", "detail", "file", "line", "evidence",
                "cwe", "mitre", "remediation"])
    for rep in result["reports"]:
        for f in rep["findings"]:
            w.writerow([rep["target"], f["severity"], f["id"], f["category"], f["title"], f["detail"],
                        f["file"], f["line"], f["evidence"], f["cwe"], f["mitre"], f["remediation"]])
    return buf.getvalue()

def report_to_sarif(result: Dict[str, Any]) -> str:
    used = sorted({f["id"] for r in result["reports"] for f in r["findings"]})
    rules = []
    for rid in used:
        r = RULES[rid]
        tags = [r["category"]] + [x for x in (r["cwe"], r["mitre"]) if x]
        rules.append({"id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60],
                      "shortDescription": {"text": r["title"]},
                      "fullDescription": {"text": r["description"]},
                      "help": {"text": r["remediation"]},
                      "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
                      "properties": {"tags": tags, "security-severity":
                                     {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                      "low": "3.0", "info": "0.0"}.get(r["severity"], "0.0")}})
    results = []
    for rep in result["reports"]:
        for f in rep["findings"]:
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["file"] or rep["target"]}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            msg = f["title"] + ((": " + f["detail"]) if f["detail"] else "")
            results.append({"ruleId": f["id"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
                            "message": {"text": msg}, "locations": [loc],
                            "properties": {"severity": f["severity"], "evidence": f["evidence"]}})
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "ONexusX", "version": __version__,
                                           "informationUri": "https://" + __website__, "rules": rules}},
                       "results": results}]}
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"),
}
