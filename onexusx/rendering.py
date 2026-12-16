from __future__ import annotations

from typing import Any, Dict, List, Set

from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label
from .orchestration import grade_color, sort_findings
from .ui_primitives import info, ok, print_header, section, wrap_print

# ═══════════════════════════════════════════════════════════════
# Terminal rendering
# ═══════════════════════════════════════════════════════════════


def score_bar(score: int, width: int = 24) -> str:
    n = int(round(width * score / 100))
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * n, clr) + color("░" * (width - n), C.DIM)

def render_findings(rep: Dict[str, Any], verbose: bool = True) -> None:
    ff = rep["findings"]
    if not ff:
        ok("No findings at the selected severity.")
        return
    cur = ""
    for f in ff:
        if f["category"] != cur and not verbose:
            pass
        loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
        print(f"  {sev_label(f['severity'])} {color(f['id'], C.CYAN)}  {color(f['title'], C.WHITE + C.BOLD)}")
        if f["detail"]:
            wrap_print(f["detail"], 8, C.WHITE)
        if loc:
            print(color("        ↳ " + loc, C.DIM))
        if f["evidence"]:
            print(color("        ≡ " + f["evidence"][:160], C.DIM))
        if verbose:
            refs = " ".join(x for x in (f["cwe"], ("ATT&CK " + f["mitre"]) if f["mitre"] else "") if x)
            if refs:
                print(color("        ⚑ " + refs, C.MAGENTA))
            wrap_print("Fix: " + f["remediation"], 8, C.GREEN)
        cur = f["category"]

def render_score(sc: Dict[str, Any], label: str = "Score") -> None:
    g = sc["grade"]
    print(f"  {color(label + ':', C.BOLD)} {score_bar(sc['score'])} "
          f"{color(str(sc['score']) + '/100', C.WHITE + C.BOLD)}  grade {color(g, grade_color(g))}")
    cnt = sc["counts"]
    print("  " + "  ".join(color(s.upper() + " " + str(cnt.get(s, 0)), _SEV_COLOR[s]) for s in SEVERITIES[:5]))

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("Target: " + rep["target"])
    kinds = ", ".join(k + "×" + str(v) for k, v in sorted(rep["kinds"].items())) or "none"
    info("Files parsed: " + str(len(rep["files"])) + " (" + kinds + ")")
    if rep["blobstores"]:
        info("Blobstore dirs: " + ", ".join(rep["blobstores"][:6]))
    print()
    render_findings(rep, verbose)
    print()
    render_score(rep["score"])

def render_result(result: Dict[str, Any], verbose: bool = True) -> None:
    for rep in result["reports"]:
        render_report(rep, verbose)
    if len(result["reports"]) > 1:
        print_header("Overall")
        render_score(result["overall"], "Overall")
    acts = top_actions(result)
    if acts:
        section("Top remediation actions")
        for f in acts:
            print(f"  {sev_label(f['severity'])} {color(f['id'], C.CYAN)} {f['remediation'][:110]}")
    print()

def top_actions(result: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out: List[Dict[str, Any]] = []
    allf = sort_findings([f for r in result["reports"] for f in r["findings"]])
    for f in allf:
        if f["id"] in seen or f["severity"] in ("info", "pass"):
            continue
        seen.add(f["id"])
        out.append(f)
        if len(out) >= n:
            break
    return out
