from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

from .identity_constants import __edition__
from .checks_exports import build_bundle, check_bundle, check_data_dirs
from .checks_jetty import check_adminpw, check_jetty, check_logback, check_orient, check_vmoptions
from .checks_nginx import check_nginx
from .checks_props import check_props
from .colour_design_system import C
from .context_masking import Ctx
from .document_model import Target
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Audit orchestration & scoring
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((97, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """100 minus severity penalties; repeated hits of the same rule decay (½, ¼ …)."""
    per_rule: Dict[str, int] = {}
    pen = 0.0
    for f in findings:
        n = per_rule.get(f["id"], 0)
        pen += _SEV_PENALTY.get(f["severity"], 0) / (2 ** n)
        per_rule[f["id"]] = n + 1
    score = max(0, int(round(100 - pen)))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    if counts["critical"] and score > 59:
        score = 59
    elif counts["high"] and score > 89:
        score = 89
    return {"score": score, "grade": _letter(score), "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out: List[Dict[str, Any]] = []
    for f in findings:
        k = (f["id"], f["file"], f["detail"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["id"], f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, *a: Any) -> None:
    try:
        ff.extend(fn(*a))
    except Exception as e:  # never let one checker abort the audit
        ff.append(finding("NXX-180", "internal checker error in " + getattr(fn, "__name__", "?") + ": " +
                          type(e).__name__ + ": " + str(e)[:120], "", ""))

def audit_target(t: Target) -> Dict[str, Any]:
    ff: List[Dict[str, Any]] = []
    info_ctx: Dict[str, Any] = {}
    _safe_run(ff, check_props, t, info_ctx)
    _safe_run(ff, check_vmoptions, t)
    _safe_run(ff, check_jetty, t)
    _safe_run(ff, check_logback, t)
    _safe_run(ff, check_orient, t)
    _safe_run(ff, check_adminpw, t)
    _safe_run(ff, check_data_dirs, t)
    try:
        b, bf = build_bundle(t)
        ff.extend(bf)
        _safe_run(ff, check_bundle, b, t, info_ctx)
    except Exception as e:
        ff.append(finding("NXX-180", "bundle error: " + str(e)[:120], "", t.label))
    _safe_run(ff, check_nginx, t, info_ctx)
    for d in t.docs:
        if d.error and d.kind in ("props", "nginx", "vmoptions") and not d.text:
            ff.append(finding("NXX-180", d.error, "", d.name))
    if not t.docs and not t.blob_dirs:
        ff.append(finding("NXX-182", t.label, "", t.label))
    ff = sort_findings(dedupe(ff))
    kinds: Dict[str, int] = {}
    for d in t.docs:
        kinds[d.kind] = kinds.get(d.kind, 0) + 1
    return {"target": t.label, "files": [d.name for d in t.docs], "kinds": kinds,
            "blobstores": [t.ctx.display(p) for p in t.blob_dirs], "findings": ff,
            "score": compute_score(ff)}

def audit_targets(targets: List[Target], ctx: Ctx) -> Dict[str, Any]:
    reps = [audit_target(t) for t in targets]
    allf = [f for r in reps for f in r["findings"]]
    return {"tool": "ONexusX", "version": __edition__, "generated": stamp(utc=True),
            "root": str(ctx.root) if ctx.root else "", "reports": reps, "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    out = dict(result)
    out["reports"] = []
    for r in result.get("reports", []):
        rr = dict(r)
        rr["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(rr)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    worst = "pass"
    for r in result.get("reports", []):
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(worst, 0):
                worst = f["severity"]
    return worst
