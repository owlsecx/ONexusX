from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional
import argparse
import csv
import io
import json
import sys

from .identity_constants import __edition__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .context_masking import Ctx
from .demo_selftest import run_demo
from .document_model import Doc, Target, _guess_kind, _peek, build_target, classify_path, discover
from .exporters import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .orchestration import audit_targets, filter_min, worst_severity
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI mode
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  ONexusX /opt/sonatype                               audit install dir + sonatype-work
  ONexusX /nexus-data                                 audit a $data-dir (Docker volume)
  ONexusX --file /opt/sonatype/nexus/etc/jetty/jetty-https.xml
  ONexusX --export ./exports                          audit REST/UI exports (JSON / XML)
  ONexusX /opt/sonatype --nginx /etc/nginx/conf.d/nexus.conf
  ONexusX --root /mnt/image                           discover & audit an offline tree
  ONexusX --scan                                      discover Nexus installs on this host
  ONexusX /opt/sonatype --sarif -o onexusx.sarif --min-severity medium --fail-on high
  ONexusX --list-rules --format md
  ONexusX --explain NXX-110
  ONexusX --template nginx > nexus-nginx.conf
  ONexusX --demo                                      self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        refs = " ".join(x for x in (r["cwe"], r["mitre"]) if x)
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(11) + r["title"] +
                 ("  [" + refs + "]" if refs else ""))
    L.append("")
    L.append(str(len(rules)) + " rules")
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ONexusX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="ONexusX — offline, read-only Sonatype Nexus Repository Manager configuration auditor")
    parser.add_argument("paths", nargs="*", metavar="PATH", help="install dir, $data-dir or config file(s)")
    parser.add_argument("--file", metavar="FILE", action="append", help="single config file (repeatable)")
    parser.add_argument("--export", metavar="FILE/DIR", action="append",
                        help="REST/UI export JSON or XML file / directory (repeatable)")
    parser.add_argument("--nginx", metavar="FILE", action="append", help="nginx snippet fronting Nexus (repeatable)")
    parser.add_argument("--data", metavar="DIR", action="append", help="$data-dir for blobstore permission walk")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root; discover installs inside it")
    parser.add_argument("--scan", action="store_true", help="discover Nexus installs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / blobstore permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. NXX-110)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"ONexusX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    groups: Dict[str, List[Path]] = {}
    for key, vals in (("paths", args.paths), ("file", args.file), ("export", args.export),
                      ("nginx", args.nginx), ("data", args.data)):
        groups[key] = []
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            groups[key].append(p)
    for dd in groups["data"]:
        if not dd.is_dir():
            print(f"[ERROR] --data is not a directory: {dd}", file=sys.stderr)
            return 1
    targets: List[Target] = [build_target(p, ctx) for p in groups["paths"]]
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base, ctx)
        known = {str(p.resolve()) for p in groups["paths"]}
        targets.extend(build_target(p, ctx) for p in found if str(p.resolve()) not in known)
        if not found:
            print(f"[!] no Nexus installation discovered under {base}", file=sys.stderr)
    extra: List[Doc] = []
    for p in groups["file"]:
        extra.append(Doc(p, classify_path(p, _peek(p)) or _guess_kind(p), ctx))
    for e in groups["export"]:
        files = sorted(list(e.glob("*.json")) + list(e.glob("*.xml"))) if e.is_dir() else [e]
        extra.extend(Doc(f, "export", ctx) for f in files)
    extra.extend(Doc(p, "nginx", ctx) for p in groups["nginx"])
    if extra or groups["data"]:
        if not targets:
            names = [d.name for d in extra] + [ctx.display(p) for p in groups["data"]]
            targets.append(Target(", ".join(names[:3]) + (" …" if len(names) > 3 else ""), ctx))
        targets[0].docs.extend(extra)
        for dd in groups["data"]:
            targets[0].data_dirs.append(dd)
            if (dd / "blobs").is_dir():
                targets[0].blob_dirs.extend(b for b in sorted((dd / "blobs").iterdir()) if b.is_dir())
    if not targets:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
