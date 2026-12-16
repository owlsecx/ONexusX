from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __edition__, __license__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context_masking import Ctx, is_world_readable, is_world_writable, mode_str, password_weak
from .demo_selftest import run_demo
from .document_model import Doc, Target, build_target, discover
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .orchestration import audit_targets, filter_min
from .rendering import render_result
from .rule_catalogue import RULES, SKIPPED_CHECKS
from .save_clipboard import _safe_name, offer_export, offer_save
from .ui_primitives import ask, err, hint, info, ok, print_header, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered."); return None
    p = Path(raw).expanduser()
    if not p.exists():
        err("Not found: " + str(p)); return None
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p)); return None
    return p

def _show_result(res: Dict[str, Any], label: str) -> None:
    global _LAST
    _LAST = res
    shown = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(shown, verbose=True)
    offer_export(shown, _safe_name(label))

def _run_and_show(targets: List[Target], ctx: Ctx, label: str) -> None:
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def module_audit_install() -> None:
    print_header("Audit Nexus installation / $data-dir")
    hint("Point at /opt/sonatype (install + sonatype-work) or a nexus-data volume.")
    p = _ask_path("Directory", must_dir=True)
    if p:
        ctx = Ctx()
        _run_and_show([build_target(p, ctx)], ctx, p.name)

def module_audit_file() -> None:
    print_header("Audit single file")
    hint("nexus.properties, nexus-store.properties, jetty-https.xml, nexus.vmoptions, nginx.conf, export JSON/XML")
    p = _ask_path("File")
    if p:
        ctx = Ctx()
        _run_and_show([build_target(p, ctx)], ctx, p.name)

def module_audit_exports() -> None:
    print_header("Audit configuration exports")
    hint("Directory of REST/UI exports: repositories, realms, anonymous, ldap, saml, blobstores, scripts ...")
    p = _ask_path("Export directory or file")
    if not p:
        return
    ctx = Ctx()
    t = Target(ctx.display(p), ctx)
    files = sorted(list(p.glob("*.json")) + list(p.glob("*.xml"))) if p.is_dir() else [p]
    t.docs = [Doc(f, "export", ctx) for f in files]
    if not t.docs:
        warn("No .json / .xml files found."); return
    _run_and_show([t], ctx, "exports")

def module_blob_walk() -> None:
    print_header("Blobstore & $data-dir permission walk")
    p = _ask_path("$data-dir (e.g. /nexus-data)", must_dir=True)
    if not p:
        return
    ctx = Ctx()
    t = Target(ctx.display(p), ctx)
    t.data_dirs = [p]
    if (p / "blobs").is_dir():
        t.blob_dirs = [b for b in sorted((p / "blobs").iterdir()) if b.is_dir()]
    rows = [[ctx.display(b), mode_str(b), "yes" if is_world_writable(b) else "no",
             "yes" if is_world_readable(b) else "no"] for b in t.blob_dirs]
    if rows:
        table(["blobstore", "mode", "o+w", "o+r"], rows)
    _run_and_show([t], ctx, "blobs")

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    found = discover(base, ctx)
    if not found:
        warn("No Nexus installation discovered under " + str(base)); return
    for f in found:
        info("found " + ctx.display(f))
    _run_and_show([build_target(f, ctx) for f in found], ctx, label)

def module_audit_root() -> None:
    print_header("Audit offline root (mounted image / backup)")
    p = _ask_path("Root directory", must_dir=True)
    if p:
        ctx = Ctx(str(p))
        _discover_and_run(ctx.root or p, ctx, "root")

def module_scan_local() -> None:
    print_header("Scan this host (read-only)")
    _discover_and_run(Path("/"), Ctx(), "local")

def module_category_view() -> None:
    print_header("Findings by category")
    if not _LAST:
        warn("Run an audit first."); return
    allf = [f for r in _LAST["reports"] for f in r["findings"]]
    for cat, title in CATEGORIES.items():
        fs = [f for f in allf if f["category"] == cat]
        if not fs:
            continue
        section(title + " (" + str(len(fs)) + ")")
        for f in fs:
            print(f"  {sev_label(f['severity'])} {color(f['id'], C.CYAN)} {f['title']}")

def module_password_check() -> None:
    print_header("Password checker / generator")
    pw = ask("Password to check (blank = generate)")
    if pw:
        w = password_weak(pw, int(CONFIG.get("min_password_len", 12)))
        if w:
            err("Weak: " + w)
        else:
            ok("Acceptable (" + str(len(pw)) + " chars).")
    else:
        import secrets as _s
        alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%"
        ok("Generated: " + "".join(_s.choice(alpha) for _ in range(24)))

def module_hardening_template() -> None:
    print_header("Hardened templates")
    keys = list(HARDENED_TEMPLATES)
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k}")
    ch = ask("Template", "1")
    try:
        k = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice."); return
    print()
    print(color(HARDENED_TEMPLATES[k], C.WHITE))
    offer_save(HARDENED_TEMPLATES[k], "onexusx-" + k + ".txt")

def module_rules() -> None:
    print_header("Rule catalogue (" + str(len(RULES)) + " rules)")
    cur = ""
    for rid in sorted(RULES):
        r = RULES[rid]
        if r["category"] != cur:
            section(CATEGORIES.get(r["category"], r["category"]))
            cur = r["category"]
        print(f"  {sev_label(r['severity'])} {color(rid, C.CYAN)} {r['title'][:60]} "
              + color(r["cwe"] + " " + r["mitre"], C.DIM))

def module_explain() -> None:
    print_header("Explain rule")
    rid = ask("Rule ID (e.g. NXX-110)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule."); return
    print()
    print(txt)

def module_demo() -> None:
    rc = run_demo(verbose=True)
    info("exit code would be " + str(rc))

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About ONexusX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Scope: Sonatype Nexus Repository Manager (nexus.properties, Jetty, realms, repos, blobstores, nginx).")
    hint("Not covered here: Harbor (OHarborX), registry trust (ORegTrust), MinIO (OMinioX), Artifactory.")
    hint(SKIPPED_CHECKS["ldap.connectionTimeout"])
    hint("Secrets (admin / datastore / keystore / LDAP / Crowd / upstream) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
