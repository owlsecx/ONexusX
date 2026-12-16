from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_audit_exports, module_audit_file, module_audit_install, module_audit_root, module_blob_walk, module_category_view, module_demo, module_explain, module_hardening_template, module_password_check, module_rules, module_scan_local, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Installation",   "/opt/sonatype, $install-dir, $data-dir"),
    ("2",  C.GREEN,   "Audit Single File",    "nexus.properties / jetty / vmoptions / nginx"),
    ("3",  C.GREEN,   "Audit Exports",        "repos / realms / LDAP / SAML / blobstores"),
    ("4",  C.GREEN,   "Blobstore Walk",       "$data-dir/blobs permission modes"),
    ("5",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("6",  C.GREEN,   "Scan This Host",       "find Nexus installs locally (read-only)"),
    ("7",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("8",  C.CYAN,    "Password Checker",     "check / generate admin password"),
    ("9",  C.MAGENTA, "Hardened Templates",   "properties / jetty / nginx / perms"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened installation"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_install, "2": module_audit_file, "3": module_audit_exports,
    "4": module_blob_walk, "5": module_audit_root, "6": module_scan_local,
    "7": module_category_view, "8": module_password_check, "9": module_hardening_template,
    "R": module_rules, "E": module_explain, "D": module_demo, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
