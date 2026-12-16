from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import re

from .config import CONFIG
from .context_masking import Ctx
from .parsers import ParseError, parse_nginx, parse_properties, parse_xml, xml_to_obj

# ═══════════════════════════════════════════════════════════════
# Document model & classification
# ═══════════════════════════════════════════════════════════════


_PROPS_NAMES = {"nexus.properties", "nexus-default.properties", "nexus-store.properties",
                "store.properties", "nexus-default-store.properties"}
_SKIP_DIRS = {"db", "elasticsearch", "cache", "tmp", "log", "logs", "javaprefs", "system", "lib", "jre",
              ".git", "node_modules", "content", "kar", "generated-bundles", "health-check",
              "restore-from-backup", "upgrades", "deploy", "public"}
_KEYSTORE_EXT = {".jks", ".p12", ".pfx", ".keystore", ".bcfks"}


class Doc:
    def __init__(self, path: Path, kind: str, ctx: Ctx, text: Optional[str] = None) -> None:
        self.path = path
        self.kind = kind
        self.ctx = ctx
        self.name = ctx.display(path)
        self.error: str = ""
        self.text = text if text is not None else self._read()
        self.data: Any = None
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.parsed = False

    def _read(self) -> str:
        if self.kind == "keystore":
            return ""
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                return f.read(4 * 1024 * 1024)
        except OSError as e:
            self.error = str(e)
            return ""

    def parse(self) -> Any:
        if self.parsed:
            return self.data
        self.parsed = True
        try:
            if self.kind == "props":
                self.data, self.lines, self.dups = parse_properties(self.text)
            elif self.kind in ("jetty", "orientcfg", "logback", "logback-access"):
                self.data = parse_xml(self.text)
            elif self.kind == "nginx":
                self.data = parse_nginx(self.text)
            elif self.kind == "export":
                st = self.text.lstrip()
                if st.startswith("<"):
                    self.data = xml_to_obj(parse_xml(self.text))
                else:
                    self.data = json.loads(self.text) if st else None
            else:
                self.data = self.text
        except (ParseError, ValueError) as e:
            self.error = str(e)[:200]
            self.data = None
        return self.data

    def line_of(self, needle: str) -> int:
        for i, ln in enumerate(self.text.splitlines(), 1):
            if needle in ln:
                return i
        return 0


_NGINX_HINT_RE = re.compile(r"(nexus|:8081\b|:8443\b|/repository/|sonatype|/service/rest)", re.I)
_EXPORT_HINT_RE = re.compile(r"(\"(format|recipeName|realm|realms|anonymous|idpMetadata|blobStoreName|"
                             r"softQuota|searchBase|userBaseDn|memberNames|remoteUrl|matchers|"
                             r"Default Admin Credentials|edition|typeId|scriptsAllowed|userId|serverUrl|applicationName)\"|"
                             r"\"groovy\"|Realm\"|"
                             r"<(realm|realms|ldapConfiguration|connectionInfo|repository|"
                             r"security-configuration|anonymousAccess|saml|crowd)\b)", re.I)

def classify_path(p: Path, text_peek: str = "") -> Optional[str]:
    n = p.name.lower()
    if n in _PROPS_NAMES or (n.endswith(".properties") and "nexus" in n):
        return "props"
    if n.endswith(".vmoptions"):
        return "vmoptions"
    if n.startswith("jetty") and n.endswith(".xml"):
        return "jetty"
    if n == "orientdb-server-config.xml":
        return "orientcfg"
    if n == "logback-access.xml":
        return "logback-access"
    if n == "logback.xml":
        return "logback"
    if n == "admin.password":
        return "adminpw"
    if p.suffix.lower() in _KEYSTORE_EXT or n == "keystore":
        return "keystore"
    if n.endswith(".json") or n.endswith(".xml"):
        if _EXPORT_HINT_RE.search(text_peek):
            return "export"
        return None
    if n.endswith(".conf") or n in ("default", "nexus", "nginx") or "nginx" in str(p.parent).lower():
        if re.search(r"\bserver\s*\{|\bproxy_pass\b", text_peek) and _NGINX_HINT_RE.search(text_peek):
            return "nginx"
    return None

def _peek(p: Path) -> str:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read(65536)
    except OSError:
        return ""


class Target:
    def __init__(self, label: str, ctx: Ctx) -> None:
        self.label = label
        self.ctx = ctx
        self.docs: List[Doc] = []
        self.blob_dirs: List[Path] = []
        self.data_dirs: List[Path] = []
        self.version_hint: str = ""

    def of(self, *kinds: str) -> List[Doc]:
        return [d for d in self.docs if d.kind in kinds]


def collect_dir(base: Path, ctx: Ctx, t: Target, depth: int = 0) -> None:
    if depth > int(CONFIG.get("max_depth", 7)) or len(t.docs) >= int(CONFIG.get("max_files", 600)):
        return
    try:
        entries = sorted(base.iterdir(), key=lambda x: x.name)
    except OSError:
        return
    if (base / "etc").is_dir() and ((base / "etc" / "nexus.properties").exists() or
                                    (base / "blobs").is_dir() or (base / "db").is_dir()):
        if base not in t.data_dirs:
            t.data_dirs.append(base)
    m = re.match(r"nexus-(\d+\.\d+\.\d+(?:-\d+)?)", base.name)
    if m and not t.version_hint:
        t.version_hint = m.group(1)
    for e in entries:
        try:
            if e.is_symlink():
                continue
            if e.is_dir():
                if e.name == "blobs":
                    for b in sorted(e.iterdir()):
                        if b.is_dir():
                            t.blob_dirs.append(b)
                    continue
                if e.name in _SKIP_DIRS:
                    continue
                collect_dir(e, ctx, t, depth + 1)
            elif e.is_file():
                if e.stat().st_size > 8 * 1024 * 1024:
                    continue
                kind = classify_path(e, _peek(e) if e.suffix.lower() not in _KEYSTORE_EXT else "")
                if kind:
                    t.docs.append(Doc(e, kind, ctx))
        except OSError:
            continue

def build_target(p: Path, ctx: Ctx) -> Target:
    t = Target(ctx.display(p), ctx)
    if p.is_dir():
        collect_dir(p, ctx, t)
    else:
        kind = classify_path(p, _peek(p)) or _guess_kind(p)
        t.docs.append(Doc(p, kind, ctx))
        m = re.search(r"nexus-(\d+\.\d+\.\d+(?:-\d+)?)", str(p))
        if m:
            t.version_hint = m.group(1)
    return t

def _guess_kind(p: Path) -> str:
    txt = _peek(p).lstrip()
    if txt.startswith("{") or txt.startswith("["):
        return "export"
    if txt.startswith("<"):
        return "jetty" if "org.eclipse.jetty" in txt else "export"
    if re.search(r"\bserver\s*\{", txt):
        return "nginx"
    if txt.startswith("-X") or txt.startswith("-D"):
        return "vmoptions"
    return "props"

_DISCOVER_HINTS = ["opt/sonatype", "opt/nexus", "nexus-data", "opt/sonatype-work", "var/lib/nexus",
                   "srv/nexus", "data/nexus", "etc/nginx"]

def discover(base: Path, ctx: Ctx) -> List[Path]:
    found: List[Path] = []
    for h in _DISCOVER_HINTS:
        cand = base / h
        if cand.is_dir():
            found.append(cand)
    try:
        for e in base.iterdir():
            if e.is_dir() and re.match(r"nexus-\d", e.name) and e not in found:
                found.append(e)
    except OSError:
        pass
    return found
