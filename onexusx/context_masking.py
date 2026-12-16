from __future__ import annotations

from pathlib import Path
from typing import Any, List, Optional, Set, Tuple
from urllib.parse import urlsplit
import os
import re
import stat

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# Context, file modes & secret masking
# ═══════════════════════════════════════════════════════════════


_WEAK_CIPHER_RE = re.compile(r"(NULL|EXPORT|RC4|(?<![A-Z])DES|3DES|MD5|aNULL|eNULL|ADH|AECDH|IDEA|SEED|_anon_)",
                             re.I)
_LEGACY_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.0)?|TLSv1\.1)(?![.\d])")
_SECRET_KEY_RE = re.compile(r"(password|passwd|passphrase|secret|apikey|api_key|credential|"
                            r"systempassword|privatekey|bearer)", re.I)
_NOT_SECRET_KEY_RE = re.compile(r"(policy|enabled|required|length|expir|reset|realm|type|scheme|"
                                r"timeout|hint|change|path|file|name$|field|attribute)", re.I)
_DEFAULT_PASSWORDS: Set[str] = {"admin123", "admin", "password", "changeit", "changeme", "nexus",
                                "secret", "123456", "root", "sa", "orient", "guest", "letmein"}
_PLACEHOLDER_RE = re.compile(r"^(\*+|#~NXRM~PLACEHOLDER~PASSWORD~#|<redacted>|REDACTED|\$\{[^}]+\}|"
                             r"%\([^)]+\)s|\{\{[^}]+\}\}|ENC\(.*\)|\{[A-Z0-9_-]+\}.*)$", re.I)


class Ctx:
    """Resolution context — optional offline root (mounted image / backup)."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str) -> Path:
        if self.root and p.startswith("/"):
            return self.root / p.lstrip("/")
        return Path(p).expanduser()

    def display(self, p: Path) -> str:
        try:
            if self.root:
                rel = Path(p).resolve().relative_to(self.root)
                return "/" + str(rel)
        except (ValueError, OSError):
            pass
        return str(p)


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(os.stat(p).st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].rjust(4, "0")

def mask_secret(s: Any) -> str:
    v = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return v
    if not v:
        return "<empty>"
    if len(v) <= 4:
        return "****"
    return v[:2] + "****" + "(" + str(len(v)) + ")"

def is_placeholder(v: Any) -> bool:
    s = str(v or "").strip()
    return not s or bool(_PLACEHOLDER_RE.match(s))

def is_secret_key(k: str) -> bool:
    kk = str(k)
    return bool(_SECRET_KEY_RE.search(kk)) and not _NOT_SECRET_KEY_RE.search(kk)

def password_weak(pw: str, min_len: int) -> Optional[str]:
    if pw.lower() in _DEFAULT_PASSWORDS:
        return "well-known default value"
    if len(pw) < min_len:
        return "shorter than " + str(min_len) + " characters"
    classes = sum(bool(re.search(rx, pw)) for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 2:
        return "single character class"
    return None

def tb(v: Any) -> Optional[bool]:
    """Tolerant boolean."""
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in ("true", "yes", "on", "1", "enabled"):
        return True
    if s in ("false", "no", "off", "0", "disabled"):
        return False
    return None

def dget(d: Any, path: str, default: Any = None) -> Any:
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur

def dfirst(d: Any, *paths: str) -> Any:
    for p in paths:
        v = dget(d, p)
        if v is not None:
            return v
    return None

def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, str):
        return [x.strip() for x in v.split(",") if x.strip()]
    return [v]

def version_tuple(v: Any) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(v or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)

def url_scheme_host(u: str) -> Tuple[str, str]:
    try:
        sp = urlsplit(str(u).strip())
        return (sp.scheme or "").lower(), (sp.hostname or "").lower()
    except ValueError:
        return "", ""

def is_local_host(h: str) -> bool:
    return h in ("localhost", "127.0.0.1", "::1", "") or h.startswith("127.")
