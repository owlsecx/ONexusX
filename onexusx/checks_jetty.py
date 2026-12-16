from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re
import xml.etree.ElementTree as ET

from .config import CONFIG
from .context_masking import _DEFAULT_PASSWORDS, _LEGACY_PROTO_RE, _WEAK_CIPHER_RE, is_local_host, is_world_readable, is_world_writable, mask_secret, mode_str, tb
from .document_model import Target
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Checks — Jetty / vmoptions / logback / OrientDB / admin
# ═══════════════════════════════════════════════════════════════


def _jetty_sets(root: ET.Element) -> List[Tuple[str, List[str]]]:
    out: List[Tuple[str, List[str]]] = []
    for el in root.iter():
        tag = str(el.tag).split("}")[-1]
        if tag not in ("Set", "Call"):
            continue
        name = el.get("name", "")
        vals: List[str] = []
        for sub in el.iter():
            st = str(sub.tag).split("}")[-1]
            if sub is el:
                if (el.text or "").strip():
                    vals.append(el.text.strip())
                continue
            if st == "Item" and (sub.text or "").strip():
                vals.append(sub.text.strip())
            elif st in ("Property", "SystemProperty", "Env") and sub.get("default") is not None:
                vals.append(sub.get("default", ""))
        out.append((name, vals))
    return out

def check_jetty(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in t.of("jetty"):
        root = d.parse()
        if root is None:
            if d.error:
                ff.append(finding("NXX-180", d.error, "", d.name))
            continue
        is_https = "https" in d.path.name.lower() or "SslContextFactory" in d.text
        proto_set = False
        for name, vals in _jetty_sets(root):
            ln = d.line_of('name="' + name + '"')
            joined = ",".join(vals)
            nl = name.lower()
            if nl in ("keystorepassword", "truststorepassword", "keymanagerpassword"):
                for v in vals:
                    if v.lower() in _DEFAULT_PASSWORDS:
                        ff.append(finding("NXX-010", name + " is a default value", name + "=" + mask_secret(v),
                                          d.name, ln))
            elif nl in ("includeprotocols", "setincludeprotocols"):
                proto_set = True
                bad = _LEGACY_PROTO_RE.findall(joined)
                if bad:
                    ff.append(finding("NXX-023", "IncludeProtocols: " + joined, joined, d.name, ln))
            elif nl in ("excludeprotocols", "addexcludeprotocols", "setexcludeprotocols"):
                proto_set = True
            elif nl in ("includeciphersuites", "setincludeciphersuites"):
                weak = [c for c in vals if _WEAK_CIPHER_RE.search(c)]
                if weak:
                    ff.append(finding("NXX-024", ", ".join(weak[:4]), "", d.name, ln))
            elif nl in ("sendserverversion", "sendxpoweredby"):
                if any(tb(v) is True for v in vals):
                    ff.append(finding("NXX-026", name + "=true", "", d.name, ln))
        if is_https and not proto_set:
            ff.append(finding("NXX-025", "", "", d.name))
        if CONFIG.get("check_perms", True) and is_world_writable(d.path):
            ff.append(finding("NXX-150", "mode " + mode_str(d.path), "", d.name))
    for d in t.of("keystore"):
        if CONFIG.get("check_perms", True) and is_world_readable(d.path):
            ff.append(finding("NXX-151", "mode " + mode_str(d.path), "", d.name))
    return ff

def check_vmoptions(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in t.of("vmoptions"):
        for i, ln in enumerate(d.text.splitlines(), 1):
            s = ln.strip()
            if re.search(r"-javaagent:.*jolokia", s, re.I) or re.search(r"jolokia\.(port|host)", s, re.I):
                ff.append(finding("NXX-132", "Jolokia JMX bridge agent loaded", s[:120], d.name, i))
            if re.search(r"jmxremote\.authenticate=false", s):
                ff.append(finding("NXX-135", "", s[:120], d.name, i))
            m = re.match(r"-D(nexus\.scripts\.allowCreation)=(\S+)", s)
            if m and tb(m.group(2)):
                ff.append(finding("NXX-110", "set via JVM system property", s, d.name, i))
            m = re.match(r"-Dnexus\.security\.randompassword=(\S+)", s)
            if m and tb(m.group(1)) is False:
                ff.append(finding("NXX-003", "set via JVM system property", s, d.name, i))
        if CONFIG.get("check_perms", True) and is_world_writable(d.path):
            ff.append(finding("NXX-150", "mode " + mode_str(d.path) + " (JVM option injection)", "", d.name))
    return ff

def check_logback(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in t.of("logback-access"):
        root = d.parse()
        if root is None:
            continue
        refs = [e for e in root.iter() if str(e.tag).split("}")[-1] == "appender-ref"]
        if not refs:
            ff.append(finding("NXX-131", "no <appender-ref> — request.log disabled", "", d.name))
    for d in t.of("logback"):
        root = d.parse()
        if root is None:
            continue
        for e in root.iter():
            if str(e.tag).split("}")[-1] == "root" and str(e.get("level", "")).upper() in ("DEBUG", "TRACE", "ALL"):
                ff.append(finding("NXX-133", "root level " + e.get("level", ""), "", d.name,
                                  d.line_of("<root")))
    return ff

def check_orient(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in t.of("orientcfg"):
        root = d.parse()
        if root is None:
            continue
        for e in root.iter():
            if str(e.tag).split("}")[-1] != "user":
                continue
            n, pw = e.get("name", ""), e.get("password", "")
            if n.lower() == "guest" or (pw and (pw == n or pw.lower() in _DEFAULT_PASSWORDS)):
                ff.append(finding("NXX-007", "OrientDB user '" + n + "'", "password=" + mask_secret(pw),
                                  d.name, d.line_of('name="' + n + '"')))
        for e in root.iter():
            if str(e.tag).split("}")[-1] == "listener" and e.get("protocol") in ("binary", "http"):
                ip = e.get("ip-address", "")
                if ip and not is_local_host(ip):
                    ff.append(finding("NXX-121", "OrientDB " + e.get("protocol", "") + " listener on " + ip,
                                      "", d.name, d.line_of("<listener")))
    return ff

def check_adminpw(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in t.of("adminpw"):
        pw = d.text.strip()
        if pw == "admin123":
            ff.append(finding("NXX-001", "admin.password contains admin123", "admin.password=" + mask_secret(pw),
                              d.name))
        else:
            ff.append(finding("NXX-002", "onboarding not completed (mode " + mode_str(d.path) + ")",
                              "admin.password=" + mask_secret(pw), d.name))
    return ff
