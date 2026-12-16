from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .config import CONFIG
from .context_masking import as_list, is_local_host, is_placeholder, is_world_readable, is_world_writable, mask_secret, mode_str, tb
from .document_model import Doc, Target
from .parsers import ngx_walk
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Checks — nexus.properties family
# ═══════════════════════════════════════════════════════════════


def effective_props(t: Target) -> Tuple[Dict[str, str], Dict[str, Tuple[Doc, int]]]:
    """Merge properties: nexus-default → install etc → $data-dir/etc (later wins)."""
    docs = t.of("props")
    def rank(d: Doc) -> int:
        n = d.path.name
        if n == "nexus-default.properties":
            return 0
        if "sonatype-work" in str(d.path) or "nexus-data" in str(d.path) or (d.path.parent.parent / "blobs").exists():
            return 2
        return 1
    eff: Dict[str, str] = {}
    src: Dict[str, Tuple[Doc, int]] = {}
    for d in sorted(docs, key=rank):
        data = d.parse() or {}
        for k, v in data.items():
            eff[k] = v
            src[k] = (d, d.lines.get(k, 0))
    return eff, src

def nginx_tls_present(t: Target) -> bool:
    for d in t.of("nginx"):
        dirs = d.parse() or []
        for x in ngx_walk(dirs):
            if x["name"] == "listen" and ("ssl" in x["args"] or any(a.endswith("443") for a in x["args"])):
                return True
            if x["name"] == "ssl_certificate":
                return True
    return False

def check_props(t: Target, ctx_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    eff, src = effective_props(t)
    if not t.of("props"):
        return ff

    def at(k: str) -> Tuple[str, int]:
        d, ln = src.get(k, (None, 0))
        return (d.name if d else "", ln)

    for d in t.of("props"):
        for k, ln in d.dups:
            ff.append(finding("NXX-181", "duplicate key '" + k + "'", k, d.name, ln))
    nexus2 = any(k in eff for k in ("nexus-work", "nexus-webapp", "nexus-webapp-context-path"))
    ctx_info["nexus2"] = nexus2
    args = eff.get("nexus-args", "")
    https_files = [d for d in t.of("jetty") if "https" in d.path.name.lower()]
    has_https = "jetty-https.xml" in args or bool(eff.get("application-port-ssl"))
    host = eff.get("application-host", "0.0.0.0").strip() or "0.0.0.0"
    if "nexus-args" in eff or "application-port" in eff:
        f, ln = at("nexus-args") if "nexus-args" in eff else at("application-port")
        if not has_https:
            if nginx_tls_present(t):
                if host in ("0.0.0.0", "::", "*"):
                    ff.append(finding("NXX-021", "application-host=" + host + " application-port=" +
                                      eff.get("application-port", "8081"),
                                      "application-host=" + host, f, at("application-host")[1] or ln))
            else:
                ff.append(finding("NXX-020", "nexus-args lacks ${jetty.etc}/jetty-https.xml; HTTP port " +
                                  eff.get("application-port", "8081") + " on " + host,
                                  "nexus-args=" + args[:120], f, ln))
            if https_files:
                ff.append(finding("NXX-022", https_files[0].name, "", f, ln))
        elif host in ("0.0.0.0", "::", "*") and "application-host" in eff:
            ff.append(finding("NXX-028", "application-host=" + host, "", *at("application-host")))
    if tb(eff.get("nexus.scripts.allowCreation")) is True:
        ff.append(finding("NXX-110", "Groovy script creation enabled", "nexus.scripts.allowCreation=true",
                          *at("nexus.scripts.allowCreation")))
        ctx_info["scripts_enabled"] = True
    if tb(eff.get("nexus.security.randompassword")) is False:
        ff.append(finding("NXX-003", "admin password will be admin123 on first boot",
                          "nexus.security.randompassword=false", *at("nexus.security.randompassword")))
    if tb(eff.get("nexus.security.anticsrftoken.enabled")) is False:
        ff.append(finding("NXX-029", "", "nexus.security.anticsrftoken.enabled=false",
                          *at("nexus.security.anticsrftoken.enabled")))
    for k in ("nexus.h2.httpListenerEnabled", "nexus.h2.tcpListenerEnabled"):
        if tb(eff.get(k)) is True:
            ff.append(finding("NXX-120", k + "=true", "", *at(k)))
    for k in ("nexus.orient.binaryListenerEnabled", "nexus.orient.httpListenerEnabled"):
        if tb(eff.get(k)) is True:
            ff.append(finding("NXX-121", k + "=true", "", *at(k)))
    if tb(eff.get("nexus.orient.dynamicPlugins")) is True:
        ff.append(finding("NXX-122", "", "nexus.orient.dynamicPlugins=true", *at("nexus.orient.dynamicPlugins")))
    if tb(eff.get("nexus.datastore.enabled")) is False:
        ff.append(finding("NXX-124", "nexus.datastore.enabled=false (OrientDB)", "", *at("nexus.datastore.enabled")))
    if tb(eff.get("nexus.audit.enabled")) is False:
        ff.append(finding("NXX-130", "nexus.audit.enabled=false", "", *at("nexus.audit.enabled")))
        ctx_info["audit_off"] = True
    if tb(eff.get("nexus.analytics.enabled")) is True:
        ff.append(finding("NXX-134", "", "nexus.analytics.enabled=true", *at("nexus.analytics.enabled")))
    for k in ("nexus.remote.allowlist", "nexus.httpclient.remoteAllowlist", "nexus.outbound.allowlist"):
        if k in eff and not as_list(eff[k]):
            ff.append(finding("NXX-084", k + " is empty", k + "=", *at(k)))
    if not nexus2 and "nexus.secrets.file" not in eff and any(
            d.path.name == "nexus.properties" for d in t.of("props")):
        d0 = [d for d in t.of("props") if d.path.name == "nexus.properties"][0]
        ff.append(finding("NXX-009", "no nexus.secrets.file in " + d0.name, "", d0.name, 0))
    # datastore credentials
    for d in t.of("props"):
        data = d.parse() or {}
        creds_here = False
        for k, v in data.items():
            kl = k.lower()
            if kl.endswith("jdbcurl"):
                url = v
                if re.search(r"password=([^&;]+)", url, re.I):
                    creds_here = True
                    ff.append(finding("NXX-004", "password embedded in " + k,
                                      re.sub(r"(password=)([^&;]+)", lambda m: m.group(1) + mask_secret(m.group(2)),
                                             url, flags=re.I), d.name, d.lines.get(k, 0)))
                if url.startswith("jdbc:h2:"):
                    if "AUTO_SERVER=TRUE" in url.upper():
                        ff.append(finding("NXX-125", k, url[:120], d.name, d.lines.get(k, 0)))
                    pref = k[:-len("jdbcUrl")]
                    user = data.get(pref + "username", data.get("username", "sa"))
                    pw = data.get(pref + "password", data.get("password", ""))
                    if user.lower() == "sa" and not pw:
                        ff.append(finding("NXX-006", "H2 user 'sa' with empty password", "username=" + user,
                                          d.name, d.lines.get(k, 0)))
                if url.startswith("jdbc:postgresql:"):
                    m = re.match(r"jdbc:postgresql://([^/:?,]+)", url)
                    h = (m.group(1) if m else "").lower()
                    if not is_local_host(h) and (re.search(r"sslmode=disable", url, re.I) or
                                                 not re.search(r"ssl=true|sslmode=(require|verify)", url, re.I)):
                        ff.append(finding("NXX-123", "database host " + h, url.split("?")[0][:120], d.name,
                                          d.lines.get(k, 0)))
            elif (kl == "password" or kl.endswith(".password") or kl.endswith("keystorepassword")) \
                    and not is_placeholder(v):
                creds_here = True
                ff.append(finding("NXX-004", "plaintext " + k, k + "=" + mask_secret(v), d.name, d.lines.get(k, 0)))
        if CONFIG.get("check_perms", True):
            if creds_here and is_world_readable(d.path):
                ff.append(finding("NXX-005", "mode " + mode_str(d.path), "", d.name))
            if is_world_writable(d.path):
                ff.append(finding("NXX-150", "mode " + mode_str(d.path), "", d.name))
    return ff
