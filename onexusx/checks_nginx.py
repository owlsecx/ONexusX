from __future__ import annotations

from typing import Any, Dict, List
import re

from .context_masking import _LEGACY_PROTO_RE, _WEAK_CIPHER_RE
from .document_model import Target
from .parsers import ngx_walk
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Checks — nginx reverse proxy
# ═══════════════════════════════════════════════════════════════


def check_nginx(t: Target, ctx_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for d in t.of("nginx"):
        dirs = d.parse() or []
        allw = ngx_walk(dirs)
        for x in allw:
            if x["name"] == "server_tokens" and x["args"][:1] == ["on"]:
                ff.append(finding("NXX-165", "", "server_tokens on", d.name, x["line"]))
        servers = [x for x in allw if x["name"] == "server" and x.get("block") is not None]
        for sv in servers:
            blk = sv["block"]
            inner = ngx_walk(blk)
            listens = [x for x in blk if x["name"] == "listen"]
            tls = any("ssl" in x["args"] or any(a.endswith("443") for a in x["args"]) for x in listens) or \
                any(x["name"] == "ssl_certificate" for x in blk)
            sn = " ".join(sum((x["args"] for x in blk if x["name"] == "server_name"), [])) or "_"
            proxies = [x for x in inner if x["name"] == "proxy_pass"]
            redirects = [x for x in blk if x["name"] == "return" and x["args"][:1] in (["301"], ["302"], ["308"])
                         and any("https" in a for a in x["args"])]
            if not tls and proxies and not redirects:
                ff.append(finding("NXX-160", "server " + sn + " listen " +
                                  ",".join(" ".join(x["args"]) for x in listens), "", d.name, sv["line"]))
                for loc in [x for x in inner if x["name"] == "location"]:
                    if any("/v2" in a for a in loc["args"]):
                        ff.append(finding("NXX-167", "location " + " ".join(loc["args"]) + " on HTTP", "",
                                          d.name, loc["line"]))
                for pp in proxies:
                    if any(":" + port in pp["args"][0] for port in ctx_info.get("docker_http_ports", []) if pp["args"]):
                        ff.append(finding("NXX-167", "proxy_pass " + pp["args"][0], "", d.name, pp["line"]))
            if tls:
                for x in inner:
                    if x["name"] == "ssl_protocols" and _LEGACY_PROTO_RE.search(" ".join(x["args"])):
                        ff.append(finding("NXX-161", " ".join(x["args"]), "", d.name, x["line"]))
                    if x["name"] == "ssl_ciphers":
                        cs = " ".join(x["args"])
                        pos = [c for c in re.split(r"[:\s]+", cs) if c and not c.startswith("!") and not c.startswith("-")]
                        if any(_WEAK_CIPHER_RE.search(c) for c in pos):
                            ff.append(finding("NXX-162", cs[:100], "", d.name, x["line"]))
                if proxies and not any(x["name"] == "proxy_set_header" and x["args"][:1] and
                                       x["args"][0].lower() == "x-forwarded-proto" for x in inner):
                    ff.append(finding("NXX-163", "server " + sn, "", d.name, sv["line"]))
                if not any(x["name"] == "add_header" and x["args"][:1] and
                           x["args"][0].lower() == "strict-transport-security" for x in allw):
                    ff.append(finding("NXX-164", "server " + sn, "", d.name, sv["line"]))
            locs = [x for x in inner if x["name"] == "location"]
            for loc in locs:
                path = " ".join(loc["args"])
                lb = loc.get("block") or []
                guarded = any(x["name"] in ("deny", "auth_basic", "auth_request", "return", "allow") for x in lb)
                if re.search(r"/service/metrics|jolokia|/service/rest/(atlas|metrics)", path) and not guarded:
                    ff.append(finding("NXX-132", "location " + path + " forwarded without access control", "",
                                      d.name, loc["line"]))
            if ctx_info.get("scripts_enabled") and proxies:
                blocked = any(re.search(r"/service/rest/v1/script", " ".join(l["args"])) and any(
                    x["name"] in ("deny", "return") for x in (l.get("block") or [])) for l in locs)
                if not blocked:
                    ff.append(finding("NXX-166", "server " + sn + " forwards /service/rest/v1/script", "",
                                      d.name, sv["line"]))
    return ff
