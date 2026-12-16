from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import re
import stat

from .config import CONFIG
from .context_masking import Ctx, as_list, dfirst, dget, file_mode, is_local_host, is_world_readable, is_world_writable, mask_secret, mode_str, password_weak, tb, url_scheme_host, version_tuple
from .document_model import Target
from .export_bundle import Bundle, _ADMIN_ROLES, _CONFUSION_FORMATS, _ldap_view, _norm_repo, absorb, secret_walk
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Checks — realms / anonymous / identity / repos / scripts
# ═══════════════════════════════════════════════════════════════


def build_bundle(t: Target) -> Tuple[Bundle, List[Dict[str, Any]]]:
    b = Bundle()
    ff: List[Dict[str, Any]] = []
    for d in t.of("export"):
        data = d.parse()
        if data is None:
            if d.error:
                ff.append(finding("NXX-180", d.error, "", d.name))
            continue
        hint = d.path.stem.lower()
        before = len(b.repos)
        absorb(data, b, d.name, 0, hint if hint in ("realms", "anonymous", "audit", "status", "allowlist",
                                                    "blobstores", "crowd", "tasks") else "")
        _ = before
        secrets_found = secret_walk(data)
        for p, v in secrets_found[:20]:
            ff.append(finding("NXX-008", p, p + "=" + mask_secret(v), d.name, d.line_of(p.split(".")[-1].split("[")[0])))
            w = password_weak(v, int(CONFIG.get("min_password_len", 12)))
            if w and re.search(r"(httpclient|authentication|proxy)", p, re.I):
                ff.append(finding("NXX-011", p + ": " + w, p + "=" + mask_secret(v), d.name))
        if secrets_found and CONFIG.get("check_perms", True) and is_world_readable(d.path):
            ff.append(finding("NXX-152", "mode " + mode_str(d.path), "", d.name))
    return b, ff

def anon_privileges(b: Bundle) -> Tuple[Set[str], Set[str]]:
    roles: Set[str] = set()
    uid = str((b.anon or {}).get("userId") or "anonymous")
    for u, _ in b.users:
        if str(u.get("userId")) == uid:
            roles.update(str(x) for x in as_list(u.get("roles")))
    if not roles:
        roles = {"nx-anonymous"}
    privs: Set[str] = set()
    for r in roles:
        if r in b.roles:
            privs.update(str(x) for x in as_list(b.roles[r].get("privileges")))
            for sub in as_list(b.roles[r].get("roles")):
                if str(sub) in b.roles:
                    privs.update(str(x) for x in as_list(b.roles[str(sub)].get("privileges")))
        elif r == "nx-anonymous":
            privs.update({"nx-healthcheck-read", "nx-search-read", "nx-repository-view-*-*-read",
                          "nx-repository-view-*-*-browse"})
    return roles, privs

def anon_can_read(privs: Set[str], fmt: str, name: str) -> bool:
    for p in privs:
        if p == "nx-all":
            return True
        m = re.match(r"nx-repository-view-([^-]+|\*)-(.+)-(read|\*)$", p)
        if m and m.group(1) in ("*", fmt) and m.group(2) in ("*", name):
            return True
    return False

def check_bundle(b: Bundle, t: Target, ctx_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    repos = [(_norm_repo(r), s) for r, s in b.repos]
    by_name = {r["name"]: r for r, _ in repos}
    anon_on = bool(b.anon and tb(b.anon.get("enabled")))
    roles, privs = anon_privileges(b) if anon_on else (set(), set())
    # status checks
    for st, s in b.status_checks:
        for k, v in st.items():
            if "admin credentials" in str(k).lower():
                healthy = tb(dget(v, "healthy")) if isinstance(v, dict) else tb(v)
                if healthy is False:
                    msg = str(dget(v, "message") or "") if isinstance(v, dict) else ""
                    ff.append(finding("NXX-001", "status check '" + str(k) + "' unhealthy " + msg[:80], "", s))
    # anonymous
    if anon_on:
        src = b.anon_src[0]
        ff.append(finding("NXX-040", "userId=" + str(b.anon.get("userId", "anonymous")) + " roles=" +
                          ",".join(sorted(roles)), "", src))
        if roles & _ADMIN_ROLES or "nx-all" in privs:
            ff.append(finding("NXX-042", "anonymous roles: " + ",".join(sorted(roles)), "", src))
        hosted = [r for r, _ in repos if r["type"] == "hosted" and anon_can_read(privs, r["format"], r["name"])]
        if hosted:
            ff.append(finding("NXX-041", "anonymous can read hosted: " + ", ".join(x["name"] for x in hosted[:6]),
                              "", src))
    # realms
    if b.realms is not None:
        rl = b.realms
        src = b.realms_src[0]
        fmts = {r["format"] for r, _ in repos}
        if "NuGetApiKey" in rl and repos and "nuget" not in fmts:
            ff.append(finding("NXX-043", "realm order: " + " > ".join(rl), "", src))
        if "DockerToken" in rl and anon_on:
            ff.append(finding("NXX-044", "DockerToken active, anonymous enabled", "", src))
        if "rutauth-realm" in rl:
            ff.append(finding("NXX-045", "Rut Auth realm position " + str(rl.index("rutauth-realm") + 1), "", src))
        if "NexusAuthenticatingRealm" in rl:
            idx = rl.index("NexusAuthenticatingRealm")
            ext = [x for x in rl[:idx] if x in ("LdapRealm", "SamlRealm", "Crowd", "CrowdRealm")]
            if ext:
                ff.append(finding("NXX-047", "local realm after " + ", ".join(ext), "", src))
        if "User-Token-Realm" not in rl:
            ff.append(finding("NXX-048", "active realms: " + ", ".join(rl), "", src))
        if "DefaultRole" in rl and b.default_role and b.default_role[0] in _ADMIN_ROLES | {"nx-admin"}:
            ff.append(finding("NXX-046", "default role " + b.default_role[0], "", b.default_role[1]))
    elif b.default_role and b.default_role[0] in _ADMIN_ROLES:
        ff.append(finding("NXX-046", "default role " + b.default_role[0], "", b.default_role[1]))
    # LDAP — connectionTimeout / retryDelay intentionally ignored (see SKIPPED_CHECKS)
    for raw, s in b.ldap:
        v = _ldap_view(raw)
        tag = v["name"] + " (" + v["protocol"] + "://" + v["host"] + ")"
        if v["protocol"] == "ldap":
            ff.append(finding("NXX-060", tag + " — Nexus does not support StartTLS; use ldaps", "", s))
        elif v["protocol"] == "ldaps" and v["trust"] is False:
            ff.append(finding("NXX-061", tag, "useTrustStore=false", s))
        if v["auth"] in ("NONE", "ANONYMOUS"):
            ff.append(finding("NXX-062", tag, "authScheme=" + v["auth"], s))
        elif v["auth"] in ("DIGEST_MD5", "CRAM_MD5"):
            ff.append(finding("NXX-063", tag, "authScheme=" + v["auth"], s))
        if not v["filter"].strip():
            ff.append(finding("NXX-064", tag, "ldapFilter empty", s))
    for raw, s in b.saml:
        if tb(raw.get("validateAssertionSignature")) is False:
            ff.append(finding("NXX-065", "entityId=" + str(raw.get("entityId", "")), "validateAssertionSignature=false", s))
        if tb(raw.get("validateResponseSignature")) is False:
            ff.append(finding("NXX-066", "", "validateResponseSignature=false", s))
        md = str(raw.get("idpMetadata") or raw.get("idpMetadataUrl") or "")
        if md.strip().startswith("http://") or re.search(r"Location=\"http://", md):
            ff.append(finding("NXX-067", md[:100] if md.startswith("http") else "SSO Location uses http://", "", s))
    for raw, s in b.crowd:
        if str(raw.get("serverUrl", "")).startswith("http://"):
            ff.append(finding("NXX-068", str(raw.get("serverUrl")), "", s))
    # repositories
    proxies_by_fmt: Dict[str, List[str]] = {}
    for r, s in repos:
        nm = r["format"] + "/" + r["type"] + " '" + r["name"] + "'"
        if r["type"] == "proxy":
            proxies_by_fmt.setdefault(r["format"], []).append(r["name"])
            sch, h = url_scheme_host(r["remote"])
            if sch == "http" and not is_local_host(h):
                rid = "NXX-080" if r["format"] in ("maven2", "maven") else "NXX-081"
                ff.append(finding(rid, nm + " → " + r["remote"], r["remote"], s))
                if r["auth"]:
                    ff.append(finding("NXX-082", nm + " sends " + str(r["auth"].get("type", "auth")) +
                                      " credentials over http", "", s))
            if not r["auth"]:
                if r["format"] == "docker" and (r["index_type"] == "HUB" or "docker.io" in r["remote"]):
                    ff.append(finding("NXX-103", nm, "", s))
                else:
                    ff.append(finding("NXX-083", nm + " → " + (r["remote"] or "?"), "", s))
            if r["auto_block"] is False:
                ff.append(finding("NXX-089", nm, "autoBlock=false", s))
            try:
                if r["metadata_age"] is not None and int(r["metadata_age"]) < 0:
                    ff.append(finding("NXX-090", nm, "metadataMaxAge=" + str(r["metadata_age"]), s))
            except (TypeError, ValueError):
                pass
            if not r["cleanup"]:
                ff.append(finding("NXX-091", nm, "", s))
            if r["format"] in _CONFUSION_FORMATS and not r["routing"]:
                ff.append(finding("NXX-094", nm, "", s))
            elif r["routing"] and str(r["routing"]) in b.routing:
                rule, rs = b.routing[str(r["routing"])]
                if str(rule.get("mode", "")).upper() == "ALLOW" and any(
                        str(m).strip() in (".*", "^.*$", "^.*", "/.*") for m in as_list(rule.get("matchers"))):
                    ff.append(finding("NXX-093", "rule '" + str(rule.get("name")) + "' on " + nm, "", rs))
        if r["type"] == "hosted":
            if r["write"] == "ALLOW" and r["version_policy"] != "SNAPSHOT" and "snapshot" not in r["name"].lower() \
                    and r["format"] not in ("docker", "raw", "helm"):
                ff.append(finding("NXX-085", nm, "writePolicy=ALLOW", s))
            if r["format"] == "raw" and r["disposition"] == "INLINE":
                ff.append(finding("NXX-092", nm, "contentDisposition=INLINE", s))
        if r["strict"] is False:
            ff.append(finding("NXX-086", nm, "strictContentTypeValidation=false", s))
        if r["format"] == "docker":
            if r["docker_http"] and not r["docker_https"]:
                ff.append(finding("NXX-100", nm + " httpPort " + str(r["docker_http"]) + " on 0.0.0.0 (no httpsPort)",
                                  "", s))
                ctx_info.setdefault("docker_http_ports", []).append(str(r["docker_http"]))
            if r["force_basic"] is False:
                ff.append(finding("NXX-101", nm, "forceBasicAuth=false", s))
            if r["v1"] is True:
                ff.append(finding("NXX-102", nm, "v1Enabled=true", s))
        if r["type"] == "group" and r["format"] in _CONFUSION_FORMATS:
            mem = [by_name.get(m) for m in r["members"]]
            has_h = any(m and m["type"] == "hosted" for m in mem)
            has_p = any(m and m["type"] == "proxy" for m in mem)
            if has_h and has_p:
                ff.append(finding("NXX-087", nm + " members: " + ", ".join(r["members"]), "", s))
                if r["format"] == "npm" and anon_on and anon_can_read(privs, "npm", r["name"]):
                    ff.append(finding("NXX-088", nm + " readable by anonymous", "", s))
    # scripts / tasks
    if b.scripts:
        ff.append(finding("NXX-111", str(len(b.scripts)) + " stored script(s): " +
                          ", ".join(str(x.get("name")) for x, _ in b.scripts[:5]), "", b.scripts[0][1]))
    for tk, s in b.tasks:
        ff.append(finding("NXX-112", "task '" + str(tk.get("name", "?")) + "'", "", s))
    # capabilities
    for cap, s in b.capabilities:
        tid = str(cap.get("typeId", "")).lower()
        props = cap.get("properties") if isinstance(cap.get("properties"), dict) else {}
        en = tb(cap.get("enabled"))
        if tid == "baseurl" and str(props.get("url", "")).startswith("http://"):
            ff.append(finding("NXX-027", str(props.get("url")), "", s))
        if tid in ("audit", "auditing") and en is False:
            ff.append(finding("NXX-130", "Audit capability disabled", "", s))
        if tid in ("analytics", "analytics-collection") and en is True:
            ff.append(finding("NXX-134", "analytics capability enabled", "", s))
    if b.audit is not None and b.audit[0] is False and not ctx_info.get("audit_off"):
        ff.append(finding("NXX-130", "audit export: enabled=false", "", b.audit[1]))
    if b.allowlist is not None and not b.allowlist[0]:
        ff.append(finding("NXX-084", "remote URL allowlist export is empty", "", b.allowlist[1]))
    # blobstores
    data_dirs = list(t.data_dirs)
    seen_paths: Set[str] = set()
    for bs, s in b.blobstores:
        name = str(bs.get("name", "?"))
        typ = str(bs.get("type", "File"))
        sq = bs.get("softQuota")
        if not sq or (isinstance(sq, dict) and not sq.get("type")):
            ff.append(finding("NXX-142", "blobstore '" + name + "' (" + typ + ")", "", s))
        path = str(dfirst(bs, "path", "attributes.file.path") or "")
        if typ.lower() == "file" and path and CONFIG.get("check_blobstores", True):
            cands: List[Path] = []
            if path.startswith("/"):
                cands.append(t.ctx.real(path))
            else:
                cands.extend(dd / "blobs" / path for dd in data_dirs)
            hit = [c for c in cands if c.is_dir()]
            for c in hit:
                seen_paths.add(str(c))
                ff.extend(_blob_perm(c, name, t.ctx))
            if not hit and (path.startswith("/") and t.ctx.root or data_dirs):
                ff.append(finding("NXX-144", "blobstore '" + name + "' path " + path, "", s))
    if CONFIG.get("check_blobstores", True):
        for bd in t.blob_dirs:
            if str(bd) not in seen_paths:
                ff.extend(_blob_perm(bd, bd.name, t.ctx))
    # version
    ver = b.version or t.version_hint
    if ver:
        ff.extend(version_findings(ver, b.version_src or t.label))
    elif ctx_info.get("nexus2"):
        ff.append(finding("NXX-170", "Nexus 2 property layout (nexus-work / nexus-webapp)", "", t.label))
    return ff

def _blob_perm(p: Path, name: str, ctx: Ctx) -> List[Dict[str, Any]]:
    if not CONFIG.get("check_perms", True):
        return []
    if is_world_writable(p):
        return [finding("NXX-140", "blobstore '" + name + "' mode " + mode_str(p), "", ctx.display(p))]
    if is_world_readable(p) and (file_mode(p) or 0) & stat.S_IXOTH:
        return [finding("NXX-141", "blobstore '" + name + "' mode " + mode_str(p), "", ctx.display(p))]
    return []

def version_findings(ver: str, src: str) -> List[Dict[str, Any]]:
    vt = version_tuple(ver)
    if not vt:
        return []
    if vt[0] <= 2:
        return [finding("NXX-170", "version " + ver, "", src)]
    out: List[Dict[str, Any]] = []
    if vt < (3, 68, 1):
        cves = "CVE-2024-4956" + (", CVE-2020-10199/10204" if vt < (3, 21, 2) else "")
        out.append(finding("NXX-172", "version " + ver + " — " + cves, "", src))
    if vt < (3, 75, 0):
        out.append(finding("NXX-171", "version " + ver, "", src))
    return out

def check_data_dirs(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    for dd in t.data_dirs:
        for p in (dd, dd / "etc"):
            if p.is_dir() and is_world_writable(p):
                ff.append(finding("NXX-143", "mode " + mode_str(p), "", t.ctx.display(p)))
    return ff
