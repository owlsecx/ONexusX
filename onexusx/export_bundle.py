from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .context_masking import as_list, dfirst, dget, is_placeholder, is_secret_key, tb

# ═══════════════════════════════════════════════════════════════
# Export bundle (REST / UI / XML exports)
# ═══════════════════════════════════════════════════════════════


_REALM_IDS = {"NexusAuthenticatingRealm", "NexusAuthorizingRealm", "NuGetApiKey", "DockerToken",
              "LdapRealm", "SamlRealm", "rutauth-realm", "DefaultRole", "User-Token-Realm", "NpmToken",
              "ConanToken", "Crowd", "CrowdRealm", "RubygemsToken", "XmlAuthenticatingRealm",
              "XmlAuthorizingRealm", "LdapAuthenticatingRealm", "NexusCrowdAuthenticationRealm"}
_CONFUSION_FORMATS = {"npm", "pypi", "nuget", "rubygems", "conda", "cargo", "composer", "go"}
_ADMIN_ROLES = {"nx-admin", "admin", "nx-all"}


class Bundle:
    def __init__(self) -> None:
        self.realms: Optional[List[str]] = None
        self.realms_src: Tuple[str, int] = ("", 0)
        self.anon: Optional[Dict[str, Any]] = None
        self.anon_src: Tuple[str, int] = ("", 0)
        self.repos: List[Tuple[Dict[str, Any], str]] = []
        self.ldap: List[Tuple[Dict[str, Any], str]] = []
        self.saml: List[Tuple[Dict[str, Any], str]] = []
        self.crowd: List[Tuple[Dict[str, Any], str]] = []
        self.blobstores: List[Tuple[Dict[str, Any], str]] = []
        self.scripts: List[Tuple[Dict[str, Any], str]] = []
        self.tasks: List[Tuple[Dict[str, Any], str]] = []
        self.routing: Dict[str, Tuple[Dict[str, Any], str]] = {}
        self.users: List[Tuple[Dict[str, Any], str]] = []
        self.roles: Dict[str, Dict[str, Any]] = {}
        self.capabilities: List[Tuple[Dict[str, Any], str]] = []
        self.status_checks: List[Tuple[Dict[str, Any], str]] = []
        self.version: str = ""
        self.version_src: str = ""
        self.audit: Optional[Tuple[bool, str]] = None
        self.allowlist: Optional[Tuple[List[Any], str]] = None
        self.default_role: Optional[Tuple[str, str]] = None


def _norm_repo(r: Dict[str, Any]) -> Dict[str, Any]:
    """Return a flat view of a repository definition (REST v1, UI export, recipe export, Nexus 2 XML)."""
    attrs = r.get("attributes") if isinstance(r.get("attributes"), dict) else {}
    fmt = str(r.get("format") or "").lower()
    typ = str(r.get("type") or "").lower()
    recipe = str(r.get("recipeName") or r.get("recipe") or "").lower()
    if recipe and "-" in recipe:
        fmt = fmt or recipe.rsplit("-", 1)[0]
        typ = typ or recipe.rsplit("-", 1)[1]
    if not fmt and r.get("providerHint"):
        fmt = str(r.get("providerHint")).lower()
    remote = dfirst(r, "url_remote", "proxy.remoteUrl", "remoteStorage.url") or dget(attrs, "proxy.remoteUrl")
    if not typ:
        if remote:
            typ = "proxy"
        elif dfirst(r, "group.memberNames", "memberRepositories") or dget(attrs, "group.memberNames"):
            typ = "group"
        else:
            typ = "hosted"
    if typ == "proxy" and not remote:
        remote = r.get("url") if fmt and r.get("url") and "/repository/" not in str(r.get("url")) else None

    def g(*paths: str) -> Any:
        v = dfirst(r, *paths)
        if v is None:
            v = dfirst(attrs, *paths)
        return v

    auth = g("httpClient.authentication", "httpclient.authentication", "remoteStorage.authentication")
    members = as_list(g("group.memberNames", "memberRepositories.memberRepository", "memberRepositories"))
    members = [m if isinstance(m, str) else str(dget(m, "name", m)) for m in members]
    return {
        "name": str(r.get("name") or r.get("id") or "?"), "format": fmt or "?", "type": typ,
        "remote": str(remote) if remote else "", "auth": auth if isinstance(auth, dict) else None,
        "members": members,
        "strict": tb(g("storage.strictContentTypeValidation")),
        "write": str(g("storage.writePolicy") or "").upper(),
        "blob": str(g("storage.blobStoreName") or ""),
        "version_policy": str(g("maven.versionPolicy", "repositoryPolicy") or "").upper(),
        "auto_block": tb(g("httpClient.autoBlock", "httpclient.autoBlock")),
        "metadata_age": g("proxy.metadataMaxAge"),
        "cleanup": as_list(g("cleanup.policyNames", "cleanup.policyName")),
        "routing": g("routingRuleName", "routingRule", "routingRules.routingRuleId"),
        "docker_http": g("docker.httpPort"), "docker_https": g("docker.httpsPort"),
        "force_basic": tb(g("docker.forceBasicAuth")), "v1": tb(g("docker.v1Enabled")),
        "index_type": str(g("dockerProxy.indexType") or "").upper(),
        "disposition": str(g("raw.contentDisposition") or "").upper(),
        "online": tb(g("online")),
    }

def _is_repo(d: Any) -> bool:
    return isinstance(d, dict) and ("name" in d or "id" in d) and (
        "format" in d or "recipeName" in d or "providerHint" in d or "remoteStorage" in d)

def _is_ldap(d: Any) -> bool:
    if not isinstance(d, dict):
        return False
    ci = d.get("connectionInfo") if isinstance(d.get("connectionInfo"), dict) else d
    return "protocol" in ci and "host" in ci and ("searchBase" in ci or "userBaseDn" in d or
                                                 "authScheme" in ci or "userSubtree" in d)

def _ldap_view(d: Dict[str, Any]) -> Dict[str, Any]:
    ci = d.get("connectionInfo") if isinstance(d.get("connectionInfo"), dict) else d
    um = d.get("userAndGroupConfig") if isinstance(d.get("userAndGroupConfig"), dict) else d
    return {"name": str(d.get("name") or d.get("id") or ci.get("host") or "ldap"),
            "protocol": str(ci.get("protocol") or "").lower(), "host": str(ci.get("host") or ""),
            "port": ci.get("port"), "auth": str(ci.get("authScheme") or "").upper().replace("-", "_"),
            "trust": tb(d.get("useTrustStore", ci.get("useTrustStore"))),
            "filter": str(um.get("ldapFilter") or um.get("userFilter") or ""),
            "group_filter": um.get("ldapGroupsAsRoles")}

def absorb(obj: Any, b: Bundle, src: str, depth: int = 0, key: str = "") -> None:
    """Recursively detect known export shapes inside obj."""
    if depth > 6 or obj is None:
        return
    k = key.lower()
    if isinstance(obj, list):
        if obj and all(isinstance(x, str) for x in obj) and (
                any(x in _REALM_IDS for x in obj) or k in ("realms", "activerealms", "realm")):
            b.realms = [str(x) for x in obj]; b.realms_src = (src, 0); return
        if k in ("allowlist", "remoteurlallowlist", "allowedhosts", "remoteallowlist"):
            b.allowlist = (obj, src); return
        for x in obj:
            absorb(x, b, src, depth + 1, key)
        return
    if not isinstance(obj, dict):
        return
    # status / health checks
    if any("admin credentials" in str(x).lower() for x in obj.keys()):
        b.status_checks.append((obj, src))
    if ("edition" in obj or "nodeId" in obj or k in ("status", "system")) and obj.get("version"):
        b.version = str(obj.get("version")); b.version_src = src
    if _is_repo(obj):
        b.repos.append((obj, src)); return
    if _is_ldap(obj):
        b.ldap.append((obj, src)); return
    if "idpMetadata" in obj or ("entityId" in obj and ("validateAssertionSignature" in obj or
                                                      "validateResponseSignature" in obj)):
        b.saml.append((obj, src)); return
    if "serverUrl" in obj and ("applicationName" in obj or "applicationPassword" in obj or k == "crowd"):
        b.crowd.append((obj, src)); return
    if k in ("anonymous", "anonymousaccess") or ("userId" in obj and "realmName" in obj and "enabled" in obj):
        if "enabled" in obj:
            b.anon = obj; b.anon_src = (src, 0); return
    if "softQuota" in obj or (k in ("blobstores", "blobstore") and "name" in obj) or (
            str(obj.get("type", "")).lower() in ("file", "s3", "azure", "google cloud storage")
            and ("path" in obj or "blobCount" in obj or "totalSizeInBytes" in obj)):
        b.blobstores.append((obj, src)); return
    if str(obj.get("type", "")).lower() == "groovy" and "content" in obj:
        b.scripts.append((obj, src)); return
    if "mode" in obj and "matchers" in obj and "name" in obj:
        b.routing[str(obj["name"])] = (obj, src); return
    if ("typeId" in obj or "currentState" in obj or k == "tasks") and (
            str(obj.get("typeId") or obj.get("type") or "").lower() in ("script", "script.execute")):
        b.tasks.append((obj, src)); return
    if "userId" in obj and ("roles" in obj or "source" in obj):
        b.users.append((obj, src)); return
    if "id" in obj and "privileges" in obj:
        b.roles[str(obj["id"])] = obj; return
    if "typeId" in obj and ("properties" in obj or "enabled" in obj):
        b.capabilities.append((obj, src)); return
    if k in ("audit", "auditing") and "enabled" in obj:
        b.audit = (bool(tb(obj.get("enabled"))), src); return
    if k in ("defaultrole", "default-role") and ("role" in obj or "roleId" in obj):
        b.default_role = (str(obj.get("role") or obj.get("roleId")), src); return
    for kk, vv in obj.items():
        if kk == "#text":
            continue
        kl = kk.lower()
        if kl in ("realms", "activerealms") and isinstance(vv, dict):
            vv = vv.get("realm") or vv.get("realms") or list(vv.values())
            if isinstance(vv, str):
                vv = [vv]
        if kl == "auditenabled" or (kl == "enabled" and k in ("audit", "auditing")):
            b.audit = (bool(tb(vv)), src); continue
        if kl in ("allowlist", "remoteurlallowlist", "remoteallowlist") and isinstance(vv, (list, str)):
            b.allowlist = (as_list(vv), src); continue
        if kl in ("defaultrole",) and isinstance(vv, str):
            b.default_role = (vv, src); continue
        if isinstance(vv, (dict, list)):
            absorb(vv, b, src, depth + 1, kk)

def secret_walk(obj: Any, path: str = "") -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = (path + "." + str(k)) if path else str(k)
            if isinstance(v, (dict, list)):
                out.extend(secret_walk(v, p))
            elif isinstance(v, str) and is_secret_key(str(k)) and not is_placeholder(v):
                out.append((p, v))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(secret_walk(v, path + "[" + str(i) + "]"))
    return out
