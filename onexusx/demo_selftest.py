from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple
import json
import os
import tempfile
import time

from .config import CONFIG
from .context_masking import Ctx
from .document_model import build_target
from .exporters import EXPORTERS
from .orchestration import audit_targets, filter_min
from .rendering import render_result, render_score
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, progress_bar, section, spinner_run

# ═══════════════════════════════════════════════════════════════
# Demo / self-test
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "ldapBindPassw0rdDemo!", "crowdAppSecretDemo-1234", "pgPlainDemoPassw0rd-77", "proxyPw1",
    "upstreamTokenDemo-9f8e7d6c5b4a",
]

_DEMO_FILES_WEAK: Dict[str, Tuple[str, int]] = {
    "nexus-3.45.0-01/etc/nexus-default.properties": ("""## ONexusX demo — deliberately insecure
application-port=8081
application-host=0.0.0.0
nexus-args=${jetty.etc}/jetty.xml,${jetty.etc}/jetty-http.xml,${jetty.etc}/jetty-requestlog.xml
nexus-context-path=/
""", 0o644),
    "nexus-3.45.0-01/etc/jetty/jetty-https.xml": ("""<?xml version="1.0"?>
<!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "http://www.eclipse.org/jetty/configure_9_3.dtd">
<Configure id="Server" class="org.eclipse.jetty.server.Server">
  <New id="sslContextFactory" class="org.eclipse.jetty.util.ssl.SslContextFactory$Server">
    <Set name="KeyStorePath"><Property name="ssl.etc"/>/keystore.jks</Set>
    <Set name="KeyStorePassword">password</Set>
    <Set name="KeyManagerPassword">password</Set>
    <Set name="TrustStorePassword">changeit</Set>
    <Set name="IncludeProtocols">
      <Array type="java.lang.String"><Item>TLSv1</Item><Item>TLSv1.1</Item><Item>TLSv1.2</Item></Array>
    </Set>
    <Set name="IncludeCipherSuites">
      <Array type="java.lang.String"><Item>TLS_RSA_WITH_RC4_128_SHA</Item><Item>SSL_RSA_WITH_3DES_EDE_CBC_SHA</Item>
      <Item>TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256</Item></Array>
    </Set>
  </New>
</Configure>
""", 0o644),
    "nexus-3.45.0-01/etc/jetty/jetty.xml": ("""<?xml version="1.0"?>
<Configure id="Server" class="org.eclipse.jetty.server.Server">
  <New id="httpConfig" class="org.eclipse.jetty.server.HttpConfiguration">
    <Set name="sendServerVersion">true</Set>
    <Set name="sendDateHeader">false</Set>
  </New>
</Configure>
""", 0o644),
    "nexus-3.45.0-01/bin/nexus.vmoptions": ("""-Xms2703m
-Xmx2703m
-XX:MaxDirectMemorySize=2703m
-javaagent:/opt/jolokia/jolokia-jvm-agent.jar=port=8778,host=0.0.0.0
-Dcom.sun.management.jmxremote.port=9010
-Dcom.sun.management.jmxremote.authenticate=false
-Dkaraf.data=../sonatype-work/nexus3
""", 0o666),
    "nexus-3.45.0-01/etc/logback/logback-access.xml": ("""<?xml version="1.0"?>
<configuration>
  <appender name="request.logfile" class="ch.qos.logback.core.rolling.RollingFileAppender">
    <File>${karaf.data}/log/request.log</File>
  </appender>
  <!-- appender-ref removed: request logging disabled -->
</configuration>
""", 0o644),
    "nexus-3.45.0-01/etc/logback/logback.xml": ("""<?xml version="1.0"?>
<configuration>
  <root level="DEBUG"><appender-ref ref="logfile"/></root>
</configuration>
""", 0o644),
    "sonatype-work/nexus3/etc/nexus.properties": ("""# $data-dir/etc/nexus.properties (demo)
nexus.scripts.allowCreation=true
nexus.security.randompassword=false
nexus.security.anticsrftoken.enabled=false
nexus.h2.httpListenerEnabled=true
nexus.orient.binaryListenerEnabled=true
nexus.orient.dynamicPlugins=true
nexus.datastore.enabled=false
nexus.datastore.config.jdbcUrl=jdbc:h2:file:${karaf.data}/db/nexus;AUTO_SERVER=TRUE
nexus.audit.enabled=false
nexus.analytics.enabled=true
nexus.remote.allowlist=
nexus.audit.enabled=false
""", 0o644),
    "sonatype-work/nexus3/etc/fabric/nexus-store.properties": ("""name=nexus
type=jdbc
jdbcUrl=jdbc\\:postgresql\\://db.corp.example\\:5432/nexus?sslmode=disable
username=nexus
password=pgPlainDemoPassw0rd-77
maximumPoolSize=100
""", 0o644),
    "sonatype-work/nexus3/admin.password": ("9f2c1e7a-demo-4b6d-8e0f-onexusx", 0o644),
    "sonatype-work/nexus3/etc/ssl/keystore.jks": ("ONexusX demo placeholder — not a real keystore\n", 0o644),
    "sonatype-work/nexus3/orient/orientdb-server-config.xml": ("""<?xml version="1.0"?>
<orient-server>
  <network><listeners>
    <listener protocol="binary" port-range="2424-2430" ip-address="0.0.0.0"/>
  </listeners></network>
  <users>
    <user name="admin" password="admin" resources="*"/>
    <user name="guest" password="guest" resources="connect,server.listDatabases"/>
  </users>
</orient-server>
""", 0o644),
    "exports/status.json": ("""{
  "edition": "OSS", "version": "3.45.0-01", "nodeId": "demo-node",
  "Default Admin Credentials": {"healthy": false, "message": "The default admin credentials have not been changed."},
  "Blob Stores Ready": {"healthy": true}
}""", 0o644),
    "exports/realms.json": ("""["LdapRealm", "NexusAuthenticatingRealm", "NuGetApiKey", "DockerToken",
 "rutauth-realm", "DefaultRole"]""", 0o644),
    "exports/security.json": ("""{
  "defaultRole": "nx-admin",
  "anonymous": {"enabled": true, "userId": "anonymous", "realmName": "NexusAuthorizingRealm"},
  "users": [
    {"userId": "anonymous", "source": "default", "roles": ["nx-anonymous", "nx-admin"]},
    {"userId": "admin", "source": "default", "roles": ["nx-admin"]}
  ]
}""", 0o644),
    "exports/ldap.json": ("""[
  {"name": "corp-ad", "protocol": "ldap", "host": "dc1.corp.example", "port": 389,
   "searchBase": "dc=corp,dc=example", "authScheme": "SIMPLE", "authUsername": "cn=nexus-bind,dc=corp",
   "authPassword": "ldapBindPassw0rdDemo!", "connectionTimeoutSeconds": 30, "connectionRetryDelaySeconds": 300,
   "userBaseDn": "ou=people", "ldapFilter": ""},
  {"name": "legacy", "protocol": "ldaps", "host": "ldap.corp.example", "port": 636, "useTrustStore": false,
   "searchBase": "dc=corp", "authScheme": "NONE", "ldapFilter": "(objectClass=person)"},
  {"name": "md5", "protocol": "ldaps", "host": "ldap2.corp.example", "port": 636, "useTrustStore": true,
   "searchBase": "dc=corp", "authScheme": "DIGEST_MD5", "ldapFilter": "(memberOf=cn=nexus)"}
]""", 0o644),
    "exports/saml.json": ("""{"entityId": "https://nexus.corp.example/service/rest/v1/security/saml/metadata",
 "idpMetadata": "http://idp.corp.example/metadata.xml",
 "validateAssertionSignature": false, "validateResponseSignature": false}""", 0o644),
    "exports/crowd.json": ("""{"serverUrl": "http://crowd.corp.example:8095/crowd", "applicationName": "nexus",
 "applicationPassword": "crowdAppSecretDemo-1234", "useTrustStore": false}""", 0o644),
    "exports/repositories.json": ("""[
  {"name": "maven-central", "format": "maven2", "type": "proxy", "online": true,
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "proxy": {"remoteUrl": "http://repo1.maven.org/maven2/", "contentMaxAge": -1, "metadataMaxAge": -1},
   "httpClient": {"blocked": false, "autoBlock": false}, "cleanup": null},
  {"name": "npm-proxy", "format": "npm", "type": "proxy", "online": true,
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "proxy": {"remoteUrl": "https://registry.npmjs.org", "metadataMaxAge": 1440},
   "httpClient": {"autoBlock": true}, "cleanup": {"policyNames": ["weekly"]}},
  {"name": "pypi-upstream", "format": "pypi", "type": "proxy", "routingRuleName": "allow-all",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "proxy": {"remoteUrl": "http://pypi.partner.example/simple/", "metadataMaxAge": 1440},
   "httpClient": {"autoBlock": true, "authentication": {"type": "username", "username": "svc", "password": "proxyPw1"}},
   "cleanup": {"policyNames": ["weekly"]}},
  {"name": "maven-releases", "format": "maven2", "type": "hosted",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": false, "writePolicy": "ALLOW"},
   "maven": {"versionPolicy": "RELEASE", "layoutPolicy": "STRICT"}},
  {"name": "raw-site", "format": "raw", "type": "hosted",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true, "writePolicy": "ALLOW"},
   "raw": {"contentDisposition": "INLINE"}},
  {"name": "docker-hosted", "format": "docker", "type": "hosted",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true, "writePolicy": "ALLOW"},
   "docker": {"v1Enabled": true, "forceBasicAuth": false, "httpPort": 8082}},
  {"name": "docker-hub", "format": "docker", "type": "proxy",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "proxy": {"remoteUrl": "https://registry-1.docker.io", "metadataMaxAge": 1440},
   "docker": {"v1Enabled": false, "forceBasicAuth": true, "httpsPort": 8443},
   "dockerProxy": {"indexType": "HUB"}, "httpClient": {"autoBlock": true}, "cleanup": {"policyNames": ["weekly"]}},
  {"name": "npm-private", "format": "npm", "type": "hosted",
   "storage": {"blobStoreName": "npm-private", "strictContentTypeValidation": true, "writePolicy": "ALLOW_ONCE"}},
  {"name": "npm-all", "format": "npm", "type": "group",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "group": {"memberNames": ["npm-private", "npm-proxy"]}}
]""", 0o644),
    "exports/routing-rules.json": ("""[{"name": "allow-all", "description": "", "mode": "ALLOW", "matchers": [".*"]}]""", 0o644),
    "exports/blobstores.json": ("""[
  {"name": "default", "type": "File", "softQuota": null, "path": "default", "blobCount": 120},
  {"name": "npm-private", "type": "File", "path": "npm-private",
   "softQuota": {"type": "spaceRemainingQuota", "limit": 10737418240}},
  {"name": "gone", "type": "File", "path": "/srv/missing-blobs", "softQuota": {"type": "spaceUsedQuota", "limit": 1}}
]""", 0o644),
    "exports/scripts.json": ("""[{"name": "fix-perms", "type": "groovy", "content": "security.setAnonymousAccess(true)"}]""", 0o644),
    "exports/tasks.json": ("""[{"id": "t-1", "name": "nightly-groovy", "typeId": "script", "currentState": "WAITING"}]""", 0o644),
    "exports/capabilities.json": ("""[
  {"typeId": "baseurl", "enabled": true, "properties": {"url": "http://nexus.corp.example"}},
  {"typeId": "audit", "enabled": false, "properties": {}},
  {"typeId": "analytics", "enabled": true, "properties": {}}
]""", 0o644),
    "nginx/nexus.conf": ("""server_tokens on;
server {
    listen 80;
    server_name nexus.corp.example;
    location / { proxy_pass http://127.0.0.1:8081; }
    location /v2/ { proxy_pass http://127.0.0.1:8082; }
}
server {
    listen 443 ssl;
    server_name nexus.corp.example;
    ssl_certificate /etc/ssl/nexus.crt;
    ssl_certificate_key /etc/ssl/nexus.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers RC4-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256;
    location /service/metrics { proxy_pass http://127.0.0.1:8081; }
    location / { proxy_pass http://127.0.0.1:8081; proxy_set_header Host $host; }
}
""", 0o644),
}

_DEMO_FILES_HTTP: Dict[str, Tuple[str, int]] = {
    "etc/nexus-default.properties": ("application-port=8081\napplication-host=0.0.0.0\n"
                                     "nexus-args=${jetty.etc}/jetty.xml,${jetty.etc}/jetty-http.xml\n", 0o640),
}

_DEMO_FILES_N2: Dict[str, Tuple[str, int]] = {
    "conf/nexus.properties": ("application-port=8081\napplication-host=0.0.0.0\n"
                              "nexus-webapp=${bundleBasedir}/nexus\nnexus-webapp-context-path=/nexus\n"
                              "nexus-work=${bundleBasedir}/../sonatype-work/nexus\n", 0o640),
}

_DEMO_FILES_GOOD: Dict[str, Tuple[str, int]] = {
    "nexus-3.80.0-06/etc/nexus-default.properties": ("""application-port=8081
application-port-ssl=8443
application-host=127.0.0.1
nexus-args=${jetty.etc}/jetty.xml,${jetty.etc}/jetty-https.xml,${jetty.etc}/jetty-requestlog.xml
nexus-context-path=/
""", 0o640),
    "nexus-3.80.0-06/etc/jetty/jetty-https.xml": ("""<?xml version="1.0"?>
<Configure id="Server" class="org.eclipse.jetty.server.Server">
  <New id="sslContextFactory" class="org.eclipse.jetty.util.ssl.SslContextFactory$Server">
    <Set name="KeyStorePath"><Property name="ssl.etc"/>/keystore.jks</Set>
    <Set name="KeyStorePassword"><Env name="NEXUS_KEYSTORE_PASSWORD"/></Set>
    <Set name="IncludeProtocols"><Array type="java.lang.String"><Item>TLSv1.2</Item><Item>TLSv1.3</Item></Array></Set>
    <Set name="ExcludeProtocols"><Array type="java.lang.String"><Item>SSLv3</Item><Item>TLSv1</Item><Item>TLSv1.1</Item></Array></Set>
    <Set name="IncludeCipherSuites"><Array type="java.lang.String">
      <Item>TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384</Item><Item>TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256</Item>
      <Item>TLS_AES_256_GCM_SHA384</Item></Array></Set>
  </New>
</Configure>
""", 0o640),
    "nexus-3.80.0-06/etc/jetty/jetty.xml": ("""<?xml version="1.0"?>
<Configure id="Server" class="org.eclipse.jetty.server.Server">
  <New id="httpConfig" class="org.eclipse.jetty.server.HttpConfiguration">
    <Set name="sendServerVersion">false</Set>
  </New>
</Configure>
""", 0o640),
    "nexus-3.80.0-06/bin/nexus.vmoptions": ("-Xms2703m\n-Xmx2703m\n-Dkaraf.data=../sonatype-work/nexus3\n", 0o640),
    "nexus-3.80.0-06/etc/logback/logback-access.xml": ("""<?xml version="1.0"?>
<configuration>
  <appender name="request.logfile" class="ch.qos.logback.core.rolling.RollingFileAppender"/>
  <appender-ref ref="request.logfile"/>
</configuration>
""", 0o640),
    "sonatype-work/nexus3/etc/nexus.properties": ("""nexus.secrets.file=/opt/sonatype/nexus-secrets.json
nexus.remote.allowlist=repo1.maven.org,registry.npmjs.org
nexus.audit.enabled=true
""", 0o600),
    "sonatype-work/nexus3/etc/fabric/nexus-store.properties": ("""name=nexus
type=jdbc
jdbcUrl=jdbc\\:postgresql\\://db.corp.example\\:5432/nexus?sslmode=verify-full
username=nexus
password=${NEXUS_DATASTORE_NEXUS_PASSWORD}
""", 0o600),
    "sonatype-work/nexus3/etc/ssl/keystore.jks": ("ONexusX demo placeholder — not a real keystore\n", 0o600),
    "exports/status.json": ("""{"edition": "PRO", "version": "3.80.0-06",
 "Default Admin Credentials": {"healthy": true}}""", 0o600),
    "exports/realms.json": ("""["NexusAuthenticatingRealm", "LdapRealm", "SamlRealm", "User-Token-Realm"]""", 0o600),
    "exports/security.json": ("""{"anonymous": {"enabled": false, "userId": "anonymous", "realmName": "NexusAuthorizingRealm"}}""", 0o600),
    "exports/ldap.json": ("""[{"name": "corp-ad", "protocol": "ldaps", "host": "dc1.corp.example", "port": 636,
  "useTrustStore": true, "searchBase": "dc=corp,dc=example", "authScheme": "SIMPLE",
  "authPassword": "#~NXRM~PLACEHOLDER~PASSWORD~#", "connectionTimeoutSeconds": 3,
  "ldapFilter": "(memberOf=cn=nexus-users,ou=groups,dc=corp,dc=example)"}]""", 0o600),
    "exports/saml.json": ("""{"entityId": "https://nexus.corp.example/saml", "idpMetadata": "https://idp.corp.example/metadata.xml",
 "validateAssertionSignature": true, "validateResponseSignature": true}""", 0o600),
    "exports/repositories.json": ("""[
  {"name": "maven-central", "format": "maven2", "type": "proxy",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "proxy": {"remoteUrl": "https://repo1.maven.org/maven2/", "metadataMaxAge": 1440},
   "httpClient": {"autoBlock": true, "authentication": {"type": "bearerToken", "bearerToken": "#~NXRM~PLACEHOLDER~PASSWORD~#"}},
   "cleanup": {"policyNames": ["weekly"]}},
  {"name": "npm-proxy", "format": "npm", "type": "proxy", "routingRuleName": "block-internal",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true},
   "proxy": {"remoteUrl": "https://registry.npmjs.org", "metadataMaxAge": 1440},
   "httpClient": {"autoBlock": true, "authentication": {"type": "bearerToken", "bearerToken": "#~NXRM~PLACEHOLDER~PASSWORD~#"}},
   "cleanup": {"policyNames": ["weekly"]}},
  {"name": "maven-releases", "format": "maven2", "type": "hosted",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true, "writePolicy": "ALLOW_ONCE"},
   "maven": {"versionPolicy": "RELEASE"}},
  {"name": "docker-hosted", "format": "docker", "type": "hosted",
   "storage": {"blobStoreName": "default", "strictContentTypeValidation": true, "writePolicy": "ALLOW_ONCE"},
   "docker": {"v1Enabled": false, "forceBasicAuth": true, "httpsPort": 8444}}
]""", 0o600),
    "exports/routing-rules.json": ("""[{"name": "block-internal", "mode": "BLOCK", "matchers": ["^/@corp/.*"]}]""", 0o600),
    "exports/blobstores.json": ("""[{"name": "default", "type": "File", "path": "default",
  "softQuota": {"type": "spaceRemainingQuota", "limit": 10737418240}}]""", 0o600),
    "nginx/nexus.conf": ("""server_tokens off;
server {
    listen 80;
    server_name nexus.corp.example;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    server_name nexus.corp.example;
    ssl_certificate /etc/ssl/nexus.crt;
    ssl_certificate_key /etc/ssl/nexus.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    location /service/metrics { deny all; }
    location / {
        proxy_pass https://127.0.0.1:8443;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
""", 0o640),
}

_DEMO_EXPECT_WEAK: List[str] = """
NXX-001 NXX-002 NXX-003 NXX-004 NXX-005 NXX-006 NXX-007 NXX-008 NXX-009 NXX-010 NXX-011
NXX-020 NXX-021 NXX-022 NXX-023 NXX-024 NXX-026 NXX-027 NXX-029
NXX-040 NXX-041 NXX-042 NXX-043 NXX-044 NXX-045 NXX-046 NXX-047 NXX-048
NXX-060 NXX-061 NXX-062 NXX-063 NXX-064 NXX-065 NXX-066 NXX-067 NXX-068
NXX-080 NXX-081 NXX-082 NXX-083 NXX-084 NXX-085 NXX-086 NXX-087 NXX-088 NXX-089 NXX-090 NXX-091
NXX-092 NXX-093 NXX-094 NXX-100 NXX-101 NXX-102 NXX-103 NXX-110 NXX-111 NXX-112
NXX-120 NXX-121 NXX-122 NXX-123 NXX-124 NXX-125 NXX-130 NXX-131 NXX-132 NXX-133 NXX-134 NXX-135
NXX-140 NXX-141 NXX-142 NXX-143 NXX-144 NXX-150 NXX-151 NXX-152
NXX-160 NXX-161 NXX-162 NXX-163 NXX-164 NXX-165 NXX-166 NXX-167 NXX-170 NXX-171 NXX-172 NXX-181
""".split()

def _demo_build(base: Path, files: Dict[str, Tuple[str, int]]) -> Path:
    for rel, (text, mode) in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        os.chmod(p, mode)
    return base

def run_demo(verbose: bool = True) -> int:
    print_header("ONexusX self-test — weak vs hardened Nexus installation")
    saved = dict(CONFIG)
    CONFIG["show_secrets"] = False
    CONFIG["check_perms"] = True
    CONFIG["check_blobstores"] = True
    rc = 0
    with tempfile.TemporaryDirectory(prefix="onexusx-demo-") as td:
        tmp = Path(td)
        weak = _demo_build(tmp / "weak", _DEMO_FILES_WEAK)
        for d, m in (("sonatype-work/nexus3/blobs/default", 0o777), ("sonatype-work/nexus3/blobs/npm-private", 0o755)):
            (weak / d).mkdir(parents=True, exist_ok=True)
            os.chmod(weak / d, m)
        os.chmod(weak / "sonatype-work/nexus3", 0o777)
        http_only = _demo_build(tmp / "http-only", _DEMO_FILES_HTTP)
        n2 = _demo_build(tmp / "nexus2", _DEMO_FILES_N2)
        good = _demo_build(tmp / "good", _DEMO_FILES_GOOD)
        (good / "sonatype-work/nexus3/blobs/default").mkdir(parents=True, exist_ok=True)
        os.chmod(good / "sonatype-work/nexus3/blobs/default", 0o700)
        os.chmod(good / "sonatype-work/nexus3", 0o750)
        os.chmod(good / "sonatype-work/nexus3/etc", 0o750)
        ctx = Ctx()
        t0 = time.time()
        weak_res = spinner_run(lambda: audit_targets([build_target(weak, ctx), build_target(http_only, ctx),
                                                      build_target(n2, ctx)], ctx), "auditing weak install")
        good_res = spinner_run(lambda: audit_targets([build_target(good, ctx)], ctx), "auditing hardened install")
        elapsed = time.time() - t0
        got = {f["id"] for r in weak_res["reports"] for f in r["findings"]}
        missed = [x for x in _DEMO_EXPECT_WEAK if x not in got]
        if verbose:
            render_result(filter_min(weak_res, "high"), verbose=False)
        section("Detection coverage")
        ok_n = len(_DEMO_EXPECT_WEAK) - len(missed)
        print("  " + progress_bar(ok_n, len(_DEMO_EXPECT_WEAK), 30, "expected detections"))
        if missed:
            err("Missed: " + ", ".join(missed)); rc = 3
        else:
            ok("All " + str(len(_DEMO_EXPECT_WEAK)) + " expected detections fired.")
        bad_good = [f for r in good_res["reports"] for f in r["findings"] if f["severity"] in ("critical", "high")]
        gsc = good_res["overall"]
        if bad_good:
            err("Hardened install raised high/critical: " + ", ".join(sorted({f["id"] for f in bad_good}))); rc = 3
        else:
            ok("Hardened install: no high/critical findings.")
        render_score(weak_res["overall"], "Weak    ")
        render_score(gsc, "Hardened")
        if gsc["score"] < 90:
            err("Hardened score below 90."); rc = 3
        leaks: List[str] = []
        for fmt, (fn, _) in EXPORTERS.items():
            out = fn(weak_res)
            for s in _DEMO_SECRETS:
                if s in out:
                    leaks.append(fmt + ":" + s[:4])
            if fmt == "sarif":
                try:
                    json.loads(out)
                except ValueError:
                    leaks.append("sarif:invalid-json")
        if leaks:
            err("Secret leak / export problem: " + ", ".join(leaks)); rc = 3
        else:
            ok("Secrets masked in all " + str(len(EXPORTERS)) + " export formats.")
        info("Rules: " + str(len(RULES)) + " · elapsed " + str(round(elapsed, 2)) + "s")
    CONFIG.clear(); CONFIG.update(saved)
    if rc == 0:
        ok("Self-test PASSED")
    else:
        err("Self-test FAILED (exit 3)")
    return rc
