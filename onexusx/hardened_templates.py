from __future__ import annotations

from typing import Dict, Optional
import textwrap

from .finding_model import CATEGORIES
from .rule_catalogue import RULES, SKIPPED_CHECKS

# ═══════════════════════════════════════════════════════════════
# Hardened templates
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, str] = {
    "properties": """# $data-dir/etc/nexus.properties — ONexusX hardened baseline
application-port-ssl=8443
application-host=127.0.0.1
nexus-args=${jetty.etc}/jetty.xml,${jetty.etc}/jetty-https.xml,${jetty.etc}/jetty-requestlog.xml
# custom secrets encryption key (create the JSON key file first, mode 0600)
nexus.secrets.file=/opt/sonatype/nexus-secrets.json
# outbound allowlist for proxy repositories
nexus.remote.allowlist=repo1.maven.org,registry.npmjs.org,pypi.org,files.pythonhosted.org
# never set: nexus.scripts.allowCreation=true
# never set: nexus.security.randompassword=false
# never set: nexus.h2.*ListenerEnabled / nexus.orient.*ListenerEnabled
""",
    "store": """# $data-dir/etc/fabric/nexus-store.properties (chmod 0600)
name=nexus
type=jdbc
jdbcUrl=jdbc\\:postgresql\\://db.internal\\:5432/nexus?sslmode=verify-full
username=nexus
# password supplied via NEXUS_DATASTORE_NEXUS_PASSWORD environment variable
maximumPoolSize=100
""",
    "jetty": """<!-- etc/jetty/jetty-https.xml — SslContextFactory fragment -->
<New id="sslContextFactory" class="org.eclipse.jetty.util.ssl.SslContextFactory$Server">
  <Set name="KeyStorePath"><Property name="ssl.etc"/>/keystore.jks</Set>
  <Set name="KeyStorePassword"><Env name="NEXUS_KEYSTORE_PASSWORD"/></Set>
  <Set name="IncludeProtocols"><Array type="java.lang.String">
    <Item>TLSv1.2</Item><Item>TLSv1.3</Item></Array></Set>
  <Set name="ExcludeProtocols"><Array type="java.lang.String">
    <Item>SSLv3</Item><Item>TLSv1</Item><Item>TLSv1.1</Item></Array></Set>
  <Set name="IncludeCipherSuites"><Array type="java.lang.String">
    <Item>TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384</Item>
    <Item>TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384</Item>
    <Item>TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256</Item>
    <Item>TLS_AES_256_GCM_SHA384</Item><Item>TLS_AES_128_GCM_SHA256</Item></Array></Set>
</New>
<!-- jetty.xml HttpConfiguration -->
<Set name="sendServerVersion">false</Set>
<Set name="sendXPoweredBy">false</Set>
""",
    "nginx": """# nginx in front of Nexus Repository Manager
server_tokens off;
server {
    listen 80;
    server_name nexus.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl http2;
    server_name nexus.example.com;
    ssl_certificate     /etc/ssl/nexus/fullchain.pem;
    ssl_certificate_key /etc/ssl/nexus/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    client_max_body_size 2G;
    location ~ ^/(service/metrics|jolokia|service/rest/v1/script) { deny all; }
    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
""",
    "security": """# Security checklist (UI / REST)
1. Change the admin password; delete $data-dir/admin.password.
2. Security → Anonymous Access: disable (or scope nx-anonymous to public proxies only).
3. Security → Realms (order): Local Authenticating Realm, LDAP / SAML, User Token; remove
   NuGet API-Key, Docker Bearer Token, Rut Auth, Default Role unless required.
4. LDAP: protocol ldaps, useTrustStore=true, SIMPLE bind with a dedicated read-only account,
   ldapFilter restricting to a nexus-users group.
5. SAML: validateResponseSignature=true, validateAssertionSignature=true, https metadata.
6. Repositories: https remotes only, writePolicy ALLOW_ONCE for releases, strict content
   validation on, routing BLOCK rules for internal namespaces on public proxies, cleanup policies.
7. Docker: httpsPort or path routing behind TLS, forceBasicAuth=true, v1Enabled=false.
8. System → Capabilities: Base URL https://, Audit enabled.
""",
    "perms": """# Filesystem permissions (run as root; adjust paths)
chown -R nexus:nexus /opt/sonatype/sonatype-work/nexus3
chmod 0750 /opt/sonatype/sonatype-work/nexus3 /opt/sonatype/sonatype-work/nexus3/etc
chmod 0600 /opt/sonatype/sonatype-work/nexus3/etc/nexus.properties
chmod 0600 /opt/sonatype/sonatype-work/nexus3/etc/fabric/nexus-store.properties
chmod 0600 /opt/sonatype/nexus/etc/ssl/keystore.jks
chmod -R o-rwx /opt/sonatype/sonatype-work/nexus3/blobs
chmod 0640 /opt/sonatype/nexus/bin/nexus.vmoptions /opt/sonatype/nexus/etc/jetty/*.xml
""",
}

def template_text(which: str) -> str:
    if which == "all":
        return "\n".join("# ===== " + k + " =====\n" + v for k, v in HARDENED_TEMPLATES.items())
    return HARDENED_TEMPLATES.get(which, "")

def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.strip().upper())
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "Severity : " + r["severity"].upper(),
         "Category : " + r["category"] + " (" + CATEGORIES.get(r["category"], "") + ")",
         "CWE      : " + (r["cwe"] or "-"),
         "ATT&CK   : " + (r["mitre"] or "-"), "",
         "Why it matters:", textwrap.fill(r["description"], 76, initial_indent="  ", subsequent_indent="  "), "",
         "Remediation:", textwrap.fill(r["remediation"], 76, initial_indent="  ", subsequent_indent="  ")]
    if r["category"] == "ldap":
        L += ["", "Note: " + SKIPPED_CHECKS["ldap.connectionTimeout"]]
    return "\n".join(L)
