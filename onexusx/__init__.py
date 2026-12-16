# ONexusX — Sonatype Nexus Repository Manager Configuration Auditor
# Offline, read-only auditor for Sonatype Nexus Repository Manager: nexus.properties
# / nexus-default.properties (nexus-args TLS, application-host, script creation,
# random admin password, anti-CSRF, H2/Orient listeners, datastore creds), Jetty
# jetty-https.xml / jetty.xml (protocols, cipher suites, keystore passwords, server
# version), realm order & anonymous access, LDAP / SAML / Crowd, repository exports
# (hosted/proxy/group, Docker connectors, dependency confusion, routing), blobstore
# & data-dir permissions, and nginx reverse proxy. Ships stdlib Java-properties /
# Jetty-XML / JSON / XML / nginx / .vmoptions parsers, scores A+…F with CWE + MITRE
# ATT&CK, masks secrets, and exports TXT/MD/JSON/CSV/SARIF. Interactive menu plus a
# non-interactive CLI with --demo self-test and --fail-on.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
