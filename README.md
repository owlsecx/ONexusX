<h1 align="center">🦉 ONexusX</h1>

<p align="center"><b>Sonatype Nexus Repository Manager Configuration Auditor</b><br/>
nexus.properties · Jetty TLS · realms · LDAP/SAML/Crowd · repositories · blobstores · nginx</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ONexusX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Offline by design — ONexusX only reads files, never modifies them and makes no network connections. Audit only systems you own or are authorised to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

ONexusX is an **offline, read-only** security auditor for **Sonatype Nexus
Repository Manager**. It parses `nexus.properties` / `nexus-default.properties`
(nexus-args TLS, `application-host`, script creation, random admin password,
anti-CSRF, H2 / OrientDB listeners, datastore credentials), **Jetty**
`jetty-https.xml` / `jetty.xml` (protocols, cipher suites, keystore passwords,
server version), **realm** order and **anonymous** access, **LDAP / SAML / Crowd**
identity, **repository** exports (hosted / proxy / group, Docker connectors,
dependency confusion, routing rules), **blobstore** and `$data-dir` permissions
with soft-quota checks, and the **nginx** reverse proxy in front. It ships stdlib
parsers for Java `.properties`, Jetty XML, JSON/XML exports, `nginx.conf` and
`.vmoptions`; masks secrets; scores and grades each target **A+…F** with a **CWE**
and **MITRE ATT&CK** mapping; and exports **TXT / MD / JSON / CSV / SARIF 2.1.0**.

## 💭 Why I built this

A Nexus instance is the single most valuable artifact in a build pipeline — it
feeds every deploy — yet its hardening spreads across a `.properties` file, a
Jetty XML, realm/identity settings and repository exports, with the `nginx` in
front deciding what the world can reach. A left-over `nexus.scripts.allowCreation`,
anonymous pull on an internal proxy, or a dependency-confusion-prone group repo
is easy to miss. I wanted one dependency-free, read-only tool that understands
every one of those files and produces CI-friendly SARIF with real ATT&CK context.

## ✨ Features

- `nexus.properties` / `.vmoptions` — TLS args, host binding, script creation, admin password, anti-CSRF, listeners, datastore creds
- **Jetty** `jetty-https.xml` / `jetty.xml` — protocols, cipher suites, keystore passwords, server version
- **Realms**, **anonymous** access, **LDAP / SAML / Crowd** identity
- **Repository** exports — hosted/proxy/group, Docker connectors, dependency confusion, routing
- **Blobstore** & `$data-dir` permission walk + soft quota
- **nginx** reverse-proxy review; secrets always **masked**
- **CWE + MITRE ATT&CK** on every rule; **A+…F** scoring and grading
- Offline `--root` discovery; export **TXT / MD / JSON / CSV / SARIF**; `--fail-on`
- `--demo` self-test; interactive menu TUI and a non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/ONexusX.git
cd ONexusX
pip install .        # stdlib only, no dependencies
# or: python3 -m onexusx
```

## 🚀 Usage

```bash
ONexusX                                           # interactive menu
ONexusX --file /opt/sonatype/nexus/etc/nexus.properties
ONexusX --root /opt/sonatype --sarif -o onexusx.sarif --fail-on high
ONexusX --scan                                    # discover configs on this host
ONexusX --nginx /etc/nginx/nginx.conf
ONexusX --list-rules --format md
ONexusX --explain NXX-001
ONexusX --demo                                    # self-test
```

## 🗂️ Project layout

A Python package (`onexusx/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`, `context_masking`,
`parsers`, `document_model`, `export_bundle`, the check modules (`checks_props`,
`checks_jetty`, `checks_exports`, `checks_nginx`), `orchestration`, `rendering`,
`exporters`, `save_clipboard`, `demo_selftest`, `hardened_templates`,
`interactive_modules`, `menu`, `cli_non_interactive` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
