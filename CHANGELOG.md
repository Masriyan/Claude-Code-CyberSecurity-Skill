# 📝 Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

The local catalog now contains 39 skills: 22 core skills and 17 quality-review extensions. The standalone install covers 37 metadata-valid skills; the curated plugin contains 24 instruction-only skills.

- Aligned core skill IDs 01–22 with the backup catalog, including seven reconstructed domain skills (16–22).
- Added 17 quality review skills (23–39), including Threat Model Review and Security Report QA, plus a pentest assessment quality playbook.
- Added a curated Claude Code and Codex plugin with the instruction-only skills 16–39.
- Added catalog coverage, offline validation tests, and Python cache exclusions.

### Catalog growth

```mermaid
flowchart LR
    A[1.0.0: 15 skills] -->|7 reconstructed core entries| B[22 core skills]
    B -->|17 quality-review extensions| C[Unreleased: 39 skills]
```

The middle step is the scope of the backup catalog, not a published release.

## [1.0.0] — 2024-12-01

### 🎉 Initial Release

#### Added

- **01-recon-osint** — Reconnaissance & OSINT automation skill with subdomain enumeration, port scanning, DNS recon, and technology fingerprinting
- **02-vulnerability-scanner** — Vulnerability scanning with CVE detection, dependency auditing, and CVSS scoring
- **03-exploit-development** — Exploit development skill with PoC generation, payload crafting, and shellcode development
- **04-reverse-engineering** — Binary analysis, disassembly, decompilation, and firmware reverse engineering
- **05-malware-analysis** — Static/dynamic malware analysis, YARA rule generation, and sandbox configuration
- **06-threat-hunting** — IOC extraction, MITRE ATT&CK mapping, and threat hunting hypothesis generation
- **07-incident-response** — IR playbook execution, evidence collection, timeline analysis, and memory forensics
- **08-network-security** — Network traffic analysis, PCAP parsing, IDS rule creation, and firewall hardening
- **09-web-security** — OWASP Top 10 testing, XSS/SQLi detection, API security, and authentication testing
- **10-cloud-security** — AWS/Azure/GCP auditing, container hardening, IaC scanning, and Kubernetes security
- **11-csoc-automation** — SOC alert triage, playbook automation, escalation workflows, and shift reporting
- **12-log-analysis** — Log parsing, anomaly detection, SIEM query building, and correlation rules
- **13-crypto-analysis** — Cipher identification, SSL/TLS auditing, hash analysis, and key strength assessment
- **14-red-team-ops** — Red team engagement planning, C2 setup, lateral movement, and persistence techniques
- **15-blue-team-defense** — System hardening, detection engineering, baseline monitoring, and patch management
- Complete documentation: README, INSTALL, USAGE, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT

---

[1.0.0]: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill/releases/tag/v1.0.0
