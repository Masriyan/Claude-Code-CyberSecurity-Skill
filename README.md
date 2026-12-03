<p align="center">
  <img src="images/image.png" alt="Claude Code Cybersecurity Skill Collection" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Claude%20Code-CyberSecurity%20Skills-red?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHBhdGggZD0iTTEyIDJDNi40OCAyIDIgNi40OCAyIDEyczQuNDggMTAgMTAgMTAgMTAtNC40OCAxMC0xMFMxNy41MiAyIDEyIDJ6bTAgMThjLTQuNDEgMC04LTMuNTktOC04czMuNTktOCA4LTggOCAzLjU5IDggOC0zLjU5IDgtOCA4eiIgZmlsbD0id2hpdGUiLz48L3N2Zz4=" alt="Claude Code CyberSecurity Skills"/>
  <br/>
  <img src="https://img.shields.io/badge/Skills-39-blue?style=flat-square" alt="Skills"/>
  <img src="https://img.shields.io/badge/Core-22-0f766e?style=flat-square" alt="Core skills"/>
  <img src="https://img.shields.io/badge/Quality%20Reviews-17-7c3aed?style=flat-square" alt="Quality review skills"/>
  <img src="https://img.shields.io/badge/Validation-8%2F8%20tests%20passing-16a34a?style=flat-square" alt="Validation tests"/>
  <img src="https://img.shields.io/badge/Metadata-37%2F39%20validated-f59e0b?style=flat-square" alt="Metadata validation"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" alt="License"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-orange?style=flat-square" alt="Version"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python" alt="Python"/>
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat-square" alt="Platform"/>
</p>

# 🛡️ Claude Code CyberSecurity Skill Collection

> **39 Claude Code skills:** 22 core skills (01–22) and 17 quality-review extensions (23–39). The standalone install covers 37 metadata-valid skills; the curated Claude Code and Codex plugin bundles 24 instruction-only skills (16–39).

Each skill documents a workflow. Some include Python helpers and usage examples.

---

For scope, evidence, reporting, and remediation verification, start with the [Pentest Quality Playbook](PENTEST-QUALITY.md). The catalog includes 22 core entries aligned by ID and domain with the backup compilation, plus 17 quality review extensions (23–39); two legacy entries are not part of the validated set.

> [!CAUTION]
> **AI-agent validation is strictly prohibited.** Do not use AI agents or subagents to validate this repository's skills, scripts, or examples. Use manual review and deterministic, non-AI checks instead.

> [!WARNING]
> **Antivirus and EDR alerts:** Some antivirus and endpoint protection products may flag or quarantine files in this repository because it contains skills and Python scripts related to backdoor development. Do not assume an alert is a false positive. Keep endpoint protection enabled and follow your organization's security procedures when investigating an alert.

## 🎯 What Are Claude Code Skills?

Claude Code Skills are **structured instruction sets** that live inside your project and extend Claude's capabilities for specific domains. They are the core mechanism through which Claude Code gains domain expertise.

### How Claude Code Discovers and Uses Skills

When you place skill folders in your project's `.claude/skills/` directory (or `~/.claude/skills/` globally), Claude Code **automatically discovers them** at the start of each conversation. Here is exactly what happens:

```
┌─────────────────────────────────────────────────────────────┐
│  1. DISCOVERY — Claude Code scans for SKILL.md files       │
│     in .claude/skills/ (project) or ~/.claude/skills/      │
│                                                             │
│  2. READING — Claude reads the YAML frontmatter (name,     │
│     description, tags) to understand what each skill does   │
│                                                             │
│  3. ACTIVATION — When your prompt matches a skill's domain,│
│     Claude reads the full SKILL.md for detailed methodology │
│                                                             │
│  4. EXECUTION — Claude follows the instructions in SKILL.md│
│     and can run the scripts/ included with the skill       │
└─────────────────────────────────────────────────────────────┘
```

### Anatomy of a Skill

Each skill folder follows this structure:

```
skills/06-threat-hunting/
├── SKILL.md              ← Core instruction file (REQUIRED)
│   ├── YAML Frontmatter  ← name, description, version, tags
│   └── Markdown Body     ← Detailed methodology, procedures, prompts
├── scripts/              ← Automation scripts Claude can execute
│   ├── ioc_extractor.py
│   └── mitre_mapper.py
├── examples/             ← Usage examples for reference
│   └── example_usage.md
└── resources/            ← Templates, wordlists, data files
```

### The `SKILL.md` File — The Brain of Each Skill

The `SKILL.md` file is the **most important file** in every skill. It tells Claude Code:

1. **What the skill does** — via the YAML frontmatter at the top:

   ```yaml
   ---
   name: Threat Hunting & IOC Analysis
   description: IOC extraction, threat intelligence correlation, MITRE ATT&CK mapping
   version: 1.0.0
   author: Masriyan
   tags: [cybersecurity, threat-hunting, ioc, mitre-attack]
   ---
   ```

2. **How to perform tasks** — via structured methodology sections like:
   - "When the user asks to extract IOCs, follow these steps: 1, 2, 3..."
   - "When the user asks to map to ATT&CK, do this..."

3. **What tools and scripts are available** — via script references:
   - `python scripts/ioc_extractor.py --input report.txt --output iocs.json`

4. **How skills connect** — via integration guides that show skill chaining

### How You Interact with Claude Code + Skills

Once skills are installed, you simply **talk to Claude Code naturally**. Claude automatically activates the relevant skill based on your prompt:

```
┌──────────────────────────────────────────────────────────────┐
│ YOU:  "Extract all IOCs from this threat report and map     │
│        them to MITRE ATT&CK techniques"                     │
│                                                              │
│ CLAUDE CODE:                                                 │
│   1. Detects this matches skill 06-threat-hunting            │
│   2. Reads SKILL.md for IOC extraction methodology           │
│   3. Runs scripts/ioc_extractor.py on your report            │
│   4. Runs scripts/mitre_mapper.py on the extracted IOCs      │
│   5. Returns structured results with ATT&CK mappings         │
└──────────────────────────────────────────────────────────────┘
```

You can also be **explicit** about which skill to use:

```
> Use the malware-analysis skill to generate YARA rules from these samples
> Use the blue-team-defense skill to harden this Ubuntu server
> Use the csoc-automation skill to triage these 50 SIEM alerts
```

### Key Benefits Over Regular Prompting

| Without Skills                        | With Skills Installed                                |
| ------------------------------------- | ---------------------------------------------------- |
| Claude has general knowledge          | Claude follows **specific, validated methodologies** |
| You must explain procedures each time | Procedures are **pre-loaded and consistent**         |
| No automation scripts available       | **Ready-to-run Python scripts** included             |
| Generic advice                        | **Actionable, step-by-step** instructions            |
| No tool chaining                      | Skills **reference each other** for workflows        |

---

## 📋 Skill Collection Overview

![Catalog composition: 22 core skills and 17 quality reviews; 37 of 39 pass metadata validation, and 24 are bundled in the curated plugin.](images/skill-catalog.svg)

|  #  | Skill                                                     | Domain             | Description                                                                                 |
| :-: | --------------------------------------------------------- | ------------------ | ------------------------------------------------------------------------------------------- |
| 01  | [Recon & OSINT](skills/01-recon-osint/)                   | 🔍 Reconnaissance  | Subdomain enumeration, port scanning, OSINT gathering, DNS recon, technology fingerprinting |
| 02  | [Vulnerability Scanner](skills/02-vulnerability-scanner/) | 🔎 Assessment      | CVE scanning, dependency auditing, configuration analysis, CVSS scoring                     |
| 03  | [Exploit Development](skills/03-exploit-development/)     | 💥 Offensive       | PoC generation, payload crafting, shellcode development, buffer overflow analysis           |
| 04  | [Reverse Engineering](skills/04-reverse-engineering/)     | 🔬 Analysis        | Binary analysis, disassembly, decompilation, firmware RE, protocol reverse engineering      |
| 05  | [Malware Analysis](skills/05-malware-analysis/)           | 🦠 Threat Analysis | Static/dynamic analysis, YARA rule generation, sandbox configuration, behavior profiling    |
| 06  | [Threat Hunting](skills/06-threat-hunting/)               | 🎯 Hunting         | IOC extraction, threat intelligence, MITRE ATT&CK mapping, hunt hypothesis generation       |
| 07  | [Incident Response](skills/07-incident-response/)         | 🚨 IR & Forensics  | IR playbook execution, evidence collection, timeline analysis, memory forensics             |
| 08  | [Network Security](skills/08-network-security/)           | 🌐 Network         | Traffic analysis, PCAP parsing, IDS/IPS rule creation, firewall configuration               |
| 09  | [Web Security](skills/09-web-security/)                   | 🕸️ Web             | OWASP Top 10 testing, XSS/SQLi detection, API security assessment, authentication testing   |
| 10  | [Cloud Security](skills/10-cloud-security/)               | ☁️ Cloud           | AWS/Azure/GCP auditing, container hardening, IaC scanning, Kubernetes security              |
| 11  | [CSOC Automation](skills/11-csoc-automation/)             | 🏢 SOC Operations  | Alert triage automation, playbook creation, escalation workflows, shift reporting           |
| 12  | [Log Analysis & SIEM](skills/12-log-analysis/)            | 📊 Log Analysis    | Log parsing, anomaly detection, SIEM query building, correlation rule development           |
| 13  | [Cryptographic Analysis](skills/13-crypto-analysis/)      | 🔐 Cryptography    | Cipher identification, SSL/TLS auditing, hash analysis, key strength assessment             |
| 14  | [Red Team Operations](skills/14-red-team-ops/)            | 🔴 Red Team        | C2 framework setup, lateral movement, persistence mechanisms, social engineering            |
| 15  | [Blue Team Defense](skills/15-blue-team-defense/)         | 🔵 Blue Team       | System hardening, detection engineering, baseline monitoring, patch management              |
| 16 | [AI & LLM Security](skills/16-ai-llm-security/SKILL.md) | Core Catalog | review LLM trust boundaries, RAG access, tool permissions, and model provenance |
| 17 | [Mobile Application Security](skills/17-mobile-security/SKILL.md) | Core Catalog | review Android and iOS artifacts against OWASP MASVS |
| 18 | [OT / ICS / SCADA Security](skills/18-ot-ics-security/SKILL.md) | Core Catalog | review OT and ICS segmentation, passive telemetry, and IEC 62443 alignment |
| 19 | [GRC & Compliance](skills/19-grc-compliance/SKILL.md) | Core Catalog | map controls, assess risk, and prepare audit evidence |
| 20 | [Supply Chain Security](skills/20-supply-chain-security/SKILL.md) | Core Catalog | review SBOMs, dependency risks, build controls, and artifact provenance |
| 21 | [Threat Intelligence & CTI](skills/21-threat-intelligence/SKILL.md) | Core Catalog | produce threat intelligence, normalize IOCs, and prepare STIX/TAXII sharing |
| 22 | [Purple Team & Adversary Emulation](skills/22-purple-team/SKILL.md) | Core Catalog | run purple-team tabletop exercises and validate detection coverage offline |
| 23 | [Telemetry Quality](skills/23-telemetry-quality/SKILL.md) | Quality Review | audit ingestion lag, schema drift, or missing SIEM events |
| 24 | [Detection Regression](skills/24-detection-regression/SKILL.md) | Quality Review | verify a SIEM or EDR rule change against labeled fixtures |
| 25 | [Alert Fatigue Review](skills/25-alert-fatigue-review/SKILL.md) | Quality Review | tune noisy detections without losing useful alerts |
| 26 | [Evidence Integrity](skills/26-evidence-integrity/SKILL.md) | Quality Review | verify hashes and chain of custody for collected artifacts |
| 27 | [Recovery Readiness](skills/27-recovery-readiness/SKILL.md) | Quality Review | validate backups, restore drills, RTO, or RPO |
| 28 | [Identity Access Review](skills/28-identity-access-review/SKILL.md) | Quality Review | review stale IAM roles, access recertification, or privilege drift |
| 29 | [Secret Rotation Review](skills/29-secret-rotation-review/SKILL.md) | Quality Review | plan credential rotation and verify dependent services migrate safely |
| 30 | [Patch Verification](skills/30-patch-verification/SKILL.md) | Quality Review | verify remediation or close a vulnerability ticket after deployment |
| 31 | [SBOM Reconciliation](skills/31-sbom-reconciliation/SKILL.md) | Quality Review | reconcile SBOM inventory against shipped releases and lockfiles |
| 32 | [CI Control Review](skills/32-ci-control-review/SKILL.md) | Quality Review | review CI/CD pipeline permissions, release approvals, and provenance policy |
| 33 | [Cloud Drift Review](skills/33-cloud-drift-review/SKILL.md) | Quality Review | compare cloud deployment exports against approved IaC or baseline |
| 34 | [Incident Retrospective](skills/34-incident-retrospective/SKILL.md) | Quality Review | turn a resolved incident into a blameless postmortem and tracked improvements |
| 35 | [Security Exception Review](skills/35-security-exception-review/SKILL.md) | Quality Review | evaluate time-bound risk acceptance and compensating controls |
| 36 | [Data Retention Audit](skills/36-data-retention-audit/SKILL.md) | Quality Review | compare security log or evidence retention against policy and legal holds |
| 37 | [AI Agent Control Review](skills/37-ai-agent-control-review/SKILL.md) | Quality Review | review defensive AI tool permissions, human approvals, and data boundaries |
| 38 | [Threat Model Review](skills/38-threat-model-review/SKILL.md) | Quality Review | Review trust boundaries and control ownership before implementation |
| 39 | [Security Report QA](skills/39-security-report-qa/SKILL.md) | Quality Review | Check scope, evidence, severity, and closure claims before delivery |

---

## 🚀 Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill.git
cd Claude-Code-CyberSecurity-Skill
```

### 2. Install Skills into Claude Code

Claude Code looks for skills in **two locations** (in order of priority):

| Location          | Scope                | Path                             |
| ----------------- | -------------------- | -------------------------------- |
| **Project-level** | Current project only | `<your-project>/.claude/skills/` |
| **Global**        | All projects         | `~/.claude/skills/`              |

See [INSTALL.md](INSTALL.md#step-3-install-skills-into-claude-code) for the validated set or the curated Claude Code and Codex plugin.

### 3. Start Using with Claude Code

Open Claude Code in your terminal and start asking cybersecurity questions. Claude will **automatically detect and activate** the relevant skill:

```bash
# Start Claude Code
claude
```

**Example conversation in Claude Code:**

```
You: Scan my project dependencies for known CVEs

# Claude Code activates skill 02-vulnerability-scanner
# Reads SKILL.md methodology for dependency auditing
# Runs scripts/dependency_auditor.py on your project
# Returns a structured vulnerability report with CVSS scores

You: Now create YARA rules from this suspicious binary on my desktop

# Claude Code activates skill 05-malware-analysis
# Runs scripts/static_analyzer.py for initial analysis
# Runs scripts/yara_generator.py to create detection rules
# Outputs .yar file with proper metadata

You: Map the findings to MITRE ATT&CK and create a Splunk detection query

# Claude Code activates skill 06-threat-hunting
# Runs scripts/mitre_mapper.py with ATT&CK technique IDs
# Generates Splunk SPL queries for each mapped technique
```

You can also **explicitly reference a skill** by name:

```
> Use the threat-hunting skill to analyze these IOCs from our SIEM alerts
> Use the reverse-engineering skill to analyze this suspicious binary
> Use the csoc-automation skill to create a phishing incident playbook
```

> 📖 See [INSTALL.md](INSTALL.md) for detailed installation instructions and [USAGE.md](USAGE.md) for usage examples.

---

## 📁 Project Structure

```
Claude-Code-CyberSecurity-Skill/
├── README.md                          # This file
├── INSTALL.md                         # Installation guide
├── USAGE.md                           # Usage guide
├── CONTRIBUTING.md                    # Contribution guidelines
├── CODE_OF_CONDUCT.md                 # Community code of conduct
├── SECURITY.md                        # Security policy
├── CHANGELOG.md                       # Version history
├── LICENSE                            # MIT License
├── .gitignore                         # Git ignore rules
│
└── skills/                            # All skills
    ├── 01-recon-osint/                # Recon & OSINT
    │   ├── SKILL.md
    │   ├── scripts/
    │   ├── examples/
    │   └── resources/
    ├── 02-vulnerability-scanner/      # Vulnerability Scanner
    ├── 03-exploit-development/        # Exploit Development
    ├── 04-reverse-engineering/        # Reverse Engineering
    ├── 05-malware-analysis/           # Malware Analysis
    ├── 06-threat-hunting/             # Threat Hunting
    ├── 07-incident-response/          # Incident Response
    ├── 08-network-security/           # Network Security
    ├── 09-web-security/               # Web Security
    ├── 10-cloud-security/             # Cloud Security
    ├── 11-csoc-automation/            # CSOC Automation
    ├── 12-log-analysis/               # Log Analysis & SIEM
    ├── 13-crypto-analysis/            # Crypto Analysis
    ├── 14-red-team-ops/               # Red Team Operations
    ├── 15-blue-team-defense/          # Blue Team Defense
    ├── 16–22                         # Core catalog domains (see catalog above)
    └── 23–39                         # Quality review skills (see catalog above)
```

---

## 🔧 Prerequisites

| Requirement | Version | Purpose                   |
| ----------- | ------- | ------------------------- |
| Python      | 3.8+    | Automation scripts        |
| Claude Code | Latest  | AI coding assistant       |
| Git         | 2.x+    | Repository management     |
| pip         | Latest  | Python package management |

### Optional Tools (Enhanced by Skills)

- **Nmap** — Network scanning (Skill 01, 08)
- **Burp Suite** — Web security testing (Skill 09)
- **Ghidra / IDA** — Reverse engineering (Skill 04)
- **Wireshark / tshark** — Network analysis (Skill 08)
- **Docker** — Sandboxing and container security (Skill 05, 10)
- **Volatility** — Memory forensics (Skill 07)
- **YARA** — Malware detection (Skill 05, 06)

---

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on:

- Adding new skills
- Improving existing skills
- Reporting issues
- Submitting pull requests

---

## 📜 License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

---

## ⚠️ Disclaimer

> **This tool collection is intended for authorized security testing, research, and educational purposes only.** Users are solely responsible for ensuring compliance with all applicable laws and regulations. The authors assume no liability for misuse. Always obtain proper authorization before conducting security assessments.

---

## 🌟 Star History

If you find this project useful, please consider giving it a ⭐ on [GitHub](https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill)!

---

<p align="center">
  <b>Made with ❤️ for the CyberSecurity Community</b>
  <br/>
  <a href="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill">GitHub</a> •
  <a href="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill/issues">Issues</a> •
  <a href="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill/discussions">Discussions</a>
</p>
