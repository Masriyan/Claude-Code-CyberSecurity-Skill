# 📦 Installation Guide

> The catalog contains 39 skills: 22 core skills (01–22) and 17 quality-review extensions (23–39). Install 37 metadata-valid skills as standalone files, or choose the 24-skill curated plugin (16–39).

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Step 1: Clone the Repository](#step-1-clone-the-repository)
- [Step 2: Install Python Dependencies](#step-2-install-python-dependencies)
- [Step 3: Install Skills into Claude Code](#step-3-install-skills-into-claude-code)
- [Step 4: Verify Installation](#step-4-verify-installation)
- [Platform-Specific Notes](#platform-specific-notes)
- [Optional Tool Installation](#optional-tool-installation)
- [Troubleshooting](#troubleshooting)

---

## Prerequisites

Before installing, ensure you have the following:

| Tool            | Minimum Version | Check Command       |
| --------------- | --------------- | ------------------- |
| **Git**         | 2.x             | `git --version`     |
| **Python**      | 3.8+            | `python3 --version` |
| **pip**         | Latest          | `pip3 --version`    |
| **Claude Code** | Latest          | `claude --version`  |

---

## Step 1: Clone the Repository

```bash
# Clone via HTTPS
git clone https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill.git

# Navigate into the directory
cd Claude-Code-CyberSecurity-Skill
```

**Alternative — Clone via SSH:**

```bash
git clone git@github.com:Masriyan/Claude-Code-CyberSecurity-Skill.git
cd Claude-Code-CyberSecurity-Skill
```

---

## Step 2: Install Python Dependencies

Installing the skill Markdown files does not require Python packages. If you plan to run a bundled helper, check that skill's prerequisites and install only the packages it needs. For repository validation, create a virtual environment and install PyYAML:

```bash
# Create a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate  # Linux/macOS
# venv\Scripts\activate   # Windows

python -m pip install PyYAML
```

---

## Step 3: Install Skills into Claude Code

```mermaid
flowchart TD
    A[Choose an installation method] --> B[Standalone skill files]
    A --> C[Curated plugin: 24 skills]
    B --> D[Claude Code: project or global skills directory]
    C --> E[Claude Code or Codex: local marketplace]
    D --> F[Check installed files and metadata]
    E --> G[Check plugin inventory in the client]
```

### Understanding Skill Locations

Claude Code looks for skills in **two directories** (checked in this order):

| Priority | Location                    | Scope                    | Best For                            |
| -------- | --------------------------- | ------------------------ | ----------------------------------- |
| 1st      | `<project>/.claude/skills/` | Current project only     | Project-specific security workflows |
| 2nd      | `~/.claude/skills/`         | All Claude Code sessions | General-purpose security skills     |

> **How it works**: When you start a Claude Code session, it scans these directories for folders containing `SKILL.md` files. Claude reads the **YAML frontmatter** (name, description, tags) to understand what each skill does, and activates the relevant skill when your prompt matches its domain.

### Option A: Install Validated Skills Globally

```bash
# Create the Claude Code skills directory
mkdir -p ~/.claude/skills

# Copy the validated set (37 of 39 skill folders)
for skill in skills/*/; do
  case "${skill%/}" in
    skills/03-exploit-development|skills/14-red-team-ops) continue ;;
  esac
  cp -r "$skill" ~/.claude/skills/
done

# Inspect installed skill folders
ls ~/.claude/skills/
```

### Option B: Install Individual Skills

```bash
# Example: Install only Threat Hunting + CSOC Automation
cp -r skills/06-threat-hunting/ ~/.claude/skills/
cp -r skills/11-csoc-automation/ ~/.claude/skills/
```

### Option C: Install for a Specific Project Only

```bash
# Skills will only be available when Claude Code is opened in this project
cd /path/to/your/project
mkdir -p .claude/skills
for skill in /path/to/Claude-Code-CyberSecurity-Skill/skills/*/; do
  case "$(basename "$skill")" in
    03-exploit-development|14-red-team-ops) continue ;;
  esac
  cp -r "$skill" .claude/skills/
done
```

### Option D: Symlink (Development / Contributing)

For contributors who want to test changes in real-time:

```bash
# Changes to the repo automatically apply to Claude Code
ln -s "$(pwd)/skills/39-security-report-qa" ~/.claude/skills/
```

---

### Option E: Curated plugin (Claude Code and Codex)

The `defensive-security-review` plugin bundles the 24 instruction-only skills numbered 16–39. It does not ship legacy helpers, hooks, or MCP servers. From the repository root, use the Claude Code commands `/plugin marketplace add .` and `/plugin install defensive-security-review@cybersecurity-skills`. For Codex, add the local marketplace with `codex plugin marketplace add .` and install the plugin from the local source in the Plugins Directory. These are installation instructions, not a claim that the clients were smoke-tested.

## Step 4: Verify Installation

### Check Skill Files Are in Place

```bash
# List installed skills (may include unrelated skills)
ls -la ~/.claude/skills/

# Verify each skill has a SKILL.md file
find ~/.claude/skills/ -name "SKILL.md" | wc -l
# A clean install of Option A contains 37 skill files.

# Validate a selected installed skill from the repository root
python scripts/validate_skills.py ~/.claude/skills/06-threat-hunting/SKILL.md
```

### Test with Claude Code

Open Claude Code in your terminal and try these prompts:

```bash
# Start Claude Code
claude
```

```
# Ask Claude what skills are available:
You: What cybersecurity skills do you have available?
# Claude should list the installed skills and their capabilities

# Test a specific skill:
You: Use the recon-osint skill to help me enumerate subdomains for example.com
# Claude should follow the SKILL.md methodology and offer to run
# scripts/subdomain_enum.py

# Test script execution:
You: Run the TLS auditor on google.com
# Claude should execute scripts/tls_auditor.py --host google.com
```

**If Claude does NOT recognize the skills:**

1. Verify the files are in `~/.claude/skills/` (or your project's `.claude/skills/`)
2. Ensure each skill directory contains a `SKILL.md` file with valid YAML frontmatter
3. Restart Claude Code to trigger a fresh skill scan

---

## Platform-Specific Notes

### 🐧 Linux (Ubuntu/Debian)

```bash
# Install prerequisites
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv

# Optional: Install security tools
sudo apt install -y nmap wireshark tshark ncat netcat-openbsd
```

### 🐧 Linux (RHEL/CentOS/Fedora)

```bash
# Install prerequisites
sudo dnf install -y git python3 python3-pip

# Optional: Install security tools
sudo dnf install -y nmap wireshark-cli
```

### 🍎 macOS

```bash
# Install Homebrew (if not already installed)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install prerequisites
brew install git python3

# Optional: Install security tools
brew install nmap wireshark
```

### 🪟 Windows

```powershell
# Using winget
winget install Git.Git
winget install Python.Python.3.12

# Or use Chocolatey
choco install git python3 -y

# Note: Some scripts may require WSL2 for full compatibility
```

---

## Optional Tool Installation

These tools enhance specific skills but are not required:

### Reverse Engineering (Skill 04)

```bash
# Ghidra (Free, NSA)
wget https://github.com/NationalSecurityAgency/ghidra/releases/latest -O ghidra.zip
unzip ghidra.zip

# radare2
git clone https://github.com/radareorg/radare2
cd radare2 && sys/install.sh
```

### Malware Analysis (Skill 05)

```bash
# YARA
sudo apt install -y yara
pip install yara-python

# Docker for sandboxing
sudo apt install -y docker.io
sudo systemctl enable docker
```

### Network Security (Skill 08)

```bash
# Wireshark / tshark
sudo apt install -y wireshark tshark

# Suricata IDS
sudo apt install -y suricata
```

### Memory Forensics (Skill 07)

```bash
# Volatility 3
pip install volatility3
```

### Cloud Security (Skill 10)

```bash
# AWS CLI
pip install awscli

# Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash

# Google Cloud SDK
curl https://sdk.cloud.google.com | bash
```

---

## Troubleshooting

### Skills Not Detected

1. Verify the skill files are in `~/.claude/skills/`
2. Ensure each skill directory contains a `SKILL.md` file
3. Restart Claude Code

### Python Script Errors

```bash
# Ensure you're using the virtual environment
source venv/bin/activate

# Reinstall dependencies
# Install the missing package listed by the skill you are using.
```

### Permission Issues

```bash
# Fix permissions on skill files
chmod -R 755 ~/.claude/skills/

# Fix script permissions
find ~/.claude/skills/ -name "*.py" -exec chmod +x {} \;
find ~/.claude/skills/ -name "*.sh" -exec chmod +x {} \;
```

### Windows Path Issues

If you're on Windows, ensure paths use forward slashes or escaped backslashes in configuration files.

---

## Updating

To update to the latest version:

```bash
cd Claude-Code-CyberSecurity-Skill
git pull origin main

# Reinstall using the filtered copy loop in Option A.
```

---

## Uninstalling

For standalone installs, remove only the skill directories you copied or linked. Use the [catalog](README.md) to identify exact names, and check the install location (`~/.claude/skills/` or the project's `.claude/skills/`). Avoid deleting by numeric prefix, which can also match skills from other collections.

For plugin installs, uninstall `defensive-security-review` from the client that installed it. Standalone copies are managed separately.

---

<p align="center">
  <a href="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill">← Back to Main Repository</a>
</p>
