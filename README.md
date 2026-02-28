# Nspect v2.0 — Professional Penetration Testing Platform

```
███╗   ██╗███████╗██████╗ ███████╗ ██████╗████████╗
████╗  ██║██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝
██╔██╗ ██║███████╗██████╔╝█████╗  ██║        ██║   
██║╚██╗██║╚════██║██╔═══╝ ██╔══╝  ██║        ██║   
██║ ╚████║███████║██║     ███████╗╚██████╗   ██║   
╚═╝  ╚═══╝╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   v2.0
```

A **modular, multi-mode penetration testing platform** built for professional security assessments. Covers FDA 21 CFR Part 11 compliance scope, AWS cloud auditing, deep web application testing, and active exploitation — all with a single command.

> **Legal Notice:** This tool is for **authorized security testing only**. You must have explicit written permission before running any scan or test against a target. Unauthorized use is illegal.

---

## Features

- **5 Scan Modes** — FDA, Quick, Deep, Cloud, Exploit
- **28 FDA-scoped tasks** across Recon, Web, Data, Infrastructure, and DevSecOps
- **AWS Cloud Audit** — S3, IAM, EC2, RDS, CloudTrail, GuardDuty, Lambda, VPC, WAF
- **Deep Mode** — SSTI, XXE, HTTP Smuggling, Cache Poisoning, GraphQL, BOLA, and more
- **Exploit Mode** — Active exploitation chains (SQLi dump, SSRF→IMDS, JWT forge, RCE upload)
- **Professional HTML Report** — CVSS scores, FDA compliance table, remediation priority matrix
- **Resume Support** — Skip already-completed tasks with `--resume`
- **Interactive TUI** — Menu-driven mode for guided assessments
- **Auth Gate** — Requires explicit consent before any scan begins

---

## Architecture

```
pentool/
├── nspect.py               # Main CLI entry point
├── setup.sh                # Automated dependency installer
├── requirements.txt        # Python dependencies
├── core/
│   ├── config.py           # Global CFG singleton & state management
│   └── utils.py            # Logging, subprocess runner, helpers
├── tasks/
│   ├── recon.py            # Tasks 1.1–1.8  (Reconnaissance)
│   ├── web.py              # Tasks 2.1–2.7  (Web Application)
│   ├── data.py             # Tasks 3.1–3.6  (Data Security)
│   ├── infra.py            # Tasks 4.1–4.6  (Infrastructure & Cloud)
│   └── devsec.py           # Tasks 5.1–5.4  (DevSecOps)
├── modes/
│   ├── quick.py            # 15-minute fast scan
│   ├── cloud.py            # Full AWS audit
│   ├── deep.py             # Extended deep pentest
│   └── exploit.py          # Active exploitation chains
└── report/
    └── generator.py        # HTML + JSON report generator
```

---

## Installation

### Requirements
- Debian / Ubuntu / Kali Linux (recommended)
- Python 3.8+
- Root / sudo access (for tool installation)

### Automated Setup (Recommended)

```bash
git clone https://github.com/SultanUmarCheema/Nspect.git
cd Nspect
sudo bash setup.sh
```

`setup.sh` installs:
- **apt:** nmap, sqlmap, nikto, gobuster, ffuf, hydra, sslscan, masscan, awscli, dirb, wfuzz, dnsutils, whois, tshark
- **pip3:** requests, boto3, PyJWT, cryptography, trufflehog, s3scanner, bandit, semgrep, detect-secrets
- **Go tools:** nuclei, amass, subfinder, httpx, dnsx, naabu, katana, gobuster, ffuf, gitleaks
- **Git clones:** Sublist3r, XSStrike, testssl.sh, Pacu, jwt_tool, ssh-audit
- **AWS CLI v2**, **Trivy**, **SecLists** wordlists

### Manual Python Dependencies Only

```bash
pip3 install -r requirements.txt
```

---

## Usage

### Basic Syntax

```bash
python3 nspect.py -t <TARGET> [OPTIONS]
# or (after setup.sh):
nspect -t <TARGET> [OPTIONS]
```

### Options

| Flag | Description |
|------|-------------|
| `-t, --target` | Target domain or IP (required) |
| `--mode` | Scan mode: `fda` (default), `quick`, `deep`, `cloud`, `exploit` |
| `--tasks` | Comma-separated task IDs or group names |
| `--token` | Bearer token for authenticated testing |
| `--cookie` | Session cookie string |
| `--jwt` | Raw JWT token for JWT-specific tests |
| `--aws-bucket` | S3 bucket name for bucket tests |
| `--aws-region` | AWS region (default: `us-east-1`) |
| `--aws-profile` | AWS CLI profile name |
| `--output-dir` | Output directory (default: `./nspect_output`) |
| `--report-only` | Generate report from existing results only |
| `--install-deps` | Run dependency installer and exit |
| `--interactive` | Launch interactive TUI mode selector |
| `--resume` | Skip already-completed tasks |
| `-y` | Auto-confirm all prompts |

### Task Groups

| Group | Tasks Included |
|-------|---------------|
| `recon` | 1.1–1.8 |
| `web` | 2.1–2.7 |
| `data` | 3.1–3.6 |
| `infra` | 4.1–4.6 |
| `devsec` | 5.1–5.4 |
| `critical` | 1.2, 2.4, 2.7, 3.2, 4.5, 4.6 |
| `all` | All 28 tasks |

---

## Examples

```bash
# FDA compliance scan (default — all 28 tasks)
nspect -t target.com

# 15-minute fast scan
nspect -t target.com --mode quick

# Full deep pentest (auto-confirm all prompts)
nspect -t target.com --mode deep -y

# AWS cloud security audit
nspect -t target.com --mode cloud --aws-region us-east-1

# Active exploitation mode
nspect -t target.com --mode exploit --aws-bucket prod-bucket -y

# Authenticated scan with token + cookie
nspect -t target.com --token 'eyJhbGc...' --cookie 'session=abc123'

# Run specific task groups
nspect -t target.com --tasks recon,web

# Run specific task IDs
nspect -t target.com --tasks 2.4,3.2,4.5 --token 'eyJ...'

# Resume a previously interrupted scan
nspect -t target.com --resume

# Interactive TUI
nspect -t target.com --interactive

# Generate report from existing output only
nspect -t target.com --report-only --output-dir ./nspect_output/target.com_20260227
```

---

## Scan Modes

### FDA Mode (Default)
Full 28-task assessment mapped to FDA 21 CFR Part 11 and HIPAA security controls.

| Section | Tasks | Coverage |
|---------|-------|----------|
| 1. Reconnaissance | 1.1–1.8 | OSINT, ports, TLS, headers, auth, info disclosure, JWT, sessions |
| 2. Web Application | 2.1–2.7 | IDOR, privilege escalation, API auth, SQLi, XSS, CSRF, SSRF |
| 3. Data Security | 3.1–3.6 | File upload, S3 buckets, path traversal, encryption, PII, DB |
| 4. Infrastructure | 4.1–4.6 | Lateral movement, cascading failure, logging, bastion, IMDS, IAM |
| 5. DevSecOps | 5.1–5.4 | CI/CD secrets, dependencies, patch mgmt, retest |

### Quick Mode
7-step 15-minute fast scan: port scan → TLS → HTTP headers → info disclosure → AWS fingerprint → nuclei → subdomains.

### Deep Mode
All FDA tasks + extended: SSTI, XXE, open redirect, cache poisoning, subdomain takeover, host header injection, HTTP request smuggling, advanced SQLi, BOLA, GraphQL introspection abuse.

### Cloud Mode
Full AWS audit: S3 bucket enumeration & ACL check, IAM users/MFA/key age/dangerous policies, EC2 IMDSv2 enforcement/security groups/EBS encryption, RDS public access/snapshots, CloudTrail multi-region/log validation, GuardDuty status, Secrets Manager, Lambda env vars, VPC flow logs, WAF association.

### Exploit Mode
Active exploitation chains — **use only with explicit authorization:**
- SQLi → full database dump via sqlmap
- SSRF → IMDS → AWS credential extraction
- S3 → anonymous listing → PHI enumeration → write test
- JWT → none algorithm / RS256→HS256 confusion / brute-force
- IAM credentials → privilege enumeration → Secrets Manager access
- File upload → PHP webshell → RCE confirmation

---

## Output

All results saved to `./nspect_output/<target>_<timestamp>/`:

```
nspect_output/
└── target.com_20260227_143022/
    ├── 1.1_passive_recon/
    ├── 1.2_port_scan/
    │   ├── tcp_full.xml
    │   └── udp_top100.txt
    ├── 2.4_sqli/
    │   └── sqlmap_results.txt
    ├── ...
    ├── report.html          ← Full professional HTML report
    └── summary.json         ← Machine-readable JSON summary
```

The HTML report includes:
- Executive summary with severity counters
- Overall risk score bar
- Critical/High findings cards
- Full findings table with CVSS scores
- FDA compliance checklist (R-01 through DF-13)
- Remediation priority matrix (P1/P2/P3)

---

## Integrated Tools

| Tool | Purpose |
|------|---------|
| nmap / masscan | Port scanning |
| testssl.sh / sslscan | TLS/SSL analysis |
| gobuster / ffuf / dirb | Directory & endpoint fuzzing |
| sqlmap | SQL injection detection & exploitation |
| nikto | Web server vulnerability scanning |
| XSStrike | XSS detection |
| hydra | Brute-force attacks |
| nuclei | Template-based vulnerability scanning |
| amass / subfinder | Subdomain enumeration |
| jwt_tool | JWT vulnerability testing |
| aws-cli / Pacu | AWS enumeration & exploitation |
| trufflehog / gitleaks | Secret scanning in repos |
| trivy | Container & IaC vulnerability scanning |
| ssh-audit | SSH configuration auditing |
| s3scanner | S3 bucket enumeration |
| semgrep / bandit | Static code analysis |

---

## Legal Disclaimer

This software is provided for **authorized security testing and educational purposes only**.

- You are solely responsible for ensuring you have proper written authorization before using this tool against any target.
- The authors assume **no liability** for misuse or damage caused by this tool.
- Use in violation of applicable laws is strictly prohibited.
- Always follow responsible disclosure practices when reporting findings.

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

**Sultan Umar Cheema**  
GitHub: [@SultanUmarCheema](https://github.com/SultanUmarCheema)
