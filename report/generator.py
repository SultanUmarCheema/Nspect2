"""
nspect v2.5 — report/generator.py
Professional HTML Pentest Report Generator
Produces:
  report_<TARGET>.html      — full FDA-style findings report
  report_executive_<T>.html — C-suite executive summary
  report_owasp_<T>.html     — OWASP Top 10 + API Security report
  summary.json              — machine-readable JSON export
"""

import os
import json
from datetime import datetime
from pathlib import Path
from core.config import CFG
from core.utils import ok, info, warn, save


# CVSS severity color map
SEVERITY_COLOR = {
    "CRITICAL": "#dc2626",
    "HIGH":     "#ea580c",
    "MEDIUM":   "#d97706",
    "LOW":      "#16a34a",
    "INFO":     "#2563eb",
    "PASS":     "#16a34a",
}
SEVERITY_BG = {
    "CRITICAL": "#fef2f2",
    "HIGH":     "#fff7ed",
    "MEDIUM":   "#fffbeb",
    "LOW":      "#f0fdf4",
    "INFO":     "#eff6ff",
    "PASS":     "#f0fdf4",
}

# FDA task metadata
TASK_META = {
    "1.1": ("Passive Reconnaissance", "CRITICAL", "Exposes attack surface; subdomains, tech stack, AWS fingerprints."),
    "1.2": ("Port Scanning", "CRITICAL", "Open ports could indicate exposed services or misconfigurations."),
    "1.3": ("TLS/SSL Configuration", "CRITICAL", "Weak TLS = interception of PHI in transit (HIPAA violation)."),
    "1.4": ("HTTP Security Headers", "HIGH", "Missing headers increase XSS, clickjacking, and MITM risk."),
    "1.5": ("Login Security", "CRITICAL", "Weak auth = unauthorized PHI access. FDA R-02."),
    "1.6": ("Information Disclosure", "HIGH", "Leaks aid attackers in escalating to higher-severity attacks."),
    "1.7": ("JWT Token Security", "CRITICAL", "JWT bypass = full authentication bypass. FDA R-05."),
    "1.8": ("Session Management", "HIGH", "Session flaws allow hijacking of authenticated sessions."),
    "2.1": ("IDOR – Horizontal", "CRITICAL", "Cross-patient data access. FDA highest severity. R-07."),
    "2.2": ("Vertical Privilege Escalation", "CRITICAL", "Patient → admin = full system compromise."),
    "2.3": ("API Authentication", "HIGH", "Unauthenticated API access bypasses all access controls."),
    "2.4": ("SQL Injection", "CRITICAL", "Database compromise → full PHI dump. FDA R-06."),
    "2.5": ("Cross-Site Scripting", "HIGH", "XSS can steal sessions, PHI display, hijack browser."),
    "2.6": ("CSRF", "HIGH", "Attacker-controlled action as authenticated user."),
    "2.7": ("SSRF", "MEDIUM", "On AWS: SSRF → IMDS → full account compromise. Capital One attack."),
    "3.1": ("File Upload Security", "CRITICAL", "Malicious upload → RCE on server. Full system compromise."),
    "3.2": ("S3 Bucket Security", "CRITICAL", "Public PHI storage = massive data breach. FDA DF-04."),
    "3.3": ("IDOR – File Access", "HIGH", "Cross-patient file access via direct URL manipulation."),
    "3.4": ("Encryption", "CRITICAL", "Unencrypted PHI violates HIPAA and FDA requirements."),
    "3.5": ("Sensitive Data Exposure", "HIGH", "PHI in API responses or error messages."),
    "3.6": ("Database Security", "MEDIUM", "Public RDS = internet-accessible patient database."),
    "4.1": ("Lateral Movement", "CRITICAL", "Compromise spreads to adjacent systems (EC2→RDS→S3)."),
    "4.2": ("Cascading Failure", "HIGH", "Chained failures causing availability loss of medical system."),
    "4.3": ("Log Tampering", "MEDIUM", "No logging = attackers operate undetected. FDA DF-13."),
    "4.4": ("Bastion Host", "HIGH", "SSH exposed → brute-force entry vector."),
    "4.5": ("EC2 Metadata (IMDS)", "HIGH", "SSRF+IMDS = AWS account takeover."),
    "4.6": ("IAM Escalation", "MEDIUM", "Low-privilege user → AWS admin via IAM misconfig."),
    "5.1": ("CI/CD Security", "MEDIUM", "Secrets in GitHub Actions = supply chain compromise."),
    "5.2": ("Dependency Security", "MEDIUM", "Known CVEs in libraries = pre-packaged exploits."),
    "5.3": ("Patch Management", "MEDIUM", "Unpatched OS/app = known exploits applicable."),
    "5.4": ("Remediation Retest", "CRITICAL", "Unverified fixes may still be exploitable."),
}

REMEDIATION = {
    "1.1": "Restrict DNS zone transfer; remove version headers; implement robots.txt strategically.",
    "1.2": "Close all unnecessary ports via Security Groups; restrict DB ports to VPC-only.",
    "1.3": "Set ALB security policy to ELBSecurityPolicy-TLS13-1-2-2021-06; disable TLS 1.0/1.1.",
    "1.4": "Add HSTS (max-age=31536000; includeSubDomains), CSP, X-Frame-Options, X-Content-Type-Options.",
    "1.5": "Implement rate limiting (e.g., 5 attempts/min), account lockout, CAPTCHA; use bcrypt.",
    "1.6": "Remove .env, .git, phpinfo.php, swagger.json from production; disable verbose errors.",
    "1.7": "Use RS256 with key rotation; enforce alg header; set exp ≤1hr; use jwt_tool to validate.",
    "1.8": "Rotate session ID on login; set HttpOnly+Secure+SameSite=Strict; invalidate on logout.",
    "2.1": "Enforce object-level authorization checks server-side for every data access by user ID.",
    "2.2": "Implement role-based access control (RBAC); validate role server-side; never trust client.",
    "2.3": "Require auth token on all API endpoints; implement API gateway with auth middleware.",
    "2.4": "Use parameterized queries/prepared statements exclusively; no string concatenation in SQL.",
    "2.5": "Implement strict CSP; encode all user input on output; use DOMPurify for dynamic HTML.",
    "2.6": "Implement CSRF tokens; set SameSite=Strict on all session cookies; use SameSite+Referer check.",
    "2.7": "Block outbound 169.254.169.254 at security group level; enforce IMDSv2; validate URLs server-side.",
    "3.1": "Validate MIME type using magic bytes (not filename); whitelist extensions; store outside webroot.",
    "3.2": "Enable Block Public Access on all S3 buckets; enforce SSE-KMS; enable access logging.",
    "3.3": "Generate pre-signed URLs with user-specific conditions; validate user owns the requested resource.",
    "3.4": "Enable AES-256 or KMS on all S3 buckets and RDS; enforce HTTPS-only via policy; test HTTP redirect.",
    "3.5": "Remove password/SSN/DOB fields from API responses; implement field-level authorization.",
    "3.6": "Set PubliclyAccessible=false on all RDS instances; restrict security groups to VPC CIDR only.",
    "4.1": "Segment VPC with separate subnets; restrict security groups to minimum required traffic.",
    "4.2": "Implement circuit breakers; use ALB health checks; auto-scaling groups; blue/green deployments.",
    "4.3": "Enable CloudTrail (multi-region, log validation); enable GuardDuty; S3 access logs on PHI buckets.",
    "4.4": "Restrict SSH to specific bastion IP; disable password auth; use AWS SSM Session Manager.",
    "4.5": "Enforce IMDSv2 on all EC2 instances: aws ec2 modify-instance-metadata-options --http-tokens required.",
    "4.6": "Apply least-privilege IAM; remove Action:* from all policies; enable MFA for all IAM users.",
    "5.1": "Use GitHub Secrets (not hardcoded); restrict fork PR access to secrets; audit workflow permissions.",
    "5.2": "Run npm audit/pip-audit in CI; use Dependabot; pin dependency versions; patch within 30 days.",
    "5.3": "Enable AWS SSM Patch Manager; automate OS patching; scan Docker images with Trivy in CI.",
    "5.4": "Re-test all FAIL findings after developer fixes; require signed-off evidence before closing.",
}

# v2.5 — OWASP API Security Top 10 metadata
API_TASK_META = {
    "API.1":  ("BOLA/IDOR",                       "CRITICAL", "Direct object reference returns data across user/patient boundaries."),
    "API.2":  ("Broken Authentication",            "HIGH",     "No rate limiting, blank creds accepted, or JWT missing expiry."),
    "API.3":  ("Excessive Data Exposure",          "HIGH",     "API returns password, SSN, DOB, credit-card or other sensitive fields."),
    "API.4":  ("Rate Limiting Missing",            "MEDIUM",   "Unbounded queries or missing 429 responses allow resource exhaustion."),
    "API.5":  ("Broken Function Level Auth",       "HIGH",     "Admin endpoints accessible with regular user token."),
    "API.6":  ("Unsafe Business Flows",            "HIGH",     "Mass registration or promo abuse possible without bot protection."),
    "API.7":  ("API-Layer SSRF",                   "CRITICAL", "URL parameters accepted by API proxy to internal metadata endpoint."),
    "API.8":  ("Security Misconfiguration",        "MEDIUM",   "Debug endpoints, missing headers, or verbose error responses."),
    "API.9":  ("Improper Inventory Management",    "MEDIUM",   "Multiple old API versions active or version info disclosed."),
    "API.10": ("Unsafe Third-party Consumption",   "HIGH",     "Hardcoded third-party API keys or unsafe fetch() integrations."),
}

API_REMEDIATION = {
    "API.1":  "Implement object-level authorization check in every handler; never trust client-supplied IDs.",
    "API.2":  "Add rate limiting to auth endpoints; enforce JWT exp/iat/aud claims; never accept blank credentials.",
    "API.3":  "Return only fields the client needs; use field-level authorization; mask sensitive values.",
    "API.4":  "Add request throttling (e.g., AWS WAF, Nginx limit_req); enforce max page size ≤100.",
    "API.5":  "Apply RBAC middleware to every route; deny by default; log and alert on admin-role access.",
    "API.6":  "Add CAPTCHA / bot-detection to registration and promo flows; validate promo codes server-side.",
    "API.7":  "Deny outbound requests to RFC-1918 and IMDS ranges; enforce allowlist for webhook URLs.",
    "API.8":  "Disable debug endpoints in production; enforce all security headers; return generic error messages.",
    "API.9":  "Decommission old API versions; return version info only in authenticated contexts.",
    "API.10": "Never hardcode third-party API keys in frontend; use environment variables and secrets manager.",
}

# v2.5 — Vuln Scanner task metadata
VS_TASK_META = {
    "VS.1": ("Nuclei CVE Scan",   "CRITICAL", "Template-based CVE and misconfiguration detection."),
    "VS.2": ("Nikto Web Scan",    "MEDIUM",   "Web server vulnerability and outdated software detection."),
    "VS.3": ("OWASP ZAP Scan",    "HIGH",     "Passive + active spider and vulnerability scan."),
    "VS.4": ("Trivy Container",   "HIGH",     "Container image and IaC vulnerability detection."),
    "VS.5": ("Semgrep Static",    "HIGH",     "Static analysis of exposed JS/source files."),
}

# v2.5 — OWASP Web Top 10 → task mapping
OWASP_WEB_MAP = {
    "A01 Broken Access Control":           ["2.1", "2.2", "API.5"],
    "A02 Cryptographic Failures":          ["1.3", "3.4"],
    "A03 Injection":                       ["2.4", "2.5"],
    "A04 Insecure Design":                 ["2.6", "API.6"],
    "A05 Security Misconfiguration":       ["1.4", "1.6", "API.8"],
    "A06 Vulnerable Components":           ["5.2", "5.3", "VS.1"],
    "A07 Identification & Auth Failures":  ["1.5", "1.7", "1.8", "API.2"],
    "A08 Software Integrity Failures":     ["5.1", "VS.5"],
    "A09 Logging & Monitoring Failures":   ["4.3"],
    "A10 SSRF":                            ["2.7", "API.7"],
}


def generate_html_report():
    """Generate professional HTML pentest report from CFG.results"""
    info("Generating professional HTML report…")

    target = CFG.target_host
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ts_file = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(CFG.out_dir, f"report_{target}_{ts_file}.html")

    results = CFG.results
    total = len(results)
    passed = sum(1 for v in results.values() if v["status"] in ("PASS",))
    failed = sum(1 for v in results.values() if v["status"] == "FAIL")
    partial = sum(1 for v in results.values() if v["status"] in ("PARTIAL", "ERROR", "SKIP"))

    # Count by severity
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for v in results.values():
        if v["status"] == "FAIL":
            sev = v.get("severity", "INFO").upper()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

    risk_score = (sev_counts["CRITICAL"] * 10 + sev_counts["HIGH"] * 7 +
                  sev_counts["MEDIUM"] * 4 + sev_counts["LOW"] * 1)

    def sev_badge(sev):
        color = SEVERITY_COLOR.get(sev.upper(), "#6b7280")
        return f'<span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:bold">{sev.upper()}</span>'

    def status_badge(status):
        color = {"PASS": "#16a34a", "FAIL": "#dc2626", "PARTIAL": "#d97706",
                 "ERROR": "#6b7280", "SKIP": "#6b7280"}.get(status, "#6b7280")
        return f'<span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:bold">{status}</span>'

    def build_findings_table():
        rows = []
        for task_id, result in sorted(results.items(), key=lambda x: x[0]):
            meta = TASK_META.get(task_id, (task_id, "INFO", ""))
            task_name, task_sev, task_desc = meta
            status = result["status"]
            finding = result.get("findings", "")[:200]
            sev = result.get("severity", "INFO")
            cvss = result.get("cvss", 0.0)
            remediation = REMEDIATION.get(task_id, "Apply security best practices.")
            bg = SEVERITY_BG.get(sev.upper() if status == "FAIL" else "PASS", "white")
            rows.append(f"""
            <tr style="background:{bg}">
              <td style="padding:10px;font-weight:bold;border-bottom:1px solid #e5e7eb">{task_id}</td>
              <td style="padding:10px;border-bottom:1px solid #e5e7eb">{task_name}</td>
              <td style="padding:10px;border-bottom:1px solid #e5e7eb">{status_badge(status)}</td>
              <td style="padding:10px;border-bottom:1px solid #e5e7eb">{sev_badge(sev if status=='FAIL' else 'INFO')}</td>
              <td style="padding:10px;border-bottom:1px solid #e5e7eb;color:{SEVERITY_COLOR.get(sev.upper(),'#374151')}">{f'<b>{cvss}</b>' if cvss else '–'}</td>
              <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-size:13px">{finding or '–'}</td>
              <td style="padding:10px;border-bottom:1px solid #e5e7eb;font-size:12px;color:#374151">{remediation if status=='FAIL' else '✓ No action required'}</td>
            </tr>""")
        return "\n".join(rows)

    def build_critical_findings():
        critical = [(k, v) for k, v in results.items()
                    if v["status"] == "FAIL" and v.get("severity", "") in ("CRITICAL", "HIGH")]
        if not critical:
            return '<p style="color:#16a34a;font-weight:bold">✓ No critical or high findings detected.</p>'
        cards = []
        for task_id, result in sorted(critical, key=lambda x: -x[1].get("cvss", 0)):
            meta = TASK_META.get(task_id, (task_id, "CRITICAL", ""))
            sev = result.get("severity", "CRITICAL")
            cvss = result.get("cvss", 0.0)
            cards.append(f"""
            <div style="border-left:5px solid {SEVERITY_COLOR.get(sev,'#dc2626')};
                        background:{SEVERITY_BG.get(sev,'#fef2f2')};
                        padding:15px 20px;margin-bottom:15px;border-radius:0 8px 8px 0">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <h3 style="margin:0;font-size:16px">{task_id}: {meta[0]}</h3>
                <div>{sev_badge(sev)} &nbsp; <span style="font-size:13px;color:#6b7280">CVSS: <b>{cvss}</b></span></div>
              </div>
              <p style="margin:8px 0 4px;font-size:14px;color:#374151"><b>Finding:</b> {result.get('findings','')[:300]}</p>
              <p style="margin:4px 0;font-size:13px;color:#6b7280"><b>Remediation:</b> {REMEDIATION.get(task_id,'')}</p>
            </div>""")
        return "\n".join(cards)

    # Chart data
    chart_labels = list(sev_counts.keys())
    chart_data = list(sev_counts.values())
    chart_colors = [SEVERITY_COLOR.get(k, "#6b7280") for k in chart_labels]

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Pentest Report — {target}</title>
  <style>
    * {{ box-sizing:border-box; margin:0; padding:0 }}
    body {{ font-family:'Segoe UI',Arial,sans-serif; background:#f8fafc; color:#1e293b }}
    .page {{ max-width:1200px; margin:0 auto; padding:30px 20px }}
    .header {{ background:linear-gradient(135deg,#1e1b4b,#4338ca); color:white; padding:40px;
               border-radius:12px; margin-bottom:30px }}
    .header h1 {{ font-size:28px; margin-bottom:6px }}
    .header p {{ color:#a5b4fc; font-size:14px }}
    .section {{ background:white; border-radius:12px; padding:25px; margin-bottom:25px;
                box-shadow:0 1px 3px rgba(0,0,0,.1) }}
    .section h2 {{ font-size:20px; border-bottom:2px solid #e2e8f0; padding-bottom:10px;
                  margin-bottom:20px; color:#1e293b }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:15px;
              margin-bottom:20px }}
    .card {{ padding:20px; border-radius:10px; text-align:center }}
    .card .num {{ font-size:36px; font-weight:bold }}
    .card .lbl {{ font-size:13px; color:#6b7280; margin-top:4px }}
    .card.crit {{ background:#fef2f2; border:2px solid #fca5a5 }} .card.crit .num {{ color:#dc2626 }}
    .card.high {{ background:#fff7ed; border:2px solid #fed7aa }} .card.high .num {{ color:#ea580c }}
    .card.med  {{ background:#fffbeb; border:2px solid #fde68a }} .card.med .num  {{ color:#d97706 }}
    .card.pass {{ background:#f0fdf4; border:2px solid #bbf7d0 }} .card.pass .num {{ color:#16a34a }}
    .card.total{{ background:#eff6ff; border:2px solid #bfdbfe }} .card.total .num {{ color:#2563eb }}
    table {{ width:100%; border-collapse:collapse; font-size:13px }}
    th {{ background:#f1f5f9; text-align:left; padding:10px; font-weight:600; font-size:12px;
          text-transform:uppercase; color:#64748b; border-bottom:2px solid #e2e8f0 }}
    tr:hover {{ background:#f8fafc }}
    .footer {{ text-align:center; color:#94a3b8; font-size:12px; margin-top:20px }}
    .risk-bar {{ height:12px; background:#e2e8f0; border-radius:6px; overflow:hidden; margin-top:8px }}
    .risk-fill {{ height:100%; border-radius:6px; transition:width 1s }}
    @media print {{ .page {{ padding:0 }} body {{ background:white }} }}
  </style>
</head>
<body>
<div class="page">

  <!-- Header -->
  <div class="header">
    <h1>🔐 Penetration Test Report</h1>
    <p>Target: <b>{target}</b> &nbsp;|&nbsp; Report Date: <b>{timestamp}</b> &nbsp;|&nbsp; 
       Generated by: <b>nspect v2.0</b> &nbsp;|&nbsp; Mode: <b>{CFG.mode.upper()}</b></p>
    <p style="margin-top:8px;font-size:13px">AWS Region: {CFG.aws_region} &nbsp;|&nbsp; 
       S3 Buckets Tested: {len(CFG.s3_buckets)} &nbsp;|&nbsp; 
       Tasks Completed: {total}</p>
  </div>

  <!-- Executive Summary -->
  <div class="section">
    <h2>Executive Summary</h2>
    <div class="cards">
      <div class="card total"><div class="num">{total}</div><div class="lbl">Tasks Run</div></div>
      <div class="card crit"><div class="num">{sev_counts['CRITICAL']}</div><div class="lbl">Critical</div></div>
      <div class="card high"><div class="num">{sev_counts['HIGH']}</div><div class="lbl">High</div></div>
      <div class="card med"><div class="num">{sev_counts['MEDIUM']}</div><div class="lbl">Medium</div></div>
      <div class="card pass"><div class="num">{passed}</div><div class="lbl">Passed</div></div>
    </div>
    <p style="font-size:14px;margin-bottom:12px">
      <b>Overall Risk Score:</b> {risk_score} &nbsp;&nbsp;
      <span style="color:{'#dc2626' if risk_score>50 else '#d97706' if risk_score>20 else '#16a34a'}">
        {'⛔ CRITICAL RISK' if risk_score>50 else '⚠️ HIGH RISK' if risk_score>20 else '✅ ACCEPTABLE RISK'}
      </span>
    </p>
    <div class="risk-bar">
      <div class="risk-fill" style="width:{min(risk_score,100)}%;background:{'#dc2626' if risk_score>50 else '#d97706' if risk_score>20 else '#16a34a'}"></div>
    </div>
    <p style="font-size:13px;color:#64748b;margin-top:15px">
      This assessment was conducted against <b>{target}</b> (AWS-hosted) covering 
      {total} tasks across reconnaissance, web application security, data security, 
      infrastructure security, and DevSecOps. 
      {"<b style='color:#dc2626'>IMMEDIATE remediation required for critical findings.</b>" if sev_counts['CRITICAL'] > 0 else ""}
    </p>
  </div>

  <!-- Critical Findings -->
  <div class="section">
    <h2>🚨 Critical &amp; High Findings</h2>
    {build_critical_findings()}
  </div>

  <!-- Full Findings Table -->
  <div class="section">
    <h2>All Task Results</h2>
    <table>
      <thead>
        <tr>
          <th style="width:60px">Task</th>
          <th style="width:180px">Name</th>
          <th style="width:80px">Status</th>
          <th style="width:90px">Severity</th>
          <th style="width:60px">CVSS</th>
          <th>Finding</th>
          <th style="width:220px">Remediation</th>
        </tr>
      </thead>
      <tbody>
        {build_findings_table()}
      </tbody>
    </table>
  </div>

  <!-- FDA Compliance Section -->
  <div class="section">
    <h2>📋 FDA Compliance Checklist</h2>
    <table>
      <thead>
        <tr>
          <th>Risk Code</th>
          <th>Requirement</th>
          <th>Status</th>
          <th>Task Ref</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td style="padding:8px">R-01</td>
          <td style="padding:8px">TLS MITM Prevention</td>
          <td style="padding:8px">{status_badge('PASS' if '1.3' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">1.3</td>
        </tr>
        <tr>
          <td style="padding:8px">R-02</td>
          <td style="padding:8px">Strong Password Policy</td>
          <td style="padding:8px">{status_badge('PASS' if '1.5' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">1.5</td>
        </tr>
        <tr>
          <td style="padding:8px">R-05</td>
          <td style="padding:8px">JWT Security</td>
          <td style="padding:8px">{status_badge('PASS' if '1.7' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">1.7</td>
        </tr>
        <tr>
          <td style="padding:8px">R-06</td>
          <td style="padding:8px">SQL Injection Prevention</td>
          <td style="padding:8px">{status_badge('PASS' if '2.4' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">2.4</td>
        </tr>
        <tr>
          <td style="padding:8px">R-07</td>
          <td style="padding:8px">Authorization Controls</td>
          <td style="padding:8px">{status_badge('PASS' if '2.1' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">2.1, 2.2</td>
        </tr>
        <tr>
          <td style="padding:8px">R-10</td>
          <td style="padding:8px">S3/File Storage Security</td>
          <td style="padding:8px">{status_badge('PASS' if '3.2' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">3.2</td>
        </tr>
        <tr>
          <td style="padding:8px">DF-13</td>
          <td style="padding:8px">Audit Logging (FDA 21 CFR Part 11)</td>
          <td style="padding:8px">{status_badge('PASS' if '4.3' not in [k for k,v in results.items() if v['status']=='FAIL'] else 'FAIL')}</td>
          <td style="padding:8px">4.3</td>
        </tr>
      </tbody>
    </table>
  </div>

  <!-- Remediation Priority -->
  <div class="section">
    <h2>🔧 Remediation Priority Matrix</h2>
    <table>
      <thead>
        <tr><th>Priority</th><th>Timeframe</th><th>Findings</th></tr>
      </thead>
      <tbody>
        <tr style="background:#fef2f2">
          <td style="padding:10px;font-weight:bold;color:#dc2626">P1 CRITICAL</td>
          <td style="padding:10px">Fix immediately (≤48 hours)</td>
          <td style="padding:10px">{"<br>".join(f"Task {k}: {v['findings'][:100]}" for k,v in results.items() if v['status']=='FAIL' and v.get('severity')=='CRITICAL') or "None"}</td>
        </tr>
        <tr style="background:#fff7ed">
          <td style="padding:10px;font-weight:bold;color:#ea580c">P2 HIGH</td>
          <td style="padding:10px">Fix within 7 days</td>
          <td style="padding:10px">{"<br>".join(f"Task {k}: {v['findings'][:100]}" for k,v in results.items() if v['status']=='FAIL' and v.get('severity')=='HIGH') or "None"}</td>
        </tr>
        <tr style="background:#fffbeb">
          <td style="padding:10px;font-weight:bold;color:#d97706">P3 MEDIUM</td>
          <td style="padding:10px">Fix within 30 days</td>
          <td style="padding:10px">{"<br>".join(f"Task {k}: {v['findings'][:100]}" for k,v in results.items() if v['status']=='FAIL' and v.get('severity')=='MEDIUM') or "None"}</td>
        </tr>
      </tbody>
    </table>
  </div>

  <!-- Footer -->
  <div class="footer">
    <p>Generated by <b>nspect v2.0</b> | {timestamp} | <i>For authorized security testing only</i></p>
    <p style="margin-top:4px">Target: {target} | AWS Region: {CFG.aws_region} | 
       Output: {CFG.out_dir}</p>
  </div>

</div>
</body>
</html>"""

    save(html, report_path)
    ok(f"HTML report saved → {report_path}")

    # Also save a quick JSON summary
    summary = {
        "target": target,
        "timestamp": timestamp,
        "mode": CFG.mode,
        "total_tasks": total,
        "passed": passed,
        "failed": failed,
        "partial": partial,
        "severity_counts": sev_counts,
        "risk_score": risk_score,
        "results": {k: {**v, "task_name": TASK_META.get(k, API_TASK_META.get(k, VS_TASK_META.get(k, (k,))))[0]}
                    for k, v in results.items()},
    }
    json_path = report_path.replace(".html", ".json")
    with open(json_path, "w") as f:
        json.dump(summary, f, indent=2)
    ok(f"JSON summary saved → {json_path}")

    return report_path


# ────────────────────────────────────────────────────────────────────────────
# v2.5 — Executive Summary Report
# ────────────────────────────────────────────────────────────────────────────
def generate_executive_report(assessor: str = "nspect v2.5",
                               scope: str = "Web Application + API + Cloud") -> str:
    """Generate C-suite executive summary using templates/executive.html"""
    template_path = os.path.join(os.path.dirname(__file__), "templates", "executive.html")
    if not os.path.exists(template_path):
        info("executive.html template not found — using inline template")
        return generate_html_report()

    with open(template_path) as f:
        tpl = f.read()

    results = CFG.results
    total_tasks = len(results)
    tasks_passed  = sum(1 for v in results.values() if v.get("status") == "PASS")
    tasks_failed  = sum(1 for v in results.values() if v.get("status") == "FAIL")
    tasks_skipped = sum(1 for v in results.values() if v.get("status") in ("SKIP", "ERROR"))

    crit = CFG.critical_count
    high = CFG.high_count
    med  = CFG.medium_count
    low  = CFG.low_count
    total_findings = crit + high + med + low

    score = max(0, 100 - crit * 25 - high * 10 - med * 4 - low * 1)
    grade = ("A+" if score >= 95 else "A" if score >= 90 else
             "B"  if score >= 80 else "C" if score >= 70 else
             "D"  if score >= 60 else "F")
    score_color = ("#16a34a" if score >= 80 else "#ca8a04" if score >= 60 else "#dc2626")
    grade_bg    = ("#052e16" if score >= 80 else "#422006" if score >= 60 else "#450a0a")

    # Defense score
    waf_ok = CFG.waf_info.get("waf", "None detected") != "None detected"
    rl_ok  = CFG.rate_limit_info.get("429_triggered", False)
    lo_ok  = CFG.lockout_info.get("lockout_detected", False)
    defense_score = (25 if waf_ok else 0) + (25 if rl_ok else 0) + (25 if lo_ok else 0)
    defense_color = ("#16a34a" if defense_score >= 60 else "#ca8a04" if defense_score >= 30 else "#dc2626")

    owasp_covered = sum(1 for k in OWASP_WEB_MAP
                        if any(results.get(t, {}).get("status") not in ("", None, "NOT_RUN")
                               for t in OWASP_WEB_MAP[k]))
    owasp_pct = int(owasp_covered / len(OWASP_WEB_MAP) * 100)

    # Critical + High findings list
    critical_findings = [(k, v) for k, v in results.items()
                         if v.get("status") == "FAIL"
                         and v.get("severity", "").upper() in ("CRITICAL", "HIGH")]
    critical_items_html = ""
    for tid, r in sorted(critical_findings, key=lambda x: x[1].get("cvss", 0), reverse=True)[:10]:
        meta = TASK_META.get(tid, API_TASK_META.get(tid, VS_TASK_META.get(tid, (tid, r.get("severity", ""), ""))))
        sev = r.get("severity", "").upper()
        color = SEVERITY_COLOR.get(sev, "#fff")
        critical_items_html += (
            f'<li class="finding-{sev.lower()}">'
            f'<strong>[{tid}] {meta[0]}</strong> — {r.get("findings", "")[:120]}'
            f'</li>\n'
        )

    # Recommendation boxes
    reco_html = ""
    for i, (tid, r) in enumerate(sorted(critical_findings,
                                         key=lambda x: x[1].get("cvss", 0), reverse=True)[:5], 1):
        rem = REMEDIATION.get(tid, API_REMEDIATION.get(tid, "Remediate according to OWASP guidelines."))
        meta = TASK_META.get(tid, API_TASK_META.get(tid, (tid, "", "")))
        reco_html += (
            f'<div class="reco-box">'
            f'<h4>P{i}: [{tid}] {meta[0]}</h4>'
            f'<p>{rem}</p>'
            f'</div>\n'
        )
    if not reco_html:
        reco_html = "<p style='color:#86efac'>No critical findings — excellent security posture!</p>"

    html = (tpl
        .replace("{{ target }}", CFG.target_url)
        .replace("{{ date }}", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        .replace("{{ assessor }}", assessor)
        .replace("{{ scope }}", scope)
        .replace("{{ score }}", str(score))
        .replace("{{ score_color }}", score_color)
        .replace("{{ grade }}", grade)
        .replace("{{ grade_bg }}", grade_bg)
        .replace("{{ total_findings }}", str(total_findings))
        .replace("{{ critical }}", str(crit))
        .replace("{{ high }}", str(high))
        .replace("{{ medium }}", str(med))
        .replace("{{ low }}", str(low))
        .replace("{{ total_tasks }}", str(total_tasks))
        .replace("{{ tasks_passed }}", str(tasks_passed))
        .replace("{{ tasks_failed }}", str(tasks_failed))
        .replace("{{ tasks_skipped }}", str(tasks_skipped))
        .replace("{{ owasp_pct }}", str(owasp_pct))
        .replace("{{ defense_score }}", str(defense_score))
        .replace("{{ defense_color }}", defense_color)
        .replace("{% if critical_findings %}", "")
        .replace("{% endif %}", "")
        .replace("{{ critical_items }}", critical_items_html)
        .replace("{{ recommendation_boxes }}", reco_html)
    )

    ts_file_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    outpath = os.path.join(CFG.out_dir, f"report_executive_{CFG.target_host}_{ts_file_str}.html")
    with open(outpath, "w") as f:
        f.write(html)
    ok(f"Executive report saved → {outpath}")
    return outpath


# ────────────────────────────────────────────────────────────────────────────
# v2.5 — OWASP Report
# ────────────────────────────────────────────────────────────────────────────
def generate_owasp_report() -> str:
    """Generate OWASP Top 10 + API Security report using templates/owasp.html"""
    template_path = os.path.join(os.path.dirname(__file__), "templates", "owasp.html")
    if not os.path.exists(template_path):
        return generate_html_report()

    with open(template_path) as f:
        tpl = f.read()

    results = CFG.results

    # OWASP Web Top 10 cards
    owasp_cards_html = ""
    for cat, task_ids in OWASP_WEB_MAP.items():
        statuses = [results.get(t, {}).get("status", "NOT_RUN") for t in task_ids]
        overall = ("PASS" if all(s == "PASS" for s in statuses if s != "NOT_RUN")
                   else "FAIL" if "FAIL" in statuses else "PENDING")
        css_class = ("owasp-pass" if overall == "PASS"
                     else "owasp-fail" if overall == "FAIL" else "owasp-pend")
        icon  = "✓" if overall == "PASS" else "✗" if overall == "FAIL" else "~"
        tasks_str = ", ".join(task_ids)
        owasp_cards_html += (
            f'<div class="owasp-card {css_class}">'
            f'<h3>{icon} {cat}</h3>'
            f'<div class="tasks">Tasks: {tasks_str} | Status: {overall}</div>'
            f'</div>\n'
        )

    # API rows
    api_rows_html = ""
    for tid, meta in API_TASK_META.items():
        r = results.get(tid, {})
        status = r.get("status", "NOT_RUN")
        sev    = r.get("severity", "INFO")
        finding = r.get("findings", "—")[:80]
        s_badge = f'<span class="badge badge-{status.lower()}">{status}</span>'
        v_badge = f'<span class="badge badge-{sev.lower()}">{sev}</span>'
        api_rows_html += (
            f"<tr><td>{tid}</td><td>{meta[0]}</td>"
            f"<td>{s_badge}</td><td>{v_badge}</td><td>{finding}</td></tr>\n"
        )

    # Defense rows
    waf   = CFG.waf_info.get("waf", "Not detected")
    rl_ok = "✓ Enforced" if CFG.rate_limit_info.get("429_triggered") else "✗ Not detected"
    lo_ok = "✓ Detected" if CFG.lockout_info.get("lockout_detected") else "✗ Not detected"
    ca_ok = "✓ Present"  if CFG.lockout_info.get("captcha_detected") else "✗ Absent"
    rl_hdr = "✓ Present" if CFG.rate_limit_info.get("rate_limit_header") else "✗ Absent"
    defense_rows_html = (
        f"<tr><td>WAF</td><td>{'✓' if waf != 'Not detected' else '✗'}</td><td>{waf}</td></tr>"
        f"<tr><td>Rate Limiting</td><td>{'✓' if '✓' in rl_ok else '✗'}</td><td>{rl_ok}</td></tr>"
        f"<tr><td>Account Lockout</td><td>{'✓' if '✓' in lo_ok else '✗'}</td><td>{lo_ok}</td></tr>"
        f"<tr><td>CAPTCHA</td><td>{'✓' if '✓' in ca_ok else '✗'}</td><td>{ca_ok}</td></tr>"
        f"<tr><td>Rate-Limit Headers</td><td>{'✓' if '✓' in rl_hdr else '✗'}</td><td>{rl_hdr}</td></tr>"
    )

    # All findings rows
    all_rows_html = ""
    for tid, r in sorted(results.items(), key=lambda x: x[1].get("cvss", 0), reverse=True):
        if tid.startswith("_"):
            continue
        status  = r.get("status", "NOT_RUN")
        sev     = r.get("severity", "INFO")
        cvss    = r.get("cvss", 0.0)
        finding = r.get("findings", "—")[:80]
        s_badge = f'<span class="badge badge-{status.lower()}">{status}</span>'
        v_badge = f'<span class="badge badge-{sev.lower()}">{sev}</span>'
        all_rows_html += (
            f"<tr><td>{tid}</td><td>{s_badge}</td><td>{v_badge}</td>"
            f"<td>{cvss}</td><td>{finding}</td></tr>\n"
        )

    html = (tpl
        .replace("{{ target }}", CFG.target_url)
        .replace("{{ date }}", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        .replace("{{ total_tasks }}", str(len(results)))
        .replace("{{ owasp_web_cards }}", owasp_cards_html)
        .replace("{{ api_rows }}", api_rows_html)
        .replace("{{ defense_rows }}", defense_rows_html)
        .replace("{{ all_findings_rows }}", all_rows_html)
    )

    ts_file_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    outpath = os.path.join(CFG.out_dir, f"report_owasp_{CFG.target_host}_{ts_file_str}.html")
    with open(outpath, "w") as f:
        f.write(html)
    ok(f"OWASP report saved → {outpath}")
    return outpath


def generate_pdf_report(html_path: str) -> str:
    """Generate PDF report from an HTML report path using WeasyPrint."""
    if not html_path or not os.path.exists(html_path):
        return ""
    pdf_path = html_path.replace(".html", ".pdf")
    try:
        import importlib
        weasyprint_mod = importlib.import_module("weasyprint")
        weasyprint_mod.HTML(filename=html_path).write_pdf(pdf_path)
        ok(f"PDF report saved → {pdf_path}")
        return pdf_path
    except Exception as e:
        warn(f"PDF generation skipped: {e}")
        return ""

