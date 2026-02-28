"""
nspect v2.5 — tasks/vulnscan.py
Automated vulnerability scanning integration:
  nuclei (template-based CVE + misconfig scanning)
  nikto  (web server vulnerability scanner)
  OWASP ZAP baseline (passive spider + active scan)
  OpenVAS / GVM (optional, if installed)
  trivy  (container / IaC scanning)
  semgrep (static analysis of exposed source)
"""

import os
import re
import shutil
from core.config import CFG, mark, task_dir, already_done
from core.utils  import info, ok, warn, err, task_hdr, run, save


# ────────────────────────────────────────────────────────────────────────────
# VS.1 — Nuclei CVE + Misconfiguration Scan
# ────────────────────────────────────────────────────────────────────────────
def task_vs_1():
    tid = "VS.1"
    if already_done(tid): return
    task_hdr(tid, "Nuclei — CVE & Misconfiguration Scan")
    d = task_dir(tid)
    findings = []

    if not shutil.which("nuclei"):
        warn("nuclei not found — skipping (run setup.sh to install)")
        mark(tid, "SKIP", "nuclei not installed", "INFO", 0.0)
        return

    # Update templates first
    run("nuclei -update-templates -silent", shell=True, silent=True)

    # Critical & High CVEs
    info("Running nuclei CVE scan (critical + high severity) …")
    run(
        f'nuclei -u "{CFG.target_url}" '
        f'-t cves/ -t vulnerabilities/ -t misconfiguration/ -t exposures/ '
        f'-severity critical,high '
        f'-json -o "{d}/nuclei_critical.json" '
        f'-silent -no-color',
        outfile=f"{d}/nuclei_critical.txt",
        shell=True
    )

    # Parse JSON output
    crit = 0; high = 0; medium = 0
    cve_ids = []
    if os.path.exists(f"{d}/nuclei_critical.json"):
        with open(f"{d}/nuclei_critical.json") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    import json
                    r = json.loads(line)
                    sev = r.get("info", {}).get("severity", "").upper()
                    name = r.get("info", {}).get("name", "")
                    cve_match = re.search(r"CVE-\d{4}-\d+", name, re.I)
                    if cve_match:
                        cve_ids.append(cve_match.group())
                        CFG.cve_findings.append(r)
                    if sev == "CRITICAL":
                        crit += 1
                        findings.append(f"CRITICAL: {name}")
                        err(f"  CRITICAL: {name}")
                    elif sev == "HIGH":
                        high += 1
                        findings.append(f"HIGH: {name}")
                        warn(f"  HIGH: {name}")
                except Exception:
                    pass

    # Nuclei default templates (broader scan)
    info("Running nuclei default scan …")
    run(
        f'nuclei -u "{CFG.target_url}" '
        f'-t default-login/ -t technologies/ '
        f'-json -o "{d}/nuclei_default.json" '
        f'-silent -no-color',
        outfile=f"{d}/nuclei_default.txt",
        shell=True
    )

    ok(f"Nuclei scan complete — CRITICAL: {crit}, HIGH: {high}")
    ok(f"CVEs found: {', '.join(cve_ids) if cve_ids else 'None'}")

    if findings:
        mark(tid, "FAIL", "; ".join(findings[:10]), "CRITICAL" if crit else "HIGH",
             9.5 if crit else 7.5, f"CVEs: {', '.join(cve_ids)}")
    else:
        mark(tid, "PASS", "No critical/high nuclei findings", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# VS.2 — Nikto Web Server Scan
# ────────────────────────────────────────────────────────────────────────────
def task_vs_2():
    tid = "VS.2"
    if already_done(tid): return
    task_hdr(tid, "Nikto — Web Server Vulnerability Scan")
    d = task_dir(tid)
    findings = []

    if not shutil.which("nikto"):
        warn("nikto not found — skipping")
        mark(tid, "SKIP", "nikto not installed", "INFO", 0.0)
        return

    info("Running nikto scan (this may take 5–10 minutes) …")
    run(
        f'nikto -h "{CFG.target_url}" -output "{d}/nikto.xml" -Format xml '
        f'-nointeractive -timeout 10',
        outfile=f"{d}/nikto_output.txt",
        shell=True,
        timeout=600
    )

    # Parse text output for severity signals
    outfile = f"{d}/nikto_output.txt"
    if os.path.exists(outfile):
        with open(outfile) as f:
            for line in f:
                line = line.strip()
                if any(kw in line.lower() for kw in [
                    "+ osvdb-", "header is not set", "outdated",
                    "disclosure", "default file", "debug", "trace"
                ]):
                    findings.append(line[:200])
    else:
        warn("  Nikto output not written — target may be unreachable")

    ok(f"Nikto scan complete — {len(findings)} findings")
    if findings:
        mark(tid, "FAIL", f"{len(findings)} nikto findings", "MEDIUM", 5.5,
             "\n".join(findings[:5]))
    else:
        mark(tid, "PASS", "No significant nikto findings", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# VS.3 — OWASP ZAP Baseline Scan
# ────────────────────────────────────────────────────────────────────────────
def task_vs_3():
    tid = "VS.3"
    if already_done(tid): return
    task_hdr(tid, "OWASP ZAP — Baseline Security Scan")
    d = task_dir(tid)
    findings = []

    zap_cmd = (shutil.which("zap-baseline.py") or
               shutil.which("zap.sh") or
               "/usr/share/zaproxy/zap.sh")

    if not os.path.exists(zap_cmd) and not shutil.which("docker"):
        warn("ZAP not found locally — trying Docker …")
        if shutil.which("docker"):
            info("Running ZAP via Docker (ghcr.io/zaproxy/zaproxy) …")
            run(
                f'docker run --rm -v "{d}:/zap/wrk/:rw" '
                f'ghcr.io/zaproxy/zaproxy:stable '
                f'zap-baseline.py -t "{CFG.target_url}" '
                f'-r zap_report.html -J zap_report.json',
                outfile=f"{d}/zap_output.txt",
                shell=True,
                timeout=600
            )
        else:
            warn("ZAP and Docker not found — skipping VS.3")
            mark(tid, "SKIP", "ZAP not installed (run: sudo apt install zaproxy or docker)", "INFO", 0.0)
            return
    else:
        info("Running ZAP baseline scan …")
        run(
            f'{zap_cmd} -t "{CFG.target_url}" '
            f'-r "{d}/zap_report.html" -J "{d}/zap_report.json" '
            f'-l WARN',
            outfile=f"{d}/zap_output.txt",
            shell=True,
            timeout=600
        )

    # Parse ZAP JSON results
    import json
    json_report = f"{d}/zap_report.json"
    if os.path.exists(json_report):
        with open(json_report) as f:
            try:
                data = json.load(f)
                alerts = data.get("site", [{}])[0].get("alerts", [])
                for alert in alerts:
                    risk = alert.get("riskdesc", "")
                    name = alert.get("name", "")
                    if "High" in risk or "Critical" in risk:
                        findings.append(f"{risk}: {name}")
                        err(f"  ZAP {risk}: {name}")
                    elif "Medium" in risk:
                        findings.append(f"{risk}: {name}")
                        warn(f"  ZAP {risk}: {name}")
            except Exception:
                pass

    ok(f"ZAP scan complete — {len(findings)} findings")
    if findings:
        sev = "HIGH" if any("High" in f or "Critical" in f for f in findings) else "MEDIUM"
        mark(tid, "FAIL", "; ".join(findings[:5]), sev, 7.0 if sev == "HIGH" else 5.0,
             f"ZAP full report: {d}/zap_report.html")
    else:
        mark(tid, "PASS", "No ZAP findings (or ZAP skipped)", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# VS.4 — Trivy Container & IaC Scan
# ────────────────────────────────────────────────────────────────────────────
def task_vs_4():
    tid = "VS.4"
    if already_done(tid): return
    task_hdr(tid, "Trivy — Container & Infrastructure-as-Code Scan")
    d = task_dir(tid)
    findings = []

    if not shutil.which("trivy"):
        warn("trivy not found — skipping (run setup.sh to install)")
        mark(tid, "SKIP", "trivy not installed", "INFO", 0.0)
        return

    # Scan target URL for misconfigurations (web context)
    info("Running trivy web scan …")
    run(
        f'trivy image --no-progress --format json '
        f'--output "{d}/trivy_image.json" '
        f'--severity CRITICAL,HIGH '
        f'"{CFG.target_host}" 2>/dev/null || true',
        outfile=f"{d}/trivy_output.txt",
        shell=True,
        timeout=180
    )

    # Parse trivy output
    import json
    if os.path.exists(f"{d}/trivy_image.json"):
        with open(f"{d}/trivy_image.json") as f:
            try:
                data = json.load(f)
                results = data.get("Results", [])
                for res in results:
                    vulns = res.get("Vulnerabilities", []) or []
                    for v in vulns:
                        sev = v.get("Severity", "")
                        vid = v.get("VulnerabilityID", "")
                        title = v.get("Title", "")
                        if sev in ("CRITICAL", "HIGH"):
                            findings.append(f"{sev}: {vid} — {title}")
                            if sev == "CRITICAL":
                                err(f"  [CRITICAL] {vid}: {title}")
                            else:
                                warn(f"  [HIGH] {vid}: {title}")
            except Exception:
                pass

    ok(f"Trivy scan complete — {len(findings)} critical/high findings")
    if findings:
        sev = "CRITICAL" if any("[CRITICAL]" in f or "CRITICAL:" in f for f in findings) else "HIGH"
        mark(tid, "FAIL", f"{len(findings)} container vulnerabilities", sev,
             9.0 if sev == "CRITICAL" else 7.0, "\n".join(findings[:5]))
    else:
        mark(tid, "PASS", "No critical/high container vulnerabilities", "INFO", 0.0)


# ────────────────────────────────────────────────────────────────────────────
# VS.5 — Semgrep Static Analysis (exposed source files)
# ────────────────────────────────────────────────────────────────────────────
def task_vs_5():
    tid = "VS.5"
    if already_done(tid): return
    task_hdr(tid, "Semgrep — Static Analysis of Exposed Source")
    d = task_dir(tid)
    findings = []

    if not shutil.which("semgrep"):
        warn("semgrep not found — skipping")
        mark(tid, "SKIP", "semgrep not installed", "INFO", 0.0)
        return

    # Download any exposed JS/source files and scan them
    src_urls = [
        f"{CFG.target_url}/static/app.js",
        f"{CFG.target_url}/static/main.js",
        f"{CFG.target_url}/js/bundle.js",
        f"{CFG.target_url}/assets/index.js",
    ]

    src_dir = f"{d}/downloaded_src"
    os.makedirs(src_dir, exist_ok=True)
    downloaded = []

    for url in src_urls:
        fname = url.split("/")[-1]
        dest = f"{src_dir}/{fname}"
        code = run(f'curl -sk -o "{dest}" -w "%{{http_code}}" --max-time 10 "{url}"',
                   shell=True, silent=True) or "0"
        if code.strip() == "200" and os.path.getsize(dest) > 100:
            downloaded.append(dest)
            info(f"  Downloaded: {url}")

    if not downloaded:
        info("  No JS source files accessible for static analysis")
        mark(tid, "SKIP", "No accessible JS files for static analysis", "INFO", 0.0)
        return

    info(f"Running semgrep on {len(downloaded)} source file(s) …")
    run(
        f'semgrep --config=p/javascript --config=p/secrets '
        f'--json --output "{d}/semgrep.json" "{src_dir}" 2>/dev/null',
        outfile=f"{d}/semgrep_output.txt",
        shell=True,
        timeout=120
    )

    import json
    if os.path.exists(f"{d}/semgrep.json"):
        with open(f"{d}/semgrep.json") as f:
            try:
                data = json.load(f)
                for result in data.get("results", []):
                    msg = result.get("extra", {}).get("message", "")
                    sev = result.get("extra", {}).get("severity", "WARNING")
                    path = result.get("path", "")
                    line = result.get("start", {}).get("line", "?")
                    findings.append(f"{sev} [{path}:{line}]: {msg[:100]}")
                    if sev == "ERROR":
                        err(f"  {sev} {path}:{line}: {msg[:80]}")
                    else:
                        warn(f"  {sev} {path}:{line}: {msg[:80]}")
            except Exception:
                pass

    ok(f"Semgrep complete — {len(findings)} findings")
    if findings:
        mark(tid, "FAIL", f"{len(findings)} semgrep findings in exposed JS",
             "HIGH" if len(findings) > 5 else "MEDIUM",
             6.5, "\n".join(findings[:5]))
    else:
        mark(tid, "PASS", "No significant semgrep findings", "INFO", 0.0)


# ── Export ────────────────────────────────────────────────────────────────────
VULN_TASKS = {
    "VS.1": task_vs_1,
    "VS.2": task_vs_2,
    "VS.3": task_vs_3,
    "VS.4": task_vs_4,
    "VS.5": task_vs_5,
}
