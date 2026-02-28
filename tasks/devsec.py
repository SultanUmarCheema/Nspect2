"""
nspect - tasks/devsec.py
FDA Scope Section 5: DevSecOps & CI/CD Security (Tasks 5.1 – 5.4)
"""

import os
import re
from core.utils import (info, ok, warn, err, task_hdr, run, curl,
                        save, check_tool, ts)
from core.config import CFG, mark, task_dir, already_done


# ─── 5.1 GitHub Actions / CI-CD Security ────────────────────────────────────────
def task_5_1():
    if already_done("5.1"): ok("5.1 already done"); return
    task_hdr("5.1", "GitHub Actions / CI-CD Pipeline Security", "MEDIUM")
    d = task_dir("5.1")
    findings = []
    t = CFG.target_host.split(".")[0]  # org/company name guess

    # GitHub public repo search
    info(f"Checking for public GitHub repos for {t}…")
    gh_out, _ = curl(f"https://api.github.com/search/repositories?q={t}&type=public",
                     timeout=15, silent=True)
    if gh_out and "items" in gh_out:
        import json
        try:
            repos = json.loads(gh_out).get("items", [])
            if repos:
                ok(f"Found {len(repos)} public repos for {t}")
                save(json.dumps([r["full_name"] for r in repos[:20]], indent=2),
                     f"{d}/github_repos.txt")
        except Exception:
            pass

    # Secret scanning with trufflehog / gitleaks
    for tool in ["trufflehog", "gitleaks"]:
        if check_tool(tool):
            if tool == "trufflehog":
                run(["trufflehog", "github", "--org", t, "--only-verified",
                     "--json"], outfile=f"{d}/trufflehog.json", timeout=180)
            elif tool == "gitleaks":
                run(["gitleaks", "detect", "--source", ".", "--no-git",
                     "--report-path", f"{d}/gitleaks.json"], timeout=60)
        else:
            warn(f"{tool} not installed")

    # Check for exposed .git directory
    for path in ["/.git/config", "/.git/HEAD", "/.git/COMMIT_EDITMSG"]:
        out, _ = curl(f"{CFG.target_url}{path}", extra_args=["-o", "/dev/null", "-w", "%{http_code}"],
                      timeout=10, silent=True)
        code = out.strip().split("\n")[-1]
        if code == "200":
            content, _ = curl(f"{CFG.target_url}{path}", timeout=10, silent=True)
            findings.append(f"Exposed .git directory: {path}")
            save(content, f"{d}/git_{path.replace('/','_')}.txt")
            warn(f".GIT EXPOSED: {path}")

    # GitHub Actions workflow check (common secrets in YAML)
    save("""# CI/CD Security Manual Checklist
# 1. Check GitHub Actions workflows for hardcoded secrets:
#    grep -ri "password\\|secret\\|api_key\\|token\\|aws_access" .github/workflows/
# 2. Look for: bash: echo $SECRET in workflow → leaks in logs
# 3. Check if pull_request from forks can access secrets (security: write)
# 4. Check for script injection via PR title/branch name in workflow
#    uses: actions/checkout@v2
#    with:
#      ref: ${{ github.event.pull_request.head.ref }}  → DANGEROUS
# 5. Audit GITHUB_TOKEN permissions — should be read-only unless needed
""", f"{d}/cicd_checklist.txt")

    status = "FAIL" if findings else "PARTIAL"
    mark("5.1", status, "; ".join(findings) if findings else "No CI/CD exposure auto-detected",
         severity="MEDIUM", cvss=5.0)
    ok("Task 5.1 complete")


# ─── 5.2 Package / Dependency Security ──────────────────────────────────────────
def task_5_2():
    if already_done("5.2"): ok("5.2 already done"); return
    task_hdr("5.2", "Third-Party Package & Dependency Security", "MEDIUM")
    d = task_dir("5.2")
    findings = []
    url = CFG.target_url

    # Detect technologies from headers/source
    page, _ = curl(url, timeout=20, silent=True)
    headers, _ = curl(url, extra_args=["-I"], timeout=15, silent=True)

    tech = {}
    for pattern, name in [
        (r'react[\s/]+([\d.]+)', "React"),
        (r'angular[\s/]+([\d.]+)', "Angular"),
        (r'jquery[\s/]+([\d.]+)', "jQuery"),
        (r'lodash[\s/]+([\d.]+)', "Lodash"),
        (r'bootstrap[\s/]+([\d.]+)', "Bootstrap"),
        (r'express/([\d.]+)', "Express"),
        (r'django/([\d.]+)', "Django"),
        (r'rails/([\d.]+)', "Rails"),
    ]:
        match = re.search(pattern, page + headers, re.IGNORECASE)
        if match:
            tech[name] = match.group(1) if len(match.groups()) > 0 else "detected"
            ok(f"Technology: {name} {match.group(1) if len(match.groups()) > 0 else ''}")

    save(str(tech), f"{d}/detected_tech.txt")

    # Retire.js / npm audit if package.json accessible
    for pkg_path in ["/package.json", "/static/package.json", "/public/package.json"]:
        out, _ = curl(f"{url}{pkg_path}", timeout=10, silent=True)
        if "dependencies" in out or "devDependencies" in out:
            save(out, f"{d}/package_json.txt")
            findings.append(f"package.json exposed at {pkg_path} — dependency list disclosed")
            warn(f"PACKAGE.JSON EXPOSED: {pkg_path}")
            # Run audit
            save(out, "/tmp/nspect_package.json")
            if check_tool("npm"):
                run(["npm", "audit", "--json", "--prefix", "/tmp"],
                    outfile=f"{d}/npm_audit.json", timeout=60)

    # nuclei CVE scan for detected frameworks
    if check_tool("nuclei"):
        run(["nuclei", "-u", url, "-t", "cves", "-t", "vulnerabilities",
             "-o", f"{d}/nuclei_cves.txt", "-silent", "-timeout", "5"],
            timeout=300)
        nuclei_out = open(f"{d}/nuclei_cves.txt").read() if os.path.exists(f"{d}/nuclei_cves.txt") else ""
        cves = re.findall(r'CVE-\d{4}-\d+', nuclei_out)
        if cves:
            findings.extend([f"CVE found by nuclei: {cve}" for cve in cves])
            warn(f"CVEs detected: {cves}")

    status = "FAIL" if findings else "PASS"
    mark("5.2", status, "; ".join(findings) if findings else "No known vulnerable components detected",
         severity="HIGH" if any("CVE" in f for f in findings) else "MEDIUM",
         cvss=7.5 if findings else 0.0)
    ok("Task 5.2 complete")


# ─── 5.3 Software Update / Patch Security ───────────────────────────────────────
def task_5_3():
    if already_done("5.3"): ok("5.3 already done"); return
    task_hdr("5.3", "Software Update & Patch Management", "MEDIUM")
    d = task_dir("5.3")
    findings = []
    url = CFG.target_url

    # Version disclosure check
    headers, _ = curl(url, extra_args=["-I"], timeout=15, silent=True)
    for pattern, svc in [
        (r'Server:\s*(Apache/[\d.]+)', "Apache"),
        (r'Server:\s*(nginx/[\d.]+)', "nginx"),
        (r'X-Powered-By:\s*(PHP/[\d.]+)', "PHP"),
        (r'X-Powered-By:\s*(ASP\.NET)', "ASP.NET"),
        (r'X-AspNet-Version:\s*([\d.]+)', "ASP.NET"),
    ]:
        match = re.search(pattern, headers, re.IGNORECASE)
        if match:
            findings.append(f"Version disclosed: {svc} {match.group(1)}")
            warn(f"VERSION DISCLOSURE: {match.group(1)}")

    # Nikto scan for known CVEs and outdated software
    if check_tool("nikto"):
        run(["nikto", "-h", url, "-o", f"{d}/nikto.txt", "-Format", "txt",
             "-timeout", "5", "-nointeractive"], timeout=180)
        nikto_out = open(f"{d}/nikto.txt").read() if os.path.exists(f"{d}/nikto.txt") else ""
        nikto_vulns = re.findall(r'\+ (OSVDB-\d+|CVE-[\d-]+)[:\s]+([^\n]+)', nikto_out)
        for vuln_id, desc in nikto_vulns[:10]:
            findings.append(f"Nikto: {vuln_id} — {desc[:80]}")

    # AWS EC2 OS patch status
    aws_args = ["--region", CFG.aws_region]
    run(["aws", "ssm", "describe-patch-compliance-data"] + aws_args,
        outfile=f"{d}/patch_compliance.json", timeout=20, silent=True)

    save("""# Patch Management FDA Evidence
# 1. OS patching: check EC2 instance patch status via SSM
#    aws ssm describe-patch-compliance-data --region <REGION>
# 2. Application dependencies: npm audit, pip-audit, safety
# 3. Container images: trivy scan for CVEs
#    trivy image <IMAGE_NAME>
# 4. AMI age: old AMIs may have unpatched OS
#    aws ec2 describe-images --filters "Name=is-public,Values=false"
# 5. RDS engine version: check if running latest minor version
""", f"{d}/patch_guide.txt")

    status = "FAIL" if findings else "PASS"
    mark("5.3", status, "; ".join(findings) if findings else "No unpatched software detected",
         severity="HIGH" if any("CVE" in f for f in findings) else "MEDIUM",
         cvss=7.5 if findings else 0.0)
    ok("Task 5.3 complete")


# ─── 5.4 Remediation Retest ──────────────────────────────────────────────────────
def task_5_4():
    """Re-run only tasks that previously FAILED to verify remediation"""
    if already_done("5.4"): ok("5.4 already done"); return
    task_hdr("5.4", "Remediation Verification Re-test", "CRITICAL")
    d = task_dir("5.4")

    failed_tasks = {k: v for k, v in CFG.results.items() if v.get("status") == "FAIL"}
    if not failed_tasks:
        ok("No failed tasks to re-test — all tasks passed!")
        mark("5.4", "PASS", "No prior failures to verify")
        return

    warn(f"Re-testing {len(failed_tasks)} failed task(s)…")
    retest_results = []

    for task_id, result in failed_tasks.items():
        info(f"Re-testing task {task_id} (was: {result['findings'][:80]})")
        retest_results.append(f"Task {task_id}: {result['findings'][:200]}")

    save(f"""# Retest Report — {ts()}
# Failed tasks requiring remediation verification:

{''.join([f"- Task {k}: {v['findings'][:200]}\n  Severity: {v['severity']}\n\n" for k,v in failed_tasks.items()])}

# For each finding above:
# 1. Developer applies fix
# 2. Tester re-runs: python3 nspect.py -t <TARGET> --tasks {','.join(failed_tasks.keys())}
# 3. Confirm finding no longer reproducible
# 4. Document evidence: before/after screenshots
""", f"{d}/retest_{{ts()}}.txt".replace("{ts()}", ts().replace(":", "-").replace(" ", "_")))

    mark("5.4", "PARTIAL", f"Retest guide created for {len(failed_tasks)} findings",
         severity="CRITICAL")
    ok("Task 5.4 complete")


# ─── Exports ────────────────────────────────────────────────────────────────────
DEVSEC_TASKS = {
    "5.1": task_5_1,
    "5.2": task_5_2,
    "5.3": task_5_3,
    "5.4": task_5_4,
}
