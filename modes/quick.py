"""
nspect - modes/quick.py
Quick Scan Mode — ~15 minute fast assessment
Covers: open ports, security headers, TLS, info disclosure, basic vuln check
"""

from core.utils import info, ok, warn, err, run, curl, save, check_tool, task_hdr
from core.config import CFG, mark, task_dir
import re, os


def run_quick_scan():
    """15-minute fast pentest overview"""
    task_hdr("QUICK", "Quick Scan Mode — 15 min assessment", "HIGH")
    d = task_dir("quick")
    url = CFG.target_url
    t = CFG.target_host
    all_findings = []

    # ── 1. Port scan (top 1000) ──────────────────────────────────────────────────
    info("[ 1/7 ] Port scan (top 1000)…")
    if check_tool("nmap"):
        out, _ = run(["nmap", "--top-ports", "1000", "-sV", "-T4", "--open",
                       "-oN", f"{d}/ports.txt", t], timeout=120)
        critical = []
        for p, s in [(3306, "MySQL"), (5432, "Postgres"), (27017, "Mongo"), (6379, "Redis")]:
            if f"{p}/tcp" in out and "open" in out:
                critical.append(f"{p}/{s}"); all_findings.append(f"OPEN: {p} {s}")
        if critical:
            warn(f"Critical DB ports open: {critical}")

    # ── 2. TLS check ─────────────────────────────────────────────────────────────
    info("[ 2/7 ] TLS/SSL check…")
    if check_tool("sslscan"):
        tls_out, _ = run(["sslscan", "--no-colour", t], outfile=f"{d}/tls.txt", timeout=45)
        for weak in ["TLSv1.0", "TLSv1.1", "SSLv3", "RC4", "NULL"]:
            if weak in tls_out and "Accepted" in tls_out:
                all_findings.append(f"Weak TLS: {weak}"); warn(f"Weak cipher: {weak}")

    # ── 3. HTTP headers ──────────────────────────────────────────────────────────
    info("[ 3/7 ] HTTP security headers…")
    hdrs, _ = curl(url, extra_args=["-I", "-L"], timeout=20, silent=True)
    save(hdrs, f"{d}/headers.txt")
    missing = [h for h in ["strict-transport-security", "content-security-policy",
                             "x-frame-options", "x-content-type-options"]
               if h not in hdrs.lower()]
    if missing:
        all_findings.append(f"Missing headers: {missing}")
        warn(f"Missing security headers: {missing}")

    # ── 4. Information disclosure ────────────────────────────────────────────────
    info("[ 4/7 ] Information disclosure…")
    for path in ["/.env", "/.git/config", "/phpinfo.php", "/swagger.json",
                  "/api/docs", "/.DS_Store", "/server-status"]:
        out, _ = curl(f"{url}{path}", extra_args=["-o", "/dev/null", "-w", "%{http_code}"],
                      timeout=6, silent=True)
        code = out.strip().split("\n")[-1]
        if code == "200":
            all_findings.append(f"Sensitive path exposed: {path}")
            ok(f"EXPOSED: {path}")

    # ── 5. AWS fingerprint ───────────────────────────────────────────────────────
    info("[ 5/7 ] AWS/CloudFront fingerprint…")
    page, _ = curl(url, timeout=15, silent=True)
    s3_refs = re.findall(r'([a-zA-Z0-9._-]+)\.s3[.-]', page)
    if s3_refs:
        CFG.s3_buckets.extend(s3_refs)
        all_findings.append(f"S3 bucket references: {s3_refs[:3]}")
        ok(f"S3 buckets in source: {s3_refs[:3]}")

    # ── 6. Nuclei quick scan ─────────────────────────────────────────────────────
    info("[ 6/7 ] Nuclei quick scan…")
    if check_tool("nuclei"):
        run(["nuclei", "-u", url, "-t", "exposures", "-t", "misconfiguration",
             "-o", f"{d}/nuclei.txt", "-silent", "-timeout", "5", "-rl", "50"],
            timeout=120)
        if os.path.exists(f"{d}/nuclei.txt"):
            nc = open(f"{d}/nuclei.txt").read()
            for line in nc.splitlines()[:10]:
                if line.strip():
                    all_findings.append(f"Nuclei: {line.strip()}")

    # ── 7. Subdomain quick check ─────────────────────────────────────────────────
    info("[ 7/7 ] Quick subdomain check…")
    common_subs = ["www", "api", "admin", "staging", "dev", "test", "mail", "vpn", "app"]
    found_subs = []
    for sub in common_subs:
        out, rc = run(["dig", f"{sub}.{t}", "+short"], timeout=5, silent=True)
        if out.strip() and rc == 0:
            found_subs.append(f"{sub}.{t}")
    if found_subs:
        CFG.subdomains.extend(found_subs)
        ok(f"Active subdomains: {found_subs}")
        save("\n".join(found_subs), f"{d}/subdomains.txt")

    # Summary
    print(f"\n{'─'*60}")
    ok(f"Quick scan complete — {len(all_findings)} findings")
    for i, f in enumerate(all_findings, 1):
        print(f"  {i}. {f}")
    save("\n".join(all_findings), f"{d}/quick_summary.txt")
    mark("quick", "FAIL" if all_findings else "PASS",
         "; ".join(all_findings[:5]),
         severity="HIGH" if all_findings else "INFO")
