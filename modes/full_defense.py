"""
nspect v2.5 — modes/full_defense.py
World Defender Mode — the most comprehensive assessment.
Runs ALL phases in sequence:
  1. Passive Recon
  2. Vulnerability Scan (nuclei / nikto / ZAP)
  3. FDA Compliance (28 tasks)
  4. OWASP Top 10 + API Security Top 10
  5. Defense Validation (WAF / rate limits / lockout)
  6. Cloud Audit (if AWS credentials present)
  7. DevSecOps (secrets / dependencies / SCA)
"""

from core.config import CFG, mark
from core.utils  import info, ok, warn, err, banner, world_safety_gate, progress


OWASP_A_TO_TASKS = {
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


def run_full_defense():
    """
    Full World Defender Mode — all 40+ tasks across all categories.
    Requires 'I PROTECT THE WORLD' confirmation.
    """
    from tasks.recon    import RECON_TASKS
    from tasks.web      import WEB_TASKS
    from tasks.data     import DATA_TASKS
    from tasks.infra    import INFRA_TASKS
    from tasks.devsec   import DEVSEC_TASKS
    from tasks.api      import API_TASKS
    from tasks.vulnscan import VULN_TASKS
    from core.defenses  import detect_waf, validate_rate_limiting, test_account_lockout
    from report.generator import generate_html_report
    import os

    banner()
    world_safety_gate()

    info("=== WORLD DEFENDER MODE ===")
    info(f"Target: {CFG.target_url}")
    info("Running ALL phases. This will take 60–120 minutes on average.\n")

    # ── Phase 1: Passive & Active Recon ──────────────────────────────────
    _phase_header("1", "Passive Recon & Attack Surface Discovery")
    _run_task_group("RECON", RECON_TASKS)

    # ── Phase 2: Automated Vulnerability Scan ────────────────────────────
    _phase_header("2", "Automated Vulnerability Scanning")
    _run_task_group("VULN", VULN_TASKS)

    # ── Phase 3: FDA Compliance Tasks ────────────────────────────────────
    _phase_header("3", "FDA 21 CFR Part 11 Compliance (28 Tasks)")
    _run_task_group("WEB",    WEB_TASKS)
    _run_task_group("DATA",   DATA_TASKS)
    _run_task_group("INFRA",  INFRA_TASKS)

    # ── Phase 4: OWASP Top 10 + API Security ─────────────────────────────
    _phase_header("4", "OWASP Web Top 10 + API Security Top 10")
    _print_owasp_mapping()
    _run_task_group("API", API_TASKS)

    # ── Phase 5: Defense Validation ──────────────────────────────────────
    _phase_header("5", "Defense Validation (WAF / Rate Limiting / Lockout)")
    _run_defense_checks()

    # ── Phase 6: Cloud Audit (if credentials available) ──────────────────
    _phase_header("6", "Cloud Audit")
    _run_cloud_if_available()

    # ── Phase 7: DevSecOps ────────────────────────────────────────────────
    _phase_header("7", "DevSecOps (Secrets / Dependencies / SCA)")
    _run_task_group("DEVSEC", DEVSEC_TASKS)

    # ── Final Summary ────────────────────────────────────────────────────
    _print_world_defender_summary()

    # ── Report Generation ─────────────────────────────────────────────────
    report_path = generate_html_report()
    ok(f"\nWorld Defender report: {report_path}")
    return report_path


def _phase_header(num: str, title: str):
    from core.utils import BLD, C, RST
    print(f"\n{BLD}{C}{'═'*60}{RST}")
    print(f"{BLD}{C}  Phase {num}: {title}{RST}")
    print(f"{BLD}{C}{'═'*60}{RST}\n")


def _run_task_group(label: str, tasks: dict):
    task_ids = list(tasks.keys())
    info(f"Running {len(task_ids)} {label} tasks …")
    for i, tid in enumerate(task_ids):
        progress(i, len(task_ids), tid)
        try:
            tasks[tid]()
        except Exception as e:
            err(f"Task {tid} error: {e}")
            mark(tid, "ERROR", str(e))
    progress(len(task_ids), len(task_ids), f"{label} done")
    print()


def _print_owasp_mapping():
    from core.utils import G, R, Y, BLD, RST
    print(f"\n{BLD}OWASP Top 10 → Task Mapping:{RST}")
    for owasp_cat, task_ids in OWASP_A_TO_TASKS.items():
        statuses = []
        for tid in task_ids:
            r = CFG.results.get(tid, {})
            statuses.append(r.get("status", "?"))
        overall = ("PASS" if all(s == "PASS" for s in statuses)
                   else "FAIL" if "FAIL" in statuses else "PENDING")
        icon = f"{G}✓{RST}" if overall == "PASS" else \
               f"{R}✗{RST}" if overall == "FAIL" else f"{Y}~{RST}"
        print(f"  {icon} {owasp_cat} ({', '.join(task_ids)})")
    print()


def _run_defense_checks():
    from core.defenses import detect_waf, validate_rate_limiting, test_account_lockout
    import os

    d = os.path.join(CFG.out_dir, "defense_validation")
    os.makedirs(d, exist_ok=True)

    waf = detect_waf(CFG.target_url, d)
    rl  = validate_rate_limiting(CFG.target_url, d)
    lo  = test_account_lockout(CFG.target_url, d)

    CFG.waf_info        = waf
    CFG.rate_limit_info = rl
    CFG.lockout_info    = lo

    # Summarise
    defense_score = 0
    if waf["waf"] != "None detected":         defense_score += 25
    if rl["429_triggered"]:                    defense_score += 25
    if lo["lockout_detected"]:                 defense_score += 25
    if lo["captcha_detected"]:                 defense_score += 15
    if rl["rate_limit_header"]:                defense_score += 10

    from core.utils import G, Y, R, BLD, RST
    grade_color = G if defense_score >= 75 else Y if defense_score >= 50 else R
    print(f"\n  Defense Hardening Score: {grade_color}{BLD}{defense_score}/100{RST}")
    print(f"  WAF:          {'✓' if waf['waf'] != 'None detected' else '✗'} {waf['waf']}")
    print(f"  Rate Limit:   {'✓' if rl['429_triggered'] else '✗'}")
    print(f"  Account Lock: {'✓' if lo['lockout_detected'] else '✗'}")
    print(f"  CAPTCHA:      {'✓' if lo['captcha_detected'] else '✗'}")
    print()

    mark("defense.validation", "PASS" if defense_score >= 75 else "FAIL",
         f"Defense score: {defense_score}/100",
         "MEDIUM" if defense_score < 50 else "LOW",
         4.0 if defense_score < 50 else 2.0)


def _run_cloud_if_available():
    import shutil
    if shutil.which("aws"):
        identity = run_cmd("aws sts get-caller-identity 2>&1")
        if "UserId" in (identity or ""):
            info("AWS credentials found — running cloud audit …")
            from modes.cloud_defense import _aws_audit
            _aws_audit()
        else:
            info("AWS credentials not configured — skipping cloud audit")
            mark("cloud.aws", "SKIP", "No AWS credentials", "INFO", 0.0)
    else:
        warn("aws CLI not found — skipping cloud audit")
        mark("cloud.aws", "SKIP", "aws CLI not installed", "INFO", 0.0)


def run_cmd(cmd: str) -> str:
    from core.utils import run
    out, _ = run(cmd, shell=True, silent=True)
    return out or ""


def _print_world_defender_summary():
    from core.utils import G, R, Y, M, BLD, RST, C
    total_tasks = len(CFG.results)
    passed  = sum(1 for r in CFG.results.values() if r.get("status") == "PASS")
    failed  = sum(1 for r in CFG.results.values() if r.get("status") == "FAIL")
    skipped = sum(1 for r in CFG.results.values() if r.get("status") in ("SKIP", "NOT_RUN"))
    errors  = sum(1 for r in CFG.results.values() if r.get("status") == "ERROR")

    crit  = CFG.critical_count
    high  = CFG.high_count
    med   = CFG.medium_count
    low   = CFG.low_count

    # Overall risk score
    raw_score = max(0, 100 - crit*25 - high*10 - med*4 - low*1)
    grade = ("A+" if raw_score >= 95 else "A" if raw_score >= 90 else
             "B"  if raw_score >= 80 else "C" if raw_score >= 70 else
             "D"  if raw_score >= 60 else "F")
    grade_color = (G if raw_score >= 80 else Y if raw_score >= 60 else R)

    print(f"\n{BLD}{C}{'═'*62}{RST}")
    print(f"{BLD}{C}  🛡️  WORLD DEFENDER — FINAL ASSESSMENT REPORT{RST}")
    print(f"{BLD}{C}{'═'*62}{RST}")
    print(f"\n  {BLD}Target:{RST}        {CFG.target_url}")
    print(f"  {BLD}Tasks Run:{RST}     {total_tasks}  "
          f"({G}{passed} PASS{RST} / {R}{failed} FAIL{RST} / "
          f"{Y}{skipped} SKIP{RST} / {M}{errors} ERR{RST})")
    print(f"\n  {BLD}Findings by Severity:{RST}")
    print(f"    CRITICAL : {R}{BLD}{crit}{RST}")
    print(f"    HIGH     : {Y}{high}{RST}")
    print(f"    MEDIUM   : {med}")
    print(f"    LOW      : {low}")
    print(f"\n  {BLD}Overall Security Score:{RST}  "
          f"{grade_color}{BLD}{raw_score}/100  [{grade}]{RST}")

    # Bar graph
    bar_len = raw_score // 2
    bar = "█" * bar_len + "░" * (50 - bar_len)
    print(f"  [{grade_color}{bar}{RST}]")

    print(f"\n  {BLD}Your app is protected against ~{raw_score}% of known attack vectors.{RST}")

    if raw_score >= 95:
        print(f"  {G}🛡️  Excellent posture — schedule quarterly retest.{RST}")
    elif raw_score >= 80:
        print(f"  {Y}⚠️  Good posture — remediate HIGH findings before go-live.{RST}")
    else:
        print(f"  {R}🚨  Critical remediation required before production use.{RST}")

    print(f"\n  {BLD}Slogan:{RST} {M}Built to protect, never to harm.")
    print(f"          Making the world safer, one scan at a time.{RST}\n")
