"""
nspect v2.5 — modes/api_defense.py
Dedicated API security assessment mode.
Covers OWASP API Security Top 10 + rate limiting + WAF + auth testing.
"""

from core.config import CFG, mark
from core.utils  import info, ok, warn, err, banner, auth_gate, progress


def run_api_defense():
    """
    Full API security assessment:
    1. WAF / rate-limit baseline
    2. OWASP API Top 10 (API.1 – API.10)
    3. Auth bruteforce resistance
    4. Automated vuln scan (nuclei API templates)
    5. Report generation
    """
    from tasks.api      import API_TASKS
    from tasks.vulnscan import VULN_TASKS
    from core.defenses  import detect_waf, validate_rate_limiting, test_account_lockout
    from report.generator import generate_html_report
    import os

    banner()
    auth_gate()

    info("=== API DEFENSE MODE ===")
    info(f"Target: {CFG.target_url}\n")

    waf_dir = os.path.join(CFG.out_dir, "waf_baseline")
    os.makedirs(waf_dir, exist_ok=True)

    # ── Phase 1: WAF & Rate Limit Baseline ───────────────────────────────
    info("Phase 1: WAF detection & rate-limit baseline")
    waf_result   = detect_waf(CFG.target_url, waf_dir)
    rl_result    = validate_rate_limiting(CFG.target_url, waf_dir)
    lo_result    = test_account_lockout(CFG.target_url, waf_dir)

    CFG.waf_info = waf_result
    CFG.rate_limit_info = rl_result
    CFG.lockout_info = lo_result

    # Record WAF as pseudo-task so report can include it
    waf_status = "PASS" if waf_result["waf"] != "None detected" else "FAIL"
    mark("WAF.detect", waf_status,
         f"WAF: {waf_result['waf']} | blocked: {waf_result.get('payloads_blocked',0)}/{len([1]*8)}",
         "MEDIUM" if waf_status == "FAIL" else "INFO", 4.0 if waf_status == "FAIL" else 0.0)

    # ── Phase 2: OWASP API Top 10 ─────────────────────────────────────────
    info("\nPhase 2: OWASP API Security Top 10")
    api_ids = list(API_TASKS.keys())  # API.1 – API.10
    for i, tid in enumerate(api_ids):
        progress(i, len(api_ids), tid)
        try:
            API_TASKS[tid]()
        except Exception as e:
            err(f"Task {tid} error: {e}")
            mark(tid, "ERROR", str(e))
    progress(len(api_ids), len(api_ids), "API Top 10 done")
    print()

    # ── Phase 3: Auth hardening ───────────────────────────────────────────
    info("Phase 3: Authentication hardening checks (API.2 extended)")
    # Auth already covered in API.2; add JWT-specific tests
    _run_jwt_checks()

    # ── Phase 4: Nuclei API scan ──────────────────────────────────────────
    info("Phase 4: Nuclei API vulnerability scan")
    try:
        VULN_TASKS["VS.1"]()
    except Exception as e:
        warn(f"Nuclei scan error: {e}")

    # ── Summary ───────────────────────────────────────────────────────────
    _print_api_summary()

    # ── Report ────────────────────────────────────────────────────────────
    report_path = generate_html_report()
    ok(f"API defense report: {report_path}")
    return report_path


def _run_jwt_checks():
    """Extended JWT security tests beyond API.2."""
    import shutil
    from core.utils import run, save, task_dir
    from core.config import task_dir as td

    d = td("jwt_extended")
    tid = "JWT.ext"

    if not CFG.jwt and not CFG.token:
        info("  No JWT provided — skipping extended JWT tests")
        mark(tid, "SKIP", "No JWT token provided", "INFO", 0.0)
        return

    jwt = CFG.jwt or CFG.token
    findings = []

    # 1. None algorithm
    if shutil.which("jwt_tool"):
        out = run(f'jwt_tool "{jwt}" -X a 2>&1', shell=True, silent=True) or ""
        if "SUCCESSFUL" in out or "accepted" in out.lower():
            findings.append("JWT 'none' algorithm attack SUCCEEDED")
            err("  CRITICAL: JWT accepts 'none' algorithm!")

        # 2. RS256→HS256 confusion
        out2 = run(f'jwt_tool "{jwt}" -X k 2>&1', shell=True, silent=True) or ""
        if "SUCCESSFUL" in out2 or "accepted" in out2.lower():
            findings.append("JWT RS256→HS256 confusion attack succeeded")
            err("  CRITICAL: JWT key confusion attack succeeded!")

    # 3. Check weak claims
    try:
        import base64, json
        parts = jwt.split(".")
        if len(parts) == 3:
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + "==").decode())
            if "exp" not in payload:
                findings.append("JWT missing expiry (exp) claim")
            if "iat" not in payload:
                findings.append("JWT missing issued-at (iat) claim")
            if "aud" not in payload:
                findings.append("JWT missing audience (aud) claim")
            alg = json.loads(base64.urlsafe_b64decode(parts[0] + "==").decode()).get("alg", "")
            if alg.lower() == "none":
                findings.append("JWT algorithm=none — CRITICAL vulnerability")
            save(json.dumps(payload, indent=2), f"{d}/jwt_payload.json")
    except Exception:
        pass

    if findings:
        mark(tid, "FAIL", "; ".join(findings), "CRITICAL", 9.8, jwt[:50] + "...")
    else:
        mark(tid, "PASS", "JWT security checks passed", "INFO", 0.0)


def _print_api_summary():
    from core.utils import G, R, Y, BLD, RST, C
    print(f"\n{BLD}{C}{'─'*60}{RST}")
    print(f"{BLD}  API Defense Assessment Summary{RST}")
    print(f"{BLD}{C}{'─'*60}{RST}")

    api_tids = [f"API.{i}" for i in range(1, 11)] + ["JWT.ext", "WAF.detect"]
    for tid in api_tids:
        r = CFG.results.get(tid, {})
        status = r.get("status", "NOT_RUN")
        sev = r.get("severity", "INFO")
        findings = r.get("findings", "")[:60]
        icon = f"{G}✓{RST}" if status == "PASS" else \
               f"{R}✗{RST}" if status == "FAIL" else \
               f"{Y}-{RST}"
        print(f"  {icon} {tid:<12} [{sev:<8}] {status:<8} {findings}")

    crit = CFG.critical_count
    high = CFG.high_count
    score = max(0, 100 - crit * 20 - high * 10)
    grade = "A+" if score >= 95 else "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "F"

    print(f"\n  Defense Score: {BLD}{score}/100{RST}  Grade: {BLD}{grade}{RST}")
    print(f"  Critical: {R}{crit}{RST}  High: {Y}{high}{RST}  Medium: {CFG.medium_count}\n")
