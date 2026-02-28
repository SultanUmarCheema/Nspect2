#!/usr/bin/env python3
"""
nspect v2.0 — Professional Multi-Mode Pentest Platform
FDA Compliance | Deep Pentest | Cloud Audit | Exploitation | HTML Reports

Usage:
  python3 nspect.py -t example.com
  python3 nspect.py -t example.com --mode deep
  python3 nspect.py -t example.com --mode cloud --aws-region us-east-1
  python3 nspect.py -t example.com --mode exploit --aws-bucket my-bucket
  python3 nspect.py -t example.com --mode quick
  python3 nspect.py -t example.com --tasks 1.1,1.2,2.4
  python3 nspect.py -t example.com --report-only --output-dir existing_scan_dir/
"""

import sys
import os
import argparse
import time

# ── Path fix so we can import core/tasks/modes/report from anywhere ──────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.utils import banner, info, ok, warn, err, progress, auth_gate, ethics_factory_gate, ts, ts_file
from core.config import CFG, init_config, mark


# ── Task group shortcuts ──────────────────────────────────────────────────────────
GROUPS = {
    "recon":    ["1.1","1.2","1.3","1.4","1.5","1.6","1.7","1.8"],
    "web":      ["2.1","2.2","2.3","2.4","2.5","2.6","2.7"],
    "data":     ["3.1","3.2","3.3","3.4","3.5","3.6"],
    "infra":    ["4.1","4.2","4.3","4.4","4.5","4.6"],
    "devsec":   ["5.1","5.2","5.3","5.4"],
    "critical": ["1.2","1.3","1.5","1.7","2.1","2.2","2.4","3.2","4.5"],
    "all":      ["1.1","1.2","1.3","1.4","1.5","1.6","1.7","1.8",
                  "2.1","2.2","2.3","2.4","2.5","2.6","2.7",
                  "3.1","3.2","3.3","3.4","3.5","3.6",
                  "4.1","4.2","4.3","4.4","4.5","4.6",
                  "5.1","5.2","5.3","5.4"],
}


def get_all_tasks():
    from tasks.recon import RECON_TASKS
    from tasks.web import WEB_TASKS
    from tasks.data import DATA_TASKS
    from tasks.infra import INFRA_TASKS
    from tasks.devsec import DEVSEC_TASKS
    all_tasks = {}
    all_tasks.update(RECON_TASKS)
    all_tasks.update(WEB_TASKS)
    all_tasks.update(DATA_TASKS)
    all_tasks.update(INFRA_TASKS)
    all_tasks.update(DEVSEC_TASKS)
    return all_tasks


def install_deps():
    """Install all required tools"""
    info("Installing dependencies for nspect v2.0…")
    apt_tools = [
        "nmap", "masscan", "gobuster", "ffuf", "sqlmap", "nikto",
        "hydra", "curl", "wget", "git", "python3", "python3-pip",
        "amass", "dirb", "tshark", "aircrack-ng", "sslscan",
        "awscli", "jq", "whois", "dnsutils", "netcat-traditional",
    ]
    for tool in apt_tools:
        os.system(f"apt-get install -y {tool} 2>/dev/null")

    pip_tools = ["jwt_tool", "s3scanner", "trufflehog"]
    for tool in pip_tools:
        os.system(f"pip3 install {tool} 2>/dev/null")

    # nuclei
    if os.system("which nuclei") != 0:
        os.system("go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>/dev/null")

    # sublist3r
    if not os.path.exists("/opt/Sublist3r"):
        os.system("git clone https://github.com/aboul3la/Sublist3r.git /opt/Sublist3r && "
                  "pip3 install -r /opt/Sublist3r/requirements.txt 2>/dev/null")

    # XSStrike
    if not os.path.exists("/opt/XSStrike"):
        os.system("git clone https://github.com/s0md3v/XSStrike.git /opt/XSStrike && "
                  "pip3 install -r /opt/XSStrike/requirements.txt 2>/dev/null")

    # Pacu
    if not os.path.exists("/opt/pacu"):
        os.system("git clone https://github.com/RhinoSecurityLabs/pacu.git /opt/pacu && "
                  "pip3 install -r /opt/pacu/requirements.txt 2>/dev/null")

    ok("Dependency installation complete!")


def interactive_menu():
    """Interactive TUI for selecting mode and tasks"""
    from core.utils import R, G, Y, B, M, C, W, BLD, RST, DIM
    os.system("clear")
    banner()
    print(f"""
{BLD}{C}  SELECT MODE:{RST}
  {G}1{RST} · Quick Scan    — 15 min fast assessment
  {G}2{RST} · FDA Mode      — All 28 scope tasks (compliance)
  {G}3{RST} · Deep Pentest  — FDA + SSTI + XXE + GraphQL + Cache Poison + more
  {G}4{RST} · Cloud Audit   — Full AWS: S3, IAM, EC2, RDS, CloudTrail, GuardDuty
  {G}5{RST} · Exploit       — Active exploitation chains
  {G}6{RST} · Report Only   — Generate HTML report from existing output dir
  {G}7{RST} · Custom Tasks  — Pick specific task IDs

  {G}0{RST} · Exit
""")
    choice = input(f"  {Y}Choice: {RST}").strip()

    if choice == "0":
        err("Exiting."); sys.exit(0)

    mode_map = {"1": "quick", "2": "fda", "3": "deep",
                 "4": "cloud", "5": "exploit", "6": "report", "7": "custom"}
    CFG.mode = mode_map.get(choice, "fda")

    if choice == "7":
        print(f"\n  {Y}Available tasks:{RST}")
        tasks = get_all_tasks()
        for tid in sorted(tasks.keys()):
            print(f"    {tid}", end="  ")
        print()
        task_input = input(f"\n  {Y}Enter task IDs (comma-separated, e.g. 1.1,2.4,3.2): {RST}").strip()
        return [t.strip() for t in task_input.split(",") if t.strip()]

    return None


def parse_task_list(task_arg: str):
    """Parse --tasks arg into task ID list, expanding group names"""
    parts = [p.strip() for p in task_arg.split(",")]
    result = []
    for p in parts:
        if p.lower() in GROUPS:
            result.extend(GROUPS[p.lower()])
        else:
            result.append(p)
    return list(dict.fromkeys(result))  # deduplicate, preserve order


def run_fda_tasks(task_ids=None):
    """Run FDA scope tasks (by ID list or all)"""
    all_tasks = get_all_tasks()
    if task_ids is None:
        task_ids = GROUPS["all"]
    valid_ids = [t for t in task_ids if t in all_tasks]
    invalid_ids = [t for t in task_ids if t not in all_tasks]
    if invalid_ids:
        warn(f"Unknown task IDs: {invalid_ids}")

    total = len(valid_ids)
    start = time.time()
    for i, tid in enumerate(valid_ids, 1):
        sev = CFG.report.severity_counts if CFG.report else {}
        progress(i - 1, total,
                 f"Task {tid} | C:{sev.get('CRITICAL',0)} H:{sev.get('HIGH',0)} M:{sev.get('MEDIUM',0)}")
        try:
            all_tasks[tid]()
        except KeyboardInterrupt:
            warn("Interrupted by user")
            break
        except Exception as e:
            err(f"Task {tid} error: {e}")
            mark(tid, "ERROR", str(e), "INFO")
    progress(total, total, "Done")
    elapsed = time.time() - start
    ok(f"FDA tasks complete in {elapsed:.0f}s — {len(valid_ids)} tasks run")


def print_summary():
    """Print terminal summary of findings"""
    from core.utils import R, G, Y, W, BLD, RST, DIM
    results = CFG.results
    if not results:
        warn("No results to summarize"); return

    print(f"\n{BLD}{'═'*65}{RST}")
    print(f"{BLD}  NSPECT SCAN SUMMARY — {CFG.target_host}{RST}")
    print(f"{BLD}{'═'*65}{RST}")

    failed = [(k, v) for k, v in results.items() if v["status"] == "FAIL"]
    passed = [(k, v) for k, v in results.items() if v["status"] == "PASS"]

    print(f"\n  Total tasks: {len(results)}  |  "
          f"FAIL: {Y}{len(failed)}{RST}  |  "
          f"PASS: {G}{len(passed)}{RST}  |  "
          f"PARTIAL: {len(results)-len(failed)-len(passed)}")
    print(f"\n  {BLD}Severity breakdown:{RST}")
    for sev, color in [("CRITICAL", R), ("HIGH", Y), ("MEDIUM", "\033[93m"),
                        ("LOW", G), ("INFO", "\033[96m")]:
        count = sum(1 for _,v in failed if v.get("severity","INFO").upper() == sev)
        if count:
            bar = "█" * min(count * 3, 40)
            print(f"  {color}{sev:9}{RST}  {bar} {count}")

    if failed:
        print(f"\n  {BLD}Failed Findings:{RST}")
        for tid, result in sorted(failed, key=lambda x: -x[1].get("cvss", 0)):
            sev = result.get("severity", "INFO")
            color = {"CRITICAL": R, "HIGH": Y, "MEDIUM": "\033[93m"}.get(sev, G)
            print(f"  {color}[{sev[:4]}]{RST} Task {tid}: {result['findings'][:100]}")

    print(f"\n  {BLD}Output directory:{RST} {CFG.out_dir}")
    print(f"{BLD}{'═'*65}{RST}\n")


def main():
    parser = argparse.ArgumentParser(
        description="nspect v2.0 — Professional Multi-Mode Pentest Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
MODES:
  fda       FDA compliance scope (28 tasks) [default]
  quick     15-minute fast assessment
  deep      FDA + extended deep testing (SSTI, XXE, cache, takeover, etc.)
  cloud     Full AWS cloud security audit
  exploit   Active exploitation of discovered vulnerabilities
    full-defense   Full auto factory mode (all phases)
  report    Generate HTML report from existing output directory

TASK GROUPS (use with --tasks):
  recon     Tasks 1.1–1.8
  web       Tasks 2.1–2.7
  data      Tasks 3.1–3.6
  infra     Tasks 4.1–4.6
  devsec    Tasks 5.1–5.4
  critical  High-priority tasks only
  all       All 28 tasks [default]

EXAMPLES:
  python3 nspect.py -t example.com
  python3 nspect.py -t example.com --mode deep -y
  python3 nspect.py -t example.com --mode cloud --aws-region eu-west-1
  python3 nspect.py -t example.com --tasks 2.4,3.2,4.5 --token eyJ...
  python3 nspect.py -t example.com --mode exploit --aws-bucket prod-bucket -y
  python3 nspect.py -t example.com --report-only --output-dir nspect_example_20250227/
        """
    )

    parser.add_argument("-t", "--target", metavar="HOST/URL",
                        help="Target host or URL (e.g. example.com or https://example.com)")
    parser.add_argument("--mode", choices=["fda", "quick", "deep", "cloud", "exploit", "full-defense", "report"],
                        default="fda", help="Scan mode (default: fda)")
    parser.add_argument("--tasks", metavar="IDS",
                        help="Comma-separated task IDs or group names (e.g. 1.1,2.4 or web,recon)")
    parser.add_argument("--token", metavar="JWT", help="JWT or session token for authenticated tests")
    parser.add_argument("--cookie", metavar="COOKIE", help="Session cookie string for auth tests")
    parser.add_argument("--aws-bucket", metavar="BUCKET", help="Primary S3 bucket to test")
    parser.add_argument("--aws-region", metavar="REGION", default="us-east-1",
                        help="AWS region (default: us-east-1)")
    parser.add_argument("--aws-profile", metavar="PROFILE", help="AWS CLI profile name")
    parser.add_argument("--aws", action="store_true",
                        help="Cloud shortcut (equivalent to --mode cloud)")
    parser.add_argument("--compliance", metavar="STANDARD", default="fda",
                        help="Compliance profile (e.g. fda, hipaa, pci)")
    parser.add_argument("--output-dir", "-o", metavar="DIR",
                        help="Output directory (auto-generated if not specified)")
    parser.add_argument("--report-only", action="store_true",
                        help="Only generate HTML report (use with --output-dir pointing to existing scan)")
    parser.add_argument("--install-deps", action="store_true",
                        help="Install all required tools and exit")
    parser.add_argument("--interactive", "-i", action="store_true",
                        help="Launch interactive mode selector TUI")
    parser.add_argument("--resume", action="store_true",
                        help="Resume scan (skip already completed tasks)")
    parser.add_argument("--full-auto", action="store_true",
                        help="Run complete automated pipeline (full-defense mode)")
    parser.add_argument("--ethics-gate", action="store_true",
                        help="Require factory ethics phrase before scanning")
    parser.add_argument("--pdf", action="store_true",
                        help="Generate PDF report in addition to HTML/JSON")
    parser.add_argument("--api-only", action="store_true",
                        help="Shortcut to run API/web task set only")
    parser.add_argument("-y", "--yes", action="store_true", dest="y",
                        help="Auto-confirm all prompts (non-interactive)")
    parser.add_argument("--no-report", action="store_true",
                        help="Skip HTML report generation at end")

    args = parser.parse_args()

    if args.full_auto:
        args.mode = "full-defense"
        if not args.tasks:
            args.tasks = "all"

    if args.aws and args.mode == "fda":
        args.mode = "cloud"

    if args.api_only and not args.tasks:
        args.tasks = "web"

    banner()

    # Install deps
    if args.install_deps:
        install_deps()
        sys.exit(0)

    # Need target for everything except install-deps
    if not args.target:
        # Interactive mode or error
        if args.interactive or (not sys.stdin.isatty()):
            parser.error("--target (-t) is required")
        # Launch interactive
        custom_tasks = interactive_menu()
        if not args.target:
            args.target = input(f"\n  Target host (e.g. example.com): ").strip()
        if custom_tasks:
            args.tasks = ",".join(custom_tasks)

    if not args.target:
        parser.error("Target (-t) is required")

    # Init global config
    init_config(args)

    # Apply optional auth
    if args.token:
        CFG.token = args.token
        CFG.jwt = args.token
    if args.cookie:
        CFG.session_cookie = args.cookie
    if args.aws_bucket:
        CFG.s3_buckets.append(args.aws_bucket)

    # Auth gate
    if not args.y:
        if args.ethics_gate or args.full_auto:
            ethics_factory_gate()
        else:
            auth_gate()
    else:
        ok("Auto-confirmed (--yes flag set)")

    CFG.start_time = ts()
    info(f"Starting nspect v2.0 | Target: {CFG.target_url} | Mode: {CFG.mode.upper()}")
    info(f"Output directory: {CFG.out_dir}")

    # ── Report-only mode ──────────────────────────────────────────────────────────
    if args.report_only or CFG.mode == "report":
        from report.generator import generate_html_report, generate_pdf_report
        rp = generate_html_report()
        if args.pdf:
            generate_pdf_report(rp)
        sys.exit(0)

    # ── Quick mode ────────────────────────────────────────────────────────────────
    if CFG.mode == "quick":
        from modes.quick import run_quick_scan
        run_quick_scan()

    # ── Cloud mode ────────────────────────────────────────────────────────────────
    elif CFG.mode == "cloud":
        from modes.cloud import run_cloud_audit
        run_cloud_audit()

    # ── Exploit mode ──────────────────────────────────────────────────────────────
    elif CFG.mode == "exploit":
        # Run FDA tasks first to discover vulnerabilities
        if args.tasks:
            task_ids = parse_task_list(args.tasks)
        else:
            task_ids = GROUPS["all"]
        run_fda_tasks(task_ids)
        # Then exploit
        from modes.exploit import run_exploitation
        run_exploitation()

    # ── Full-defense / full-auto mode ───────────────────────────────────────────
    elif CFG.mode == "full-defense":
        from modes.full_defense import run_full_defense
        run_full_defense()

    # ── Deep mode ─────────────────────────────────────────────────────────────────
    elif CFG.mode == "deep":
        from modes.deep import run_deep_pentest
        run_deep_pentest()

    # ── FDA / custom tasks mode ───────────────────────────────────────────────────
    else:
        if args.tasks:
            task_ids = parse_task_list(args.tasks)
        else:
            task_ids = GROUPS["all"]
        run_fda_tasks(task_ids)

    # ── End of scan ───────────────────────────────────────────────────────────────
    CFG.end_time = ts()
    print_summary()

    # Generate HTML report
    if not args.no_report and CFG.results:
        try:
            from report.generator import generate_html_report, generate_pdf_report
            report_path = generate_html_report()
            if args.pdf:
                generate_pdf_report(report_path)
            ok(f"\n  Open report in browser: file://{os.path.abspath(report_path)}")
        except Exception as e:
            err(f"Report generation failed: {e}")

    info(f"Scan complete. Start: {CFG.start_time} | End: {CFG.end_time}")
    sys.exit(0 if CFG.critical_count == 0 and CFG.high_count == 0 else 1)


if __name__ == "__main__":
    main()
