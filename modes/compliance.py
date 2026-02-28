"""
nspect v2.5 — modes/compliance.py
Multi-framework compliance scan: FDA 21 CFR Part 11, PCI-DSS, HIPAA.
Runs the relevant FDA tasks and maps findings to regulatory controls.
"""

from core.config import CFG, mark
from core.utils  import info, ok, warn, err, task_hdr, banner


# ── FDA 21 CFR Part 11 control mapping ─────────────────────────────────────
FDA_CONTROLS = {
    "R-01": {"name": "Audit Trail",          "tasks": ["1.8", "4.3"]},
    "R-02": {"name": "Access Controls",      "tasks": ["1.5", "2.2", "4.6"]},
    "R-03": {"name": "Authentication",       "tasks": ["1.5", "1.7", "API.2"]},
    "R-04": {"name": "TLS / Encryption",     "tasks": ["1.3", "3.4"]},
    "R-05": {"name": "Input Validation",     "tasks": ["2.4", "2.5", "2.6"]},
    "R-06": {"name": "Session Management",   "tasks": ["1.8"]},
    "R-07": {"name": "Data Integrity",       "tasks": ["3.4", "3.5"]},
    "R-08": {"name": "Change Control",       "tasks": ["5.2", "5.3"]},
    "DF-01": {"name": "PHI Disclosure",      "tasks": ["3.5", "API.3"]},
    "DF-02": {"name": "Storage Security",    "tasks": ["3.2", "3.6"]},
    "DF-03": {"name": "Transmission Security","tasks": ["1.3", "3.4"]},
    "DF-04": {"name": "User Authorization",  "tasks": ["2.1", "2.2", "API.5"]},
    "DF-05": {"name": "Incident Logging",    "tasks": ["4.3"]},
    "DF-06": {"name": "Vulnerability Mgmt",  "tasks": ["5.3", "VS.1", "VS.2"]},
}

# ── PCI-DSS Requirements mapping ───────────────────────────────────────────
PCI_CONTROLS = {
    "PCI-1":  {"name": "Network Security Controls", "tasks": ["1.2", "4.1"]},
    "PCI-2":  {"name": "Secure Configurations",     "tasks": ["API.8", "VS.2"]},
    "PCI-3":  {"name": "Protect Account Data",      "tasks": ["3.5", "3.4"]},
    "PCI-4":  {"name": "Protect Cardholder Data",   "tasks": ["1.3", "3.4"]},
    "PCI-5":  {"name": "Protect from Malware",      "tasks": ["VS.1", "5.2"]},
    "PCI-6":  {"name": "Secure Development",        "tasks": ["5.1", "5.2", "VS.5"]},
    "PCI-7":  {"name": "Restrict Access",           "tasks": ["2.2", "4.6"]},
    "PCI-8":  {"name": "Identify & Authenticate",   "tasks": ["1.5", "1.7", "API.2"]},
    "PCI-9":  {"name": "Restrict Physical Access",  "tasks": ["4.4"]},
    "PCI-10": {"name": "Log & Monitor",             "tasks": ["4.3"]},
    "PCI-11": {"name": "Test Security Systems",     "tasks": ["VS.1", "VS.2", "VS.3"]},
    "PCI-12": {"name": "InfoSec Policy",            "tasks": ["5.1", "5.4"]},
}

# ── HIPAA Security Rule mapping ────────────────────────────────────────────
HIPAA_CONTROLS = {
    "HIPAA-AC":  {"name": "Access Controls",   "tasks": ["2.2", "4.6", "API.5"]},
    "HIPAA-AU":  {"name": "Audit Controls",    "tasks": ["4.3", "1.8"]},
    "HIPAA-IA":  {"name": "Integrity Auth",    "tasks": ["1.3", "3.4"]},
    "HIPAA-phy": {"name": "PHI Protection",    "tasks": ["3.5", "API.3"]},
    "HIPAA-TX":  {"name": "Transmission Sec",  "tasks": ["1.3", "3.4"]},
    "HIPAA-EM":  {"name": "Emergency Access",  "tasks": ["4.2"]},
    "HIPAA-ST":  {"name": "Data Storage",      "tasks": ["3.2", "3.6"]},
    "HIPAA-WK":  {"name": "Workforce Security","tasks": ["5.1", "4.4"]},
}


def _build_compliance_table(controls: dict) -> list:
    """Map task results to compliance controls."""
    table = []
    for ctrl_id, meta in controls.items():
        task_statuses = []
        for tid in meta["tasks"]:
            r = CFG.results.get(tid, {})
            task_statuses.append(r.get("status", "NOT_RUN"))
        overall = "PASS"
        if all(s == "NOT_RUN" for s in task_statuses):
            overall = "NOT_TESTED"
        elif any(s == "FAIL" for s in task_statuses):
            overall = "FAIL"
        elif any(s in ("PARTIAL", "ERROR") for s in task_statuses):
            overall = "PARTIAL"
        table.append({
            "control": ctrl_id,
            "name": meta["name"],
            "tasks": meta["tasks"],
            "statuses": task_statuses,
            "result": overall,
        })
    return table


def _print_compliance_summary(framework: str, table: list):
    passed = sum(1 for r in table if r["result"] == "PASS")
    failed = sum(1 for r in table if r["result"] == "FAIL")
    partial = sum(1 for r in table if r["result"] in ("PARTIAL", "NOT_TESTED"))
    total = len(table)

    from core.utils import G, R, Y, BLD, RST, C
    print(f"\n{BLD}{C}{'─'*60}{RST}")
    print(f"{BLD}  {framework} Compliance Summary{RST}")
    print(f"{BLD}{C}{'─'*60}{RST}")
    for row in table:
        icon = f"{G}✓{RST}" if row["result"] == "PASS" else \
               f"{R}✗{RST}" if row["result"] == "FAIL" else \
               f"{Y}~{RST}"
        print(f"  {icon} [{row['control']}] {row['name']} → {row['result']}")
    print(f"\n  Score: {G}{passed}{RST}/{total} controls passed  "
          f"{R}{failed}{RST} failed  {Y}{partial}{RST} not tested\n")


def run_compliance_scan():
    """
    Run tasks mapped to the selected compliance framework (FDA / PCI / HIPAA)
    then produce a compliance gap analysis.
    """
    from tasks.recon   import RECON_TASKS
    from tasks.web     import WEB_TASKS
    from tasks.data    import DATA_TASKS
    from tasks.infra   import INFRA_TASKS
    from tasks.devsec  import DEVSEC_TASKS
    from tasks.api     import API_TASKS
    from tasks.vulnscan import VULN_TASKS
    from core.utils    import world_safety_gate, auth_gate, progress
    from core.config   import init_config
    import os

    banner()
    auth_gate()

    framework = CFG.compliance_mode.upper() if CFG.compliance_mode else "FDA"
    info(f"Compliance mode: {framework}")

    # Pick the task set for this framework
    if framework == "PCI":
        control_map = PCI_CONTROLS
        task_ids = sorted(set(
            t for meta in PCI_CONTROLS.values() for t in meta["tasks"]
        ))
    elif framework == "HIPAA":
        control_map = HIPAA_CONTROLS
        task_ids = sorted(set(
            t for meta in HIPAA_CONTROLS.values() for t in meta["tasks"]
        ))
    else:
        framework = "FDA"
        control_map = FDA_CONTROLS
        task_ids = sorted(set(
            t for meta in FDA_CONTROLS.values() for t in meta["tasks"]
        ))

    all_tasks = {**RECON_TASKS, **WEB_TASKS, **DATA_TASKS,
                 **INFRA_TASKS, **DEVSEC_TASKS, **API_TASKS,
                 **VULN_TASKS}

    info(f"Running {len(task_ids)} tasks mapped to {framework} controls …\n")
    for i, tid in enumerate(task_ids):
        progress(i, len(task_ids), tid)
        fn = all_tasks.get(tid)
        if fn:
            try:
                fn()
            except Exception as e:
                err(f"Task {tid} error: {e}")
                mark(tid, "ERROR", str(e))
        else:
            info(f"  Task {tid} not found in registry — skipping")

    progress(len(task_ids), len(task_ids), "Done")
    print()

    # Build and print compliance table
    table = _build_compliance_table(control_map)
    _print_compliance_summary(framework, table)

    # Save compliance report data to CFG for report generator
    CFG.results["_compliance_table"] = {
        "framework": framework,
        "status": "DONE",
        "findings": str(table),
        "severity": "INFO",
        "cvss": 0.0,
        "evidence": "",
    }

    # Generate report
    from report.generator import generate_html_report
    report_path = generate_html_report()
    ok(f"Compliance report: {report_path}")
    return report_path
