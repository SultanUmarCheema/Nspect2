"""
nspect - core/config.py
Global runtime state shared across all modules
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any


@dataclass
class NspectConfig:
    # Target info
    target: str = ""
    target_url: str = ""
    target_host: str = ""
    target_ip: str = ""

    # AWS context
    aws_bucket: str = ""
    aws_region: str = "us-east-1"
    aws_role: str = ""
    aws_profile: str = ""

    # Auth tokens (discovered during run)
    token: str = ""
    session_cookie: str = ""
    jwt: str = ""

    # Output
    out_dir: str = "./nspect_output"
    mode: str = "fda"
    auto_yes: bool = False
    silent: bool = False
    resume: bool = False

    # Task results: task_id → {status, findings, severity, cvss}
    results: Dict = field(default_factory=dict)

    # Discovered assets
    subdomains: List[str] = field(default_factory=list)
    open_ports: Dict = field(default_factory=dict)     # host → [ports]
    endpoints: List[str] = field(default_factory=list)
    s3_buckets: List[str] = field(default_factory=list)
    iam_role: str = ""
    imds_creds: Dict = field(default_factory=dict)    # {AccessKeyId, SecretAccessKey, Token}
    jwt_tokens: List[str] = field(default_factory=list)

    # Severity counters (for summary)
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    # v2.5 — OWASP / API / Compliance tracking
    owasp_results: Dict = field(default_factory=dict)    # A01-A10
    api_results: Dict = field(default_factory=dict)      # API.1-API.10
    waf_info: Dict = field(default_factory=dict)         # WAF detection data
    rate_limit_info: Dict = field(default_factory=dict)  # Rate limit test data
    lockout_info: Dict = field(default_factory=dict)     # Lockout test data
    cloud_provider: str = "aws"                          # aws / gcp / azure
    gcp_project: str = ""
    azure_subscription: str = ""
    sbom: List[str] = field(default_factory=list)        # Software BOM
    cve_findings: List[Dict] = field(default_factory=list)
    compliance_mode: str = ""                            # fda / pci / hipaa
    scan_profile: str = "full"                           # quick / full / stealth

    # Timing
    start_time: str = ""
    end_time: str = ""

    # Live auto-report engine (initialized in init_config)
    report: Optional[Any] = None


# ─── Global singleton ────────────────────────────────────────────────────────────
CFG = NspectConfig()


def init_config(args):
    """Initialize CFG from argparse Namespace"""
    from core.utils import ensure_scheme, strip_scheme, ts_file
    from core.reporter import init_live_report
    import os

    CFG.target = args.target
    CFG.target_url = ensure_scheme(args.target)
    CFG.target_host = strip_scheme(args.target)
    CFG.aws_bucket = getattr(args, "aws_bucket", "") or ""
    CFG.aws_region = getattr(args, "aws_region", "us-east-1") or "us-east-1"
    CFG.aws_profile = getattr(args, "aws_profile", "") or ""
    CFG.mode = getattr(args, "mode", "fda") or "fda"
    CFG.auto_yes = getattr(args, "y", False)
    CFG.resume = getattr(args, "resume", False)
    CFG.cloud_provider = getattr(args, "cloud_provider", "aws") or "aws"
    CFG.gcp_project = getattr(args, "gcp_project", "") or ""
    CFG.azure_subscription = getattr(args, "azure_subscription", "") or ""
    CFG.compliance_mode = getattr(args, "compliance", "") or ""
    CFG.out_dir = getattr(args, "output_dir", None) or f"nspect_{CFG.target_host}_{ts_file()}"
    CFG.token = getattr(args, "token", "") or ""
    CFG.session_cookie = getattr(args, "cookie", "") or ""
    CFG.jwt = getattr(args, "jwt", "") or ""
    CFG.silent = getattr(args, "silent", False)
    os.makedirs(CFG.out_dir, exist_ok=True)

    # Initialize live reporting engine singleton
    scan_id = os.path.basename(os.path.normpath(CFG.out_dir)) or ts_file()
    CFG.report = init_live_report(scan_id=scan_id, out_dir=CFG.out_dir, target=CFG.target_host)


def mark(task_id: str, status: str, findings: str = "", severity: str = "INFO",
         cvss: float = 0.0, evidence: str = ""):
    """Record a task result into global CFG.results"""
    CFG.results[task_id] = {
        "status": status,          # PASS / FAIL / PARTIAL / SKIP / ERROR
        "findings": findings,
        "severity": severity,      # CRITICAL / HIGH / MEDIUM / LOW / INFO
        "cvss": cvss,
        "evidence": evidence,
    }
    # Update counters
    if status == "FAIL":
        sev = severity.upper()
        if sev == "CRITICAL":  CFG.critical_count += 1
        elif sev == "HIGH":    CFG.high_count += 1
        elif sev == "MEDIUM":  CFG.medium_count += 1
        elif sev == "LOW":     CFG.low_count += 1
        else:                  CFG.info_count += 1

    # Live auto-reporting hook (task-level)
    if CFG.report:
        evidence_files = [evidence] if evidence else []
        CFG.report.add_task_result(
            task_id=task_id,
            status=status,
            findings=findings,
            severity=severity,
            evidence_files=evidence_files,
        )


def task_dir(task_id: str) -> str:
    """Return and create the output subdirectory for a task"""
    import os
    d = os.path.join(CFG.out_dir, f"task_{task_id.replace('.', '_')}")
    os.makedirs(d, exist_ok=True)
    return d


def already_done(task_id: str) -> bool:
    """Return True if task was already completed and --resume is set"""
    if not CFG.resume:
        return False
    return task_id in CFG.results and CFG.results[task_id]["status"] not in ("ERROR", "SKIP")
