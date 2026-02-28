"""
nspect - core/utils.py
Shared helpers: colors, logging, subprocess runner, file saver
"""

import os
import sys
import subprocess
import shutil
import time
import json
import re
from pathlib import Path
from datetime import datetime

# ─── ANSI Colors ────────────────────────────────────────────────────────────────
R   = "\033[91m"
G   = "\033[92m"
Y   = "\033[93m"
B   = "\033[94m"
M   = "\033[95m"
C   = "\033[96m"
W   = "\033[97m"
DIM = "\033[2m"
BLD = "\033[1m"
UL  = "\033[4m"
RST = "\033[0m"

# ─── Logging Helpers ────────────────────────────────────────────────────────────
def info(msg):   print(f"{B}[*]{RST} {msg}")
def ok(msg):     print(f"{G}[+]{RST} {msg}")
def warn(msg):   print(f"{Y}[!]{RST} {msg}")
def err(msg):    print(f"{R}[-]{RST} {msg}")
def task_hdr(tid, name, priority=""):
    pal = {"CRITICAL": R, "HIGH": Y, "MEDIUM": C, "LOW": DIM}.get(priority, W)
    p = f" {pal}[{priority}]{RST}" if priority else ""
    print(f"\n{BLD}{M}{'─'*60}{RST}")
    print(f"{BLD}{M} TASK {tid}: {name}{p}{RST}")
    print(f"{BLD}{M}{'─'*60}{RST}")

def banner():
    print(f"""
{M}{BLD}
  ███╗   ██╗███████╗██████╗ ███████╗ ██████╗████████╗
  ████╗  ██║██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝
  ██╔██╗ ██║███████╗██████╔╝█████╗  ██║        ██║   
  ██║╚██╗██║╚════██║██╔═══╝ ██╔══╝  ██║        ██║   
  ██║ ╚████║███████║██║     ███████╗╚██████╗   ██║   
  ╚═╝  ╚═══╝╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   
{RST}{C}  Professional Multi-Mode Pentest Platform v2.0
  FDA Compliance  |  Deep Pentest  |  Cloud Audit  |  Exploit
{DIM}  Built for Kali Linux  —  For authorized testing only{RST}
""")

# ─── Tool / dependency check ────────────────────────────────────────────────────
def check_tool(name):
    return shutil.which(name) is not None

# ─── subprocess runner ──────────────────────────────────────────────────────────
def run(cmd, outfile=None, timeout=300, shell=False, silent=False):
    """
    Run a shell command, stream output, optionally save to file.
    Returns (stdout_str, returncode).
    """
    if not silent:
        info(f"Running: {DIM}{cmd if isinstance(cmd, str) else ' '.join(cmd)}{RST}")
    started = time.time()
    cmd_text = cmd if isinstance(cmd, str) else ' '.join(cmd)
    try:
        proc = subprocess.Popen(
            cmd,
            shell=shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        lines = []
        for line in proc.stdout:
            line = line.rstrip()
            if not silent:
                print(f"  {DIM}{line}{RST}")
            lines.append(line)

        proc.wait(timeout=timeout)
        output = "\n".join(lines)

        if outfile:
            Path(outfile).parent.mkdir(parents=True, exist_ok=True)
            Path(outfile).write_text(output, encoding="utf-8", errors="replace")
            ok(f"Saved → {outfile}")

        try:
            from core.config import CFG
            if getattr(CFG, "report", None):
                CFG.report.add_execution_log(
                    task_id="runtime",
                    command=cmd_text,
                    return_code=proc.returncode,
                    output_file=outfile or "",
                    duration_sec=(time.time() - started),
                )
        except Exception:
            pass

        return output, proc.returncode

    except subprocess.TimeoutExpired:
        proc.kill()
        warn(f"Command timed out after {timeout}s")
        return "", -1
    except FileNotFoundError:
        err(f"Tool not found: {cmd if isinstance(cmd, str) else cmd[0]}")
        return "", -1
    except Exception as e:
        err(f"run() error: {e}")
        return "", -1


def capture_terminal_screenshot(cmd, evidence_dir, task_id):
    """
    Lightweight terminal snapshot artifact (text-based) for evidence trails.
    Returns saved artifact path.
    """
    Path(evidence_dir).mkdir(parents=True, exist_ok=True)
    snap = Path(evidence_dir) / f"{task_id.replace('.', '_')}_terminal_snapshot.txt"
    snap.write_text(
        f"Command Snapshot\n"
        f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Command: {cmd if isinstance(cmd, str) else ' '.join(cmd)}\n",
        encoding="utf-8",
        errors="replace",
    )
    return str(snap)


def parse_output_for_findings(output, task_id):
    """Basic output parser for auto-reporting hooks."""
    findings = []
    if task_id == "1.2":
        for m in re.finditer(r"^(\d+)\/(tcp|udp)\s+open\s+([^\s]+)\s*(.*)$", output, re.MULTILINE):
            port, proto, service, version = m.groups()
            findings.append({
                "title": f"Port {port}/{proto} Open",
                "severity": "MEDIUM",
                "description": f"Service: {service} {version}".strip(),
            })
    return findings


def safe_run_with_evidence(cmd, task_id, cfg=None, evidence=True, timeout=300, shell=True):
    """
    Runs command, saves raw output evidence, creates terminal snapshot,
    parses quick findings, and forwards them to live report engine.
    """
    out, rc = run(cmd, timeout=timeout, shell=shell)
    evidence_files = []

    try:
        from core.config import CFG
        active_cfg = cfg or CFG
    except Exception:
        active_cfg = cfg

    out_dir = getattr(active_cfg, "out_dir", "./nspect_output")
    evidence_dir = Path(out_dir) / "evidence"

    if evidence:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        raw_path = evidence_dir / f"{task_id.replace('.', '_')}_raw.txt"
        raw_path.write_text(out or "", encoding="utf-8", errors="replace")
        evidence_files.append(str(raw_path))

        snapshot_path = capture_terminal_screenshot(cmd, str(evidence_dir), task_id)
        evidence_files.append(snapshot_path)

    parsed = parse_output_for_findings(out or "", task_id)
    reporter = getattr(active_cfg, "report", None)
    if reporter:
        for finding in parsed:
            reporter.add_finding(
                task_id=task_id,
                title=finding["title"],
                severity=finding["severity"],
                description=finding["description"],
                evidence_files=evidence_files,
            )

    return out, rc, evidence_files

# ─── Quick curl wrapper ─────────────────────────────────────────────────────────
def curl(url, extra_args=None, outfile=None, timeout=30, silent=False):
    args = ["curl", "-sk", "--max-time", str(timeout), url]
    if extra_args:
        args += extra_args
    return run(args, outfile=outfile, timeout=timeout + 5, silent=silent)

# ─── File save ──────────────────────────────────────────────────────────────────
def save(content, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(str(content), encoding="utf-8", errors="replace")

def append_save(content, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", errors="replace") as f:
        f.write(str(content) + "\n")

# ─── JWT extractor ─────────────────────────────────────────────────────────────
JWT_RE = re.compile(r'(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)')

def extract_jwt(text):
    return JWT_RE.findall(text)

# ─── URL helpers ────────────────────────────────────────────────────────────────
def ensure_scheme(target):
    if not target.startswith(("http://", "https://")):
        return "https://" + target
    return target

def strip_scheme(target):
    return re.sub(r'^https?://', '', target).rstrip('/')

# ─── Progress bar ───────────────────────────────────────────────────────────────
def progress(done, total, label=""):
    pct = int((done / total) * 40)
    bar = f"{G}{'█'*pct}{DIM}{'░'*(40-pct)}{RST}"
    tag = f"{Y}{label}{RST}" if label else ""
    sys.stdout.write(f"\r  [{bar}] {done}/{total} {tag}   ")
    sys.stdout.flush()
    if done == total:
        print()

# ─── Confirm prompt ─────────────────────────────────────────────────────────────
def confirm(prompt, auto=False):
    if auto:
        return True
    resp = input(f"{Y}[?]{RST} {prompt} [y/N] ").strip().lower()
    return resp in ("y", "yes")

# ─── Auth gate ──────────────────────────────────────────────────────────────────
def auth_gate():
    print(f"\n{R}{BLD}  !! AUTHORIZATION REQUIRED !!{RST}")
    print(f"{Y}  This tool performs active security testing.")
    print(f"  Only use against targets you have WRITTEN permission to test.{RST}")
    print(f"\n  Type exactly:  {BLD}YES I HAVE PERMISSION{RST}\n")
    resp = input("  > ").strip()
    if resp != "YES I HAVE PERMISSION":
        err("Authorization not confirmed. Exiting.")
        sys.exit(1)
    ok("Authorization confirmed. Proceeding.\n")

def world_safety_gate():
    """v2.5 enhanced ethics gate — required for exploit/full_defense modes."""
    print(f"""
{R}{BLD}╔{'='*62}╗
║  ⚠️  WORLD SAFETY PROTOCOL ACTIVATED{' '*28}║
║  This tool PROTECTS innocent users from attackers.          ║
║  Type EXACTLY: \"I PROTECT THE WORLD\" to continue           ║
║{' '*62}║
╠{'='*62}╣
║  LEGAL:  Only test systems you own or have written permission║
║  ETHICAL: Report ALL findings to owners immediately          ║
║  RESPONSIBLE: Never exploit beyond testing scope             ║
╚{'='*62}╝{RST}
""")
    resp = input("> ").strip().upper()
    if resp != "I PROTECT THE WORLD":
        print(f"{R}Access denied. Stay ethical.{RST}")
        sys.exit(1)
    ok("World Safety Protocol confirmed. Proceeding.\n")


def ethics_factory_gate():
    """Factory ethics gate for full-auto scans."""
    print(f"""
{C}{BLD}🌍 NSPECT v4.0 FACTORY MODE ACTIVATED{RST}
This tool PROTECTS applications by finding vulnerabilities for remediation.

Type exactly: {BLD}I PROTECT THE WORLD WITH NSPECT{RST}
""")
    resp = input("> ").strip().upper()
    if resp != "I PROTECT THE WORLD WITH NSPECT":
        err("Stay ethical. Protect only.")
        sys.exit(1)
    ok("Ethics gate confirmed. Proceeding.")
# ─── Timestamp ──────────────────────────────────────────────────────────────────
def ts():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_file():
    return datetime.now().strftime("%Y%m%d_%H%M%S")
