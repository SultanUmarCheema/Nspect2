"""
nspect - core/reporter.py
Real-time live reporting engine (singleton).
"""

import json
import os
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path


class LiveReport:
    """Singleton-style live report collector with JSON + HTML auto-refresh."""

    _instance = None

    def __init__(self, scan_id: str, out_dir: str = "", target: str = ""):
        self.scan_id = scan_id
        self.target = target or "unknown-target"
        self.out_dir = out_dir or os.path.join("output", scan_id)
        self.findings = []
        self.execution_log = []
        self.severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        self.evidence_dir = os.path.join(self.out_dir, "evidence")
        self.json_path = os.path.join(self.out_dir, "report.json")
        self.html_path = os.path.join(self.out_dir, "report_live.html")

        Path(self.out_dir).mkdir(parents=True, exist_ok=True)
        Path(self.evidence_dir).mkdir(parents=True, exist_ok=True)
        self.save_json()
        self.regenerate_html()

    @classmethod
    def initialize(cls, scan_id: str, out_dir: str = "", target: str = ""):
        cls._instance = cls(scan_id=scan_id, out_dir=out_dir, target=target)
        return cls._instance

    @classmethod
    def get(cls):
        return cls._instance

    def calculate_cvss(self, severity: str) -> float:
        mapping = {
            "CRITICAL": 9.8,
            "HIGH": 8.2,
            "MEDIUM": 6.5,
            "LOW": 3.8,
        }
        return mapping.get((severity or "").upper(), 0.0)

    def add_finding(self, task_id, title, severity, description, evidence_files, poc_proof=None):
        """Auto-add finding to JSON and regenerate live HTML."""
        sev = (severity or "MEDIUM").upper()
        if sev not in self.severity_counts:
            self.severity_counts[sev] = 0

        finding = {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "task_id": task_id,
            "title": title,
            "severity": sev,
            "description": description,
            "evidence": evidence_files or [],
            "poc_proof": poc_proof,
            "cvss_score": self.calculate_cvss(sev),
        }
        self.findings.append(finding)
        self.severity_counts[sev] = self.severity_counts.get(sev, 0) + 1
        self.save_json()
        self.regenerate_html()

    def add_task_result(self, task_id, status, findings, severity="INFO", evidence_files=None):
        """Auto-create finding entries from task-level status updates."""
        evidence_files = evidence_files or []
        status_u = (status or "").upper()
        if status_u == "FAIL":
            self.add_finding(
                task_id=task_id,
                title=f"Task {task_id} failed",
                severity=severity or "HIGH",
                description=findings or "Task reported a failing security condition",
                evidence_files=evidence_files,
            )
        elif status_u in ("PARTIAL", "ERROR"):
            self.add_finding(
                task_id=task_id,
                title=f"Task {task_id} requires review",
                severity="MEDIUM",
                description=findings or f"Task status: {status_u}",
                evidence_files=evidence_files,
            )

    def add_execution_log(self, task_id, command, return_code, output_file="", duration_sec=0.0):
        """Append command execution event for live task execution log."""
        self.execution_log.append({
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "task_id": task_id,
            "command": command,
            "return_code": return_code,
            "duration_sec": round(duration_sec, 3),
            "output_file": output_file,
        })
        if len(self.execution_log) > 1000:
            self.execution_log = self.execution_log[-1000:]
        self.save_json()
        self.regenerate_html()

    def save_json(self):
        payload = {
            "scan_id": self.scan_id,
            "target": self.target,
            "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": self.findings,
            "task_execution_log": self.execution_log,
            "report_files": {
                "json": self.json_path,
                "html_live": self.html_path,
            },
        }
        Path(self.out_dir).mkdir(parents=True, exist_ok=True)
        with open(self.json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    def regenerate_html(self):
        cards = "".join(
            [
                f"<div class='card {sev.lower()}'><h3>{sev}</h3><p>{self.severity_counts.get(sev, 0)}</p></div>"
                for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            ]
        )

        rows = []
        for finding in self.findings:
            ev = "<br>".join(finding.get("evidence", [])) if finding.get("evidence") else "-"
            rows.append(
                "<tr>"
                f"<td>{finding.get('time', '')}</td>"
                f"<td>{finding.get('task_id', '')}</td>"
                f"<td>{finding.get('title', '')}</td>"
                f"<td><span class='sev {finding.get('severity', '').lower()}'>{finding.get('severity', '')}</span></td>"
                f"<td>{finding.get('cvss_score', 0.0)}</td>"
                f"<td>{finding.get('description', '')}</td>"
                f"<td>{ev}</td>"
                "</tr>"
            )

        exec_rows = []
        for event in self.execution_log[-150:]:
            exec_rows.append(
                "<tr>"
                f"<td>{event.get('time', '')}</td>"
                f"<td>{event.get('task_id', '')}</td>"
                f"<td>{event.get('return_code', '')}</td>"
                f"<td>{event.get('duration_sec', 0.0)}</td>"
                f"<td>{event.get('command', '')}</td>"
                f"<td>{event.get('output_file', '-')}</td>"
                "</tr>"
            )

        html = f"""<!doctype html>
<html>
<head>
  <meta charset=\"utf-8\" />
  <meta http-equiv=\"refresh\" content=\"10\" />
  <title>NSPECT Live Report — {self.target}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }}
    h1, h2 {{ margin-bottom: 8px; }}
    .muted {{ color: #94a3b8; margin-bottom: 20px; }}
    .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 16px 0 20px; }}
    .card {{ border-radius: 8px; padding: 12px; background: #1e293b; border: 1px solid #334155; }}
    .critical {{ border-left: 5px solid #dc2626; }}
    .high {{ border-left: 5px solid #ea580c; }}
    .medium {{ border-left: 5px solid #d97706; }}
    .low {{ border-left: 5px solid #16a34a; }}
    table {{ width: 100%; border-collapse: collapse; background: #111827; }}
    th, td {{ border: 1px solid #334155; padding: 8px; text-align: left; vertical-align: top; }}
    th {{ background: #1f2937; }}
    .sev {{ padding: 2px 7px; border-radius: 5px; font-weight: bold; color: #fff; }}
    .sev.critical {{ background: #dc2626; }}
    .sev.high {{ background: #ea580c; }}
    .sev.medium {{ background: #d97706; }}
    .sev.low {{ background: #16a34a; }}
  </style>
</head>
<body>
  <h1>NSPECT Live Auto-Report</h1>
  <div class=\"muted\">Target: {self.target} | Scan ID: {self.scan_id} | Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
  <h2>Findings Dashboard</h2>
  <div class=\"cards\">{cards}</div>
  <h2>Vulnerability Details</h2>
  <table>
    <thead>
      <tr><th>Time</th><th>Task</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Description</th><th>Evidence</th></tr>
    </thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
  <h2 style=\"margin-top:24px\">Task Execution Log (Live)</h2>
  <table>
    <thead>
      <tr><th>Time</th><th>Task</th><th>RC</th><th>Duration(s)</th><th>Command</th><th>Output Artifact</th></tr>
    </thead>
    <tbody>{''.join(exec_rows)}</tbody>
  </table>
</body>
</html>
"""
        with open(self.html_path, "w", encoding="utf-8") as f:
            f.write(html)

    def export_pdf(self, pdf_path: str = ""):
        """Optional HTML→PDF export using WeasyPrint."""
        out_pdf = pdf_path or os.path.join(self.out_dir, "report_live.pdf")
        try:
            import importlib
            weasyprint_mod = importlib.import_module("weasyprint")
            weasyprint_mod.HTML(filename=self.html_path).write_pdf(out_pdf)
            return out_pdf
        except Exception:
            return ""

    def parse_nmap_xml(self, xml_path: str):
        """Parse nmap XML and return open port dictionaries."""
        ports = []
        if not os.path.exists(xml_path):
            return ports
        try:
            root = ET.parse(xml_path).getroot()
            for host in root.findall("host"):
                ports_el = host.find("ports")
                if ports_el is None:
                    continue
                for p in ports_el.findall("port"):
                    state = p.find("state")
                    if state is None or state.attrib.get("state") != "open":
                        continue
                    svc = p.find("service")
                    ports.append({
                        "port": p.attrib.get("portid", "?"),
                        "protocol": p.attrib.get("protocol", "tcp"),
                        "service": (svc.attrib.get("name") if svc is not None else "unknown"),
                        "version": (svc.attrib.get("version") if svc is not None else ""),
                    })
        except Exception:
            return []
        return ports

    def nmap_result(self, ports, task_id="1.2", extra_evidence=None):
        """Adds nmap open ports as live findings."""
        extra_evidence = extra_evidence or []
        for port in ports:
            service = port.get("service", "unknown")
            version = port.get("version", "")
            desc = f"{service} {f'v{version}' if version else ''}".strip()
            self.add_finding(
                task_id=task_id,
                title=f"Port {port.get('port', '?')}/{port.get('protocol','tcp')} Open",
                severity="MEDIUM",
                description=desc,
                evidence_files=extra_evidence,
            )


def init_live_report(scan_id: str, out_dir: str = "", target: str = "") -> LiveReport:
    return LiveReport.initialize(scan_id=scan_id, out_dir=out_dir, target=target)


def get_live_report():
    return LiveReport.get()
