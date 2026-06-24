import datetime
import platform
import socket
from typing import List, Dict, Any

from .models import Finding, Severity
from .checks.ssh import SSHChecker
from .checks.suid import SUIDChecker
from .checks.password import PasswordChecker
from .checks.services import ServiceChecker
from .checks.cron import CronChecker
from .checks.logging_check import LoggingChecker


class Auditor:
    def __init__(self, categories: List[str] = None):
        all_checkers = [
            SSHChecker(),
            SUIDChecker(),
            PasswordChecker(),
            ServiceChecker(),
            CronChecker(),
            LoggingChecker(),
        ]
        if categories:
            cats_lower = [c.lower() for c in categories]
            self.checkers = [c for c in all_checkers if c.category.lower() in cats_lower]
        else:
            self.checkers = all_checkers

    def run(self) -> Dict[str, Any]:
        all_findings: List[Finding] = []

        print("[*] Starting Linux Security Audit")
        print(f"[*] Host: {socket.gethostname()} | OS: {platform.platform()}")
        print(f"[*] Time: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

        for checker in self.checkers:
            print(f"[+] Running: {checker.category}...")
            try:
                findings = checker.run()
                all_findings.extend(findings)
                passed = sum(1 for f in findings if f.passed)
                print(f"    -> {len(findings)} checks | {passed} passed | {len(findings)-passed} flagged")
            except Exception as e:
                print(f"    [!] Checker error: {e}")
                all_findings.append(Finding(
                    check_id="SYS-ERR",
                    title=f"Checker Error: {checker.category}",
                    severity=Severity.WARNING,
                    description=str(e),
                    recommendation="Check permissions or system configuration.",
                    passed=False,
                ))

        summary = self._build_summary(all_findings)
        print(f"\n[*] Audit complete: {summary['total']} findings | "
              f"Critical: {summary['critical']} | Warning: {summary['warning']} | "
              f"Info: {summary['info']} | Pass: {summary['passed']}")

        return {
            "meta": {
                "hostname": socket.gethostname(),
                "platform": platform.platform(),
                "timestamp": datetime.datetime.now().isoformat(),
                "auditor_version": "1.0.0",
            },
            "summary": summary,
            "findings": [f.to_dict() for f in all_findings],
        }

    def _build_summary(self, findings: List[Finding]) -> Dict[str, int]:
        summary = {"critical": 0, "warning": 0, "info": 0, "passed": 0, "total": len(findings)}
        for f in findings:
            if f.passed or f.severity == Severity.PASS:
                summary["passed"] += 1
            elif f.severity == Severity.CRITICAL:
                summary["critical"] += 1
            elif f.severity == Severity.WARNING:
                summary["warning"] += 1
            elif f.severity == Severity.INFO:
                summary["info"] += 1
        return summary
