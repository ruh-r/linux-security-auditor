import os
import stat
import re
from typing import List
from . import BaseChecker
from ..models import Finding, Severity

CRON_DIRS = [
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
]

CRON_FILES = ["/etc/crontab", "/etc/anacrontab"]
USER_CRON_DIR = "/var/spool/cron/crontabs"


class CronChecker(BaseChecker):
    category = "Cron Jobs"

    def run(self) -> List[Finding]:
        findings = []
        findings.extend(self._check_cron_permissions())
        findings.extend(self._check_cron_content())
        findings.extend(self._check_at_cron_access())
        return findings

    def _check_cron_permissions(self) -> List[Finding]:
        findings = []
        bad_perms = []

        targets = CRON_FILES + CRON_DIRS + [USER_CRON_DIR]
        for path in targets:
            if not os.path.exists(path):
                continue
            try:
                st = os.stat(path)
                mode = st.st_mode
                uid = st.st_uid
                gid = st.st_gid

                # Should be owned by root (uid 0)
                if uid != 0:
                    bad_perms.append(f"{path}: not owned by root (uid={uid})")

                # Should not be world-readable/writable
                if mode & (stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH):
                    bad_perms.append(f"{path}: world-accessible permissions ({oct(mode)[-3:]})")

                # Group-writable check
                if mode & stat.S_IWGRP:
                    bad_perms.append(f"{path}: group-writable ({oct(mode)[-3:]})")
            except PermissionError:
                pass

        if bad_perms:
            findings.append(Finding(
                check_id="CRN-001",
                title="Insecure Cron Directory/File Permissions",
                severity=Severity.CRITICAL,
                description=f"{len(bad_perms)} cron path(s) have insecure ownership or permissions.",
                recommendation="Set: chown root:root <path> && chmod og-rwx <path>",
                detail="\n".join(bad_perms),
                cis_reference="CIS 5.1.2",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="CRN-001",
                title="Cron Permissions OK",
                severity=Severity.PASS,
                description="All cron directories and files have secure ownership and permissions.",
                recommendation="",
                cis_reference="CIS 5.1.2",
                passed=True,
            ))

        return findings

    def _check_cron_content(self) -> List[Finding]:
        findings = []
        suspicious_patterns = [
            (r"curl\s+.*\|\s*(ba)?sh", "Remote code execution via curl pipe"),
            (r"wget\s+.*\|\s*(ba)?sh", "Remote code execution via wget pipe"),
            (r"base64\s+--decode", "Base64 decode in cron (possible obfuscation)"),
            (r"python.*-c\s+['\"]import", "Python one-liner execution"),
            (r"nc\s+-[elp]", "Netcat listener/reverse shell"),
            (r"bash\s+-i\s*>&", "Interactive reverse bash shell"),
            (r"/tmp/", "Script executed from /tmp (suspicious location)"),
            (r"/dev/shm/", "Script executed from /dev/shm (suspicious)"),
            (r"chmod\s+[0-9]*7[0-9]*\s+", "chmod giving execute bit in cron"),
        ]

        all_suspicious = []
        checked_files = []

        # Collect all cron files
        cron_files_to_check = list(CRON_FILES)
        for d in CRON_DIRS:
            if os.path.isdir(d):
                for fname in os.listdir(d):
                    fpath = os.path.join(d, fname)
                    if os.path.isfile(fpath):
                        cron_files_to_check.append(fpath)

        # User crontabs
        if os.path.isdir(USER_CRON_DIR):
            try:
                for fname in os.listdir(USER_CRON_DIR):
                    cron_files_to_check.append(os.path.join(USER_CRON_DIR, fname))
            except PermissionError:
                pass

        for fpath in cron_files_to_check:
            content = self._read_file(fpath)
            if content is None:
                continue
            checked_files.append(fpath)
            for lineno, line in enumerate(content.splitlines(), 1):
                line_stripped = line.strip()
                if not line_stripped or line_stripped.startswith("#"):
                    continue
                for pattern, desc in suspicious_patterns:
                    if re.search(pattern, line_stripped, re.IGNORECASE):
                        all_suspicious.append(f"{fpath}:{lineno}: [{desc}] {line_stripped[:100]}")

        if all_suspicious:
            findings.append(Finding(
                check_id="CRN-002",
                title="Suspicious Cron Job Patterns",
                severity=Severity.CRITICAL,
                description=f"{len(all_suspicious)} suspicious pattern(s) found in cron jobs.",
                recommendation="Review each flagged cron entry immediately. Remove or isolate if unauthorized.",
                detail="\n".join(all_suspicious),
                cis_reference="CIS 5.1",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="CRN-002",
                title="No Suspicious Cron Job Patterns",
                severity=Severity.PASS,
                description=f"Scanned {len(checked_files)} cron file(s); no suspicious patterns detected.",
                recommendation="",
                detail=f"Files checked: {', '.join(checked_files)}",
                cis_reference="CIS 5.1",
                passed=True,
            ))

        # Inventory all non-comment cron entries
        cron_inventory = []
        for fpath in cron_files_to_check:
            content = self._read_file(fpath)
            if content is None:
                continue
            for line in content.splitlines():
                line = line.strip()
                if line and not line.startswith("#") and len(line) > 5:
                    cron_inventory.append(f"{fpath}: {line[:120]}")

        findings.append(Finding(
            check_id="CRN-003",
            title="Cron Job Inventory",
            severity=Severity.INFO,
            description=f"{len(cron_inventory)} active cron entries found. Review periodically.",
            recommendation="Remove any cron job that is no longer needed.",
            detail="\n".join(cron_inventory),
            cis_reference="CIS 5.1",
            passed=False,
        ))

        return findings

    def _check_at_cron_access(self) -> List[Finding]:
        findings = []

        at_allow = os.path.exists("/etc/at.allow")
        at_deny = os.path.exists("/etc/at.deny")
        cron_allow = os.path.exists("/etc/cron.allow")
        cron_deny = os.path.exists("/etc/cron.deny")

        # Best practice: use .allow file (whitelist) rather than .deny (blacklist)
        issues = []
        if not cron_allow:
            if cron_deny:
                issues.append("cron.allow absent; cron.deny in use — less restrictive (blacklist model)")
            else:
                issues.append("Neither /etc/cron.allow nor /etc/cron.deny exists — all users can use cron")

        if not at_allow:
            if at_deny:
                issues.append("at.allow absent; at.deny in use — less restrictive (blacklist model)")
            else:
                issues.append("Neither /etc/at.allow nor /etc/at.deny exists — all users can use at")

        if issues:
            findings.append(Finding(
                check_id="CRN-004",
                title="Cron/At Access Control Insufficient",
                severity=Severity.WARNING,
                description="Cron/at access is not restricted to allowed users via allow-lists.",
                recommendation=(
                    "Create /etc/cron.allow with only permitted users. "
                    "Ensure /etc/cron.deny does not exist if cron.allow is present."
                ),
                detail="\n".join(issues),
                cis_reference="CIS 5.1.8",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="CRN-004",
                title="Cron/At Access Control Configured",
                severity=Severity.PASS,
                description="cron.allow and/or at.allow files exist, restricting cron/at access.",
                recommendation="",
                cis_reference="CIS 5.1.8",
                passed=True,
            ))

        return findings
