import os
import re
import stat
from typing import List
from . import BaseChecker
from ..models import Finding, Severity


class LoggingChecker(BaseChecker):
    category = "Logging & Auditing"

    def run(self) -> List[Finding]:
        findings = []
        findings.extend(self._check_rsyslog())
        findings.extend(self._check_auditd())
        findings.extend(self._check_journald())
        findings.extend(self._check_log_permissions())
        findings.extend(self._check_logrotate())
        return findings

    def _check_rsyslog(self) -> List[Finding]:
        findings = []

        # Check if rsyslog/syslog is running
        syslog_running = self._run_command(
            "systemctl is-active rsyslog syslog 2>/dev/null | grep -m1 active"
        )
        if not syslog_running:
            syslog_running = self._run_command("pgrep -x rsyslogd syslogd 2>/dev/null")

        if syslog_running:
            findings.append(Finding(
                check_id="LOG-001",
                title="Syslog Daemon Running",
                severity=Severity.PASS,
                description="rsyslog or syslog daemon is active.",
                recommendation="",
                detail=f"Status: {syslog_running}",
                cis_reference="CIS 4.2.1",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-001",
                title="Syslog Daemon Not Running",
                severity=Severity.CRITICAL,
                description="No syslog daemon (rsyslog/syslog) appears to be running. System events may not be logged.",
                recommendation="systemctl enable --now rsyslog",
                cis_reference="CIS 4.2.1",
                passed=False,
            ))

        # Check rsyslog config for remote logging
        rsyslog_conf = self._read_file("/etc/rsyslog.conf") or ""
        rsyslog_d = ""
        if os.path.isdir("/etc/rsyslog.d"):
            for fname in os.listdir("/etc/rsyslog.d"):
                content = self._read_file(f"/etc/rsyslog.d/{fname}")
                if content:
                    rsyslog_d += content

        combined = rsyslog_conf + rsyslog_d
        has_remote = bool(re.search(r"@@?[a-zA-Z0-9\.\-]+", combined))

        findings.append(Finding(
            check_id="LOG-002",
            title="Remote Syslog Forwarding",
            severity=Severity.INFO if not has_remote else Severity.PASS,
            description=(
                "Remote syslog forwarding is configured." if has_remote
                else "No remote syslog server configured. Logs exist only on this host."
            ),
            recommendation=(
                "" if has_remote
                else "Consider forwarding logs to a remote SIEM/log server for integrity and centralization."
            ),
            cis_reference="CIS 4.2.1.4",
            passed=has_remote,
        ))

        return findings

    def _check_auditd(self) -> List[Finding]:
        findings = []

        auditd_active = self._run_command("systemctl is-active auditd 2>/dev/null")
        if auditd_active and "active" in auditd_active:
            findings.append(Finding(
                check_id="LOG-003",
                title="Auditd Running",
                severity=Severity.PASS,
                description="auditd (Linux Audit Daemon) is active.",
                recommendation="",
                cis_reference="CIS 4.1.1",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-003",
                title="Auditd Not Running",
                severity=Severity.WARNING,
                description="auditd is not active. System call auditing (syscall logging) is disabled.",
                recommendation="apt install auditd audispd-plugins && systemctl enable --now auditd",
                cis_reference="CIS 4.1.1",
                passed=False,
            ))
            return findings

        # Check audit rules for key CIS requirements
        rules_out = self._run_command("auditctl -l 2>/dev/null") or ""
        missing_rules = []
        required_patterns = [
            (r"-w\s+/etc/shadow", "Monitor /etc/shadow changes"),
            (r"-w\s+/etc/passwd", "Monitor /etc/passwd changes"),
            (r"-w\s+/var/log/", "Monitor /var/log changes"),
            (r"-a\s+always,exit.*-F\s+arch=.*-S\s+execve", "Monitor execve syscall"),
            (r"-w\s+/etc/sudoers", "Monitor sudoers changes"),
        ]

        for pattern, desc in required_patterns:
            if not re.search(pattern, rules_out):
                missing_rules.append(f"Missing: {desc}")

        if missing_rules:
            findings.append(Finding(
                check_id="LOG-004",
                title="Audit Rules Incomplete",
                severity=Severity.WARNING,
                description=f"{len(missing_rules)} recommended audit rule(s) are missing.",
                recommendation="Add missing rules to /etc/audit/rules.d/audit.rules.",
                detail="\n".join(missing_rules),
                cis_reference="CIS 4.1.4",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-004",
                title="Core Audit Rules Present",
                severity=Severity.PASS,
                description="Key audit rules for shadow, passwd, sudoers, and execve are configured.",
                recommendation="",
                cis_reference="CIS 4.1.4",
                passed=True,
            ))

        # Check audit log action on full disk
        auditd_conf = self._read_file("/etc/audit/auditd.conf") or ""
        disk_action = "SUSPEND"
        for line in auditd_conf.splitlines():
            if "disk_full_action" in line.lower():
                disk_action = line.split("=")[-1].strip().upper()
        if disk_action in ("SYSLOG", "ROTATE", "KEEP_LOGS", "HALT", "SINGLE"):
            findings.append(Finding(
                check_id="LOG-005",
                title="Audit Disk Full Action",
                severity=Severity.PASS,
                description=f"disk_full_action = {disk_action}.",
                recommendation="",
                detail=f"disk_full_action = {disk_action}",
                cis_reference="CIS 4.1.2.2",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-005",
                title="Audit Disk Full Action Not Configured",
                severity=Severity.WARNING,
                description=f"disk_full_action = {disk_action}. Audit logs may be silently lost.",
                recommendation="Set 'disk_full_action = ROTATE' in /etc/audit/auditd.conf.",
                detail=f"disk_full_action = {disk_action}",
                cis_reference="CIS 4.1.2.2",
                passed=False,
            ))

        return findings

    def _check_journald(self) -> List[Finding]:
        findings = []
        conf = self._read_file("/etc/systemd/journald.conf") or ""
        params = {}
        for line in conf.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                params[k.strip()] = v.strip()

        # Persistent storage
        storage = params.get("Storage", "auto")
        if storage == "persistent":
            findings.append(Finding(
                check_id="LOG-006",
                title="Journald Persistent Storage",
                severity=Severity.PASS,
                description="journald is configured for persistent log storage.",
                recommendation="",
                detail=f"Storage = {storage}",
                cis_reference="CIS 4.2.2.1",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-006",
                title="Journald Storage Not Persistent",
                severity=Severity.INFO,
                description=f"journald Storage = {storage}. Logs may be lost on reboot.",
                recommendation="Set 'Storage=persistent' in /etc/systemd/journald.conf.",
                detail=f"Storage = {storage}",
                cis_reference="CIS 4.2.2.1",
                passed=False,
            ))

        # Compression
        compress = params.get("Compress", "yes")
        if compress.lower() == "yes":
            findings.append(Finding(
                check_id="LOG-007",
                title="Journald Compression Enabled",
                severity=Severity.PASS,
                description="Journal log compression is enabled.",
                recommendation="",
                cis_reference="CIS 4.2.2.2",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-007",
                title="Journald Compression Disabled",
                severity=Severity.INFO,
                description="Journal log compression is not explicitly enabled.",
                recommendation="Set 'Compress=yes' in /etc/systemd/journald.conf.",
                cis_reference="CIS 4.2.2.2",
                passed=False,
            ))

        return findings

    def _check_log_permissions(self) -> List[Finding]:
        findings = []

        log_paths = [
            ("/var/log/syslog", 0o640),
            ("/var/log/messages", 0o640),
            ("/var/log/auth.log", 0o640),
            ("/var/log/secure", 0o600),
            ("/var/log/wtmp", 0o664),
            ("/var/log/lastlog", 0o644),
        ]
        bad_perm_logs = []
        for path, max_mode in log_paths:
            if not os.path.exists(path):
                continue
            try:
                st = os.stat(path)
                actual = stat.S_IMODE(st.st_mode)
                # Check world-read/write
                if actual & (stat.S_IROTH | stat.S_IWOTH):
                    bad_perm_logs.append(f"{path}: world-readable/writable ({oct(actual)})")
            except PermissionError:
                pass

        if bad_perm_logs:
            findings.append(Finding(
                check_id="LOG-008",
                title="Log Files World-Accessible",
                severity=Severity.WARNING,
                description=f"{len(bad_perm_logs)} log file(s) have overly permissive permissions.",
                recommendation="chmod o-rwx <logfile> and review ownership (should be root or syslog).",
                detail="\n".join(bad_perm_logs),
                cis_reference="CIS 4.2.3",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="LOG-008",
                title="Log File Permissions OK",
                severity=Severity.PASS,
                description="Checked log files are not world-readable or world-writable.",
                recommendation="",
                cis_reference="CIS 4.2.3",
                passed=True,
            ))

        return findings

    def _check_logrotate(self) -> List[Finding]:
        findings = []
        has_logrotate = self._run_command("which logrotate 2>/dev/null")
        logrotate_conf = self._read_file("/etc/logrotate.conf")

        if has_logrotate and logrotate_conf:
            # Check if rotate frequency and keep count are defined
            has_rotate = bool(re.search(r"^(daily|weekly|monthly)", logrotate_conf, re.MULTILINE))
            has_keep = bool(re.search(r"^rotate\s+\d+", logrotate_conf, re.MULTILINE))

            if has_rotate and has_keep:
                findings.append(Finding(
                    check_id="LOG-009",
                    title="Log Rotation Configured",
                    severity=Severity.PASS,
                    description="logrotate is installed and rotation policy (frequency + retention) is configured.",
                    recommendation="",
                    cis_reference="CIS 4.3",
                    passed=True,
                ))
            else:
                findings.append(Finding(
                    check_id="LOG-009",
                    title="Log Rotation Policy Incomplete",
                    severity=Severity.WARNING,
                    description="logrotate exists but rotation frequency or retention count is not set in /etc/logrotate.conf.",
                    recommendation="Ensure /etc/logrotate.conf specifies 'daily'/'weekly', 'rotate N', and 'compress'.",
                    cis_reference="CIS 4.3",
                    passed=False,
                ))
        else:
            findings.append(Finding(
                check_id="LOG-009",
                title="Log Rotation Not Configured",
                severity=Severity.WARNING,
                description="logrotate is not installed or /etc/logrotate.conf is missing. Logs may grow unbounded.",
                recommendation="apt install logrotate && configure /etc/logrotate.conf.",
                cis_reference="CIS 4.3",
                passed=False,
            ))

        return findings
