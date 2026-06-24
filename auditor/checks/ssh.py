import re
from typing import List, Optional
from . import BaseChecker
from ..models import Finding, Severity


class SSHChecker(BaseChecker):
    category = "SSH Configuration"
    SSHD_CONFIG = "/etc/ssh/sshd_config"

    def run(self) -> List[Finding]:
        findings = []
        config = self._parse_sshd_config()
        if config is None:
            findings.append(Finding(
                check_id="SSH-000",
                title="sshd_config not readable",
                severity=Severity.WARNING,
                description="Cannot read /etc/ssh/sshd_config. SSH checks skipped.",
                recommendation="Run as root or ensure file permissions allow reading.",
                cis_reference="CIS 5.2",
                passed=False,
            ))
            return findings

        findings.extend([
            self._check_protocol(config),
            self._check_root_login(config),
            self._check_password_auth(config),
            self._check_empty_passwords(config),
            self._check_max_auth_tries(config),
            self._check_client_alive(config),
            self._check_x11_forwarding(config),
            self._check_log_level(config),
            self._check_host_based_auth(config),
            self._check_ignore_rhosts(config),
            self._check_max_sessions(config),
            self._check_banner(config),
        ])
        return findings

    def _parse_sshd_config(self) -> Optional[dict]:
        content = self._read_file(self.SSHD_CONFIG)
        if content is None:
            return None
        config = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                config[parts[0].lower()] = parts[1].strip()
        return config

    def _check_protocol(self, config: dict) -> Finding:
        # SSH Protocol 2 is the only secure option; Protocol 1 is deprecated
        val = config.get("protocol", "2")
        if val == "2":
            return Finding(
                check_id="SSH-001",
                title="SSH Protocol Version",
                severity=Severity.PASS,
                description="SSH Protocol 2 is configured.",
                recommendation="",
                detail=f"Protocol = {val}",
                cis_reference="CIS 5.2.1",
                passed=True,
            )
        return Finding(
            check_id="SSH-001",
            title="SSH Protocol Version",
            severity=Severity.CRITICAL,
            description="SSH Protocol 1 is enabled. Protocol 1 has known cryptographic weaknesses.",
            recommendation="Set 'Protocol 2' in /etc/ssh/sshd_config.",
            detail=f"Protocol = {val}",
            cis_reference="CIS 5.2.1",
            passed=False,
        )

    def _check_root_login(self, config: dict) -> Finding:
        val = config.get("permitrootlogin", "yes").lower()
        if val in ("no", "without-password", "prohibit-password"):
            return Finding(
                check_id="SSH-002",
                title="SSH Root Login",
                severity=Severity.PASS,
                description="Direct root login via SSH is restricted.",
                recommendation="",
                detail=f"PermitRootLogin = {val}",
                cis_reference="CIS 5.2.8",
                passed=True,
            )
        return Finding(
            check_id="SSH-002",
            title="SSH Root Login Permitted",
            severity=Severity.CRITICAL,
            description="PermitRootLogin is set to 'yes', allowing direct root SSH access.",
            recommendation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config.",
            detail=f"PermitRootLogin = {val}",
            cis_reference="CIS 5.2.8",
            passed=False,
        )

    def _check_password_auth(self, config: dict) -> Finding:
        val = config.get("passwordauthentication", "yes").lower()
        if val == "no":
            return Finding(
                check_id="SSH-003",
                title="SSH Password Authentication",
                severity=Severity.PASS,
                description="Password authentication is disabled; key-based auth only.",
                recommendation="",
                detail=f"PasswordAuthentication = {val}",
                cis_reference="CIS 5.2.11",
                passed=True,
            )
        return Finding(
            check_id="SSH-003",
            title="SSH Password Authentication Enabled",
            severity=Severity.WARNING,
            description="Password authentication is enabled, increasing brute-force risk.",
            recommendation="Set 'PasswordAuthentication no' and use key-based authentication.",
            detail=f"PasswordAuthentication = {val}",
            cis_reference="CIS 5.2.11",
            passed=False,
        )

    def _check_empty_passwords(self, config: dict) -> Finding:
        val = config.get("permitemptypasswords", "no").lower()
        if val == "no":
            return Finding(
                check_id="SSH-004",
                title="SSH Empty Passwords",
                severity=Severity.PASS,
                description="Empty passwords are not permitted.",
                recommendation="",
                detail=f"PermitEmptyPasswords = {val}",
                cis_reference="CIS 5.2.9",
                passed=True,
            )
        return Finding(
            check_id="SSH-004",
            title="SSH Empty Passwords Allowed",
            severity=Severity.CRITICAL,
            description="PermitEmptyPasswords is enabled — accounts with no password can SSH in.",
            recommendation="Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config.",
            detail=f"PermitEmptyPasswords = {val}",
            cis_reference="CIS 5.2.9",
            passed=False,
        )

    def _check_max_auth_tries(self, config: dict) -> Finding:
        val = config.get("maxauthtries", "6")
        try:
            n = int(val)
        except ValueError:
            n = 6
        if n <= 4:
            return Finding(
                check_id="SSH-005",
                title="SSH MaxAuthTries",
                severity=Severity.PASS,
                description=f"MaxAuthTries is {n} (≤4), limiting brute-force attempts.",
                recommendation="",
                detail=f"MaxAuthTries = {val}",
                cis_reference="CIS 5.2.7",
                passed=True,
            )
        return Finding(
            check_id="SSH-005",
            title="SSH MaxAuthTries Too High",
            severity=Severity.WARNING,
            description=f"MaxAuthTries is {n}. CIS recommends ≤4 to limit brute-force.",
            recommendation="Set 'MaxAuthTries 4' in /etc/ssh/sshd_config.",
            detail=f"MaxAuthTries = {val}",
            cis_reference="CIS 5.2.7",
            passed=False,
        )

    def _check_client_alive(self, config: dict) -> Finding:
        interval = config.get("clientaliveinterval", "0")
        max_count = config.get("clientalivecountmax", "3")
        try:
            i = int(interval)
        except ValueError:
            i = 0
        if 0 < i <= 300:
            return Finding(
                check_id="SSH-006",
                title="SSH Client Alive Interval",
                severity=Severity.PASS,
                description="ClientAliveInterval is configured to timeout idle sessions.",
                recommendation="",
                detail=f"ClientAliveInterval = {interval}, ClientAliveCountMax = {max_count}",
                cis_reference="CIS 5.2.13",
                passed=True,
            )
        return Finding(
            check_id="SSH-006",
            title="SSH Idle Session Timeout Not Set",
            severity=Severity.WARNING,
            description="ClientAliveInterval is 0 or not set. Idle sessions won't be terminated.",
            recommendation="Set 'ClientAliveInterval 300' and 'ClientAliveCountMax 0'.",
            detail=f"ClientAliveInterval = {interval}, ClientAliveCountMax = {max_count}",
            cis_reference="CIS 5.2.13",
            passed=False,
        )

    def _check_x11_forwarding(self, config: dict) -> Finding:
        val = config.get("x11forwarding", "yes").lower()
        if val == "no":
            return Finding(
                check_id="SSH-007",
                title="SSH X11 Forwarding",
                severity=Severity.PASS,
                description="X11 forwarding is disabled.",
                recommendation="",
                detail=f"X11Forwarding = {val}",
                cis_reference="CIS 5.2.6",
                passed=True,
            )
        return Finding(
            check_id="SSH-007",
            title="SSH X11 Forwarding Enabled",
            severity=Severity.WARNING,
            description="X11 forwarding is enabled, which may allow GUI-based attacks.",
            recommendation="Set 'X11Forwarding no' unless explicitly required.",
            detail=f"X11Forwarding = {val}",
            cis_reference="CIS 5.2.6",
            passed=False,
        )

    def _check_log_level(self, config: dict) -> Finding:
        val = config.get("loglevel", "INFO").upper()
        if val in ("INFO", "VERBOSE"):
            return Finding(
                check_id="SSH-008",
                title="SSH Log Level",
                severity=Severity.PASS,
                description=f"SSH log level is {val}.",
                recommendation="",
                detail=f"LogLevel = {val}",
                cis_reference="CIS 5.2.5",
                passed=True,
            )
        return Finding(
            check_id="SSH-008",
            title="SSH Log Level Insufficient",
            severity=Severity.WARNING,
            description=f"SSH LogLevel is '{val}'. Too low levels miss security events.",
            recommendation="Set 'LogLevel INFO' or 'LogLevel VERBOSE'.",
            detail=f"LogLevel = {val}",
            cis_reference="CIS 5.2.5",
            passed=False,
        )

    def _check_host_based_auth(self, config: dict) -> Finding:
        val = config.get("hostbasedauthentication", "no").lower()
        if val == "no":
            return Finding(
                check_id="SSH-009",
                title="SSH Host-Based Authentication",
                severity=Severity.PASS,
                description="Host-based authentication is disabled.",
                recommendation="",
                detail=f"HostbasedAuthentication = {val}",
                cis_reference="CIS 5.2.9",
                passed=True,
            )
        return Finding(
            check_id="SSH-009",
            title="SSH Host-Based Authentication Enabled",
            severity=Severity.CRITICAL,
            description="Host-based authentication is enabled, allowing trust-based access without credentials.",
            recommendation="Set 'HostbasedAuthentication no'.",
            detail=f"HostbasedAuthentication = {val}",
            cis_reference="CIS 5.2.9",
            passed=False,
        )

    def _check_ignore_rhosts(self, config: dict) -> Finding:
        val = config.get("ignorerhosts", "yes").lower()
        if val == "yes":
            return Finding(
                check_id="SSH-010",
                title="SSH IgnoreRhosts",
                severity=Severity.PASS,
                description=".rhosts files are ignored.",
                recommendation="",
                detail=f"IgnoreRhosts = {val}",
                cis_reference="CIS 5.2.10",
                passed=True,
            )
        return Finding(
            check_id="SSH-010",
            title="SSH IgnoreRhosts Disabled",
            severity=Severity.CRITICAL,
            description=".rhosts and .shosts files are not ignored, enabling legacy trust-based auth.",
            recommendation="Set 'IgnoreRhosts yes'.",
            detail=f"IgnoreRhosts = {val}",
            cis_reference="CIS 5.2.10",
            passed=False,
        )

    def _check_max_sessions(self, config: dict) -> Finding:
        val = config.get("maxsessions", "10")
        try:
            n = int(val)
        except ValueError:
            n = 10
        if n <= 4:
            return Finding(
                check_id="SSH-011",
                title="SSH MaxSessions",
                severity=Severity.PASS,
                description=f"MaxSessions is {n}.",
                recommendation="",
                detail=f"MaxSessions = {val}",
                cis_reference="CIS 5.2",
                passed=True,
            )
        return Finding(
            check_id="SSH-011",
            title="SSH MaxSessions High",
            severity=Severity.INFO,
            description=f"MaxSessions is {n}. Consider reducing to limit concurrent session abuse.",
            recommendation="Set 'MaxSessions 4' or lower based on operational needs.",
            detail=f"MaxSessions = {val}",
            cis_reference="CIS 5.2",
            passed=False,
        )

    def _check_banner(self, config: dict) -> Finding:
        val = config.get("banner", "none").lower()
        if val not in ("none", ""):
            return Finding(
                check_id="SSH-012",
                title="SSH Login Banner",
                severity=Severity.PASS,
                description="A login warning banner is configured.",
                recommendation="",
                detail=f"Banner = {val}",
                cis_reference="CIS 5.2.15",
                passed=True,
            )
        return Finding(
            check_id="SSH-012",
            title="SSH Login Banner Not Set",
            severity=Severity.INFO,
            description="No SSH banner configured. Banners provide legal notice to unauthorized users.",
            recommendation="Create /etc/issue.net with a warning message and set 'Banner /etc/issue.net'.",
            detail=f"Banner = {val}",
            cis_reference="CIS 5.2.15",
            passed=False,
        )
