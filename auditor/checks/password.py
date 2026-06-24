import re
from typing import List, Optional
from . import BaseChecker
from ..models import Finding, Severity


class PasswordChecker(BaseChecker):
    category = "Password Policy"

    def run(self) -> List[Finding]:
        findings = []
        findings.extend(self._check_login_defs())
        findings.extend(self._check_pam_pwquality())
        findings.extend(self._check_pam_faillock())
        findings.extend(self._check_shadow_accounts())
        return findings

    def _check_login_defs(self) -> List[Finding]:
        findings = []
        content = self._read_file("/etc/login.defs")
        if content is None:
            return [Finding(
                check_id="PWD-000",
                title="/etc/login.defs not readable",
                severity=Severity.WARNING,
                description="Cannot read /etc/login.defs.",
                recommendation="Run as root.",
                cis_reference="CIS 5.4.1",
                passed=False,
            )]

        params = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                params[parts[0].upper()] = parts[1]

        # PASS_MAX_DAYS
        max_days = int(params.get("PASS_MAX_DAYS", "99999"))
        if max_days <= 90:
            findings.append(Finding(
                check_id="PWD-001",
                title="Password Maximum Age",
                severity=Severity.PASS,
                description=f"PASS_MAX_DAYS = {max_days} (≤90 days).",
                recommendation="",
                detail=f"PASS_MAX_DAYS = {max_days}",
                cis_reference="CIS 5.4.1.1",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-001",
                title="Password Maximum Age Too Long",
                severity=Severity.WARNING,
                description=f"PASS_MAX_DAYS = {max_days}. CIS recommends ≤90.",
                recommendation="Set 'PASS_MAX_DAYS 90' in /etc/login.defs.",
                detail=f"PASS_MAX_DAYS = {max_days}",
                cis_reference="CIS 5.4.1.1",
                passed=False,
            ))

        # PASS_MIN_DAYS
        min_days = int(params.get("PASS_MIN_DAYS", "0"))
        if min_days >= 1:
            findings.append(Finding(
                check_id="PWD-002",
                title="Password Minimum Age",
                severity=Severity.PASS,
                description=f"PASS_MIN_DAYS = {min_days} (≥1).",
                recommendation="",
                detail=f"PASS_MIN_DAYS = {min_days}",
                cis_reference="CIS 5.4.1.2",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-002",
                title="Password Minimum Age Not Set",
                severity=Severity.WARNING,
                description=f"PASS_MIN_DAYS = {min_days}. Users can change password immediately, defeating rotation.",
                recommendation="Set 'PASS_MIN_DAYS 1' in /etc/login.defs.",
                detail=f"PASS_MIN_DAYS = {min_days}",
                cis_reference="CIS 5.4.1.2",
                passed=False,
            ))

        # PASS_WARN_AGE
        warn_age = int(params.get("PASS_WARN_AGE", "0"))
        if warn_age >= 7:
            findings.append(Finding(
                check_id="PWD-003",
                title="Password Expiry Warning",
                severity=Severity.PASS,
                description=f"PASS_WARN_AGE = {warn_age} (≥7 days).",
                recommendation="",
                detail=f"PASS_WARN_AGE = {warn_age}",
                cis_reference="CIS 5.4.1.3",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-003",
                title="Password Expiry Warning Insufficient",
                severity=Severity.INFO,
                description=f"PASS_WARN_AGE = {warn_age}. CIS recommends ≥7.",
                recommendation="Set 'PASS_WARN_AGE 7' in /etc/login.defs.",
                detail=f"PASS_WARN_AGE = {warn_age}",
                cis_reference="CIS 5.4.1.3",
                passed=False,
            ))

        # ENCRYPT_METHOD
        encrypt = params.get("ENCRYPT_METHOD", "MD5").upper()
        if encrypt in ("SHA512", "SHA256", "YESCRYPT"):
            findings.append(Finding(
                check_id="PWD-004",
                title="Password Hashing Algorithm",
                severity=Severity.PASS,
                description=f"ENCRYPT_METHOD = {encrypt}.",
                recommendation="",
                detail=f"ENCRYPT_METHOD = {encrypt}",
                cis_reference="CIS 5.4.4",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-004",
                title="Weak Password Hashing Algorithm",
                severity=Severity.CRITICAL,
                description=f"ENCRYPT_METHOD = {encrypt}. MD5/DES hashes are trivially crackable.",
                recommendation="Set 'ENCRYPT_METHOD SHA512' in /etc/login.defs.",
                detail=f"ENCRYPT_METHOD = {encrypt}",
                cis_reference="CIS 5.4.4",
                passed=False,
            ))

        return findings

    def _check_pam_pwquality(self) -> List[Finding]:
        findings = []
        # Try both common paths
        content = self._read_file("/etc/security/pwquality.conf")
        if content is None:
            content = self._read_file("/etc/pam.d/common-password")

        if content is None:
            findings.append(Finding(
                check_id="PWD-005",
                title="PAM pwquality Configuration Not Found",
                severity=Severity.WARNING,
                description="Cannot locate pwquality.conf or common-password PAM config.",
                recommendation="Install libpam-pwquality and configure /etc/security/pwquality.conf.",
                cis_reference="CIS 5.4.1",
                passed=False,
            ))
            return findings

        params = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                params[k.strip().lower()] = v.strip()

        minlen = int(params.get("minlen", "0"))
        if minlen >= 14:
            findings.append(Finding(
                check_id="PWD-005",
                title="Password Minimum Length",
                severity=Severity.PASS,
                description=f"minlen = {minlen} (≥14).",
                recommendation="",
                detail=f"minlen = {minlen}",
                cis_reference="CIS 5.4.1",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-005",
                title="Password Minimum Length Insufficient",
                severity=Severity.WARNING,
                description=f"minlen = {minlen}. CIS recommends ≥14.",
                recommendation="Set 'minlen = 14' in /etc/security/pwquality.conf.",
                detail=f"minlen = {minlen}",
                cis_reference="CIS 5.4.1",
                passed=False,
            ))

        return findings

    def _check_pam_faillock(self) -> List[Finding]:
        findings = []
        content = self._read_file("/etc/security/faillock.conf")
        if content is None:
            # Check pam.d
            pam_auth = self._read_file("/etc/pam.d/common-auth") or ""
            if "pam_faillock" not in pam_auth and "pam_tally" not in pam_auth:
                findings.append(Finding(
                    check_id="PWD-006",
                    title="Account Lockout Policy Not Configured",
                    severity=Severity.CRITICAL,
                    description="No account lockout (faillock/tally) policy found. Brute-force attacks are unrestricted.",
                    recommendation="Install and configure pam_faillock: deny=5, unlock_time=900.",
                    cis_reference="CIS 5.4.2",
                    passed=False,
                ))
                return findings
            return findings

        params = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                params[k.strip().lower()] = v.strip()

        deny = int(params.get("deny", "0"))
        unlock_time = int(params.get("unlock_time", "0"))

        if 0 < deny <= 5:
            findings.append(Finding(
                check_id="PWD-006",
                title="Account Lockout Threshold",
                severity=Severity.PASS,
                description=f"deny = {deny} (≤5 attempts).",
                recommendation="",
                detail=f"deny = {deny}, unlock_time = {unlock_time}",
                cis_reference="CIS 5.4.2",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-006",
                title="Account Lockout Threshold Not Enforced",
                severity=Severity.CRITICAL,
                description=f"faillock deny = {deny}. CIS recommends ≤5.",
                recommendation="Set 'deny = 5' in /etc/security/faillock.conf.",
                detail=f"deny = {deny}, unlock_time = {unlock_time}",
                cis_reference="CIS 5.4.2",
                passed=False,
            ))

        return findings

    def _check_shadow_accounts(self) -> List[Finding]:
        findings = []
        content = self._read_file("/etc/shadow")
        if content is None:
            findings.append(Finding(
                check_id="PWD-007",
                title="/etc/shadow Not Readable",
                severity=Severity.INFO,
                description="Cannot read /etc/shadow (expected unless running as root).",
                recommendation="Run as root for full shadow password audit.",
                cis_reference="CIS 6.2.1",
                passed=False,
            ))
            return findings

        no_password = []
        no_expiry = []
        for line in content.splitlines():
            parts = line.split(":")
            if len(parts) < 9:
                continue
            username = parts[0]
            password_hash = parts[1]
            max_days = parts[4]

            # Accounts with no password
            if password_hash in ("", "!!", "!"):
                no_password.append(username)

            # Non-system accounts with no password expiry
            try:
                uid_check = self._get_uid(username)
                if uid_check is not None and uid_check >= 1000:
                    if max_days in ("", "99999"):
                        no_expiry.append(username)
            except Exception:
                pass

        if no_password:
            findings.append(Finding(
                check_id="PWD-007",
                title="Accounts With No Password",
                severity=Severity.CRITICAL,
                description=f"{len(no_password)} account(s) have no password set.",
                recommendation="Lock or set passwords: passwd -l <user> or passwd <user>.",
                detail=", ".join(no_password),
                cis_reference="CIS 6.2.1",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-007",
                title="No Passwordless Accounts",
                severity=Severity.PASS,
                description="All accounts have a password or are locked.",
                recommendation="",
                cis_reference="CIS 6.2.1",
                passed=True,
            ))

        if no_expiry:
            findings.append(Finding(
                check_id="PWD-008",
                title="Normal User Accounts Without Password Expiry",
                severity=Severity.WARNING,
                description=f"{len(no_expiry)} normal user account(s) have no password expiry.",
                recommendation="Set expiry: chage -M 90 <user>.",
                detail=", ".join(no_expiry),
                cis_reference="CIS 5.4.1.1",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="PWD-008",
                title="All Normal Users Have Password Expiry",
                severity=Severity.PASS,
                description="All regular user accounts have password expiry configured.",
                recommendation="",
                cis_reference="CIS 5.4.1.1",
                passed=True,
            ))

        return findings

    def _get_uid(self, username: str) -> Optional[int]:
        content = self._read_file("/etc/passwd")
        if content is None:
            return None
        for line in content.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[0] == username:
                try:
                    return int(parts[2])
                except ValueError:
                    return None
        return None
