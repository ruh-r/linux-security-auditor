import os
import stat
from typing import List
from . import BaseChecker
from ..models import Finding, Severity

# Known legitimate SUID/SGID binaries (common across major distros)
KNOWN_SUID_WHITELIST = {
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/chsh",
    "/usr/bin/chfn", "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/pkexec",
    "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/fusermount",
    "/usr/bin/fusermount3", "/usr/bin/ssh-agent", "/usr/bin/crontab",
    "/bin/su", "/bin/mount", "/bin/umount", "/bin/ping", "/bin/ping6",
    "/sbin/unix_chkpwd", "/usr/sbin/pam_extrausers_chkpwd",
    "/usr/lib/openssh/ssh-keysign", "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/lib/eject/dmcrypt-get-device",
    "/usr/lib/policykit-1/polkit-agent-helper-1",
    "/usr/lib/x86_64-linux-gnu/utempter/utempter",
    "/usr/lib/snapd/snap-confine",
}

HIGH_RISK_SUID = {
    "/usr/bin/find", "/usr/bin/vim", "/usr/bin/python", "/usr/bin/python3",
    "/usr/bin/perl", "/usr/bin/ruby", "/usr/bin/awk", "/usr/bin/bash",
    "/usr/bin/sh", "/usr/bin/env", "/usr/bin/less", "/usr/bin/more",
    "/usr/bin/nano", "/usr/bin/nmap", "/usr/bin/tcpdump", "/usr/bin/wget",
    "/usr/bin/curl", "/usr/bin/cp", "/usr/bin/mv", "/usr/bin/chmod",
    "/usr/bin/chown", "/usr/bin/tar", "/usr/bin/zip", "/usr/bin/unzip",
    "/bin/bash", "/bin/sh", "/bin/find",
}


class SUIDChecker(BaseChecker):
    category = "SUID/SGID Files"
    SEARCH_PATHS = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/home", "/tmp", "/var"]

    def run(self) -> List[Finding]:
        findings = []
        suid_files = []
        sgid_files = []
        world_writable_suid = []
        high_risk = []

        for search_path in self.SEARCH_PATHS:
            if not os.path.exists(search_path):
                continue
            for root, dirs, files in os.walk(search_path, followlinks=False):
                # Prune proc/sys/dev
                dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))
                           and os.path.join(root, d) not in ("/proc", "/sys", "/dev")]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        st = os.lstat(fpath)
                    except (PermissionError, OSError):
                        continue
                    mode = st.st_mode
                    if not stat.S_ISREG(mode):
                        continue
                    is_suid = bool(mode & stat.S_ISUID)
                    is_sgid = bool(mode & stat.S_ISGID)
                    is_ww = bool(mode & stat.S_IWOTH)

                    if is_suid:
                        suid_files.append(fpath)
                        if fpath in HIGH_RISK_SUID:
                            high_risk.append(fpath)
                        if is_ww:
                            world_writable_suid.append(fpath)
                    if is_sgid:
                        sgid_files.append(fpath)

        # Unknown SUID files
        unknown_suid = [f for f in suid_files if f not in KNOWN_SUID_WHITELIST]

        # High-risk SUID binaries (GTFOBins)
        if high_risk:
            findings.append(Finding(
                check_id="SUID-001",
                title="High-Risk SUID Binaries Detected",
                severity=Severity.CRITICAL,
                description=(
                    f"{len(high_risk)} binaries that are known GTFOBins privilege-escalation vectors "
                    f"have the SUID bit set."
                ),
                recommendation="Remove the SUID bit: chmod u-s <file>. Verify if SUID is operationally required.",
                detail="\n".join(sorted(high_risk)),
                cis_reference="CIS 6.1.13",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="SUID-001",
                title="No High-Risk SUID Binaries",
                severity=Severity.PASS,
                description="No known GTFOBins binaries found with SUID bit set.",
                recommendation="",
                cis_reference="CIS 6.1.13",
                passed=True,
            ))

        # World-writable SUID files
        if world_writable_suid:
            findings.append(Finding(
                check_id="SUID-002",
                title="World-Writable SUID Files",
                severity=Severity.CRITICAL,
                description=(
                    f"{len(world_writable_suid)} SUID file(s) are world-writable. "
                    "An attacker can overwrite the file content while retaining SUID privileges."
                ),
                recommendation="chmod o-w <file> to remove world-write permission.",
                detail="\n".join(sorted(world_writable_suid)),
                cis_reference="CIS 6.1.13",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="SUID-002",
                title="No World-Writable SUID Files",
                severity=Severity.PASS,
                description="No world-writable SUID files found.",
                recommendation="",
                cis_reference="CIS 6.1.13",
                passed=True,
            ))

        # Unknown SUID binaries (not in whitelist)
        if unknown_suid:
            findings.append(Finding(
                check_id="SUID-003",
                title="Non-Standard SUID Files Detected",
                severity=Severity.WARNING,
                description=(
                    f"{len(unknown_suid)} SUID file(s) are not in the standard whitelist. "
                    "Review these manually to confirm they are intentional."
                ),
                recommendation="For each file: verify business need, remove SUID if unnecessary (chmod u-s <file>).",
                detail="\n".join(sorted(unknown_suid)[:50]),  # cap output
                cis_reference="CIS 6.1.13",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="SUID-003",
                title="No Non-Standard SUID Files",
                severity=Severity.PASS,
                description="All SUID files match the known-good whitelist.",
                recommendation="",
                cis_reference="CIS 6.1.13",
                passed=True,
            ))

        # SGID summary
        findings.append(Finding(
            check_id="SUID-004",
            title="SGID File Inventory",
            severity=Severity.INFO,
            description=f"{len(sgid_files)} SGID file(s) found. Review to ensure group privileges are intentional.",
            recommendation="Audit SGID files and remove the bit where not needed: chmod g-s <file>.",
            detail="\n".join(sorted(sgid_files)[:50]),
            cis_reference="CIS 6.1.14",
            passed=False,
        ))

        return findings
