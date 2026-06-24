import re
from typing import List, Set
from . import BaseChecker
from ..models import Finding, Severity


# Services that should generally not be running
DANGEROUS_SERVICES = {
    "telnet": "Transmits data in plaintext including credentials.",
    "rsh": "Remote Shell — no authentication, deprecated.",
    "rlogin": "Remote Login — no encryption, deprecated.",
    "rexec": "Remote Execution — no encryption.",
    "tftp": "Trivial FTP — no authentication.",
    "xinetd": "Legacy super-server; review all sub-services.",
    "ypserv": "NIS server — weak authentication model.",
    "ypbind": "NIS client — exposes system to NIS domain attacks.",
    "rpcbind": "Portmapper — known attack surface if unnecessary.",
    "nfs": "NFS server — misconfiguration leads to auth bypass.",
    "snmpd": "SNMP daemon — v1/v2 use community strings as auth.",
    "cups": "Printing service — unnecessary on servers.",
    "avahi-daemon": "mDNS/DNS-SD — unnecessary on hardened servers.",
    "bluetooth": "Bluetooth daemon — attack surface on servers.",
}

# Ports that should be scrutinized if open
HIGH_RISK_PORTS = {
    21: "FTP — plaintext credentials",
    23: "Telnet — plaintext session",
    25: "SMTP — verify if mail server is intentional",
    53: "DNS — verify if DNS server is intentional",
    111: "RPC portmapper",
    135: "MS-RPC",
    137: "NetBIOS Name Service",
    139: "NetBIOS Session",
    161: "SNMP",
    445: "SMB",
    512: "rexec",
    513: "rlogin",
    514: "rsh/syslog",
    873: "rsync — check access control",
    2049: "NFS",
    3306: "MySQL — should not be exposed publicly",
    5432: "PostgreSQL — should not be exposed publicly",
    6379: "Redis — frequently misconfigured, no auth by default",
    27017: "MongoDB — frequently misconfigured",
}


class ServiceChecker(BaseChecker):
    category = "Services & Open Ports"

    def run(self) -> List[Finding]:
        findings = []
        findings.extend(self._check_dangerous_services())
        findings.extend(self._check_open_ports())
        findings.extend(self._check_firewall())
        return findings

    def _get_running_services(self) -> Set[str]:
        services = set()
        # Try systemctl
        out = self._run_command("systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null")
        if out:
            for line in out.splitlines():
                parts = line.split()
                if parts:
                    name = parts[0].replace(".service", "").lower()
                    services.add(name)
        # Try service --status-all as fallback
        out2 = self._run_command("service --status-all 2>/dev/null")
        if out2:
            for line in out2.splitlines():
                if "[ + ]" in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        services.add(parts[-1].lower())
        return services

    def _check_dangerous_services(self) -> List[Finding]:
        findings = []
        running = self._get_running_services()
        found_dangerous = {}

        for svc, reason in DANGEROUS_SERVICES.items():
            # Check exact name and common variants
            for candidate in [svc, f"{svc}d", f"{svc}-server"]:
                if candidate in running:
                    found_dangerous[svc] = reason
                    break

        if found_dangerous:
            detail_lines = [f"{k}: {v}" for k, v in found_dangerous.items()]
            findings.append(Finding(
                check_id="SVC-001",
                title="Dangerous/Unnecessary Services Running",
                severity=Severity.CRITICAL,
                description=f"{len(found_dangerous)} dangerous or unnecessary service(s) are active.",
                recommendation="Disable each: systemctl disable --now <service>",
                detail="\n".join(detail_lines),
                cis_reference="CIS 2.1",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="SVC-001",
                title="No Known Dangerous Services Running",
                severity=Severity.PASS,
                description="None of the high-risk services (telnet, rsh, tftp, etc.) appear to be running.",
                recommendation="",
                cis_reference="CIS 2.1",
                passed=True,
            ))

        return findings

    def _check_open_ports(self) -> List[Finding]:
        findings = []
        listening = {}  # port -> (proto, address, process)

        # Try ss first, then netstat
        ss_out = self._run_command("ss -tlnup 2>/dev/null")
        if ss_out:
            for line in ss_out.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 5:
                    continue
                local_addr = parts[4]
                process = parts[6] if len(parts) > 6 else ""
                # Parse port from address (handles IPv4/IPv6)
                if ":" in local_addr:
                    port_str = local_addr.rsplit(":", 1)[-1]
                    try:
                        port = int(port_str)
                        proto = parts[0]
                        listening[port] = (proto, local_addr, process)
                    except ValueError:
                        pass
        else:
            netstat_out = self._run_command("netstat -tlnup 2>/dev/null")
            if netstat_out:
                for line in netstat_out.splitlines()[2:]:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local_addr = parts[3]
                    if ":" in local_addr:
                        port_str = local_addr.rsplit(":", 1)[-1]
                        try:
                            port = int(port_str)
                            proto = parts[0]
                            process = parts[6] if len(parts) > 6 else ""
                            listening[port] = (proto, local_addr, process)
                        except ValueError:
                            pass

        if not listening:
            findings.append(Finding(
                check_id="SVC-002",
                title="Cannot Enumerate Open Ports",
                severity=Severity.WARNING,
                description="Could not run ss or netstat. Port audit skipped.",
                recommendation="Install iproute2 (ss) or net-tools (netstat) and run as root.",
                cis_reference="CIS 2.7",
                passed=False,
            ))
            return findings

        risky_open = {}
        for port, (proto, addr, proc) in listening.items():
            if port in HIGH_RISK_PORTS:
                risky_open[port] = {
                    "proto": proto,
                    "address": addr,
                    "process": proc,
                    "risk": HIGH_RISK_PORTS[port],
                }

        if risky_open:
            detail_lines = [
                f"Port {p} ({d['proto']}): {d['risk']} | Process: {d['process']}"
                for p, d in sorted(risky_open.items())
            ]
            findings.append(Finding(
                check_id="SVC-002",
                title="High-Risk Ports Open",
                severity=Severity.WARNING,
                description=f"{len(risky_open)} high-risk port(s) are listening.",
                recommendation="Verify each port is intentional. Restrict with firewall rules if needed.",
                detail="\n".join(detail_lines),
                cis_reference="CIS 2.7",
                passed=False,
            ))
        else:
            findings.append(Finding(
                check_id="SVC-002",
                title="No High-Risk Ports Open",
                severity=Severity.PASS,
                description=f"{len(listening)} port(s) listening; none match high-risk port list.",
                recommendation="",
                detail=f"Total listening ports: {len(listening)}",
                cis_reference="CIS 2.7",
                passed=True,
            ))

        findings.append(Finding(
            check_id="SVC-003",
            title="Open Port Inventory",
            severity=Severity.INFO,
            description=f"Full list of {len(listening)} listening port(s).",
            recommendation="Periodically review and close any port no longer needed.",
            detail="\n".join(
                f"Port {p} ({v[0]}): {v[1]}"
                for p, v in sorted(listening.items())
            ),
            cis_reference="CIS 2.7",
            passed=False,
        ))

        return findings

    def _check_firewall(self) -> List[Finding]:
        findings = []

        # Check iptables
        ipt = self._run_command("iptables -L --line-numbers -n 2>/dev/null")
        nft = self._run_command("nft list ruleset 2>/dev/null")
        ufw = self._run_command("ufw status 2>/dev/null")
        firewalld = self._run_command("firewall-cmd --state 2>/dev/null")

        active_fw = []
        if ufw and "active" in ufw.lower():
            active_fw.append("ufw")
        if firewalld and "running" in firewalld.lower():
            active_fw.append("firewalld")
        if nft and len(nft.strip()) > 20:
            active_fw.append("nftables")
        if ipt and "ACCEPT" in ipt:
            # If iptables has only ACCEPT rules, it's likely unconfigured
            lines = [l for l in ipt.splitlines() if not l.startswith("Chain") and l.strip()]
            non_accept = [l for l in lines if "ACCEPT" not in l]
            if non_accept:
                active_fw.append("iptables")

        if active_fw:
            findings.append(Finding(
                check_id="SVC-004",
                title="Firewall Active",
                severity=Severity.PASS,
                description=f"Firewall is active: {', '.join(active_fw)}.",
                recommendation="",
                detail=f"Detected: {', '.join(active_fw)}",
                cis_reference="CIS 3.5",
                passed=True,
            ))
        else:
            findings.append(Finding(
                check_id="SVC-004",
                title="No Active Firewall Detected",
                severity=Severity.CRITICAL,
                description="No active firewall (ufw/firewalld/nftables/iptables) was detected.",
                recommendation="Enable ufw (sudo ufw enable) or configure iptables/nftables rules.",
                cis_reference="CIS 3.5",
                passed=False,
            ))

        return findings
