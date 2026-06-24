# 🛡 linux-security-auditor

A Python-based Linux security audit tool that checks system configuration against **CIS Benchmark** controls.  
Outputs structured **JSON** and styled **HTML** reports with severity classification.

> Built as a portfolio project demonstrating practical security engineering skills — automated infrastructure security assessment, benchmark-driven check design, and clear reporting for incident response and compliance contexts.

---

## Features

| Category | Checks | CIS Reference |
|---|---|---|
| **SSH Configuration** | Protocol version, root login, password auth, empty passwords, MaxAuthTries, idle timeout, X11 forwarding, log level, host-based auth, rhosts, banner | CIS 5.2.x |
| **SUID/SGID Files** | GTFOBins high-risk binaries, world-writable SUID, non-standard SUID inventory, SGID inventory | CIS 6.1.13-14 |
| **Password Policy** | PASS_MAX/MIN/WARN_DAYS, hash algorithm (SHA512), pwquality minlen, faillock lockout threshold, passwordless accounts, shadow expiry | CIS 5.4.x |
| **Services & Ports** | Dangerous services (telnet, rsh, tftp, NFS, SNMP…), high-risk open ports, firewall status | CIS 2.1, 2.7, 3.5 |
| **Cron Jobs** | Cron dir/file permissions, suspicious patterns (curl\|sh, reverse shells, /tmp execution), cron.allow access control | CIS 5.1.x |
| **Logging & Auditing** | rsyslog status, remote forwarding, auditd status, audit rules completeness, journald persistence, log file permissions, logrotate | CIS 4.1-4.3 |

### Severity Classification

| Severity | Meaning |
|---|---|
| 🔴 **Critical** | Actively exploitable or directly violates CIS Level 1 |
| 🟡 **Warning** | Increases attack surface; should be remediated |
| 🔵 **Info** | Inventory or best-practice notes; no immediate risk |
| 🟢 **Pass** | Check passed; configuration is compliant |

---

## Requirements

- Python **3.8+**
- No external dependencies — standard library only (`os`, `stat`, `re`, `subprocess`, `socket`)
- Linux system (tested on Ubuntu 22.04 / 24.04, Debian 12)
- **Root privileges recommended** for full coverage (shadow, faillock, audit rules, SUID scan)

---

## Installation

```bash
git clone https://github.com/ruh-r/linux-security-auditor.git
cd linux-security-auditor
```

No `pip install` required.

---

## Usage

```bash
# Full audit — JSON + HTML report
sudo python3 main.py

# Custom output directory
sudo python3 main.py --output-dir /var/audit/reports

# JSON report only
sudo python3 main.py --format json

# HTML report only
sudo python3 main.py --format html

# Run specific categories only
sudo python3 main.py --categories ssh pwd

# List available categories
python3 main.py --list-categories
```

### Available Categories

```
ssh      -> SSH Configuration
suid     -> SUID/SGID Files
pwd      -> Password Policy
svc      -> Services & Open Ports
cron     -> Cron Jobs
log      -> Logging & Auditing
```

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | All checks passed or info-only findings |
| `1` | At least one Warning found |
| `2` | At least one Critical finding |

Exit codes allow integration into CI/CD pipelines or monitoring scripts.

---

## Output

Reports are written to `./reports/` (or `--output-dir`) with timestamp-based filenames:

```
reports/
├── audit_hostname_20260624_143012.json
└── audit_hostname_20260624_143012.html
```

### JSON Structure

```json
{
  "meta": {
    "hostname": "myserver",
    "platform": "Linux-6.x.x-x86_64-with-glibc2.39",
    "timestamp": "2026-06-24T14:30:12.345678",
    "auditor_version": "1.0.0"
  },
  "summary": {
    "total": 27,
    "critical": 5,
    "warning": 11,
    "info": 4,
    "passed": 7
  },
  "findings": [
    {
      "check_id": "SSH-002",
      "title": "SSH Root Login Permitted",
      "severity": "critical",
      "description": "PermitRootLogin is set to 'yes', allowing direct root SSH access.",
      "recommendation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config.",
      "detail": "PermitRootLogin = yes",
      "cis_reference": "CIS 5.2.8",
      "passed": false
    }
  ]
}
```

### HTML Report

Dark-themed, responsive HTML report with:
- Summary dashboard (total / critical / warning / info / pass counts + pass-rate bar)
- Findings grouped by category
- Per-finding severity badge, CIS reference, recommendation, and raw detail block

---

## Project Structure

```
linux-security-auditor/
├── main.py                         # CLI entry point
├── requirements.txt                # No dependencies
├── auditor/
│   ├── __init__.py
│   ├── core.py                     # Auditor orchestrator
│   ├── models.py                   # Finding, Severity dataclasses
│   ├── checks/
│   │   ├── __init__.py             # BaseChecker abstract class
│   │   ├── ssh.py                  # SSH configuration checks
│   │   ├── suid.py                 # SUID/SGID file checks
│   │   ├── password.py             # Password policy checks
│   │   ├── services.py             # Service and port checks
│   │   ├── cron.py                 # Cron job checks
│   │   └── logging_check.py       # Logging and auditing checks
│   └── reporter/
│       ├── __init__.py
│       ├── json_reporter.py
│       └── html_reporter.py
└── reports/                        # Generated reports (gitignored)
```

---

## Limitations & Future Work

- **Architecture**: Passive read-only checks only — no active exploitation or remediation
- **Scope**: Local system only; no network-wide scanning
- **Coverage**: CIS Benchmark Level 1 subset — does not cover all 200+ controls
- **SUID scan**: Skips symlinks and non-regular files; may miss bind-mounted paths
- **Planned**:
  - `--remediate` flag for auto-fix of safe findings
  - Kernel parameter checks (`/proc/sys` hardening — CIS 3.x)
  - World-writable directory scan
  - `/etc/passwd` and `/etc/group` integrity checks
  - Comparison baseline (diff two audit runs)

---

## References

- [CIS Benchmarks for Linux](https://www.cisecurity.org/cis-benchmarks)
- [GTFOBins](https://gtfobins.github.io/) — SUID escalation reference
- [Linux Audit Documentation](https://linux.die.net/man/8/auditd)

---

## License

MIT License. See [LICENSE](LICENSE).

---

*Developed as a portfolio project for security engineering roles. Feedback and PRs welcome.*
