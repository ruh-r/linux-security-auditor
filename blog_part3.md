# [linux-security-auditor] Part 3 — 결과 리포트 예시, 한계점 및 개선 방향

---

## 실행 환경

- OS: Ubuntu 22.04 LTS (기본 설치 직후 상태, 추가 하드닝 없음)
- Python: 3.10.12
- 실행 권한: root

```bash
$ sudo python3 main.py --format both --output-dir reports
```

---

## 실행 결과 (콘솔 출력)

```
[*] Starting Linux Security Audit
[*] Host: ubuntu-server | OS: Linux-5.15.0-76-generic-x86_64-with-glibc2.35
[*] Time: 2026-06-24 14:30:12

[+] Running: SSH Configuration...
    -> 12 checks | 5 passed | 7 flagged
[+] Running: SUID/SGID Files...
    -> 4 checks | 2 passed | 2 flagged
[+] Running: Password Policy...
    -> 8 checks | 2 passed | 6 flagged
[+] Running: Services & Open Ports...
    -> 3 checks | 1 passed | 2 flagged
[+] Running: Cron Jobs...
    -> 4 checks | 3 passed | 1 flagged
[+] Running: Logging & Auditing...
    -> 9 checks | 3 passed | 6 flagged

[*] Audit complete: 40 findings | Critical: 8 | Warning: 14 | Info: 5 | Pass: 13

[*] Reports written:
    [JSON] reports/audit_ubuntu-server_20260624_143012.json
    [HTML] reports/audit_ubuntu-server_20260624_143012.html
```

Ubuntu 22.04 기본 설치 상태에서 Critical 8개가 나왔다. 기본 설치가 얼마나 보안 설정과 거리가 있는지를 보여주는 결과다.

---

## 주요 발견 항목 예시

### Critical: SSH PermitRootLogin

```json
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
```

Ubuntu 22.04 기본 설치에서 `PermitRootLogin prohibit-password`로 설정되어 있는데, 이 경우 키 기반으로는 root 로그인이 가능하다. CIS는 `no`로 설정을 권고한다.

### Critical: No Active Firewall Detected

```json
{
  "check_id": "SVC-004",
  "title": "No Active Firewall Detected",
  "severity": "critical",
  "description": "No active firewall (ufw/firewalld/nftables/iptables) was detected.",
  "recommendation": "Enable ufw (sudo ufw enable) or configure iptables/nftables rules.",
  "cis_reference": "CIS 3.5",
  "passed": false
}
```

Ubuntu 기본 설치 시 ufw가 설치는 되어 있지만 비활성화 상태다. `sudo ufw enable` 한 줄로 해결된다.

### Critical: Account Lockout Policy Not Configured

```json
{
  "check_id": "PWD-006",
  "title": "Account Lockout Policy Not Configured",
  "severity": "critical",
  "description": "No account lockout (faillock/tally) policy found. Brute-force attacks are unrestricted.",
  "recommendation": "Install and configure pam_faillock: deny=5, unlock_time=900.",
  "cis_reference": "CIS 5.4.2",
  "passed": false
}
```

PAM faillock 미설정 — SSH 비밀번호 인증이 켜져 있는 상태에서 계정 잠금도 없으면 brute force에 무방비다.

### Warning: Non-Standard SUID Files Detected

```json
{
  "check_id": "SUID-003",
  "title": "Non-Standard SUID Files Detected",
  "severity": "warning",
  "description": "3 SUID file(s) are not in the standard whitelist.",
  "recommendation": "For each file: verify business need, remove SUID if unnecessary.",
  "detail": "/usr/lib/snapd/snap-confine\n/usr/bin/at\n/snap/core20/current/usr/bin/su",
  "cis_reference": "CIS 6.1.13",
  "passed": false
}
```

`snap-confine`은 snap 패키지 매니저의 컨테이너 격리용 바이너리라 SUID가 필요하다. 이런 케이스가 false positive의 전형적인 예다.

### Info: Open Port Inventory

```json
{
  "check_id": "SVC-003",
  "title": "Open Port Inventory",
  "severity": "info",
  "description": "Full list of 3 listening port(s).",
  "detail": "Port 22 (tcp): 0.0.0.0:22\nPort 53 (tcp): 127.0.0.53:53\nPort 68 (udp): 0.0.0.0:68",
  "passed": false
}
```

Port 53은 systemd-resolved의 로컬 DNS resolver다 — 127.0.0.53에서만 리스닝하므로 외부 노출 없음.

---

## HTML 리포트

출력된 HTML 리포트는 다크테마 대시보드 형태다. 상단에 Summary 카드 (Critical/Warning/Info/Pass 각 카운트 + 통과율 바), 아래에 카테고리별 Finding 카드가 배치된다.

Finding 카드는 severity별로 왼쪽 테두리 색이 다르고, 각 항목의 check ID, CIS 레퍼런스, 조치 권고사항, 원본 설정값이 같이 표시된다.

---

## 한계점

**1. Passive Read-Only**

이 도구는 파일을 읽고 명령을 실행해서 설정값을 확인하는 passive 점검만 한다. 실제 취약점을 exploit해서 권한 상승이 되는지 검증하지는 않는다. 예를 들어 SUID bash가 발견되더라도 "bash가 SUID 설정된 것을 탐지"할 뿐, 실제 `bash -p` 실행 결과를 확인하지 않는다.

**2. 높은 False Positive Rate (SUID)**

SUID 화이트리스트는 Debian/Ubuntu 기준으로 작성했다. RHEL/CentOS 환경에서는 경로가 다르고(`/usr/bin` vs `/bin` 심볼릭 링크 구조), snap/flatpak 패키지 SUID 바이너리가 non-standard로 잡힌다. 배포판별 화이트리스트 분기가 없어서 noise가 발생한다.

**3. CIS Level 1 서브셋만 커버**

CIS Benchmark for Ubuntu 22.04는 200개가 넘는 항목을 정의한다. 이 도구는 자동화 가능하고 고위험인 항목 위주로 27개를 구현했다. 커버리지가 낮다.

특히 빠진 항목들:
- **커널 파라미터** (`/proc/sys` 하드닝 — IP forwarding, ICMP redirects, SYN cookies 등, CIS 3.x)
- **world-writable 디렉토리** (CIS 6.1.10)
- `/etc/passwd`, `/etc/group` 무결성 검사 (CIS 6.2.x)
- **AppArmor/SELinux** 상태 및 프로파일 점검 (CIS 1.6.x)
- 부트로더 패스워드 (CIS 1.4.x)

**4. 클라우드 환경 맥락 부재**

AWS EC2 등 클라우드 인스턴스에서는 호스트 레벨 방화벽 대신 Security Group으로 네트워크를 제어한다. 이 도구는 iptables/ufw만 확인하므로 클라우드 환경에서 "방화벽 없음"으로 잘못 탐지한다.

**5. 로컬 단일 호스트만**

멀티 호스트 스캔, 에이전트 기반 원격 실행, 결과 비교(baseline diff) 기능이 없다. 실무 보안 팀에서 쓰려면 에이전트/API 구조가 필요하다.

---

## 개선 방향

**단기 (코드 기여 가능한 수준)**

- 커널 파라미터 점검 모듈 추가 (`/proc/sys/net/ipv4/*`, `/proc/sys/kernel/*`)
- 배포판 자동 감지 후 화이트리스트 분기 (debian/rhel/arch 등)
- `--remediate` 플래그: safe한 항목(ufw enable, sshd_config 수정)은 자동 조치
- SARIF 출력 포맷 추가 (GitHub Code Scanning 연동용)

**중기**

- Ansible playbook 연동: 점검 결과를 바탕으로 hardening playbook 자동 생성
- 두 번의 감사 결과 비교(diff) — 변경 감지 기능
- 웹 대시보드: 여러 호스트 결과를 중앙에서 조회

**장기**

- STIG, NIST 800-53 등 다른 프레임워크 기준 점검 추가
- 에이전트리스 원격 점검 (paramiko SSH)
- ML 기반 anomaly detection: 정상 베이스라인 대비 이상 탐지

---

## 마치며

이 프로젝트를 만들면서 가장 많이 배운 건 "보안 점검은 기준이 전부"라는 점이다. 무엇을 점검할지, 어떤 기준으로 Pass/Fail을 판단할지가 코드보다 어렵다. CIS Benchmark를 구현하면서 각 항목 뒤에 있는 공격 시나리오를 같이 공부하게 됐다.

외부 라이브러리 없이 표준 라이브러리만으로 만들었더니 코드를 통해 Python의 `os`, `stat`, `subprocess` 모듈을 실제로 어떻게 쓰는지도 정리가 됐다.

소스코드 전체: [github.com/ruh-r/linux-security-auditor](https://github.com/ruh-r/linux-security-auditor)

피드백이나 PR은 언제나 환영.
