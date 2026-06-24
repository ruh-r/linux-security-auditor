# [linux-security-auditor] Part 2 — 구현 과정과 핵심 코드 설명

---

## 설계 원칙

코드를 짜기 전에 정한 원칙이 세 가지 있었다.

1. **외부 의존성 없음** — `subprocess`, `os`, `stat`, `re` 등 표준 라이브러리만 사용. 타겟 시스템에 pip install 없이 바로 돌아가야 한다.
2. **점검 항목 확장 용이** — 새 카테고리를 추가할 때 `Auditor` 코어를 건드리지 않아야 한다.
3. **출력 포맷 분리** — 점검 로직과 리포트 생성 로직을 완전히 분리. JSON/HTML 외에 CSV나 SARIF 포맷도 나중에 추가할 수 있게.

---

## 전체 모듈 구조

```
auditor/
├── models.py          # Finding, Severity 데이터 모델
├── core.py            # Auditor 오케스트레이터
├── checks/
│   ├── __init__.py    # BaseChecker 추상 클래스
│   ├── ssh.py
│   ├── suid.py
│   ├── password.py
│   ├── services.py
│   ├── cron.py
│   └── logging_check.py
└── reporter/
    ├── json_reporter.py
    └── html_reporter.py
```

---

## Finding 데이터 모델

모든 점검 결과는 `Finding` dataclass로 통일된다.

```python
from dataclasses import dataclass
from enum import Enum

class Severity(Enum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"
    PASS = "pass"

@dataclass
class Finding:
    check_id: str        # "SSH-002"
    title: str           # "SSH Root Login Permitted"
    severity: Severity
    description: str     # 현재 상태 설명
    recommendation: str  # 조치 방법
    detail: str = ""     # 원본 설정값, 파일 경로 등
    cis_reference: str = ""  # "CIS 5.2.8"
    passed: bool = False
```

`passed=True`는 점검을 통과한 경우다. severity와 별개로 passed 플래그를 둔 이유는, 통과한 항목도 리포트에 표시해서 "이 항목은 확인했고 문제없음"을 명시적으로 보여주기 위해서다.

---

## BaseChecker 추상 클래스

모든 체커가 상속하는 기반 클래스. `run()` 메서드만 구현하면 된다.

```python
from abc import ABC, abstractmethod
from typing import List, Optional

class BaseChecker(ABC):
    category: str = ""

    @abstractmethod
    def run(self) -> List[Finding]:
        pass

    def _read_file(self, path: str) -> Optional[str]:
        try:
            with open(path, "r", errors="replace") as f:
                return f.read()
        except (PermissionError, FileNotFoundError):
            return None  # 파일 없거나 권한 없으면 None 반환

    def _run_command(self, cmd: str) -> Optional[str]:
        import subprocess
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=10
            )
            return result.stdout.strip()
        except Exception:
            return None
```

`_read_file`이 예외 대신 `None`을 반환하는 게 중요하다. root 권한이 없으면 `/etc/shadow`나 `/etc/audit/audit.rules`를 읽을 수 없는데, 예외로 터뜨리면 해당 카테고리 전체가 실패한다. `None` 반환 후 체커 내에서 처리하는 게 훨씬 안정적이다.

---

## SSH 점검 핵심 로직

`sshd_config`를 파싱해서 딕셔너리로 만들고, 각 키를 확인하는 구조다.

```python
def _parse_sshd_config(self) -> Optional[dict]:
    content = self._read_file("/etc/ssh/sshd_config")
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
```

파싱 후 개별 점검은 이런 패턴으로 통일했다:

```python
def _check_root_login(self, config: dict) -> Finding:
    val = config.get("permitrootlogin", "yes").lower()  # 기본값 "yes" (최악의 경우)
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
```

`config.get("permitrootlogin", "yes")`에서 기본값을 "yes"로 준 게 의도적이다. 설정이 없으면 SSH 기본값(대부분 yes)으로 동작하는데, 이 경우를 안전하게 처리하려면 최악의 경우로 가정하는 게 맞다.

---

## SUID 점검 — GTFOBins 교차 검증

단순히 SUID 파일 목록을 나열하는 것보다, 알려진 권한 상승 벡터를 탐지하는 게 훨씬 가치 있다.

```python
HIGH_RISK_SUID = {
    "/usr/bin/find", "/usr/bin/vim", "/usr/bin/python3",
    "/usr/bin/perl", "/usr/bin/awk", "/usr/bin/bash",
    "/usr/bin/nmap", "/usr/bin/env", "/usr/bin/less",
    # ... GTFOBins SUID 목록 기반
}

KNOWN_SUID_WHITELIST = {
    "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su",
    "/usr/bin/newgrp", "/usr/bin/chsh", "/usr/bin/gpasswd",
    # ... 정상 SUID 바이너리 화이트리스트
}
```

파일시스템 워크는 `os.walk`로 처리한다. `/proc`, `/sys`, `/dev`는 건너뛰지 않으면 무한루프가 생기거나 커널 인터페이스를 건드릴 수 있어서 명시적으로 제외했다:

```python
for root, dirs, files in os.walk(search_path, followlinks=False):
    dirs[:] = [d for d in dirs
               if not os.path.islink(os.path.join(root, d))
               and os.path.join(root, d) not in ("/proc", "/sys", "/dev")]
    for fname in files:
        fpath = os.path.join(root, fname)
        try:
            st = os.lstat(fpath)  # lstat: 심볼릭 링크 자체 stat
        except (PermissionError, OSError):
            continue
        mode = st.st_mode
        if not stat.S_ISREG(mode):  # 정규 파일만
            continue
        if mode & stat.S_ISUID:
            suid_files.append(fpath)
```

`os.lstat()` 사용이 중요하다. `os.stat()`은 심볼릭 링크를 따라가는데, SUID 심볼릭 링크는 타겟 파일의 권한을 따르므로 링크 자체를 검사해도 의미가 없다. `lstat`으로 링크 자체를 확인하고 `S_ISREG`로 정규 파일만 처리한다.

---

## 서비스 & 포트 점검 — 도구 가용성 대응

`ss`와 `netstat` 모두를 시도하는 fallback 패턴:

```python
def _check_open_ports(self):
    listening = {}
    ss_out = self._run_command("ss -tlnup 2>/dev/null")
    if ss_out:
        for line in ss_out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            local_addr = parts[4]
            if ":" in local_addr:
                port_str = local_addr.rsplit(":", 1)[-1]
                try:
                    port = int(port_str)
                    listening[port] = (parts[0], local_addr, parts[6] if len(parts) > 6 else "")
                except ValueError:
                    pass
    else:
        # netstat fallback
        netstat_out = self._run_command("netstat -tlnup 2>/dev/null")
        # ... 파싱 로직
```

`rsplit(":", 1)[-1]`로 포트를 추출하는 게 IPv6 주소(`[::]:22`) 처리에서 안전하다. IPv4 `0.0.0.0:22`와 IPv6 `*:22`를 모두 처리할 수 있다.

---

## Cron 의심 패턴 탐지

regex 패턴 매칭으로 의심스러운 cron 명령을 탐지한다:

```python
suspicious_patterns = [
    (r"curl\s+.*\|\s*(ba)?sh", "Remote code execution via curl pipe"),
    (r"wget\s+.*\|\s*(ba)?sh", "Remote code execution via wget pipe"),
    (r"base64\s+--decode",     "Base64 decode — possible obfuscation"),
    (r"nc\s+-[elp]",           "Netcat listener/reverse shell"),
    (r"bash\s+-i\s*>&",        "Interactive reverse bash shell"),
    (r"/tmp/",                 "Script executed from /tmp"),
    (r"/dev/shm/",             "Execution from /dev/shm"),
]

for fpath in cron_files_to_check:
    content = self._read_file(fpath)
    if content is None:
        continue
    for lineno, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for pattern, desc in suspicious_patterns:
            if re.search(pattern, line, re.IGNORECASE):
                all_suspicious.append(
                    f"{fpath}:{lineno}: [{desc}] {line[:100]}"
                )
```

`re.IGNORECASE`를 써야 `CURL`, `Wget` 같은 변형도 잡힌다. 실제 공격자 코드에서 대소문자 변형이 자주 사용된다.

---

## Auditor 오케스트레이터

체커들을 모아서 순서대로 실행하고 결과를 집계한다:

```python
class Auditor:
    def __init__(self, categories: List[str] = None):
        all_checkers = [
            SSHChecker(), SUIDChecker(), PasswordChecker(),
            ServiceChecker(), CronChecker(), LoggingChecker(),
        ]
        if categories:
            self.checkers = [c for c in all_checkers
                             if c.category.lower() in [x.lower() for x in categories]]
        else:
            self.checkers = all_checkers

    def run(self) -> Dict[str, Any]:
        all_findings = []
        for checker in self.checkers:
            try:
                findings = checker.run()
                all_findings.extend(findings)
            except Exception as e:
                # 한 체커가 실패해도 나머지 계속 실행
                all_findings.append(Finding(
                    check_id="SYS-ERR",
                    title=f"Checker Error: {checker.category}",
                    severity=Severity.WARNING,
                    description=str(e),
                    ...
                ))
        return {"meta": ..., "summary": ..., "findings": [f.to_dict() for f in all_findings]}
```

체커 하나가 예외를 던져도 전체 감사가 중단되지 않도록 `try/except`로 감쌌다. 특권 명령 실패, 파일 시스템 접근 오류 등 다양한 환경 변수에 대응하기 위해서다.

---

## HTML 리포트 렌더링 구조

외부 CSS 프레임워크 없이 다크테마 HTML을 생성한다. CSS 변수로 색상을 관리해서 테마 수정이 용이하다:

```python
SEVERITY_COLOR = {
    "critical": "#ef4444",
    "warning":  "#f59e0b",
    "info":     "#3b82f6",
    "pass":     "#10b981",
}

# Finding 카드 렌더링
findings_html += f"""
<div class="finding-card" style="border-left: 4px solid {color}">
    <div class="finding-header">
        <span class="check-id">{html.escape(f['check_id'])}</span>
        <span class="badge {badge_class}">{sev.upper()}</span>
    </div>
    <h3>{html.escape(f['title'])}</h3>
    <p>{html.escape(f['description'])}</p>
    <p><strong>Recommendation:</strong> {html.escape(f['recommendation'])}</p>
    <pre>{html.escape(f['detail'])}</pre>
</div>
"""
```

`html.escape()`를 모든 동적 컨텐츠에 적용하는 것 중요하다. 리포트 자체가 XSS 벡터가 되면 아이러니하다.

---

## CLI 진입점 설계

`argparse`로 카테고리 필터, 출력 포맷, 출력 디렉토리를 제어한다.

```bash
sudo python3 main.py --categories ssh pwd --format html --output-dir /var/audit
```

exit code가 의미를 가지도록 설계했다:
- `0` — 전부 통과 또는 Info만
- `1` — Warning 이상 존재
- `2` — Critical 존재

이렇게 하면 CI/CD 파이프라인에서 `if [ $? -eq 2 ]; then alert; fi` 같이 쓸 수 있다.

---

## 다음 글

Part 3에서는 실제 Ubuntu 22.04에서 실행한 결과 리포트 예시와, 이 도구의 한계점 및 개선 방향을 다룬다.

코드 전체: [github.com/ruh-r/linux-security-auditor](https://github.com/ruh-r/linux-security-auditor)
