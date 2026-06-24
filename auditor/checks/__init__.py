from abc import ABC, abstractmethod
from typing import List, Optional
from ..models import Finding


class BaseChecker(ABC):
    category: str = ""

    @abstractmethod
    def run(self) -> List[Finding]:
        """Run all checks in this category and return findings."""
        pass

    def _read_file(self, path: str) -> Optional[str]:
        try:
            with open(path, "r", errors="replace") as f:
                return f.read()
        except (PermissionError, FileNotFoundError):
            return None

    def _run_command(self, cmd: str) -> Optional[str]:
        import subprocess
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=10
            )
            return result.stdout.strip()
        except Exception:
            return None
