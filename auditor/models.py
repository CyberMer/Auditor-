from dataclasses import dataclass, field
from enum import Enum
from typing import List
from datetime import datetime


class Status(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    ERROR = "ERROR"


class Severity(Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


ISO27001_LABELS = {
    "A.8.2":  "Privileged access rights",
    "A.8.3":  "Information access restriction",
    "A.8.5":  "Secure authentication",
    "A.8.7":  "Protection against malware",
    "A.8.8":  "Management of technical vulnerabilities",
    "A.8.9":  "Configuration management",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring activities",
    "A.8.20": "Network security",
    "A.8.21": "Security of network services",
    "A.8.22": "Segregation of networks",
    "A.8.24": "Use of cryptography",
    "A.5.1":  "Policies for information security",
}


@dataclass
class CheckResult:
    id: str
    title: str
    status: Status
    details: str
    recommendation: str
    iso27001_controls: List[str]
    severity: Severity
    category: str


@dataclass
class AuditReport:
    hostname: str
    date: datetime
    results: List[CheckResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.status == Status.PASS)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if r.status == Status.FAIL)

    @property
    def warnings(self) -> int:
        return sum(1 for r in self.results if r.status == Status.WARN)

    @property
    def errors(self) -> int:
        return sum(1 for r in self.results if r.status == Status.ERROR)

    @property
    def compliance_score(self) -> float:
        countable = [r for r in self.results if r.status != Status.ERROR]
        if not countable:
            return 0.0
        passed = sum(1 for r in countable if r.status == Status.PASS)
        return round((passed / len(countable)) * 100, 1)

    @property
    def high_failures(self) -> List[CheckResult]:
        return [r for r in self.results if r.status == Status.FAIL and r.severity == Severity.HIGH]
