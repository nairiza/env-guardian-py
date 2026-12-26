from dataclasses import dataclass, field
from typing import List, Optional


class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass(frozen=True)
class EnvEntry:
    key: str
    value: str
    line: int
    raw_line: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    key: str
    line: int
    message: str
    recommendation: str


@dataclass
class AuditReport:
    target_file: str
    example_file: Optional[str]
    sha256: str
    total_keys: int
    score: int
    risk_level: str
    audited_at: str
    findings: List[Finding] = field(default_factory=list)