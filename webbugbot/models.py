"""Finding models and severity ranks."""
from __future__ import annotations
from dataclasses import asdict, dataclass

CRITICAL, HIGH, MEDIUM, LOW, INFO = "critical", "high", "medium", "low", "info"
RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}

@dataclass(slots=True)
class Finding:
    class_id: int
    name: str
    category: str
    severity: str
    confidence: str
    url: str
    evidence: str
    request: str = ""
    response: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
