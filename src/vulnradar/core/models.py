"""Modelos de dados compartilhados por scanners e relatórios."""

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Gravidade de um achado. Quanto maior o valor, mais grave."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return _LABELS[self]


_LABELS = {
    Severity.INFO: "info",
    Severity.LOW: "baixa",
    Severity.MEDIUM: "média",
    Severity.HIGH: "alta",
    Severity.CRITICAL: "crítica",
}


@dataclass(frozen=True, slots=True)
class Finding:
    """Uma falha encontrada.

    `snippet` já chega mascarado: o valor completo de um segredo nunca é guardado aqui.
    """

    rule_id: str
    title: str
    severity: Severity
    path: str
    line: int
    snippet: str
    explanation: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return {**asdict(self), "severity": self.severity.name.lower()}


@dataclass(frozen=True, slots=True)
class SkippedFile:
    """Arquivo que ficou fora da análise, e por quê."""

    path: str
    reason: str


@dataclass(slots=True)
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped: list[SkippedFile] = field(default_factory=list)

    @property
    def has_critical(self) -> bool:
        return any(finding.severity is Severity.CRITICAL for finding in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "findings": [finding.to_dict() for finding in self.findings],
            "skipped": [asdict(item) for item in self.skipped],
        }
