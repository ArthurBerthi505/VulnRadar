"""Interface comum dos scanners."""

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass

from vulnradar.core.models import Finding, ScanResult


@dataclass(frozen=True, slots=True)
class SourceFile:
    path: str
    """Caminho relativo à raiz analisada, sempre com `/`."""
    content: str


class BaseScanner(ABC):
    name: str
    scans_history: bool = False
    """Se o scanner também deve receber versões antigas dos arquivos, vindas do histórico Git."""
    large_file_names: frozenset[str] = frozenset()
    """Arquivos que este scanner precisa ler mesmo acima do limite de tamanho normal."""

    @abstractmethod
    def scan_file(self, file: SourceFile) -> Iterable[Finding]:
        """Analisa um arquivo de texto."""

    def finish(self) -> Iterable[Finding]:
        """Chamado depois do último arquivo, para scanners que consultam APIs em lote."""
        return ()

    def report(self, result: ScanResult) -> None:  # noqa: B027 - opcional
        """Chamado por último, para o scanner registrar avisos e contadores."""
