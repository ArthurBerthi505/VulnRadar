"""Relatório para leitura no terminal."""

from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from vulnradar.core.models import ScanResult, Severity

_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim",
}


def render(result: ScanResult, console: Console) -> None:
    # Tudo vai como `Text`: nomes de arquivo não podem ser interpretados como marcação do Rich.
    for finding in result.findings:
        header = Text()
        header.append(f" {finding.severity.label.upper()} ", style=_STYLES[finding.severity])
        header.append(f" {finding.title}", style="bold")
        console.print(header)
        location = f"{_printable(finding.path)}:{finding.line}  {_printable(finding.snippet)}"
        for line in (
            location,
            f"Por quê: {finding.explanation}",
            f"Como corrigir: {finding.remediation}",
        ):
            console.print(Padding(Text(line), (0, 0, 0, 2)))
        console.print()

    console.print(Text(_summary(result), style="bold"))
    details = f"{_count(result.files_scanned, 'arquivo analisado', 'arquivos analisados')}"
    if result.skipped:
        ignored = _count(len(result.skipped), "item não analisado", "itens não analisados")
        details += f", {ignored} (use --format json para ver quais)"
    console.print(Text(f"{details}."))


def _summary(result: ScanResult) -> str:
    if not result.findings:
        return "Nenhum segredo dos formatos cobertos foi encontrado."
    parts = []
    for severity in sorted(Severity, reverse=True):
        total = sum(1 for finding in result.findings if finding.severity is severity)
        if total:
            parts.append(f"{total} de gravidade {severity.label}")
    total_text = _count(len(result.findings), "achado", "achados")
    return f"{total_text}: {', '.join(parts)}."


def _count(total: int, singular: str, plural: str) -> str:
    return f"{total} {singular if total == 1 else plural}"


def _printable(value: str) -> str:
    """Remove caracteres de controle, que poderiam manipular o terminal."""
    return "".join(char if char.isprintable() else "?" for char in value)
