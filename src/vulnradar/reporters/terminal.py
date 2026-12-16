"""Relatório para leitura no terminal."""

from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from vulnradar.core.models import Finding, ScanResult, Severity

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
        header.append(f" {_printable(finding.title)}", style="bold")
        console.print(header)
        location = f"{finding.path}:{finding.line}  {finding.snippet}"
        for line in (
            location,
            _origin(finding),
            f"Por quê: {finding.explanation}",
            f"Como corrigir: {finding.remediation}",
            f"id:{finding.id}",
        ):
            if line:
                # Parte do texto vem de fora (OSV, nomes de arquivo): nada de controle passa.
                console.print(Padding(Text(_printable(line)), (0, 0, 0, 2)))
        console.print()

    console.print(Text(_summary(result), style="bold"))
    details = f"{_count(result.files_scanned, 'arquivo analisado', 'arquivos analisados')}"
    if result.commits_scanned is not None:
        details += f", {_count(result.commits_scanned, 'commit', 'commits')} no histórico"
    if (checked := result.dependencies_checked) is not None:
        details += f", {_count(checked, 'dependência conferida', 'dependências conferidas')}"
    if result.skipped:
        ignored = _count(len(result.skipped), "item não analisado", "itens não analisados")
        details += f", {ignored} (use --format json para ver quais)"
    console.print(Text(f"{details}."))
    if result.ignored:
        total = _count(len(result.ignored), "achado ignorado", "achados ignorados")
        console.print(Text(f"{total} pelo .vulnradarignore (veja com --no-ignore)."))
    if result.findings:
        console.print(
            Text("É um falso positivo? Copie a linha id:... dele para o arquivo .vulnradarignore.")
        )
    for warning in result.warnings:
        console.print(Text(f"Atenção: {_printable(warning)}", style="yellow"))


def _origin(finding: Finding) -> str:
    if finding.commit is None:
        return ""
    where = f"commit {finding.commit[:7]} ({finding.commit_date})"
    if finding.current:
        return f"Já está no histórico desde o {where}."
    return f"Só no histórico: saiu dos arquivos atuais, mas continua no {where}."


def _summary(result: ScanResult) -> str:
    if not result.findings:
        if result.ignored:
            return "Nenhum achado fora do .vulnradarignore."
        return "Nenhum problema foi encontrado nas verificações feitas."
    parts = []
    for severity in sorted(Severity, reverse=True):
        total = sum(1 for finding in result.findings if finding.severity is severity)
        if total:
            parts.append(f"{total} de gravidade {severity.label}")
    total_text = _count(len(result.findings), "achado", "achados")
    old = sum(1 for finding in result.findings if not finding.current)
    suffix = f" ({old} só no histórico)" if old else ""
    return f"{total_text}: {', '.join(parts)}{suffix}."


def _count(total: int, singular: str, plural: str) -> str:
    return f"{total} {singular if total == 1 else plural}"


def _printable(value: str) -> str:
    """Remove caracteres de controle, que poderiam manipular o terminal."""
    return "".join(char if char.isprintable() else "?" for char in value)
