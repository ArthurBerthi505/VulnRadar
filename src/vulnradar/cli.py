"""Linha de comando."""

import io
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from vulnradar import __version__
from vulnradar.core import engine
from vulnradar.reporters import json_report, terminal

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    # Um traceback com variáveis locais poderia imprimir o conteúdo de arquivos com segredos.
    pretty_exceptions_show_locals=False,
)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"vulnradar {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Mostra a versão e sai."
        ),
    ] = False,
) -> None:
    """Encontra falhas de segurança no seu código e explica como corrigir."""
    # Um caractere que o console não representa não pode derrubar o relatório.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, help="Pasta ou arquivo a analisar.")] = Path(
        "."
    ),
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Formato do relatório.")
    ] = OutputFormat.TERMINAL,
    history: Annotated[
        bool,
        typer.Option("--history/--no-history", help="Analisa também o histórico do Git."),
    ] = True,
    ignore: Annotated[
        bool,
        typer.Option("--ignore/--no-ignore", help="Respeita o arquivo .vulnradarignore."),
    ] = True,
    dependencies: Annotated[
        bool,
        typer.Option(
            "--deps/--no-deps", help="Confere as dependências no OSV.dev (envia nome e versão)."
        ),
    ] = True,
) -> None:
    """Procura segredos e dependências vulneráveis em PATH.

    Sai com código 1 se houver achado crítico e 3 se alguma verificação não pôde ser feita.
    """
    result = engine.scan(path, history=history, ignore=ignore, dependencies=dependencies)
    if output_format is OutputFormat.JSON:
        typer.echo(json_report.render(result))
    else:
        terminal.render(result, Console())
    if result.has_critical:
        raise typer.Exit(code=1)
    if result.incomplete:
        raise typer.Exit(code=3)
