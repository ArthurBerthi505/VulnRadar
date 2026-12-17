"""Percorre os arquivos do alvo e o histórico Git e entrega cada conteúdo aos scanners.

O conteúdo analisado é sempre tratado como não confiável: só é lido, nunca executado, e links
simbólicos não são seguidos para que um repositório não consiga apontar para fora dele mesmo.
"""

import codecs
import os
from collections.abc import Iterator, Sequence
from dataclasses import replace
from pathlib import Path

from vulnradar.core import git_history
from vulnradar.core.ignore import IGNORE_FILE, NO_RULES, IgnoreRules, parse
from vulnradar.core.models import Finding, ScanResult, SkippedFile
from vulnradar.scanners.base import BaseScanner, SourceFile
from vulnradar.scanners.dependencies import DependencyScanner
from vulnradar.scanners.secrets import SecretsScanner

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "node_modules",
        "venv",
    }
)
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_BYTES = 20 * 1024 * 1024
"""Um package-lock.json passa fácil de 2 MB."""


def default_scanners(*, dependencies: bool = True) -> list[BaseScanner]:
    scanners: list[BaseScanner] = [SecretsScanner()]
    if dependencies:
        scanners.append(DependencyScanner())
    return scanners


def scan(
    root: Path,
    scanners: Sequence[BaseScanner] | None = None,
    *,
    history: bool = True,
    ignore: bool = True,
    dependencies: bool = True,
) -> ScanResult:
    """Analisa um arquivo ou uma pasta. Em pastas com Git, analisa também o histórico.

    Com `ignore`, respeita o `.vulnradarignore` da pasta analisada. Com `dependencies`, consulta
    o OSV.dev sobre as dependências declaradas.
    """
    if not root.exists():
        raise FileNotFoundError(f"Caminho não encontrado: {root}")

    active = list(scanners) if scanners is not None else default_scanners(dependencies=dependencies)
    result = ScanResult()
    rules = _load_rules(root, result) if ignore else NO_RULES
    large_names = frozenset[str]().union(*(scanner.large_file_names for scanner in active))

    for path in _walk(root, result.skipped):
        relative = _relative(path, root)
        limit = MAX_MANIFEST_BYTES if path.name in large_names else MAX_FILE_BYTES
        content = _read(path, relative, result.skipped, limit)
        if content is None:
            continue
        result.files_scanned += 1
        source = SourceFile(relative, content)
        for scanner in active:
            result.findings.extend(scanner.scan_file(source))

    for scanner in active:
        result.findings.extend(scanner.finish())
        scanner.report(result)

    # Separa os ignorados antes de juntar o histórico, para que um caminho ignorado não
    # esconda o mesmo segredo em outro lugar.
    ignored = {(f.id, f.path): f for f in result.findings if rules.matches(f)}
    result.findings = [f for f in result.findings if not rules.matches(f)]

    if history and root.is_dir():
        history_scanners = [scanner for scanner in active if scanner.scans_history]
        _scan_history(root, history_scanners, rules, result, ignored)

    result.ignored = list(ignored.values())
    result.findings.sort(key=lambda f: (-f.severity, not f.current, f.path, f.line, f.rule_id))
    return result


def _load_rules(root: Path, result: ScanResult) -> IgnoreRules:
    folder = root if root.is_dir() else root.parent
    path = folder / IGNORE_FILE
    if not path.exists() and not path.is_symlink():
        return NO_RULES
    problems: list[SkippedFile] = []
    content = _read(path, IGNORE_FILE, problems)
    if content is None:
        result.warnings.append(f"{IGNORE_FILE} não foi usado: {problems[0].reason}.")
        return NO_RULES
    rules, warnings = parse(content)
    result.warnings.extend(warnings)
    return rules


def _scan_history(
    root: Path,
    scanners: Sequence[BaseScanner],
    rules: IgnoreRules,
    result: ScanResult,
    ignored: dict[tuple[str, str], Finding],
) -> None:
    """Junta ao resultado o que o histórico revela.

    Cada segredo aparece uma vez: quem ainda está nos arquivos atuais ganha o commit de origem,
    e quem foi apagado entra como achado só do histórico.
    """
    leaked: dict[str, Finding] = {}
    try:
        past = git_history.list_history(root, IGNORED_DIRS)
        if past.shallow:
            result.warnings.append(
                "Clone raso: só parte do histórico está disponível. Rode `git fetch --unshallow` "
                "(no GitHub Actions, use `fetch-depth: 0`)."
            )
        for blob in git_history.read_blobs(root, past.files, MAX_FILE_BYTES):
            if blob.problem is not None:
                name = f"{blob.file.path} @ {blob.file.commit[:7]}"
                result.skipped.append(SkippedFile(name, blob.problem))
                continue
            content = _decode(blob.data)
            if content is None:
                continue
            source = SourceFile(blob.file.path, content)
            for scanner in scanners:
                for finding in scanner.scan_file(source):
                    old = replace(
                        finding,
                        commit=blob.file.commit,
                        commit_date=blob.file.date,
                        current=False,
                    )
                    if rules.matches(old):
                        ignored.setdefault((old.id, old.path), old)
                    else:
                        leaked.setdefault(old.id, old)
        result.commits_scanned = past.commits
    except git_history.HistoryUnavailableError as error:
        result.warnings.append(f"Histórico Git não analisado: {error}.")

    present = {finding.id for finding in result.findings}
    for index, finding in enumerate(result.findings):
        if origin := leaked.get(finding.id):
            result.findings[index] = replace(
                finding, commit=origin.commit, commit_date=origin.commit_date
            )
    result.findings.extend(old for key, old in leaked.items() if key not in present)


def _walk(root: Path, skipped: list[SkippedFile]) -> Iterator[Path]:
    if root.is_file():
        yield root
        return

    def on_error(error: OSError) -> None:
        path = _relative(Path(error.filename), root)
        skipped.append(SkippedFile(path, "pasta sem permissão de leitura"))

    for directory, dirnames, filenames in os.walk(root, onerror=on_error):
        keep = []
        for name in sorted(dirnames):
            if name in IGNORED_DIRS:
                continue
            path = Path(directory) / name
            # os.walk não segue links simbólicos, mas seguiria junções do Windows.
            if path.is_symlink() or path.is_junction():
                skipped.append(SkippedFile(_relative(path, root), "link para outra pasta"))
                continue
            keep.append(name)
        dirnames[:] = keep

        for name in sorted(filenames):
            yield Path(directory) / name


def _relative(path: Path, root: Path) -> str:
    if path == root:
        return path.name
    return path.relative_to(root).as_posix()


def _read(
    path: Path, relative: str, skipped: list[SkippedFile], limit: int = MAX_FILE_BYTES
) -> str | None:
    def skip(reason: str) -> None:
        skipped.append(SkippedFile(relative, reason))

    try:
        if path.is_symlink():
            skip("link simbólico")
            return None
        if not path.is_file():
            skip("não é um arquivo comum")
            return None
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError:
        skip("não foi possível ler")
        return None

    if len(data) > limit:
        skip(f"maior que {limit // (1024 * 1024)} MB")
        return None

    content = _decode(data)
    if content is None:
        skip("arquivo binário")
    return content


def _decode(data: bytes) -> str | None:
    """Texto do arquivo, ou `None` se for binário."""
    # O PowerShell do Windows grava UTF-16 por padrão, inclusive arquivos .env.
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8-sig", errors="replace")
