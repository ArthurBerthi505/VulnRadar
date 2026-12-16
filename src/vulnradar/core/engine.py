"""Percorre os arquivos do alvo e entrega cada um aos scanners.

O conteúdo analisado é sempre tratado como não confiável: só é lido, nunca executado, e links
simbólicos não são seguidos para que um repositório não consiga apontar para fora dele mesmo.
"""

import codecs
import os
from collections.abc import Iterator, Sequence
from pathlib import Path

from vulnradar.core.models import ScanResult, SkippedFile
from vulnradar.scanners.base import BaseScanner, SourceFile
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


def default_scanners() -> list[BaseScanner]:
    return [SecretsScanner()]


def scan(root: Path, scanners: Sequence[BaseScanner] | None = None) -> ScanResult:
    """Analisa um arquivo ou uma pasta."""
    if not root.exists():
        raise FileNotFoundError(f"Caminho não encontrado: {root}")

    active = list(scanners) if scanners is not None else default_scanners()
    result = ScanResult()

    for path in _walk(root, result.skipped):
        relative = _relative(path, root)
        content = _read(path, relative, result.skipped)
        if content is None:
            continue
        result.files_scanned += 1
        source = SourceFile(relative, content)
        for scanner in active:
            result.findings.extend(scanner.scan_file(source))

    for scanner in active:
        result.findings.extend(scanner.finish())

    result.findings.sort(key=lambda f: (-f.severity, f.path, f.line, f.rule_id))
    return result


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


def _read(path: Path, relative: str, skipped: list[SkippedFile]) -> str | None:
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
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        skip("não foi possível ler")
        return None

    if len(data) > MAX_FILE_BYTES:
        skip("maior que 2 MB")
        return None

    # O PowerShell do Windows grava UTF-16 por padrão, inclusive arquivos .env.
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    if b"\x00" in data[:8192]:
        skip("arquivo binário")
        return None
    return data.decode("utf-8-sig", errors="replace")
