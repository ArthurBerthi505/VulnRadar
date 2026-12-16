"""Leitura do histórico Git, para achar o que já foi apagado dos arquivos atuais.

O repositório é tratado como não confiável: o git é chamado pelo caminho absoluto, sem verificar
assinaturas, sem objetos substituídos e sem acesso à rede.
"""

import os
import subprocess
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO

_REGULAR_FILE_MODES = {"100644", "100755"}
# Variáveis que fariam o git ler outro repositório que não o pedido (em um hook, por exemplo).
_REDIRECTING_VARIABLES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_NAMESPACE",
)


class HistoryUnavailableError(Exception):
    """O histórico não pôde ser lido. A mensagem explica o motivo ao usuário."""


@dataclass(frozen=True, slots=True)
class HistoricalFile:
    """Uma versão de um arquivo, atribuída ao primeiro commit em que apareceu."""

    blob: str
    commit: str
    date: str
    path: str


@dataclass(frozen=True, slots=True)
class History:
    commits: int
    shallow: bool
    files: list[HistoricalFile]


@dataclass(frozen=True, slots=True)
class Blob:
    file: HistoricalFile
    data: bytes = b""
    problem: str | None = None


def list_history(root: Path, ignored_dirs: frozenset[str]) -> History:
    """Lista cada versão distinta de arquivo em todos os branches e tags, da mais antiga à nova."""
    git = _find_git()
    if _run(git, root, "rev-parse", "--is-inside-work-tree").strip() != b"true":
        raise HistoryUnavailableError("a pasta não faz parte de uma árvore de trabalho Git")
    shallow = _run(git, root, "rev-parse", "--is-shallow-repository").strip() == b"true"
    output = _run(
        git,
        root,
        "log",
        "--all",
        "--topo-order",
        "--reverse",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-renames",
        "--relative",
        "--no-show-signature",
        # Pega também o que só existe na resolução de conflito de um merge.
        "--diff-merges=first-parent",
        "--format=%x01%H %as",
    )

    commits = 0
    commit = date = ""
    # O mesmo conteúdo em outro caminho conta de novo: um dos dois pode estar no .vulnradarignore.
    seen: set[tuple[str, str]] = set()
    files: list[HistoricalFile] = []
    tokens = iter(output.decode("utf-8", errors="replace").split("\0"))
    for token in tokens:
        token = token.lstrip("\n")
        if token.startswith("\x01"):
            commit, _, date = token[1:].strip().partition(" ")
            commits += 1
        elif token.startswith(":"):
            _, mode, _, blob, status = token[1:].split(" ")
            path = next(tokens)
            if status == "D" or mode not in _REGULAR_FILE_MODES or (blob, path) in seen:
                continue
            if ignored_dirs.intersection(path.split("/")[:-1]):
                continue
            seen.add((blob, path))
            files.append(HistoricalFile(blob, commit, date, path))

    return History(commits=commits, shallow=shallow, files=files)


def read_blobs(root: Path, files: Sequence[HistoricalFile], max_bytes: int) -> Iterator[Blob]:
    """Lê o conteúdo de cada versão com um único processo `git cat-file`."""
    command = _command(_find_git(), root, "cat-file", "--batch")
    with subprocess.Popen(  # noqa: S603 - argumentos fixos, sem shell
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_environment(),
    ) as process:
        assert process.stdin and process.stdout  # noqa: S101 - garantido por PIPE
        for file in files:
            process.stdin.write(file.blob.encode("ascii") + b"\n")
            process.stdin.flush()
            yield _read_one(process.stdout, file, max_bytes)


def _read_one(stream: IO[bytes], file: HistoricalFile, max_bytes: int) -> Blob:
    header = stream.readline().split()
    if not header:
        raise HistoryUnavailableError("o git encerrou antes do fim da leitura")
    if len(header) != 3:
        return Blob(file, problem="objeto ausente no repositório")

    size = int(header[2])
    if size > max_bytes:
        remaining = size + 1
        while remaining and (chunk := stream.read(min(remaining, 65536))):
            remaining -= len(chunk)
        return Blob(file, problem="maior que 2 MB")

    data = stream.read(size)
    stream.read(1)  # quebra de linha que o git põe depois do conteúdo
    return Blob(file, data=data)


def _find_git() -> str:
    """Procura o git só em pastas absolutas do PATH.

    No Windows, chamar apenas `git` executaria um `git.exe` plantado na pasta atual, que pode ser
    justamente o projeto não confiável que está sendo analisado.
    """
    name = "git.exe" if os.name == "nt" else "git"
    for entry in os.get_exec_path():
        directory = Path(entry)
        if not directory.is_absolute():
            continue
        candidate = directory / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise HistoryUnavailableError("o Git não foi encontrado no PATH")


def _command(git: str, root: Path, *arguments: str) -> list[str]:
    return [git, "-c", "core.fsmonitor=false", "-C", str(root), *arguments]


def _environment() -> dict[str, str]:
    environment = {k: v for k, v in os.environ.items() if k not in _REDIRECTING_VARIABLES}
    environment.update(
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="none",
        GIT_TERMINAL_PROMPT="0",
        LC_ALL="C",
    )
    return environment


def _run(git: str, root: Path, *arguments: str) -> bytes:
    completed = subprocess.run(  # noqa: S603 - argumentos fixos, sem shell
        _command(git, root, *arguments),
        capture_output=True,
        env=_environment(),
        check=False,
    )
    if completed.returncode == 0:
        return completed.stdout

    message = completed.stderr.decode("utf-8", errors="replace").strip()
    if "not a git repository" in message:
        raise HistoryUnavailableError("a pasta não é um repositório Git")
    first_line = message.splitlines()[0] if message else f"código {completed.returncode}"
    raise HistoryUnavailableError(f"o git falhou ({first_line})")
