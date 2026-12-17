"""Leitura dos arquivos que declaram dependências, em Python e em npm.

Só dependências com versão exata podem ser conferidas. As demais são contadas, para o relatório
dizer o que ficou de fora. Os arquivos são apenas lidos: nada é instalado nem executado.
"""

import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from vulnradar.core.osv import Package

NPM_LOCK_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json"})
_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_VERSION = re.compile(r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)")
_JSON_KEY = re.compile(r'\s*"((?:[^"\\]|\\.)*)"\s*:')
_POETRY_EXACT = re.compile(r"(?:==)?\s*(\d+(?:\.\d+)*(?:[a-z]+\d*)?(?:\.post\d+)?)")


@dataclass(frozen=True, slots=True)
class Entry:
    package: Package
    line: int


@dataclass(slots=True)
class Manifest:
    path: str
    entries: list[Entry] = field(default_factory=list)
    unpinned: int = 0
    """Dependências declaradas sem versão exata, que não dá para conferir."""


def parse_manifest(path: str, content: str) -> Manifest | None:
    """Devolve `None` se o arquivo não declara dependências.

    Levanta `ValueError` se o arquivo é um manifesto, mas não pôde ser lido.
    """
    pure = PurePosixPath(path)
    name = pure.name
    manifest = Manifest(path)
    try:
        if name in NPM_LOCK_NAMES:
            _package_lock(manifest, content)
        elif name == "package.json":
            _package_json(manifest, content)
        elif name == "pyproject.toml":
            _pyproject(manifest, content)
        elif name.endswith(".txt") and (
            name.startswith("requirements") or pure.parent.name == "requirements"
        ):
            _requirements(manifest, content)
        else:
            return None
    except RecursionError as error:
        raise ValueError("estrutura aninhada demais") from error
    return manifest


def _add(manifest: Manifest, ecosystem: str, name: str, version: str, line: int) -> None:
    manifest.entries.append(Entry(Package(ecosystem, name, version), line))


# Python


def _requirements(manifest: Manifest, content: str) -> None:
    for line, text in _logical_lines(content):
        text = re.split(r"(?:^|\s)#", text, maxsplit=1)[0]
        text = re.split(r"\s--", text, maxsplit=1)[0].strip()  # --hash e afins
        if text and not text.startswith("-"):
            _python_requirement(manifest, text, line)


def _logical_lines(content: str) -> Iterator[tuple[int, str]]:
    """Junta as linhas terminadas em `\\`, guardando o número da primeira."""
    start, parts = 0, []
    for number, line in enumerate(content.splitlines(), start=1):
        start = start or number
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        yield start, " ".join([*parts, line])
        start, parts = 0, []
    if parts:
        yield start, " ".join(parts)


def _python_requirement(manifest: Manifest, text: str, line: int) -> None:
    try:
        requirement = Requirement(text)
    except InvalidRequirement:
        manifest.unpinned += 1
        return
    specifiers = list(requirement.specifier)
    if (
        len(specifiers) != 1
        or specifiers[0].operator not in ("==", "===")
        or "*" in specifiers[0].version
    ):
        manifest.unpinned += 1
        return
    _add(manifest, "PyPI", canonicalize_name(requirement.name), specifiers[0].version, line)


def _pyproject(manifest: Manifest, content: str) -> None:
    data = tomllib.loads(content)
    lines = content.splitlines()

    def line_of(*needles: str) -> int:
        for number, text in enumerate(lines, start=1):
            if all(needle in text for needle in needles):
                return number
        return 1

    project = _table(data.get("project"))
    groups = [
        project.get("dependencies"),
        *_table(project.get("optional-dependencies")).values(),
        *_table(data.get("dependency-groups")).values(),
    ]
    for group in groups:
        for text in group if isinstance(group, list) else []:
            if isinstance(text, str):
                _python_requirement(manifest, text, line_of(text))

    poetry = _table(_table(data.get("tool")).get("poetry"))
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [_table(g).get("dependencies") for g in _table(poetry.get("group")).values()]
    for table in tables:
        for name, spec in _table(table).items():
            if name.lower() == "python":
                continue
            version = spec.get("version") if isinstance(spec, dict) else spec
            if isinstance(version, str) and (match := _POETRY_EXACT.fullmatch(version.strip())):
                _add(manifest, "PyPI", canonicalize_name(name), match[1], line_of(name, match[1]))
            else:
                manifest.unpinned += 1


# npm


def _package_json(manifest: Manifest, content: str) -> None:
    data = _table(json.loads(content))
    lines = _key_lines(content)
    for section in _NPM_SECTIONS:
        for name, spec in _table(data.get(section)).items():
            resolved = _npm_alias(name, spec) if isinstance(spec, str) else None
            if resolved and (match := _NPM_VERSION.fullmatch(resolved[1].removeprefix("="))):
                _add(manifest, "npm", resolved[0], match[1], lines.get(name, 1))
            else:
                manifest.unpinned += 1


def _package_lock(manifest: Manifest, content: str) -> None:
    data = _table(json.loads(content))
    lines = _key_lines(content)
    if isinstance(packages := data.get("packages"), dict):  # lockfileVersion 2 e 3
        for key, meta in packages.items():
            # Chaves fora de node_modules são o próprio projeto e seus workspaces.
            if "node_modules/" not in key or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[1]
            _locked(manifest, name, meta.get("version"), lines.get(key, 1))
        return

    pending = [_table(data.get("dependencies"))]  # lockfileVersion 1
    while pending:
        for name, meta in pending.pop().items():
            if not isinstance(meta, dict):
                continue
            _locked(manifest, name, meta.get("version"), lines.get(name, 1))
            pending.append(_table(meta.get("dependencies")))


def _locked(manifest: Manifest, name: object, version: object, line: int) -> None:
    resolved = _npm_alias(name, version) if isinstance(version, str) else None
    if resolved and (match := _NPM_VERSION.fullmatch(resolved[1])):
        _add(manifest, "npm", resolved[0], match[1], line)
    else:
        manifest.unpinned += 1  # vem de git, arquivo ou URL


def _npm_alias(name: object, spec: str) -> tuple[str, str] | None:
    """Resolve `npm:pacote@versão`, em que o nome declarado é só um apelido."""
    if spec.startswith("npm:"):
        real, separator, version = spec[4:].rpartition("@")
        return (real, version) if separator and real else None
    return (name, spec) if isinstance(name, str) else None


def _key_lines(content: str) -> dict[str, int]:
    """Linha em que cada chave do JSON aparece pela primeira vez."""
    found: dict[str, int] = {}
    for number, line in enumerate(content.splitlines(), start=1):
        if match := _JSON_KEY.match(line):
            found.setdefault(match[1], number)
    return found


def _table(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}
