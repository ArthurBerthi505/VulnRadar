"""O arquivo `.vulnradarignore`, para calar falsos positivos.

Cada linha é um padrão de caminho, com a mesma sintaxe do `.gitignore`, ou `id:<código>` para um
achado específico. O que for ignorado continua contado no relatório: nada some em silêncio.
"""

import re
from dataclasses import dataclass

from pathspec import GitIgnoreSpec

from vulnradar.core.models import Finding

IGNORE_FILE = ".vulnradarignore"
_ID_LINE = re.compile(r"id:([0-9a-f]{16})(?:\s+#.*)?")


@dataclass(frozen=True, slots=True)
class IgnoreRules:
    paths: GitIgnoreSpec
    ids: frozenset[str]

    def matches(self, finding: Finding) -> bool:
        return finding.id in self.ids or self.paths.match_file(finding.path)


def parse(text: str) -> tuple[IgnoreRules, list[str]]:
    """Devolve as regras e um aviso para cada linha que não foi entendida."""
    ids: set[str] = set()
    patterns: list[str] = []
    warnings: list[str] = []

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("id:"):
            if match := _ID_LINE.fullmatch(line):
                ids.add(match[1])
            else:
                warnings.append(f"Linha {number} do {IGNORE_FILE} ignorada: código inválido.")
            continue
        try:
            GitIgnoreSpec.from_lines([line])
        except ValueError:
            warnings.append(f"Linha {number} do {IGNORE_FILE} ignorada: padrão inválido.")
        else:
            patterns.append(line)

    return IgnoreRules(GitIgnoreSpec.from_lines(patterns), frozenset(ids)), warnings


NO_RULES = parse("")[0]
