"""Dependências com vulnerabilidades conhecidas, segundo o OSV.dev."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from vulnradar.core.cvss import severity_from_vector
from vulnradar.core.models import Finding, ScanResult, Severity
from vulnradar.core.osv import OsvClient, OsvError, Package, Record
from vulnradar.scanners.base import BaseScanner, SourceFile
from vulnradar.scanners.manifests import NPM_LOCK_NAMES, Entry, Manifest, parse_manifest

MAX_LISTED = 4
MAX_UPGRADE_ROUNDS = 5
_NAMED_SEVERITIES = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}

Flaw = list[Record]
"""Os avisos que falam da mesma falha."""


@dataclass(frozen=True, slots=True)
class Upgrade:
    target: str
    still_open: int | None
    """Falhas conhecidas que a versão indicada ainda tem; `None` se não deu para conferir."""


class DependencyScanner(BaseScanner):
    """Junta as dependências de todos os arquivos e consulta o OSV de uma vez, no final."""

    name = "dependencies"
    large_file_names = NPM_LOCK_NAMES

    def __init__(self, client: OsvClient | None = None) -> None:
        self.client = client or OsvClient()
        self._manifests: list[Manifest] = []
        self._warnings: list[str] = []
        self._checked: int | None = None
        self._incomplete = False

    def scan_file(self, file: SourceFile) -> Iterator[Finding]:
        try:
            manifest = parse_manifest(file.path, file.content)
        except ValueError:
            self._warnings.append(f"Não foi possível ler as dependências de {file.path}.")
        else:
            if manifest is not None:
                self._manifests.append(manifest)
        return iter(())

    def finish(self) -> Iterator[Finding]:
        manifests = _without_covered_package_json(self._manifests)
        unpinned = sum(manifest.unpinned for manifest in manifests)
        if unpinned:
            self._warnings.append(
                f"{unpinned} dependência(s) sem versão exata não foram conferidas. "
                "Fixe as versões (==) ou versione o package-lock.json."
            )
        packages = {entry.package for manifest in manifests for entry in manifest.entries}
        if not packages:
            return

        try:
            records, complete = self.client.lookup(packages)
        except OsvError as error:
            self._incomplete = True
            self._warnings.append(
                f"Dependências NÃO conferidas: a consulta ao OSV.dev falhou ({error})."
            )
            return
        self._checked = len(packages)
        if not complete:
            self._incomplete = True
            self._warnings.append(
                "O OSV.dev não devolveu todos os detalhes: a gravidade de algumas falhas pode "
                "estar subestimada."
            )

        flaws = {package: _flaws(records.get(package, [])) for package in packages}
        upgrades = self._upgrades(
            {p: found for p, found in flaws.items() if found and not _is_malicious(found)}
        )
        for manifest in manifests:
            first_seen: dict[Package, Entry] = {}
            for entry in manifest.entries:
                first_seen.setdefault(entry.package, entry)
            for package, entry in first_seen.items():
                if found := flaws[package]:
                    yield _finding(manifest.path, entry, found, upgrades.get(package))

    def _upgrades(self, vulnerable: dict[Package, list[Flaw]]) -> dict[Package, Upgrade]:
        """Para onde atualizar cada pacote, conferindo se o destino também não tem falhas.

        A versão que corrige as falhas de hoje pode ter outras, que não atingem a instalada: cada
        indicação é consultada também, até não sobrar o que corrigir.
        """
        pending = {
            package: target
            for package, flaws in vulnerable.items()
            if (target := _newest_fix(flaws, package))
        }
        upgrades: dict[Package, Upgrade] = {}
        for _ in range(MAX_UPGRADE_ROUNDS):
            if not pending:
                break
            candidates = {p: Package(p.ecosystem, p.name, v) for p, v in pending.items()}
            try:
                records, complete = self.client.lookup(candidates.values())
            except OsvError:
                break
            if not complete:
                break
            for package, candidate in candidates.items():
                flaws = _flaws(records.get(candidate, []))
                if newer := _newest_fix(flaws, candidate):
                    pending[package] = newer
                else:
                    upgrades[package] = Upgrade(pending.pop(package), len(flaws))
        upgrades.update({package: Upgrade(target, None) for package, target in pending.items()})
        return upgrades

    def report(self, result: ScanResult) -> None:
        result.warnings.extend(self._warnings)
        result.dependencies_checked = self._checked
        result.incomplete = result.incomplete or self._incomplete


def _without_covered_package_json(manifests: list[Manifest]) -> list[Manifest]:
    """Com um lock ao lado, ele é quem diz o que está instalado; o package.json sobra."""
    locked = {
        PurePosixPath(m.path).parent
        for m in manifests
        if PurePosixPath(m.path).name in NPM_LOCK_NAMES
    }
    return [
        m
        for m in manifests
        if not (
            PurePosixPath(m.path).name == "package.json" and PurePosixPath(m.path).parent in locked
        )
    ]


def _flaws(records: list[Record]) -> list[Flaw]:
    return _group([record for record in records if not record.get("withdrawn")])


def _is_malicious(flaws: list[Flaw]) -> bool:
    return any(str(r.get("id", "")).startswith("MAL-") for flaw in flaws for r in flaw)


def _finding(path: str, entry: Entry, flaws: list[Flaw], upgrade: Upgrade | None) -> Finding:
    """Um achado por pacote, reunindo todas as falhas dele: é uma única ação para quem lê."""
    package = entry.package
    graded = [(max(_severity(r) or Severity.INFO for r in flaw), flaw) for flaw in flaws]
    graded.sort(key=lambda item: -item[0])
    worst, worst_flaw = graded[0]
    labels = [_label(flaw) for _, flaw in graded]
    listed = ", ".join(labels[:MAX_LISTED])
    if len(labels) > MAX_LISTED:
        listed += f" e mais {len(labels) - MAX_LISTED}"

    malicious = _is_malicious(flaws)
    identifiers = sorted(str(r.get("id")) for _, flaw in graded for r in flaw)
    link = f"https://osv.dev/vulnerability/{worst_flaw[0].get('id')}"
    summary = next((str(r["summary"]) for r in worst_flaw if r.get("summary")), "")

    explanation = f"{len(labels)} falha(s) conhecida(s) nesta versão. "
    if summary:
        explanation += f'A mais grave: "{summary.rstrip(".")}" (descrição original, em inglês). '
    explanation += f"Detalhes: {link}"

    kind = "Pacote malicioso" if malicious else "Dependência vulnerável"
    return Finding(
        rule_id="vulnerable-dependency",
        title=f"{kind}: {package.name} {package.version}",
        # Sem gravidade publicada, "média" evita tanto ignorar quanto alarmar.
        severity=worst if worst > Severity.INFO else Severity.MEDIUM,
        path=path,
        line=entry.line,
        snippet=f"{package.name} {package.version} · {listed}",
        explanation=explanation,
        remediation=_remediation(path, flaws, upgrade, malicious),
        fingerprint=f"{package.ecosystem}:{package.name}:{package.version}:{identifiers}",
    )


def _remediation(path: str, flaws: list[Flaw], upgrade: Upgrade | None, malicious: bool) -> str:
    if malicious:
        return (
            "Remova o pacote agora e troque as senhas e chaves da máquina em que ele foi instalado."
        )
    if upgrade is None:
        # Só o código da falha significa que os detalhes não chegaram.
        if any(record.keys() == {"id"} for flaw in flaws for record in flaw):
            return "Não foi possível obter a versão corrigida: consulte o link dos detalhes."
        return "Ainda não há versão corrigida: avalie trocar de pacote ou não usar a parte afetada."

    note = " (sem falhas conhecidas hoje)" if upgrade.still_open == 0 else ""
    text = f"Atualize para {upgrade.target} ou mais nova{note} e rode seus testes."
    if upgrade.still_open is None:
        text += " Não foi possível conferir se essa versão tem outras falhas."
    elif upgrade.still_open:
        text += f" Essa versão ainda tem {upgrade.still_open} falha(s) sem correção publicada."
    if PurePosixPath(path).name in NPM_LOCK_NAMES:
        text += " Se o pacote vem junto de outro, atualize quem o traz."
    return text


def _newest_fix(flaws: list[Flaw], package: Package) -> str | None:
    """A menor versão que corrige de uma vez tudo o que tem correção."""
    fixes = [fix for flaw in flaws if (fix := _fix(flaw, package))]
    return max(fixes)[1] if fixes else None


def _fix(flaw: Flaw, package: Package) -> tuple[Version, str] | None:
    """A menor versão corrigida que é mais nova que a instalada."""
    current = _version(package.version)
    if current is None:
        return None
    candidates: list[tuple[Version, str]] = []
    for record in flaw:
        for affected in record.get("affected") or []:
            target = affected.get("package") or {}
            name = str(target.get("name", ""))
            if package.ecosystem == "PyPI":
                name = canonicalize_name(name)
            if target.get("ecosystem") != package.ecosystem or name != package.name:
                continue
            for span in affected.get("ranges") or []:
                if span.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                for event in span.get("events") or []:
                    fixed = _version(event.get("fixed"))
                    if fixed is not None and fixed > current:
                        candidates.append((fixed, str(event["fixed"])))
    return min(candidates, default=None)


def _version(text: object) -> Version | None:
    try:
        return Version(str(text)) if text else None
    except InvalidVersion:
        return None


def _group(records: list[Record]) -> list[list[Record]]:
    """A mesma falha costuma ter vários avisos (GHSA, PYSEC, CVE): junta os que se citam."""
    groups: list[tuple[set[str], list[Record]]] = []
    for record in records:
        names = {str(record.get("id")), *map(str, record.get("aliases") or [])}
        related = [group for group in groups if group[0] & names]
        merged = [record]
        for other_names, other_records in related:
            names |= other_names
            merged += other_records
        groups = [group for group in groups if group not in related]
        groups.append((names, merged))
    return [merged for _, merged in groups]


def _label(flaw: list[Record]) -> str:
    """O nome mais reconhecível da falha: o CVE, se houver."""
    names = [str(r.get("id")) for r in flaw]
    names += [str(alias) for r in flaw for alias in r.get("aliases") or []]
    for prefix in ("CVE-", "GHSA-"):
        if matches := sorted(name for name in names if name.startswith(prefix)):
            return matches[0]
    return names[0]


def _severity(record: Record) -> Severity | None:
    if str(record.get("id", "")).startswith("MAL-"):
        return Severity.CRITICAL
    named = str((record.get("database_specific") or {}).get("severity", "")).upper()
    if named in _NAMED_SEVERITIES:
        return _NAMED_SEVERITIES[named]
    for item in record.get("severity") or []:
        if item.get("type") == "CVSS_V3":
            return severity_from_vector(str(item.get("score", "")))
    return None
