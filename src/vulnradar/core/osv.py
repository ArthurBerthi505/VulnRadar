"""Consulta ao OSV.dev, a base aberta de vulnerabilidades, com cache local.

Só saem da máquina o nome, a versão e o ecossistema de cada dependência.
"""

import hashlib
import json
import os
import re
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

API_URL = "https://api.osv.dev/v1"
BATCH_SIZE = 1000  # limite da API por requisição
MAX_PAGES = 20
QUERY_TTL_SECONDS = 24 * 60 * 60
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")

Record = dict[str, Any]
"""Um aviso de segurança no formato do OSV."""


class OsvError(Exception):
    """A consulta falhou, então não dá para afirmar nada sobre as dependências."""


@dataclass(frozen=True, slots=True, order=True)
class Package:
    ecosystem: str
    name: str
    version: str


def default_transport() -> httpx.BaseTransport | None:
    """`None` usa a rede, respeitando o proxy do sistema. Os testes trocam isto."""
    return None


def cache_folder() -> Path:
    if custom := os.environ.get("VULNRADAR_CACHE_DIR"):
        return Path(custom)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "vulnradar"


class Cache:
    """Um arquivo JSON por resposta. Falhas de cache só deixam a consulta mais lenta."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def get(self, key: str, max_age: float | None = None) -> Any:
        path = self._path(key)
        try:
            if max_age is not None and time.time() - path.stat().st_mtime > max_age:
                return None
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def put(self, key: str, value: object) -> None:
        path = self._path(key)
        temporary = path.with_suffix(f".{os.getpid()}.tmp")
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            temporary.write_text(json.dumps(value), encoding="utf-8")
            temporary.replace(path)
        except OSError:
            return

    def _path(self, key: str) -> Path:
        return self.folder / f"{hashlib.sha256(key.encode()).hexdigest()}.json"


class OsvClient:
    def __init__(self, cache: Cache | None = None) -> None:
        self.cache = cache or Cache(cache_folder())

    def lookup(self, packages: Iterable[Package]) -> tuple[dict[Package, list[Record]], bool]:
        """Devolve os avisos de cada pacote e se todos os detalhes foram obtidos.

        Levanta `OsvError` se nem a lista de falhas pôde ser consultada.
        """
        with httpx.Client(base_url=API_URL, timeout=20, transport=default_transport()) as client:
            ids = self._ids(client, sorted(set(packages)))
            wanted = {vuln: modified for entries in ids.values() for vuln, modified in entries}
            with ThreadPoolExecutor(max_workers=8) as pool:
                records = pool.map(lambda item: self._details(client, *item), wanted.items())
                details = dict(zip(wanted, records, strict=True))

        complete = all(record is not None for record in details.values())
        found = {
            package: [details[vuln] or {"id": vuln} for vuln, _ in entries]
            for package, entries in ids.items()
        }
        return found, complete

    def _ids(
        self, client: httpx.Client, packages: Sequence[Package]
    ) -> dict[Package, list[tuple[str, str]]]:
        """Para cada pacote, os códigos das falhas e quando cada um mudou."""
        found: dict[Package, list[tuple[str, str]]] = {}
        missing: list[Package] = []
        for package in packages:
            cached = self.cache.get(_query_key(package), QUERY_TTL_SECONDS)
            if cached is None:
                missing.append(package)
            else:
                found[package] = [(vuln, modified) for vuln, modified in cached]

        for start in range(0, len(missing), BATCH_SIZE):
            batch = missing[start : start + BATCH_SIZE]
            for package, entries in zip(batch, self._query(client, batch), strict=True):
                found[package] = entries
                self.cache.put(_query_key(package), entries)
        return found

    def _query(self, client: httpx.Client, batch: Sequence[Package]) -> list[list[tuple[str, str]]]:
        results: list[list[tuple[str, str]]] = [[] for _ in batch]
        pending: list[tuple[int, str | None]] = [(index, None) for index in range(len(batch))]
        for _ in range(MAX_PAGES):
            queries = []
            for index, token in pending:
                package = batch[index]
                query: Record = {
                    "package": {"name": package.name, "ecosystem": package.ecosystem},
                    "version": package.version,
                }
                if token:
                    query["page_token"] = token
                queries.append(query)

            answer = _request(client, "POST", "/querybatch", json={"queries": queries})
            rows = answer.get("results")
            if not isinstance(rows, list) or len(rows) != len(pending):
                raise OsvError("resposta inesperada")

            following: list[tuple[int, str | None]] = []
            for (index, _), row in zip(pending, rows, strict=True):
                for vuln in row.get("vulns", []):
                    identifier = str(vuln.get("id", ""))
                    if _SAFE_ID.fullmatch(identifier):
                        results[index].append((identifier, str(vuln.get("modified", ""))))
                if token := row.get("next_page_token"):
                    following.append((index, token))
            if not following:
                return results
            pending = following
        raise OsvError("resposta com páginas demais")

    def _details(self, client: httpx.Client, vuln: str, modified: str) -> Record | None:
        key = f"vuln:{vuln}:{modified}"
        if (cached := self.cache.get(key)) is not None:
            return dict(cached)
        try:
            record = _request(client, "GET", f"/vulns/{vuln}")
        except OsvError:
            return None
        self.cache.put(key, record)
        return record


def _query_key(package: Package) -> str:
    return f"query:{package.ecosystem}:{package.name}:{package.version}"


def _request(client: httpx.Client, method: str, url: str, **options: Any) -> Record:
    try:
        response = client.request(method, url, **options)
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as error:
        raise OsvError(type(error).__name__) from error
    if not isinstance(data, dict):
        raise OsvError("resposta inesperada")
    return data
