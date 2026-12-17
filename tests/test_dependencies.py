import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from vulnradar.cli import app
from vulnradar.core import engine, osv
from vulnradar.core.cvss import base_score
from vulnradar.core.models import Severity


def record(
    identifier: str,
    name: str,
    fixed: str | None,
    *,
    ecosystem: str = "PyPI",
    severity: str | None = "HIGH",
    **extra: Any,
) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    if vector := extra.pop("cvss", None):
        extra["severity"] = [{"type": "CVSS_V3", "score": vector}]
    data: dict[str, Any] = {
        "id": identifier,
        "summary": f"Problem in {name}.",
        "affected": [
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        **extra,
    }
    if severity:
        data["database_specific"] = {"severity": severity}
    return data


class FakeOsv:
    """Faz o papel da API do OSV.dev."""

    def __init__(self) -> None:
        self.vulnerable: dict[str, list[dict[str, Any]]] = {}
        self.queries: list[dict[str, Any]] = []
        self.requests = 0
        self.fail_queries = False
        self.fail_details = False

    def add(self, name: str, version: str, *records: dict[str, Any]) -> None:
        self.vulnerable[f"{name}@{version}"] = list(records)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if request.url.path == "/v1/querybatch":
            if self.fail_queries:
                raise httpx.ConnectError("sem rede", request=request)
            queries = json.loads(request.content)["queries"]
            self.queries += queries
            results = []
            for query in queries:
                key = f"{query['package']['name']}@{query['version']}"
                vulns = [{"id": r["id"], "modified": "1"} for r in self.vulnerable.get(key, [])]
                results.append({"vulns": vulns} if vulns else {})
            return httpx.Response(200, json={"results": results})

        if self.fail_details:
            return httpx.Response(500)
        identifier = request.url.path.rsplit("/", 1)[1]
        [found, *_] = [r for rs in self.vulnerable.values() for r in rs if r["id"] == identifier]
        return httpx.Response(200, json=found)


@pytest.fixture
def fake_osv(monkeypatch: pytest.MonkeyPatch) -> FakeOsv:
    fake = FakeOsv()
    monkeypatch.setattr(osv, "default_transport", lambda: httpx.MockTransport(fake.handle))
    return fake


def test_reports_one_finding_per_vulnerable_package(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\nrequests==2.19.0\n")
    fake_osv.add(
        "requests",
        "2.19.0",
        record("GHSA-aaaa", "requests", "2.20.0", aliases=["CVE-2018-1"], severity="MODERATE"),
        record("PYSEC-1", "requests", "2.20.0", aliases=["CVE-2018-1"], severity=None),
        record("GHSA-bbbb", "requests", "2.32.4", severity="CRITICAL"),
    )

    result = engine.scan(tmp_path)

    [finding] = result.findings
    assert (finding.path, finding.line) == ("requirements.txt", 2)
    assert finding.severity is Severity.CRITICAL
    assert finding.title == "Dependência vulnerável: requests 2.19.0"
    assert finding.snippet == "requests 2.19.0 · GHSA-bbbb, CVE-2018-1"
    assert finding.explanation.startswith("2 falha(s)")  # GHSA e PYSEC são a mesma
    assert "2.32.4" in finding.remediation
    assert result.dependencies_checked == 2
    assert not result.incomplete


def test_recommends_a_version_that_has_no_flaws_of_its_own(
    tmp_path: Path, fake_osv: FakeOsv
) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    fake_osv.add("requests", "2.19.0", record("GHSA-aaaa", "requests", "2.20.0"))
    fake_osv.add("requests", "2.20.0", record("GHSA-bbbb", "requests", "2.22.0"))

    [finding] = engine.scan(tmp_path).findings

    assert "2.22.0 ou mais nova (sem falhas conhecidas hoje)" in finding.remediation
    assert [query["version"] for query in fake_osv.queries] == ["2.19.0", "2.20.0", "2.22.0"]


def test_says_when_the_recommended_version_is_still_vulnerable(
    tmp_path: Path, fake_osv: FakeOsv
) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    open_flaw = record("GHSA-sem", "requests", None)
    fake_osv.add("requests", "2.19.0", record("GHSA-aaaa", "requests", "2.20.0"), open_flaw)
    fake_osv.add("requests", "2.20.0", open_flaw)

    [finding] = engine.scan(tmp_path).findings

    assert "ainda tem 1 falha(s) sem correção" in finding.remediation


def test_sends_only_name_version_and_ecosystem(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')

    engine.scan(tmp_path)

    assert fake_osv.queries == [
        {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.15"}
    ]


def test_lock_file_wins_over_package_json(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')
    lock = {"packages": {"node_modules/lodash": {"version": "4.17.21"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))

    result = engine.scan(tmp_path)

    assert [query["version"] for query in fake_osv.queries] == ["4.17.21"]
    assert len(result.warnings) == 1  # só o aviso de "não é um repositório Git"


def test_reads_a_lock_file_larger_than_the_normal_limit(tmp_path: Path, fake_osv: FakeOsv) -> None:
    lock = {
        "enchimento": "a" * engine.MAX_FILE_BYTES,
        "packages": {"node_modules/lodash": {"version": "4.17.15"}},
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))

    result = engine.scan(tmp_path)

    assert result.dependencies_checked == 1
    assert result.skipped == []


def test_answers_are_cached(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    fake_osv.add("requests", "2.19.0", record("GHSA-aaaa", "requests", "2.20.0"))

    first = engine.scan(tmp_path)
    after_first = fake_osv.requests
    second = engine.scan(tmp_path)

    assert fake_osv.requests == after_first  # nada foi perguntado de novo
    assert first.findings == second.findings


def test_ignores_withdrawn_advisories(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    fake_osv.add(
        "requests", "2.19.0", record("GHSA-aaaa", "requests", None, withdrawn="2020-01-01")
    )

    assert engine.scan(tmp_path).findings == []


@pytest.mark.parametrize(
    ("advisory", "severity", "advice"),
    [
        (record("MAL-1", "pacote", None, severity=None), Severity.CRITICAL, "Remova o pacote"),
        (record("GHSA-x", "pacote", None, severity=None), Severity.MEDIUM, "não há versão"),
        (record("PYSEC-2", "pacote", "2.0", severity=None), Severity.MEDIUM, "Atualize para 2.0"),
        (
            record(
                "PYSEC-3",
                "pacote",
                "2.0",
                severity=None,
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ),
            Severity.CRITICAL,
            "Atualize para 2.0",
        ),
    ],
    ids=["malicioso", "sem-correcao", "sem-gravidade", "gravidade-pelo-cvss"],
)
def test_severity_and_advice(
    tmp_path: Path,
    fake_osv: FakeOsv,
    advisory: dict[str, Any],
    severity: Severity,
    advice: str,
) -> None:
    (tmp_path / "requirements.txt").write_text("pacote==1.0\n")
    fake_osv.add("pacote", "1.0", advisory)

    [finding] = engine.scan(tmp_path).findings

    assert finding.severity is severity
    assert advice in finding.remediation


def test_network_failure_is_never_reported_as_clean(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    fake_osv.fail_queries = True

    result = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 3
    assert "NÃO conferidas" in result.output


def test_keeps_the_finding_when_details_fail(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    fake_osv.add("requests", "2.19.0", record("GHSA-aaaa", "requests", "2.20.0"))
    fake_osv.fail_details = True

    result = engine.scan(tmp_path)

    [finding] = result.findings
    assert finding.severity is Severity.MEDIUM
    assert "Não foi possível obter a versão corrigida" in finding.remediation
    assert result.incomplete


def test_can_be_turned_off(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")

    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--no-deps", "-f", "json"])

    assert result.exit_code == 0
    assert json.loads(result.output)["dependencies_checked"] is None


def test_warns_about_what_it_could_not_check(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("flask>=2\n")
    (tmp_path / "package.json").write_text("{ quebrado")

    result = engine.scan(tmp_path)

    assert any("sem versão exata" in warning for warning in result.warnings)
    assert any("package.json" in warning for warning in result.warnings)
    assert fake_osv.requests == 0


def test_advisory_text_cannot_control_the_terminal(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    advisory = record("GHSA-aaaa", "requests", "2.20.0")
    advisory["summary"] = "antes \x1b[2J depois"
    fake_osv.add("requests", "2.19.0", advisory)

    result = CliRunner().invoke(app, ["scan", str(tmp_path)])

    assert "\x1b[2J" not in result.output
    assert "depois" in result.output


def test_finding_can_be_ignored_until_a_new_flaw_appears(tmp_path: Path, fake_osv: FakeOsv) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    first = record("GHSA-aaaa", "requests", "2.20.0")
    fake_osv.add("requests", "2.19.0", first)
    [finding] = engine.scan(tmp_path).findings
    (tmp_path / ".vulnradarignore").write_text(f"id:{finding.id}\n")
    assert engine.scan(tmp_path).findings == []

    fake_osv.add("requests", "2.19.0", first, record("GHSA-nova", "requests", "2.32.4"))
    for cached in Path(osv.cache_folder()).glob("*.json"):
        cached.unlink()

    assert len(engine.scan(tmp_path).findings) == 1


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:4.0/AV:N", None),
        ("CVSS:3.1/AV:N", None),
    ],
)
def test_cvss_scores_match_the_official_calculator(vector: str, score: float | None) -> None:
    assert base_score(vector) == score
