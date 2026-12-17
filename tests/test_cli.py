import json
from pathlib import Path

import pytest
from fake_secrets import FAKE
from typer.testing import CliRunner

from vulnradar import __version__
from vulnradar.cli import app

runner = CliRunner()


@pytest.mark.parametrize("output_format", ["terminal", "json"])
def test_report_never_contains_a_full_secret(vulnerable_project: Path, output_format: str) -> None:
    result = runner.invoke(app, ["scan", str(vulnerable_project), "--format", output_format])

    assert result.exit_code == 1
    joined = result.output.replace("\n", "")
    for name, value in FAKE.items():
        if name != "private_key_header":
            assert value not in joined, name


def test_json_report(vulnerable_project: Path) -> None:
    result = runner.invoke(app, ["scan", str(vulnerable_project), "-f", "json"])

    report = json.loads(result.output)

    assert report["files_scanned"] == 4
    assert len(report["findings"]) == 6
    assert report["findings"][0]["severity"] == "critical"


def test_terminal_report_explains_the_fix(vulnerable_project: Path) -> None:
    result = runner.invoke(app, ["scan", str(vulnerable_project)])

    assert "CRÍTICA" in result.output
    assert "Como corrigir:" in result.output
    assert "6 achados" in result.output


def test_clean_project_exits_zero(clean_project: Path) -> None:
    result = runner.invoke(app, ["scan", str(clean_project)])

    assert result.exit_code == 0
    assert "Nenhum problema" in result.output


def test_only_non_critical_findings_exit_zero(tmp_path: Path) -> None:
    (tmp_path / "a.env").write_text(f"KEY={FAKE['stripe_test_key']}")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert result.exit_code == 0
    assert "1 achado:" in result.output


def test_file_names_are_not_interpreted_as_markup(tmp_path: Path) -> None:
    (tmp_path / "[bold]x.env").write_text(f"KEY={FAKE['stripe_live_key']}")

    result = runner.invoke(app, ["scan", str(tmp_path)])

    assert "[bold]x.env:1" in result.output


def test_missing_path_exits_with_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "nao-existe")])

    assert result.exit_code == 2


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.output.strip() == f"vulnradar {__version__}"
