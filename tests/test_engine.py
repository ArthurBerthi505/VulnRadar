from pathlib import Path

import pytest
from fake_secrets import FAKE

from vulnradar.core import engine

TOKEN = FAKE["github_token"]


def test_finds_every_secret_in_the_vulnerable_project(vulnerable_project: Path) -> None:
    result = engine.scan(vulnerable_project)

    assert {(f.path, f.line, f.rule_id) for f in result.findings} == {
        ("config.py", 2, "aws-access-key-id"),
        ("config.py", 3, "aws-secret-access-key"),
        (".env", 1, "github-token"),
        (".env", 2, "stripe-live-secret-key"),
        ("web/app.js", 1, "google-api-key"),
        ("certs/chave.pem", 1, "private-key"),
    }
    severities = [finding.severity for finding in result.findings]
    assert severities == sorted(severities, reverse=True)


def test_clean_project_has_no_findings(clean_project: Path) -> None:
    result = engine.scan(clean_project)

    assert result.findings == []
    assert result.files_scanned == 1


def test_ignores_dependency_folders(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(TOKEN)

    assert engine.scan(tmp_path).findings == []


def test_reports_what_it_did_not_analyze(tmp_path: Path) -> None:
    (tmp_path / "imagem.bin").write_bytes(b"\x00\x01" + TOKEN.encode())
    (tmp_path / "grande.txt").write_bytes(b"a" * (engine.MAX_FILE_BYTES + 1))

    result = engine.scan(tmp_path)

    assert result.files_scanned == 0
    assert {(item.path, item.reason) for item in result.skipped} == {
        ("imagem.bin", "arquivo binário"),
        ("grande.txt", "maior que 2 MB"),
    }


@pytest.mark.parametrize("encoding", ["utf-16", "utf-8-sig"])
def test_reads_files_written_by_windows_tools(tmp_path: Path, encoding: str) -> None:
    (tmp_path / ".env").write_text(f"TOKEN={TOKEN}", encoding=encoding)

    assert [finding.rule_id for finding in engine.scan(tmp_path).findings] == ["github-token"]


def test_accepts_a_single_file(tmp_path: Path) -> None:
    file = tmp_path / "um.txt"
    file.write_text(TOKEN)

    [finding] = engine.scan(file).findings

    assert finding.path == "um.txt"


@pytest.mark.parametrize("target_is_directory", [False, True])
def test_does_not_follow_symlinks(tmp_path: Path, target_is_directory: bool) -> None:
    outside = tmp_path / "fora"
    outside.mkdir()
    (outside / "segredo.txt").write_text(TOKEN)
    project = tmp_path / "projeto"
    project.mkdir()
    target = outside if target_is_directory else outside / "segredo.txt"
    try:
        (project / "atalho").symlink_to(target, target_is_directory=target_is_directory)
    except OSError:
        pytest.skip("o sistema não permite criar links simbólicos")

    result = engine.scan(project)

    assert result.findings == []
    assert [item.path for item in result.skipped] == ["atalho"]


def test_missing_path_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        engine.scan(tmp_path / "nao-existe")
