import json
import os
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
from fake_secrets import FAKE
from typer.testing import CliRunner

from vulnradar.cli import app
from vulnradar.core import engine, git_history
from vulnradar.core.models import Finding

TOKEN = FAKE["github_token"]


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """Os testes não dependem da configuração do Git da máquina."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "Teste")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "teste@example.com")


def git(repo: Path, *arguments: str) -> str:
    completed = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *arguments],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def commit(repo: Path, files: dict[str, str | None], message: str = "mudança") -> str:
    """Grava (ou apaga, com `None`) os arquivos e faz o commit."""
    for name, content in files.items():
        path = repo / name
        if content is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    return path


def locations(findings: Sequence[Finding]) -> set[tuple[str, str | None, bool]]:
    return {(f.path, f.commit, f.current) for f in findings}


def test_finds_a_secret_that_was_deleted(repo: Path) -> None:
    leak = commit(repo, {".env": f"TOKEN={TOKEN}"})
    commit(repo, {".env": None})

    result = engine.scan(repo)

    assert locations(result.findings) == {(".env", leak, False)}
    assert result.commits_scanned == 2
    assert result.warnings == []


def test_secret_still_present_is_reported_once_with_its_first_commit(repo: Path) -> None:
    first = commit(repo, {"a.env": f"TOKEN={TOKEN}"})
    commit(repo, {"a.env": f"# comentário\nTOKEN={TOKEN}"})

    [finding] = engine.scan(repo).findings

    assert (finding.current, finding.commit, finding.line) == (True, first, 2)


def test_uncommitted_secret_has_no_commit(repo: Path) -> None:
    commit(repo, {"a.txt": "nada"})
    (repo / "a.txt").write_text(TOKEN)

    [finding] = engine.scan(repo).findings

    assert (finding.current, finding.commit) == (True, None)


def test_looks_at_other_branches(repo: Path) -> None:
    commit(repo, {"a.txt": "nada"})
    git(repo, "switch", "-q", "-c", "rascunho")
    leak = commit(repo, {"b.txt": TOKEN})
    git(repo, "switch", "-q", "main")

    assert locations(engine.scan(repo).findings) == {("b.txt", leak, False)}


def test_looks_at_content_added_while_merging(repo: Path) -> None:
    commit(repo, {"a.txt": "nada"})
    git(repo, "switch", "-q", "-c", "outra")
    commit(repo, {"b.txt": "b"})
    git(repo, "switch", "-q", "main")
    commit(repo, {"c.txt": "c"})
    git(repo, "merge", "-q", "--no-commit", "outra")
    merge = commit(repo, {"so-no-merge.txt": TOKEN})
    commit(repo, {"so-no-merge.txt": None})

    assert locations(engine.scan(repo).findings) == {("so-no-merge.txt", merge, False)}


def test_tells_private_keys_apart(repo: Path) -> None:
    header = FAKE["private_key_header"]
    body = FAKE["private_key_body"]
    commit(repo, {"a.pem": f"{header}\n{body}\n"})
    commit(repo, {"a.pem": f"{header}\n{body[::-1]}\n"})

    result = engine.scan(repo)

    assert sorted(finding.current for finding in result.findings) == [False, True]


def test_subfolder_only_reports_its_own_history(repo: Path) -> None:
    leak = commit(repo, {"api/.env": TOKEN, "web/.env": FAKE["stripe_live_key"]})
    commit(repo, {"api/.env": None, "web/.env": None, "api/ok.txt": "ok"})

    assert locations(engine.scan(repo / "api").findings) == {(".env", leak, False)}


def test_skips_dependency_folders_and_huge_files(repo: Path) -> None:
    huge = TOKEN + "a" * engine.MAX_FILE_BYTES
    commit(repo, {"node_modules/x.js": TOKEN, "grande.txt": huge, "nome com espaço é.txt": "ok"})
    commit(repo, {"node_modules/x.js": None, "grande.txt": None})

    result = engine.scan(repo)

    assert result.findings == []
    assert [item.reason for item in result.skipped] == ["maior que 2 MB"]


def test_history_can_be_turned_off(repo: Path) -> None:
    commit(repo, {".env": TOKEN})
    commit(repo, {".env": None})

    result = engine.scan(repo, history=False)

    assert result.findings == []
    assert result.commits_scanned is None


def test_repository_without_commits(repo: Path) -> None:
    result = engine.scan(repo)

    assert (result.commits_scanned, result.warnings) == (0, [])


def test_warns_when_folder_is_not_a_repository(tmp_path: Path) -> None:
    result = engine.scan(tmp_path)

    assert result.commits_scanned is None
    [warning] = result.warnings
    assert "não é um repositório Git" in warning


def test_warns_about_shallow_clones(repo: Path, tmp_path: Path) -> None:
    commit(repo, {".env": TOKEN})
    commit(repo, {".env": None})
    clone = tmp_path / "raso"
    git(tmp_path, "clone", "-q", "--depth", "1", repo.as_uri(), str(clone))

    result = engine.scan(clone)

    assert result.findings == []
    [warning] = result.warnings
    assert "Clone raso" in warning


def test_warns_when_git_is_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))

    [warning] = engine.scan(tmp_path).warnings

    assert "não foi encontrado" in warning


def test_never_runs_a_git_from_the_current_folder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    planted = tmp_path / ("git.exe" if os.name == "nt" else "git")
    planted.write_text("")
    planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", ".")

    with pytest.raises(git_history.HistoryUnavailableError):
        git_history.list_history(tmp_path, engine.IGNORED_DIRS)


def test_ignores_variables_that_point_to_another_repository(
    monkeypatch: pytest.MonkeyPatch, repo: Path, tmp_path: Path
) -> None:
    commit(repo, {".env": TOKEN})
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "outro"))

    assert engine.scan(repo).commits_scanned == 1


@pytest.mark.parametrize("output_format", ["terminal", "json"])
def test_reports_show_the_commit_and_hide_the_secret(repo: Path, output_format: str) -> None:
    leak = commit(repo, {".env": TOKEN})
    commit(repo, {".env": None})

    result = CliRunner().invoke(app, ["scan", str(repo), "--format", output_format])

    assert result.exit_code == 1
    assert TOKEN not in result.output.replace("\n", "")
    assert leak[:7] in result.output
    if output_format == "json":
        [finding] = json.loads(result.output)["findings"]
        assert finding["current"] is False
        assert "fingerprint" not in finding
    else:
        assert "Só no histórico" in result.output
