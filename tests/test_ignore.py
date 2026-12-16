import json
from pathlib import Path

import pytest
from fake_secrets import FAKE
from git_helpers import commit, git
from typer.testing import CliRunner

from vulnradar.cli import app
from vulnradar.core import engine
from vulnradar.core.ignore import IGNORE_FILE
from vulnradar.core.models import ScanResult

TOKEN = FAKE["github_token"]
STRIPE = FAKE["stripe_live_key"]

pytestmark = pytest.mark.usefixtures("isolated_git")


def write(root: Path, name: str, content: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def paths(result: ScanResult) -> tuple[set[str], set[str]]:
    """Caminhos dos achados reportados e dos ignorados."""
    return {f.path for f in result.findings}, {f.path for f in result.ignored}


@pytest.mark.parametrize(
    "pattern", ["docs/exemplo.env", "docs/", "*.env\n!src/.env", "docs/**/*.env"]
)
def test_path_patterns_follow_gitignore_syntax(tmp_path: Path, pattern: str) -> None:
    write(tmp_path, "docs/exemplo.env", TOKEN)
    write(tmp_path, "src/.env", STRIPE)
    write(tmp_path, IGNORE_FILE, f"# exemplos da documentação\n\n{pattern}\n")

    result = engine.scan(tmp_path)

    assert paths(result) == ({"src/.env"}, {"docs/exemplo.env"})


def test_id_silences_one_secret_even_after_it_moves(tmp_path: Path) -> None:
    write(tmp_path, "a.env", TOKEN)
    write(tmp_path, "b.env", STRIPE)
    [token] = [f for f in engine.scan(tmp_path).findings if f.path == "a.env"]
    write(tmp_path, IGNORE_FILE, f"id:{token.id}  # token de teste, revogado\n")
    (tmp_path / "a.env").unlink()
    write(tmp_path, "outra/pasta.env", f"\n\n{TOKEN}")

    result = engine.scan(tmp_path)

    assert paths(result) == ({"b.env"}, {"outra/pasta.env"})


def test_id_is_a_short_code_without_the_secret(tmp_path: Path) -> None:
    write(tmp_path, "a.env", f"{TOKEN}\n{STRIPE}")

    ids = [finding.id for finding in engine.scan(tmp_path).findings]

    assert len(set(ids)) == 2
    assert all(len(code) == 16 and int(code, 16) >= 0 for code in ids)


def test_id_silences_a_revoked_secret_found_in_history(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    commit(tmp_path, {".env": TOKEN})
    commit(tmp_path, {".env": None})
    [leak] = engine.scan(tmp_path).findings
    write(tmp_path, IGNORE_FILE, f"id:{leak.id}\n")

    result = engine.scan(tmp_path)

    assert result.findings == []
    assert [(f.path, f.current) for f in result.ignored] == [(".env", False)]
    assert not result.has_critical


def test_ignored_path_does_not_hide_a_copy_elsewhere_in_history(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    # Conteúdo idêntico, e o caminho ignorado vem primeiro no histórico.
    commit(tmp_path, {"exemplos/a.env": TOKEN})
    leak = commit(tmp_path, {"src/a.env": TOKEN})
    commit(tmp_path, {"exemplos/a.env": None, "src/a.env": None})
    write(tmp_path, IGNORE_FILE, "exemplos/\n")

    result = engine.scan(tmp_path)

    assert [(f.path, f.commit) for f in result.findings] == [("src/a.env", leak)]
    assert [f.path for f in result.ignored] == ["exemplos/a.env"]


def test_can_be_turned_off(tmp_path: Path) -> None:
    write(tmp_path, "a.env", TOKEN)
    write(tmp_path, IGNORE_FILE, "a.env\n")

    result = engine.scan(tmp_path, ignore=False)

    assert paths(result) == ({"a.env"}, set())


def test_applies_to_a_single_file_scan(tmp_path: Path) -> None:
    write(tmp_path, "a.env", TOKEN)
    write(tmp_path, IGNORE_FILE, "*.env\n")

    assert paths(engine.scan(tmp_path / "a.env")) == (set(), {"a.env"})


def test_reads_a_file_saved_as_utf16(tmp_path: Path) -> None:
    write(tmp_path, "a.env", TOKEN)
    (tmp_path / IGNORE_FILE).write_text("a.env\n", encoding="utf-16")

    assert paths(engine.scan(tmp_path)) == (set(), {"a.env"})


@pytest.mark.parametrize("line", ["id:123", "id:XYZ", f"id:{'a' * 16} sem-cerquilha", "!"])
def test_warns_about_lines_it_does_not_understand(tmp_path: Path, line: str) -> None:
    write(tmp_path, "a.env", TOKEN)
    write(tmp_path, IGNORE_FILE, f"{line}\n")

    result = engine.scan(tmp_path, history=False)

    assert paths(result) == ({"a.env"}, set())
    [warning] = result.warnings
    assert "Linha 1" in warning


def test_does_not_follow_a_symlinked_ignore_file(tmp_path: Path) -> None:
    project = tmp_path / "projeto"
    write(project, "a.env", TOKEN)
    write(tmp_path, "fora.txt", "a.env\n")
    try:
        (project / IGNORE_FILE).symlink_to(tmp_path / "fora.txt")
    except OSError:
        pytest.skip("o sistema não permite criar links simbólicos")

    result = engine.scan(project, history=False)

    assert paths(result) == ({"a.env"}, set())
    assert any("não foi usado" in warning for warning in result.warnings)


def test_cli_shows_the_id_and_exits_zero_once_ignored(tmp_path: Path) -> None:
    runner = CliRunner()
    write(tmp_path, "a.env", TOKEN)
    first = runner.invoke(app, ["scan", str(tmp_path)])
    [code] = [line.strip() for line in first.output.splitlines() if line.strip().startswith("id:")]

    write(tmp_path, IGNORE_FILE, f"{code}\n")
    second = runner.invoke(app, ["scan", str(tmp_path)])
    everything = runner.invoke(app, ["scan", str(tmp_path), "--no-ignore", "-f", "json"])

    assert (first.exit_code, second.exit_code, everything.exit_code) == (1, 0, 1)
    assert "Nenhum achado fora do .vulnradarignore." in second.output
    assert "1 achado ignorado pelo .vulnradarignore" in second.output
    [finding] = json.loads(everything.output)["findings"]
    assert f"id:{finding['id']}" == code
