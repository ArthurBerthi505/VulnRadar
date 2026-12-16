from pathlib import Path

import pytest
from fake_secrets import FAKE

FIXTURES = Path(__file__).parent / "fixtures"


def render_fixture(name: str, destination: Path) -> Path:
    """Copia um projeto de exemplo, preenchendo os `{{marcadores}}` com os segredos falsos."""
    source = FIXTURES / name
    for template in source.rglob("*.tmpl"):
        text = template.read_text(encoding="utf-8")
        for key, value in FAKE.items():
            text = text.replace("{{" + key + "}}", value)
        target = destination / template.relative_to(source).with_suffix("")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return destination


@pytest.fixture
def vulnerable_project(tmp_path: Path) -> Path:
    return render_fixture("projeto_vulneravel", tmp_path)


@pytest.fixture
def clean_project(tmp_path: Path) -> Path:
    return render_fixture("projeto_limpo", tmp_path)
