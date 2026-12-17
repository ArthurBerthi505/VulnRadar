import json

import pytest

from vulnradar.scanners.manifests import parse_manifest


def found(path: str, content: str) -> tuple[list[tuple[str, str, int]], int]:
    manifest = parse_manifest(path, content)
    assert manifest is not None
    entries = [(e.package.name, e.package.version, e.line) for e in manifest.entries]
    return entries, manifest.unpinned


def test_requirements_txt() -> None:
    content = "\n".join(
        [
            "# comentário",
            "-r base.txt",
            "Django==3.2.0  # web",
            'requests[socks]===2.19.0 ; python_version >= "3.8"',
            "PyYAML==5.3 \\",
            "    --hash=sha256:abc",
            "flask>=2.0",
            "numpy",
            "celery==5.*",
            "git+https://example.com/pacote.git",
        ]
    )

    entries, unpinned = found("app/requirements-dev.txt", content)

    assert entries == [("django", "3.2.0", 3), ("requests", "2.19.0", 4), ("pyyaml", "5.3", 5)]
    assert unpinned == 4


def test_pyproject_toml() -> None:
    content = """\
[project]
dependencies = [
    "jinja2==2.10",
    "rich>=13",
]
[project.optional-dependencies]
dev = ["pytest==7.0.0"]
[dependency-groups]
lint = ["ruff==0.1.0", {include-group = "outro"}]
[tool.poetry.dependencies]
python = "^3.12"
urllib3 = "1.24.1"
idna = {version = "==2.5"}
click = "^8.0"
"""

    entries, unpinned = found("pyproject.toml", content)

    assert entries == [
        ("jinja2", "2.10", 3),
        ("pytest", "7.0.0", 7),
        ("ruff", "0.1.0", 9),
        ("urllib3", "1.24.1", 12),
        ("idna", "2.5", 13),
    ]
    assert unpinned == 2


def test_package_json() -> None:
    content = json.dumps(
        {
            "dependencies": {"lodash": "4.17.15", "express": "^4.17.0"},
            "devDependencies": {"apelido": "npm:minimist@=1.2.0", "local": "file:../local"},
        },
        indent=2,
    )

    entries, unpinned = found("package.json", content)

    assert entries == [("lodash", "4.17.15", 3), ("minimist", "1.2.0", 7)]
    assert unpinned == 2


def test_package_lock_version_3() -> None:
    content = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "version": "1.0.0"},
                "node_modules/@scope/pacote": {"version": "2.0.0"},
                "node_modules/a/node_modules/lodash": {"version": "4.17.15", "dev": True},
                "node_modules/apelido": {"name": "minimist", "version": "1.2.0"},
                "node_modules/link": {"link": True},
                "node_modules/do-git": {"version": "git+ssh://example.com/x.git"},
                "packages/meu-workspace": {"version": "1.0.0"},
            },
        },
        indent=2,
    )

    entries, unpinned = found("web/package-lock.json", content)

    assert [(name, version) for name, version, _ in entries] == [
        ("@scope/pacote", "2.0.0"),
        ("lodash", "4.17.15"),
        ("minimist", "1.2.0"),
    ]
    assert all(line > 1 for _, _, line in entries)
    assert unpinned == 1


def test_package_lock_version_1() -> None:
    content = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
                "c": {"version": "npm:minimist@1.2.0"},
            },
        },
        indent=2,
    )

    entries, _ = found("package-lock.json", content)

    assert sorted((name, version) for name, version, _ in entries) == [
        ("a", "1.0.0"),
        ("b", "2.0.0"),
        ("minimist", "1.2.0"),
    ]


@pytest.mark.parametrize("path", ["notas.txt", "main.py", "docs/package.md"])
def test_other_files_are_not_manifests(path: str) -> None:
    assert parse_manifest(path, "qualquer coisa") is None


def test_requirements_folder_layout() -> None:
    assert found("requirements/producao.txt", "django==3.2.0")[0]


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("package.json", "{ quebrado"),
        ("pyproject.toml", "[quebrado"),
        ("package-lock.json", "[" * 100_000),
    ],
    ids=["json", "toml", "aninhado-demais"],
)
def test_broken_manifests_raise_value_error(path: str, content: str) -> None:
    with pytest.raises(ValueError):
        parse_manifest(path, content)


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("package.json", "[1, 2]"),
        ("package.json", '{"dependencies": null}'),
        ("package-lock.json", '{"packages": {"node_modules/x": 3}}'),
        ("pyproject.toml", "project = 3"),
    ],
)
def test_unexpected_shapes_do_not_crash(path: str, content: str) -> None:
    assert found(path, content)[0] == []
