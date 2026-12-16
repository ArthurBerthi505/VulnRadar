import pytest
from fake_secrets import FAKE

from vulnradar.core.models import Finding, Severity
from vulnradar.scanners.base import SourceFile
from vulnradar.scanners.secrets import SecretsScanner


def scan_text(text: str) -> list[Finding]:
    return list(SecretsScanner().scan_file(SourceFile("exemplo.txt", text)))


@pytest.mark.parametrize(
    ("name", "template", "rule_id", "severity"),
    [
        ("aws_access_key_id", 'key = "{}"', "aws-access-key-id", Severity.CRITICAL),
        (
            "aws_secret_access_key",
            "aws_secret_access_key = {}",
            "aws-secret-access-key",
            Severity.CRITICAL,
        ),
        ("github_token", "token: {}", "github-token", Severity.CRITICAL),
        ("github_fine_grained", "token: {}", "github-token", Severity.CRITICAL),
        ("github_installation", "token: {}.", "github-token", Severity.CRITICAL),
        ("stripe_live_key", "STRIPE={}", "stripe-live-secret-key", Severity.CRITICAL),
        ("stripe_test_key", "STRIPE={}", "stripe-test-secret-key", Severity.LOW),
        ("google_api_key", 'apiKey: "{}"', "google-api-key", Severity.HIGH),
    ],
)
def test_detects_each_provider_and_masks_it(
    name: str, template: str, rule_id: str, severity: Severity
) -> None:
    secret = FAKE[name]

    [finding] = scan_text(template.format(secret))

    assert (finding.rule_id, finding.severity) == (rule_id, severity)
    assert secret not in finding.snippet
    assert finding.snippet.endswith(secret[-4:])


@pytest.mark.parametrize("separator", ["\n", "\\n"])
def test_detects_private_key_and_shows_only_the_header(separator: str) -> None:
    header = FAKE["private_key_header"]

    [finding] = scan_text(header + separator + FAKE["private_key_body"])

    assert finding.rule_id == "private-key"
    assert finding.snippet == header


@pytest.mark.parametrize(
    "text",
    [
        "AKIA" + "IOSFODNN7EXAMPLE",
        "sk_live_" + "X" * 24,
        "sk_live_" + "curta",
        FAKE["aws_access_key_id"] + "MAISTEXTO",
        f'if "{FAKE["private_key_header"]}" in data:',
    ],
    ids=["exemplo-da-aws", "marcador", "curta-demais", "parte-de-outra-palavra", "so-cabecalho"],
)
def test_ignores_values_that_are_not_secrets(text: str) -> None:
    assert scan_text(text) == []


def test_reports_line_numbers() -> None:
    text = f"a\nb\n{FAKE['github_token']}\n\n{FAKE['stripe_live_key']}\n"

    assert sorted(finding.line for finding in scan_text(text)) == [3, 5]
