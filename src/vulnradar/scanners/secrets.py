"""Detecção de segredos por formato conhecido de cada provedor."""

import hashlib
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from vulnradar.core.models import Finding, Severity
from vulnradar.scanners.base import BaseScanner, SourceFile

Validator = Callable[[re.Match[str]], bool]


@dataclass(frozen=True, slots=True)
class SecretRule:
    """Regra de detecção.

    O grupo `secret` da expressão marca o valor a mascarar; o grupo `prefix`, quando existe, é a
    parte fixa que pode ser exibida. Sem grupo `secret`, o trecho encontrado não é sigiloso
    (é o caso do cabeçalho de uma chave privada).
    """

    id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    explanation: str
    remediation: str
    validator: Validator | None = None


def _not_placeholder(match: re.Match[str]) -> bool:
    """Descarta exemplos de documentação, como `...EXAMPLE` ou `sk_live_XXXXXXXX`."""
    secret = match["secret"]
    body = secret.removeprefix(match.groupdict().get("prefix") or "")
    return len(set(body)) > 2 and not secret.endswith(("EXAMPLE", "EXAMPLEKEY"))


_KEY_MATERIAL = re.compile(r"[A-Za-z0-9+/]{32,}")


def _has_key_body(match: re.Match[str]) -> bool:
    """Um cabeçalho solto (em um parser, por exemplo) não é uma chave vazada."""
    return _KEY_MATERIAL.search(match.string, match.end(), match.end() + 500) is not None


_ROTATE = (
    "Revogue esta chave no provedor e gere outra: apagar do arquivo não basta, porque ela "
    "continua no histórico do Git. "
)
_USE_ENV = "Carregue a nova por variável de ambiente ou por um cofre de segredos."

RULES: tuple[SecretRule, ...] = (
    SecretRule(
        id="aws-access-key-id",
        title="Chave de acesso da AWS",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9])(?P<secret>(?P<prefix>AKIA|ASIA)[A-Z0-9]{16})(?![A-Za-z0-9])"
        ),
        explanation=(
            "Identifica uma credencial da AWS. Junto com a chave secreta, permite usar a conta, "
            "com risco de vazamento de dados e de cobranças altas."
        ),
        remediation=_ROTATE + _USE_ENV,
        validator=_not_placeholder,
    ),
    SecretRule(
        id="aws-secret-access-key",
        title="Chave secreta da AWS",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i:aws_?secret_?access_?key)[\"']?\s*[:=]\s*[\"']?"
            r"(?P<secret>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"
        ),
        explanation="É a senha de uma credencial da AWS e dá acesso direto à conta.",
        remediation=_ROTATE + _USE_ENV,
        validator=_not_placeholder,
    ),
    SecretRule(
        id="github-token",
        title="Token do GitHub",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_])(?P<secret>"
            r"(?P<prefix>gh[pour]_)[A-Za-z0-9]{36,255}"
            r"|ghs_[A-Za-z0-9._-]{35,}[A-Za-z0-9_-]"
            r"|github_pat_[A-Za-z0-9_]{22,255})"
        ),
        explanation=(
            "Permite agir no GitHub em nome de quem criou o token, inclusive lendo e alterando "
            "repositórios privados."
        ),
        remediation=_ROTATE + _USE_ENV,
        validator=_not_placeholder,
    ),
    SecretRule(
        id="stripe-live-secret-key",
        title="Chave secreta da Stripe (produção)",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_])(?P<secret>(?P<prefix>(?:sk|rk)_live_)[A-Za-z0-9]{16,247})"
        ),
        explanation=(
            "Dá acesso à conta de pagamentos real: ler dados de clientes, criar cobranças e "
            "fazer reembolsos."
        ),
        remediation=_ROTATE + _USE_ENV,
        validator=_not_placeholder,
    ),
    SecretRule(
        id="stripe-test-secret-key",
        title="Chave secreta da Stripe (teste)",
        severity=Severity.LOW,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_])(?P<secret>(?P<prefix>(?:sk|rk)_test_)[A-Za-z0-9]{16,247})"
        ),
        explanation=(
            "Só acessa o ambiente de teste, mas indica que chaves estão indo para o código, e a "
            "de produção pode ser a próxima."
        ),
        remediation="Mova a chave para uma variável de ambiente.",
        validator=_not_placeholder,
    ),
    SecretRule(
        id="google-api-key",
        title="Chave de API do Google",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_-])(?P<secret>(?P<prefix>AIza)[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])"
        ),
        explanation=(
            "Sem restrições, qualquer pessoa pode usar a chave e gerar custo na sua conta. "
            "Algumas chaves (Firebase, Maps) são públicas por natureza, mas precisam de restrição."
        ),
        remediation=(
            "No Google Cloud Console, restrinja a chave por domínio, app e API. Se ela não "
            "deveria ser pública, revogue e gere outra."
        ),
        validator=_not_placeholder,
    ),
    SecretRule(
        id="private-key",
        title="Chave privada",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
        explanation=(
            "Quem tem a chave privada pode se passar pelo seu servidor, acessar máquinas ou "
            "assinar em seu nome."
        ),
        remediation=(
            "Considere a chave comprometida: gere um novo par, troque em todos os lugares que "
            "usam a antiga e guarde a nova fora do repositório."
        ),
        validator=_has_key_body,
    ),
)


def _snippet(match: re.Match[str]) -> str:
    """Trecho seguro para exibir. Nunca inclui a linha inteira nem o segredo completo."""
    groups = match.groupdict()
    secret = groups.get("secret")
    if secret is None:
        return match.group(0)
    return f"{groups.get('prefix') or ''}****{secret[-4:]}"


def _fingerprint(match: re.Match[str]) -> str:
    """Identifica o mesmo segredo em versões diferentes de um arquivo."""
    value = match.groupdict().get("secret")
    if value is None:
        # O cabeçalho é igual em todas as chaves privadas: o que distingue é o corpo.
        end = match.string.find("-----END", match.end(), match.end() + 16_000)
        stop = end if end != -1 else match.end() + 500
        value = "".join(match.string[match.end() : stop].split())
    return hashlib.sha256(value.encode()).hexdigest()


class SecretsScanner(BaseScanner):
    name = "secrets"
    scans_history = True

    def __init__(self, rules: tuple[SecretRule, ...] = RULES) -> None:
        self.rules = rules

    def scan_file(self, file: SourceFile) -> Iterator[Finding]:
        newlines = [match.start() for match in re.finditer("\n", file.content)]
        for rule in self.rules:
            for match in rule.pattern.finditer(file.content):
                if rule.validator is not None and not rule.validator(match):
                    continue
                yield Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    path=file.path,
                    line=bisect_right(newlines, match.start()) + 1,
                    snippet=_snippet(match),
                    explanation=rule.explanation,
                    remediation=rule.remediation,
                    fingerprint=_fingerprint(match),
                )
