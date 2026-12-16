"""Relatório em JSON, para integração com outras ferramentas."""

import json

from vulnradar.core.models import ScanResult


def render(result: ScanResult) -> str:
    # ASCII com escapes: não depende da codificação do terminal ou do redirecionamento.
    return json.dumps(result.to_dict(), indent=2)
