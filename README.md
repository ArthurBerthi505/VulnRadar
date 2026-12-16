# VulnRadar

Scanner de segurança que encontra segredos expostos no seu código e explica, em português, o risco
e como corrigir.

> Em desenvolvimento (Fase 1). Ainda não está publicado no PyPI.

## Instalação

Requer Python 3.12 ou mais novo. Com o código baixado, dentro da pasta do projeto:

```bash
pip install .
```

## Uso

```bash
vulnradar scan .
vulnradar scan caminho/do/projeto --format json
```

| Código de saída | Significado |
| --- | --- |
| 0 | Nenhum achado crítico |
| 1 | Pelo menos um achado crítico (útil para barrar o CI) |
| 2 | Uso incorreto, por exemplo um caminho que não existe |

## O que detecta

| Regra | Gravidade |
| --- | --- |
| Chave de acesso e chave secreta da AWS | crítica |
| Tokens do GitHub | crítica |
| Chave secreta ou restrita da Stripe (produção) | crítica |
| Chave privada (RSA, EC, OpenSSH, PGP) | crítica |
| Chave de API do Google | alta |
| Chave secreta da Stripe (teste) | baixa |

O valor encontrado nunca é exibido por inteiro: o relatório mostra algo como `sk_live_****abcd`.

**Se um segredo foi commitado, apagar do arquivo não basta.** Ele continua no histórico do Git:
revogue a chave no provedor e gere outra.

## O que não é analisado

- Arquivos binários, arquivos maiores que 2 MB e links simbólicos (o relatório JSON lista cada um).
- As pastas `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.mypy_cache`,
  `.pytest_cache` e `.ruff_cache`.

## Limitações atuais

Ainda faltam, na Fase 1: varredura do histórico Git, detecção de segredos genéricos por entropia,
arquivo `.vulnradarignore` e auditoria de dependências. Um relatório sem achados não significa que o
projeto está seguro.

## Desenvolvimento

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

ruff check .
ruff format --check .
mypy
pytest --cov=vulnradar
```

Os testes usam segredos falsos montados em tempo de execução (`tests/fake_secrets.py`). Não coloque
valores com formato de segredo direto nos arquivos, nem falsos.

## Licença

[MIT](LICENSE)
