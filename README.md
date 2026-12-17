# VulnRadar

Scanner de segurança que encontra segredos expostos e dependências vulneráveis no seu código e
explica, em português, o risco e como corrigir.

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
vulnradar scan . --no-history   # só os arquivos atuais
vulnradar scan . --no-deps      # sem consultar o OSV.dev
```

| Código de saída | Significado |
| --- | --- |
| 0 | Nenhum achado crítico |
| 1 | Pelo menos um achado crítico (útil para barrar o CI) |
| 2 | Uso incorreto, por exemplo um caminho que não existe |
| 3 | Sem achado crítico, mas uma verificação não pôde ser feita (OSV.dev fora do ar) |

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

## Dependências vulneráveis

O VulnRadar lê `requirements*.txt`, `pyproject.toml`, `package.json`, `package-lock.json` e
`npm-shrinkwrap.json` e consulta o [OSV.dev](https://osv.dev/). Cada pacote vulnerável aparece uma
vez, com todas as falhas dele, a gravidade da pior e a versão para a qual atualizar. Essa versão
também é consultada, para não indicar uma que tenha outras falhas conhecidas.

Só versões exatas podem ser conferidas (`==` no Python, `1.2.3` no npm). O relatório diz quantas
ficaram de fora. Com um `package-lock.json` ao lado, ele vale no lugar do `package.json`.

**Privacidade:** o nome e a versão de cada dependência são enviados ao `api.osv.dev`, inclusive de
pacotes internos da sua empresa, se houver. Nenhum código é enviado. Use `--no-deps` para não
consultar.

As respostas ficam em cache por 24 horas, em `%LOCALAPPDATA%\vulnradar` no Windows ou
`~/.cache/vulnradar` nos demais. `VULNRADAR_CACHE_DIR` muda o lugar.

## Histórico do Git

Em um repositório Git, o VulnRadar também procura em todas as versões já commitadas, em todos os
branches e tags. Cada segredo aparece uma vez, com o commit em que entrou; os que já saíram dos
arquivos atuais são marcados como "só no histórico".

Um segredo já revogado continua no histórico e continua sendo apontado. Depois de revogar, coloque o
`id` dele no `.vulnradarignore`.

Em clones rasos (o padrão do GitHub Actions) só parte do histórico está disponível, e o relatório
avisa. No Actions, use `fetch-depth: 0` no `actions/checkout`.

## Ignorando falsos positivos

Crie um arquivo `.vulnradarignore` na pasta analisada:

```gitignore
# caminhos, com a mesma sintaxe do .gitignore
tests/fixtures/
*.snap
!importante.snap

# um achado específico (o relatório mostra o id de cada um)
id:3f2a9c1d8e7b6a5f  # chave de teste, já revogada
```

- Um **caminho** ignorado vale para os arquivos atuais e também para o histórico. Cuidado com o
  `.env`: ignorar o caminho também esconde um `.env` que tenha sido commitado no passado.
- Um **id** vale para aquele segredo onde quer que ele apareça, mesmo que mude de linha ou arquivo.
- O relatório sempre diz quantos achados foram ignorados. `--no-ignore` mostra todos.

Um segredo de verdade não deve ser ignorado: revogue antes.

## O que não é analisado

- Arquivos binários, arquivos maiores que 2 MB (20 MB para o `package-lock.json`) e links
  simbólicos. O relatório JSON lista cada um.
- As pastas `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.mypy_cache`,
  `.pytest_cache` e `.ruff_cache`.

## Limitações atuais

Ainda falta, na Fase 1, a detecção de segredos genéricos por entropia. Os arquivos `uv.lock`,
`poetry.lock` e `yarn.lock` ainda não são lidos. Um relatório sem achados não significa que o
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
