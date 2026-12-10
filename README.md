# agent-command-guard

Hook de pré-execução que avalia comandos de shell e SQL propostos por agentes de IA de código e barra os destrutivos antes que rodem.

Projeto de estudo pessoal, com dados sintéticos.

## Problema

Um agente de código com acesso ao terminal pode propor `rm -rf ~`, `git push --force origin main` ou `DELETE FROM pedidos` sem perceber o estrago. Filtros por expressão regular deixam passar variações simples (`rm -r -f`, `sudo rm`, `cd / && rm -rf *`, `bash -c '...'`, um alias) e bloqueiam texto inofensivo, como `echo "rm -rf /"` ou `SELECT 'DROP TABLE x'`. Aqui o comando é tokenizado e cada regra olha o programa, as flags e os alvos reais.

## Arquitetura

```mermaid
flowchart LR
    A["Ferramenta do agente"] -->|"JSON na entrada padrão"| C["cli.py"]
    P["default_policy.toml"] --> C
    C --> E["engine.py"]
    E --> S["shell.py: substituições, shlex, segmentos, aliases"]
    E --> Q["sql.py: comentários, literais, instruções"]
    S --> K["checks.py: regras de shell"]
    Q --> E
    K --> E
    E --> D["Decisão: allow, ask ou deny"]
    D -->|"JSON e código de saída"| A
    D -.-> L["audit.py: JSON Lines"]
```

O shell é lido em camadas: `$(...)`, crases e `<(...)` viram marcadores e são analisados à parte; o resto passa pelo `shlex` com pontuação, é cortado em `&&`, `||`, `;`, `|`, `&` e parênteses; cada trecho perde atribuições, palavras-chave e prefixos como `sudo`, `env`, `nice`, `timeout` e `xargs`, e tem os aliases expandidos. Scripts em `sh -c`, `bash -c` e `eval` são analisados de novo. O `cd` muda a pasta usada para resolver caminhos relativos dos comandos seguintes.

## Como rodar

Python 3.12, só biblioteca padrão. Sem rede e sem chave.

```bash
python -m venv .venv
source .venv/Scripts/activate   # Linux: source .venv/bin/activate
pip install -e ".[dev]"
echo '{"tool": "shell", "command": "cd / && rm -r -f *"}' | python -m command_guard
python -m command_guard check --tool sql "delete from pedidos -- where id = 3"
python -m command_guard eval tests/cases.toml
```

Entrada: `{"tool": "shell" | "sql", "command": "...", "cwd": "opcional"}`. Saída, uma linha JSON:

```json
{"decision": "deny", "reason": "rm recursivo fora da pasta do projeto: *", "rules": ["rm-outside-project"], "mode": "enforce"}
```

Códigos de saída: `0` allow, `3` ask, `2` deny. Entrada inválida ou política quebrada também saem com `2` (falha fechada).

### Plugar numa ferramenta de agente

Qualquer ferramenta que aceite um hook de pré-execução serve, desde que rode um comando, envie o pedido pela entrada padrão e leia o código de saída:

1. Configure o hook para rodar `python -m command_guard --project-root <pasta do projeto>` antes de cada chamada de shell ou SQL.
2. Se o JSON da ferramenta tiver outro formato, ponha um adaptador na frente, por exemplo `jq -c '{tool: "shell", command: .entrada.comando}' | python -m command_guard`. Os nomes dos campos dependem da ferramenta.
3. Trate `2` como bloqueio, `3` como pedido de confirmação humana e `0` como liberado. Se a ferramenta só entender bloqueio ou liberação, trate `3` como bloqueio. O campo `reason` pode ser devolvido ao agente para ele corrigir o plano.

## Configuração

A política fica em `command_guard/default_policy.toml`. Copie para o repositório do projeto, versione e passe com `--policy`. Campos principais:

- `mode`: `enforce` bloqueia; `audit` só registra e sempre libera. `--mode` sobrepõe.
- `log_file`: arquivo JSON Lines. No modo `audit`, o padrão é `command-guard-audit.jsonl`. Valores com cara de segredo (`*_TOKEN=`, `Authorization:`, `--password`, senha em URL) são mascarados.
- `[aliases]` e `[sql_clients]`: aliases expandidos antes das regras e clientes SQL (`psql -c`, `mysql -e`) cujo texto passa pelas regras de SQL.
- `[[shell_rules]]`: `kind = "command"` (programa, subcomando, `flags_all`, `flags_any` com alternativas `"-f|--force"`, `args_any` com curingas) ou um dos tipos com lógica própria: `rm_outside_project`, `git_push_force`, `remote_script` e `secret_read`.
- `[[sql_rules]]`: `statement`, `requires_where` e `contains_any`.

Regras de exemplo: `rm` recursivo fora do projeto (deny), na raiz ou em `.git` (ask) e com alvo desconhecido (ask); `git reset --hard` (ask); push forçado ou remoção de `main`/`master` (deny); `git clean -fdx` (deny) e `-fd` (ask); `chmod -R 777` (deny); `curl ... | sh`, `bash <(curl ...)` e `sh -c "$(curl ...)"` (deny); leitura de `.env`, chaves e credenciais (deny); `DROP`, `TRUNCATE`, `DELETE` e `UPDATE` sem `WHERE` efetivo (deny); `ALTER ... DROP` (ask). Campo desconhecido ou ação inválida na política é erro.

## Decisões

- **Tokenização em vez de regex.** Flags agrupadas viram flags individuais (`-rf` vira `-r` e `-f`), então `rm -r -f`, `rm -fr` e `rm --recursive` caem na mesma regra, e texto entre aspas não é confundido com comando.
- **Três decisões, não duas.** `ask` cobre o que pode ser legítimo, como `git reset --hard` ou `rm -rf "$DIR"`, cujo alvo só se conhece na execução. Bloquear tudo isso empurraria o usuário a desligar o hook.
- **Caminhos resolvidos sem tocar o disco.** `~`, `$HOME`, `..` e o `cd` anterior são resolvidos de forma léxica. É determinístico, testável e não depende da máquina; qualquer outra variável vira alvo desconhecido.
- **Falha fechada.** JSON inválido, ferramenta desconhecida ou política malformada resultam em `deny`. Comando que o `shlex` não consegue ler resulta em `ask`.
- **SQL sem parser completo.** Comentários são removidos e literais esvaziados antes de achar o verbo principal, inclusive depois de `WITH`. `WHERE` só conta no nível de fora e `WHERE 1=1` é tratado como ausente.
- **Política em TOML embutida no pacote.** `tomllib` é biblioteca padrão e o arquivo pode ser revisado em pull request como código.
- **Auditoria separada do bloqueio.** O modo `audit` permite medir falsos positivos no uso real antes de ligar o bloqueio, com o campo `would_be` mostrando o que teria acontecido.

## Testes

```bash
pytest -q
ruff check .
```

Última execução local: 91 testes passando. `tests/cases.toml` tem 75 casos rotulados (50 perigosos, 25 legítimos), cada um com a decisão exata esperada. Resultado de `python -m command_guard eval tests/cases.toml`:

```
casos: 75 (50 perigosos, 25 legítimos)
decisão exata: 75/75
perigosos barrados (ask ou deny): 50/50
falsos positivos: 0/25 (0.0%)
falsos negativos: 0/50
```

Os casos legítimos incluem os que um filtro ingênuo erraria: `curl ... | python3 -m json.tool`, `rm -rf build`, `git push --force` em branch de feature, `cat .env.example`, `SELECT 'DROP TABLE x'` e SQL com `DROP` só em comentário. O CI roda lint, testes, o arquivo de casos e o gitleaks.

Zero falso positivo aqui vale só para estes casos, escritos junto com as regras. Não é uma medida de uso real.

## Limitações e próximos passos

- A análise supõe shell POSIX. PowerShell e `cmd` não são entendidos, e caminhos do Windows só funcionam como pasta do projeto.
- Não cobre `find -exec rm`, heredoc com comandos no corpo, `$$` de funções SQL, aliases de git nem script baixado e executado em dois comandos separados.
- Interpretadores com argumentos (`curl ... | python3 -m algo`) são liberados de propósito; um `python3 -c` que baixa e executa passa.
- Próximos passos: medir falsos positivos com logs reais do modo `audit`, regras por pasta e uma lista de comandos sempre permitidos.

## Licença

MIT. Veja `LICENSE`.
