---
name: vibe-secure
description: Audita, corrige e entrega relatório de segurança de qualquer projeto feito com IA (app, site, SaaS, landing, API, app mobile, programa desktop, extensão, bot, automação) pelo Método BRECHA, que presume que cada camada vai falhar, inclusive a criptografia. Use quando o usuário pedir auditoria ou revisão de segurança, "blindar", "proteger", "deixar seguro", "checar vulnerabilidade", "antes de lançar", "pentest", "vazou chave", "hacker", "segurança do app/site/SaaS", "LGPD técnica", "criptografia", "pós-quântico", "prompt injection", "segurança do chatbot/agente", "vazou dado de cliente", "IDOR", ou depois de construir qualquer coisa com Lovable, Bolt, Cursor, v0, Replit ou Claude Code que vá para produção.
---

# Segurança BRECHA

Fluxo fixo: **auditar → encontrar brechas → corrigir → provar → entregar o relatório**. Não pare no diagnóstico: corrija o que for corrigível no código e diga o que depende do usuário.

Antes de começar, leia `references/metodo-brecha.md`. Ele traz as 2 regras (duas falhas independentes; troca em 1 dia), as 6 camadas, a severidade e a nota.

## Regras invioláveis

1. **Nunca leia nem imprima segredo.** Não abra `.env` real; o scanner só registra que ele existe. Todo valor aparece mascarado (`sk-a…9x`) no chat, no relatório e em commits.
2. **Quem revoga chave é o usuário.** A chave é do provedor (OpenAI, Meta, Stripe, Supabase). Você indica onde e como revogar; não chama API de revogação sem pedido explícito.
3. **Pergunte antes de qualquer ação irreversível ou externa:** reescrever histórico do git (filter-repo + force push), aplicar migration em banco de produção, apagar edge function publicada, fazer deploy, mudar visibilidade de repositório.
4. **Teste dinâmico só no app do próprio usuário** (localhost, preview ou produção dele), nunca contra terceiros.
5. **Não quebre o app.** Toda correção roda build e testes antes de ser marcada como feita. Se não tiver como provar, vai para "pendências".
6. **Não invente:** cite só ferramenta, padrão e número que estão nas referências ou que você verificou.

## Passo 1: Mapear (5 minutos)

- Stack: `package.json`, `requirements.txt`/`pyproject.toml`, `vite.config`/`next.config`, `supabase/`, `firebase.json`, `electron`, `manifest.json`.
- Ativos sensíveis: dado pessoal, pagamento, conta admin, chaves, dado de cliente, IA que gasta crédito.
- Superfície: rotas públicas, edge functions/API, webhooks, uploads, painel admin, chamadas de IA.
- Monte o **rascunho do Mapa de barreiras** (`metodo-brecha.md`), um ativo por linha.
- Tem IA dentro do app (chat, agente, RAG)? Anote cada ferramenta que o modelo pode chamar: ela entra no mapa como ativo (`references/apps-com-ia.md`).

## Passo 2: Varrer

```bash
node ~/.claude/skills/vibe-secure/scripts/brecha-scan.mjs <pasta-do-projeto>
# --json para processar; --no-history para pular o histórico do git
```

O scanner (zero dependências) cobre:
- segredos no código e no histórico do git;
- variável pública com segredo e service_role no front;
- tabela sem RLS, política aberta, `security definer` sem `search_path`;
- edge function sem login (ele lê a função para ver se ela valida por dentro);
- XSS, SQL e comando montados com variável;
- preço vindo do cliente;
- cripto fraca e `Math.random()` em token;
- cookie sem flags, CORS, debug;
- arquivo sensível em pasta pública;
- ausência de cabeçalhos de segurança e de limite de requisições;
- apps com IA: SDK de IA no navegador, chamada direta à API de IA, markdown com HTML cru, rota de IA sem limite de uso;
- regras de negócio: atribuição em massa, coluna `role`/`plan`/`credits` que o próprio usuário edita, SSRF, path traversal, injeção NoSQL, resposta que revela quem tem conta;
- cadeia de dependências: pacote vindo de git/URL, sem versão, sem lockfile, script de instalação que baixa da internet;
- CI/CD e contêiner: `pull_request_target` perigoso, injeção no GitHub Actions, segredo no log, action sem SHA, Dockerfile como root ou com segredo, banco exposto no compose;
- mobile: token no AsyncStorage, Android debuggable ou com HTTP liberado, iOS com ATS desligado.

Exit 2 = crítico, 1 = alto. Arquivo com `brecha-ignore-file` nas primeiras linhas é pulado e **sempre listado** na saída. Confira se o uso é legítimo (fixture de teste, regra de scanner); marcador em código de produção é achado ALTO.

Depois rode as ferramentas externas **que estiverem instaladas**; o scanner lista quais estão. Comandos em `references/ferramentas.md`:
- `npm audit --omit=dev` ou `osv-scanner scan source -r .`: dependências. Sempre rode.
- `gitleaks git -v --redact .`: histórico completo.
- `semgrep scan --config auto`: análise estática ampla.
- Supabase: Advisors do painel ou `supabase db lint`.
- App publicado: `curl -sI <url>` para ver os cabeçalhos que chegam de verdade. A hospedagem (Cloudflare, Vercel, Lovable) pode pôr parte deles; o que faltar entra no achado.

Se a ferramenta não estiver instalada, siga com o scanner e registre no relatório.

### Teste ativo (app publicado, só do próprio usuário)

O scanner lê o código; o teste ativo olha o app no ar como um atacante olharia. Rode quando houver URL publicada ou preview, **com o usuário confirmando que o app é dele**:

```bash
node ~/.claude/skills/vibe-secure/scripts/brecha-probe.mjs <url> --meu-app --projeto <pasta-do-projeto>
# --publicas planos,paginas   tabelas que são públicas de propósito
# --jwt <token>               repete a leitura como um usuário de teste recém-criado (pede a ele para criar a conta)
# --rate /api/login --rate-method POST --rate-body '{"login":"teste@exemplo.invalid"}'   mede o limite de verdade
```

Ele confere:
- cabeçalhos, cookies, CORS e redirecionamento para HTTPS que chegam de verdade;
- `.env`, `.git` e dump `.sql` acessíveis (ignora o fallback de SPA);
- segredo e source map no JavaScript entregue ao navegador;
- **cada tabela do Supabase: quantas linhas um anônimo (e um usuário novo) consegue ler**, por HEAD, sem baixar dado;
- cadastro sem confirmação de e-mail;
- se o limite de requisições bloqueia mesmo.

Não rode `--rate` em rota que grava dado (cadastro, lead, envio de mensagem) sem combinar com o usuário: cada requisição vira um registro.

## Passo 3: Julgar por camada

Percorra `references/checklist.md` camada por camada (B, R, E, C, H, A). O scanner pega o que é padrão de texto; o resto exige ler o código:
- admin protegido só no front;
- RLS que confia em campo editável;
- IA com ferramenta perigosa;
- reset de senha que não expira;
- webhook sem assinatura.

Dois guias cobrem o que nenhum scanner acha sozinho; leia os dois em todo projeto com login ou com IA:
- `references/logica-negocio.md`: dado de outro usuário (IDOR), campos a mais no envio, corrida em cupom e saldo, reset, convite, plano e pagamento;
- `references/apps-com-ia.md`: prompt injection direta e escondida em documento, agente com poder demais, vazamento entre clientes no RAG, custo sem teto.

Para cada achado do scanner, **confirme no código antes de corrigir**. Alto vira falso positivo quando, por exemplo, a função valida login de um jeito que a regex não reconheceu. Falso positivo é descartado com uma linha de justificativa no relatório.

Aplique o **Teste da camada caída** em cada ativo do mapa. Ativo com barreira única = CRÍTICO.

Para criptografia, siga `references/cripto.md` e preencha o inventário criptográfico (Regra 2: troca em 1 dia).

## Passo 4: Corrigir

Ordem: CRÍTICO → ALTO → MÉDIO. BAIXO vai como recomendação.

Correções padrão (detalhes no checklist):

| Achado | Correção |
|---|---|
| Segredo no front ou variável `VITE_`/`NEXT_PUBLIC_` | Mover a chamada para edge function/API; front usa chave pública + RLS |
| Segredo no código ou no histórico | Tirar do código para variável de ambiente; **usuário revoga e troca**; limpeza do histórico só com autorização |
| Tabela sem RLS / política aberta | Migration nova com `ENABLE ROW LEVEL SECURITY` + política por dono; nunca editar migration já aplicada |
| Edge function sem login | Validar o JWT (`auth.getUser`) ou, para chamada de gatilho/cron, segredo no cabeçalho comparado em tempo constante; webhook valida a assinatura do remetente |
| Preço do cliente | Buscar o preço no servidor pelo id do produto |
| XSS / SQL / comando | DOMPurify ou texto puro / consulta parametrizada / argumentos em array |
| `Math.random()` em segredo | `crypto.randomUUID()` / `crypto.getRandomValues()` |
| Sem cabeçalhos | `vercel.json`, `_headers`, `netlify.toml`, helmet ou middleware, conforme o deploy |
| Sem limite de requisições | Limite em login, cadastro, reset, envio de mensagem, IA e endpoints pagos |

Siga o padrão do projeto (mesma biblioteca, mesmo estilo). Correção mínima que fecha a brecha; não refatore o resto.

## Passo 5: Provar

- Rode build, lint e testes do projeto.
- Rode o scanner de novo: os críticos e altos corrigidos têm que sumir.
- Para cada barreira crítica, deixe **um teste ou um passo reproduzível**:
  - usuário A não lê dado do B;
  - requisição sem token recebe 401;
  - preço adulterado é recusado;
  - upload `.html` é recusado;
  - o 11º login seguido é bloqueado.
- Se houver app publicado: rode o teste ativo de novo (`brecha-probe.mjs`) e cole o antes/depois no relatório.
- Se o usuário autorizar: ZAP baseline ou Nuclei contra a URL dele.

## Passo 6: Entregar o relatório

Use o modelo de `references/relatorio.md`. Grave em `SEGURANCA-BRECHA.md` na raiz do projeto, ou em `docs/seguranca/` se a pasta existir. Na resposta ao usuário, dê o resumo:
- nota BRECHA antes → depois;
- críticos corrigidos;
- **o que só ele pode fazer** (revogar chaves, autorizar limpeza de histórico, aplicar migration, configurar no painel), em lista curta com onde clicar;
- se o projeto pode lançar.

Se a auditoria achou chave vazada ou dado exposto, entregue também o plano de uma página e o roteiro de revogação de `references/incidente-e-lgpd.md`.

## Referências

- `references/metodo-brecha.md`: o método (regras, camadas, mapa de barreiras, severidade, nota)
- `references/checklist.md`: verificações por camada e por plataforma (Lovable/Supabase, Next, Firebase, Python, Electron, extensões, bots)
- `references/cripto.md`: senhas, cifragem, tokens, JWT, agilidade criptográfica, pós-quântico (atualizado com o alerta NSA/OWASP de dez/2026)
- `references/ferramentas.md`: ferramentas do GitHub pesquisadas, com comandos
- `references/relatorio.md`: modelo do relatório
- `references/apps-com-ia.md`: segurança de app com IA dentro (OWASP Top 10 for LLM 2025)
- `references/logica-negocio.md`: IDOR, atribuição em massa, condição de corrida, autenticação além do login, dinheiro e plano
- `references/incidente-e-lgpd.md`: o que fazer quando vaza (onde revogar cada chave), plano de uma página, LGPD técnica
- `scripts/brecha-scan.mjs`: scanner do código. Auto-teste: `node scripts/brecha-scan.test.mjs`
- `scripts/brecha-probe.mjs`: teste ativo do app publicado. Auto-teste: `node scripts/brecha-probe.test.mjs`
