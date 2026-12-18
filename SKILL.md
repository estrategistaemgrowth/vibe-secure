---
name: seguranca-brecha
description: Audita, corrige e entrega relatório de segurança de qualquer projeto feito com IA (app, site, SaaS, landing, API, programa desktop, extensão, bot, automação) pelo Método BRECHA, que presume que cada camada vai falhar, inclusive a criptografia. Use quando o usuário pedir auditoria ou revisão de segurança, "blindar", "proteger", "deixar seguro", "checar vulnerabilidade", "antes de lançar", "pentest", "vazou chave", "hacker", "segurança do app/site/SaaS", "LGPD técnica", "criptografia", "pós-quântico", ou depois de construir qualquer coisa com Lovable, Bolt, Cursor, v0, Replit ou Claude Code que vá para produção.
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

## Passo 2: Varrer

```bash
node ~/.claude/skills/seguranca-brecha/scripts/brecha-scan.mjs <pasta-do-projeto>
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
- ausência de cabeçalhos de segurança e de limite de requisições.

Exit 2 = crítico, 1 = alto. Arquivo com `brecha-ignore-file` nas primeiras linhas é pulado e **sempre listado** na saída. Confira se o uso é legítimo (fixture de teste, regra de scanner); marcador em código de produção é achado ALTO.

Depois rode as ferramentas externas **que estiverem instaladas**; o scanner lista quais estão. Comandos em `references/ferramentas.md`:
- `npm audit --omit=dev` ou `osv-scanner scan source -r .`: dependências. Sempre rode.
- `gitleaks git -v --redact .`: histórico completo.
- `semgrep scan --config auto`: análise estática ampla.
- Supabase: Advisors do painel ou `supabase db lint`.
- App publicado: `curl -sI <url>` para ver os cabeçalhos que chegam de verdade. A hospedagem (Cloudflare, Vercel, Lovable) pode pôr parte deles; o que faltar entra no achado.

Se a ferramenta não estiver instalada, siga com o scanner e registre no relatório.

## Passo 3: Julgar por camada

Percorra `references/checklist.md` camada por camada (B, R, E, C, H, A). O scanner pega o que é padrão de texto; o resto exige ler o código:
- admin protegido só no front;
- RLS que confia em campo editável;
- IA com ferramenta perigosa;
- reset de senha que não expira;
- webhook sem assinatura.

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
- Se houver app rodando e o usuário autorizar: ZAP baseline ou Nuclei contra a URL dele.

## Passo 6: Entregar o relatório

Use o modelo de `references/relatorio.md`. Grave em `SEGURANCA-BRECHA.md` na raiz do projeto, ou em `docs/seguranca/` se a pasta existir. Na resposta ao usuário, dê o resumo:
- nota BRECHA antes → depois;
- críticos corrigidos;
- **o que só ele pode fazer** (revogar chaves, autorizar limpeza de histórico, aplicar migration, configurar no painel), em lista curta com onde clicar;
- se o projeto pode lançar.

## Referências

- `references/metodo-brecha.md`: o método (regras, camadas, mapa de barreiras, severidade, nota)
- `references/checklist.md`: verificações por camada e por plataforma (Lovable/Supabase, Next, Firebase, Python, Electron, extensões, bots)
- `references/cripto.md`: senhas, cifragem, tokens, JWT, agilidade criptográfica, pós-quântico (atualizado com o alerta NSA/OWASP de dez/2026)
- `references/ferramentas.md`: ferramentas do GitHub pesquisadas, com comandos
- `references/relatorio.md`: modelo do relatório
- `scripts/brecha-scan.mjs`: scanner. Auto-teste: `node scripts/brecha-scan.test.mjs`
