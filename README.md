# vibe-secure

Skill para Claude Code que **audita, corrige e entrega relatório de segurança** de qualquer projeto feito com IA: app, site, SaaS, landing page, API, app mobile, programa desktop, extensão de navegador, bot ou automação. Feita para quem constrói com Lovable, Bolt, Cursor, v0, Replit ou o próprio Claude Code e precisa colocar isso em produção sem virar manchete.

O fluxo é fixo: **auditar → encontrar as brechas → corrigir no código → provar com teste → entregar o relatório** (`SEGURANCA-BRECHA.md`), separando o que foi corrigido do que só o dono do projeto pode fazer, como revogar uma chave no painel do provedor.

**Novo na v2:**
- teste ativo do app publicado (vê o que um atacante vê, inclusive quais tabelas do Supabase qualquer pessoa lê sem login);
- guia de segurança para apps que têm IA dentro (OWASP Top 10 for LLM 2025);
- guia de regras de negócio (dado de outro usuário, campos a mais, corrida em cupom e saldo);
- plano de resposta a vazamento com LGPD;
- scanner com o dobro de regras: IA, CI/CD, Docker, mobile e pacotes.

## Por que outro checklist não basta

Checklist comum trata segurança como lista de travas: ligou HTTPS, fez hash da senha, criptografou, pronto. Só que trava quebra. Em dezembro de 2026, a NSA recomendou migração imediata para criptografia pós-quântica: empresas de IA tinham comunicado descobertas que enfraquecem curvas elípticas em uso. A OWASP passou a tratar P-256 (a curva do JWT ES256) como quebrada para assinatura e troca de chave. E em app feito por IA a falha mais comum nem é a cripto. É a chave esquecida no front, a tabela sem RLS, o preço que vem do navegador, a rota de admin protegida só por esconder o botão.

## O Método BRECHA

Parta do princípio de que cada camada vai falhar, inclusive a criptografia. Cada letra é uma camada que presume a queda da anterior.

| | Camada | Pergunta |
|---|---|---|
| **B** | Base mínima | Esse dado precisa existir? Dado que não existe não vaza. |
| **R** | Raio de explosão | Se esta conta, chave ou rota cair, até onde o atacante vai? |
| **E** | Entrada hostil | Tudo que vem de fora (usuário, API, arquivo, IA) é tratado como ataque? |
| **C** | Cripto ágil | A cripto é padrão, versionada e trocável em 1 dia? |
| **H** | Histórico e segredos | Algum segredo está, ou já esteve, no código, no git ou no front? |
| **A** | Alarme e prova | Se alguém entrar, você fica sabendo? Cada proteção tem teste? |

Duas regras amarram as camadas:

1. **Duas falhas independentes.** Um ativo sensível só pode vazar se duas barreiras diferentes caírem juntas. Ativo protegido por uma barreira só é crítico, mesmo que ela esteja perfeita hoje.
2. **Troca em 1 dia.** Se um algoritmo ou uma chave quebrar amanhã, ela precisa ser trocada em um dia sem perder dados. Por isso a recomendação pós-quântica é híbrida, clássico com pós-quântico: a quebra de um só não basta.

O entregável central é o **Mapa de barreiras**: uma linha por ativo, com as barreiras que o protegem, se são independentes e o veredito.

## O que vem na skill

```
SKILL.md                     fluxo em 6 passos e regras invioláveis
references/metodo-brecha.md  o método: regras, camadas, severidade, nota de 0 a 12
references/checklist.md      verificações por camada e por plataforma
references/cripto.md         senhas, cifragem, tokens, JWT, agilidade, pós-quântico
references/ferramentas.md    ferramentas do GitHub que complementam a skill
references/relatorio.md      modelo do relatório
references/apps-com-ia.md    app com IA dentro: prompt injection, agente, RAG, custo sem teto
references/logica-negocio.md IDOR, atribuição em massa, condição de corrida, reset, plano e pagamento
references/incidente-e-lgpd.md  vazou: onde revogar cada chave, plano de uma página, LGPD técnica
scripts/brecha-scan.mjs      scanner do código, zero dependências
scripts/brecha-probe.mjs     teste ativo do app publicado, zero dependências
scripts/padroes.mjs          assinaturas de segredo usadas pelos dois
scripts/*.test.mjs           auto-testes
```

### O scanner

Roda só com Node 18+, sem instalar nada. Ele:

- **Segredos:** acha chaves no código e no histórico inteiro do git (OpenAI, Anthropic, Stripe, AWS, GitHub, Meta, Supabase, Resend e outras). Todo valor sai mascarado, e o conteúdo de arquivos `.env` nunca é lido: o scanner só informa que ele existe e se está versionado.
- **Front:** variável `VITE_`/`NEXT_PUBLIC_` com segredo, `service_role` lida em código de navegador.
- **Supabase/Postgres:** tabela sem RLS, política aberta, função `security definer` sem `search_path` e edge function sem login. Lê as migrations em ordem e considera só o **estado final**: política removida depois não vira alarme.
- **Rotas de API:** rota sem login, assinatura ou limite de requisições.
- **Entrada hostil e cripto:** XSS, SQL e comando montados com variável, preço vindo do cliente, `Math.random()` gerando token, MD5/SHA-1, modo ECB, JWT `none`, TLS desligado, cookie sem flags.
- **Configuração:** CORS, modo debug, arquivo sensível em pasta pública, falta de cabeçalhos de segurança e de limite de requisições.
- **Pós-quântico:** marca o uso de P-256, ES256, Ed25519 e X25519 como inventário, não como erro.
- **Apps com IA:** SDK de IA liberado no navegador, chamada direta à API de IA pelo front, markdown com HTML cru, rota de IA sem limite de uso (segue os imports um nível para achar o limite no módulo auxiliar).
- **Regras de negócio:** objeto do cliente gravado inteiro no banco, política do Supabase que deixa o usuário mudar a própria coluna `role`, `plan` ou `credits`, SSRF, path traversal, injeção NoSQL, resposta que revela quem tem conta.
- **CI/CD e contêiner:** `pull_request_target` com checkout do PR, injeção em `run:` do GitHub Actions, segredo no log, action sem SHA, Dockerfile como root ou com segredo, `.env` copiado para a imagem, banco com porta aberta no compose.
- **Mobile:** token no AsyncStorage, Android debuggable ou com HTTP liberado, iOS com ATS desligado.
- **Pacotes:** dependência vinda de git/URL, sem versão, sem lockfile, script de instalação que baixa da internet.

Ele foi calibrado em dois SaaS reais em produção (Supabase com Lovable e TanStack Start). Na calibragem da v1, os achados acima de BAIXO caíram de 51 para 16 no mesmo código (o resto era falso positivo), e o scanner passou a pegar duas rotas públicas sem limite que a primeira versão deixava passar. Na v2, cada regra nova rodou nos mesmos projetos: quatro alarmes falsos foram corrigidos antes da publicação (URL de IA guardada como configuração não é chamada; coluna `role` de mensagem de chat não é privilégio), e as regras de IA acharam duas funções reais sem limite de uso.

```bash
node scripts/brecha-scan.mjs <pasta-do-projeto>          # relatório em tabela
node scripts/brecha-scan.mjs <pasta> --json              # para processar
node scripts/brecha-scan.mjs <pasta> --no-history        # pula o histórico do git
node scripts/brecha-scan.test.mjs                        # auto-teste
```

Saída com código 2 = tem crítico, 1 = tem alto. Serve como trava em CI.

Se Gitleaks, TruffleHog, Semgrep, OSV-Scanner ou Trivy estiverem instalados, a skill roda essas ferramentas também; se não estiverem, segue sem elas.

### O teste ativo

O scanner lê o código; o teste ativo olha o app publicado. Ele só roda com `--meu-app`, para lembrar que é para usar no app do próprio usuário, e só lê:

- cabeçalhos de segurança, cookies, CORS e redirecionamento para HTTPS que chegam de verdade;
- `.env`, `.git` e dump `.sql` acessíveis pela internet (sem confundir com o fallback de SPA, que responde 200 para tudo);
- segredo e source map no JavaScript que o site entrega;
- Supabase achado no próprio JavaScript: **quantas linhas de cada tabela um visitante sem login consegue ler** (contagem por HEAD, nenhum dado é baixado) e, com `--jwt`, o que um usuário recém-criado enxerga;
- cadastro aberto sem confirmação de e-mail;
- com `--rate`, se o limite de requisições bloqueia mesmo e em qual tentativa.

```bash
node scripts/brecha-probe.mjs https://seuapp.com --meu-app --projeto <pasta-do-projeto>
node scripts/brecha-probe.mjs https://seuapp.com --meu-app --publicas planos --jwt <token-de-usuario-novo>
node scripts/brecha-probe.mjs https://seuapp.com --meu-app --rate /api/login --rate-method POST --rate-body '{"login":"teste@exemplo.invalid"}'
node scripts/brecha-probe.test.mjs                        # auto-teste com um app falso local
```

Tabela legível sem login com nome de dado pessoal (clientes, leads, mensagens, pagamentos) sai como CRÍTICO; o resto sai como ALTO para conferir, porque tabela de planos ou de página publicada costuma ser pública de propósito. Rodado contra um SaaS real publicado para calibrar essa severidade.

## Instalação

```bash
git clone https://github.com/estrategistaemgrowth/vibe-secure ~/.claude/skills/vibe-secure
```

No Windows (PowerShell):

```powershell
git clone https://github.com/estrategistaemgrowth/vibe-secure "$env:USERPROFILE\.claude\skills\vibe-secure"
```

Depois, no Claude Code, dentro do projeto: **"audita a segurança desse projeto"**, **"blinda esse app antes de lançar"**, **"meu chatbot está seguro?"** ou **"vazou uma chave, o que eu faço?"**.

## Limites (leia antes de confiar)

- O scanner é heurístico, baseado em padrões. Ele encontra muita coisa sozinho, mas não substitui ler o código: a skill manda confirmar cada achado antes de corrigir, e descartar falso positivo com justificativa no relatório.
- Não é pentest. O teste ativo e as ferramentas dinâmicas (ZAP, Nuclei, promptfoo, garak) só rodam contra o app do próprio usuário e com pedido explícito.
- Falha de regra de negócio (usuário A lendo dado do B, cupom usado duas vezes) quase nunca aparece em scanner. A skill cobre isso com um guia de leitura e testes com dois usuários, não com mágica.
- Revogar chave, reescrever histórico do git, aplicar migration em produção e fazer deploy sempre passam pela aprovação do dono do projeto.

## In English

A Claude Code skill that **audits, fixes and reports** on the security of AI-built projects (apps, sites, SaaS, APIs, desktop apps, browser extensions, bots). It follows the BRECHA method: assume every layer fails, cryptography included, and require two independent barriers in front of every sensitive asset. It ships a zero-dependency Node scanner (52 self-tested rules) that covers secrets (also in git history, always masked, never reading `.env`), Supabase RLS final state and privileged columns users can update, open API routes, injection, mass assignment, SSRF, weak crypto, AI apps (browser-side LLM keys, unbounded LLM cost, raw HTML from model output), GitHub Actions, Docker, mobile and supply chain. Version 2 adds a live probe for the user's own deployed app: real headers, exposed files, secrets in the shipped JavaScript, how many rows of each Supabase table an anonymous visitor can read (HEAD count only), signup without email confirmation and a real rate-limit test. Guides cover OWASP Top 10 for LLM Applications 2025, business-logic flaws (IDOR, race conditions) and incident response with Brazilian LGPD. It also inventories post-quantum exposure, in line with the December 2026 NSA/OWASP guidance on elliptic curves. Docs are in Brazilian Portuguese.

## Licença

MIT. Use, adapte e distribua.

---

Feito por **Robson Fernandes**, estrategista em growth: estruturação comercial e orquestração de IA para empresas.

- Site: https://estrategistaemgrowth.com/
- LinkedIn: https://www.linkedin.com/in/estrategistaemgrowth
- Instagram: https://www.instagram.com/estrategistaemgrowth/
