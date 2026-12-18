# seguranca-brecha

Skill para Claude Code que **audita, corrige e entrega relatório de segurança** de qualquer projeto feito com IA: app, site, SaaS, landing page, API, programa desktop, extensão de navegador, bot ou automação. Feita para quem constrói com Lovable, Bolt, Cursor, v0, Replit ou o próprio Claude Code e precisa colocar isso em produção sem virar manchete.

O fluxo é fixo: **auditar → encontrar as brechas → corrigir no código → provar com teste → entregar o relatório** (`SEGURANCA-BRECHA.md`), separando o que foi corrigido do que só o dono do projeto pode fazer, como revogar uma chave no painel do provedor.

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
scripts/brecha-scan.mjs      scanner próprio, zero dependências
scripts/brecha-scan.test.mjs auto-teste do scanner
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

Ele foi calibrado em dois SaaS reais em produção (Supabase com Lovable e TanStack Start). Na calibragem, os achados acima de BAIXO caíram de 51 para 16 no mesmo código (o resto era falso positivo), e o scanner passou a pegar duas rotas públicas sem limite que a primeira versão deixava passar.

```bash
node scripts/brecha-scan.mjs <pasta-do-projeto>          # relatório em tabela
node scripts/brecha-scan.mjs <pasta> --json              # para processar
node scripts/brecha-scan.mjs <pasta> --no-history        # pula o histórico do git
node scripts/brecha-scan.test.mjs                        # auto-teste
```

Saída com código 2 = tem crítico, 1 = tem alto. Serve como trava em CI.

Se Gitleaks, TruffleHog, Semgrep, OSV-Scanner ou Trivy estiverem instalados, a skill roda essas ferramentas também; se não estiverem, segue sem elas.

## Instalação

```bash
git clone https://github.com/estrategistaemgrowth/skill-seguranca-brecha ~/.claude/skills/seguranca-brecha
```

No Windows (PowerShell):

```powershell
git clone https://github.com/estrategistaemgrowth/skill-seguranca-brecha "$env:USERPROFILE\.claude\skills\seguranca-brecha"
```

Depois, no Claude Code, dentro do projeto: **"audita a segurança desse projeto"**, **"blinda esse app antes de lançar"** ou **"vazou uma chave, o que eu faço?"**.

## Limites (leia antes de confiar)

- O scanner é heurístico, baseado em padrões. Ele encontra muita coisa sozinho, mas não substitui ler o código: a skill manda confirmar cada achado antes de corrigir, e descartar falso positivo com justificativa no relatório.
- Não é pentest. Teste dinâmico (ZAP, Nuclei) só roda contra o app do próprio usuário e com pedido explícito.
- Revogar chave, reescrever histórico do git, aplicar migration em produção e fazer deploy sempre passam pela aprovação do dono do projeto.

## In English

A Claude Code skill that **audits, fixes and reports** on the security of AI-built projects (apps, sites, SaaS, APIs, desktop apps, browser extensions, bots). It follows the BRECHA method: assume every layer fails, cryptography included, and require two independent barriers in front of every sensitive asset. It ships a zero-dependency Node scanner that covers secrets (also in git history, always masked, never reading `.env`), Supabase RLS final state, open API routes, injection, weak crypto, missing headers and rate limits. It also inventories post-quantum exposure, in line with the December 2026 NSA/OWASP guidance on elliptic curves. Docs are in Brazilian Portuguese.

## Licença

MIT. Use, adapte e distribua.

---

Feito por **Robson Fernandes**, estrategista em growth: estruturação comercial e orquestração de IA para empresas.

- Site: https://estrategistaemgrowth.com/
- LinkedIn: https://www.linkedin.com/in/estrategistaemgrowth
- Instagram: https://www.instagram.com/estrategistaemgrowth/
