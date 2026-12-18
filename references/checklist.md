# Checklist BRECHA por camada

Cada item mostra **o que verificar** e **como corrigir**. Os 25 pedidos mais comuns de quem pede "configura segurança de verdade no meu app de vibe coding" estão marcados com (V), cada um na sua camada. Itens com [auto] o scanner `scripts/brecha-scan.mjs` encontra sozinho; os outros pedem leitura do código.

## B: Base mínima

- [ ] Coletar só o dado que o produto usa. CPF, data de nascimento ou endereço sem uso = remover o campo.
- [ ] Ter retenção definida: lead frio, log e upload antigo apagam sozinhos (cron ou TTL).
- [ ] (V) **Remover pacotes que não são usados** (`npx depcheck`, `pip-autoremove`). Dependência a menos é superfície a menos.
- [ ] Rotas, funções e páginas de teste fora de produção: `/debug`, `/test`, funções "oneoff" e seeds com usuário fixo. [auto, em parte]
- [ ] Source map fora do build de produção (`build.sourcemap: false`). [auto]
- [ ] Resposta de API devolve só os campos usados: nada de `select *` mandado inteiro para o front.
- [ ] Nada de dado pessoal em log, URL (query string) ou ferramenta de analytics.

## R: Raio de explosão

- [ ] (V) **Proteger o banco de dados.** Toda tabela com RLS ligada (Supabase/Postgres) e política por dono (`auth.uid() = user_id`). [auto: tabela sem RLS]
- [ ] Nenhuma política `using (true)` em tabela com dado pessoal. [auto]
- [ ] Firebase/Firestore/Storage: nenhuma regra `allow read, write: if true`. [auto]
- [ ] (V) **Trancar as rotas de admin no servidor.** Papel conferido no backend ou na política do banco. Esconder o botão no front não protege nada.
- [ ] Papel de admin gravado em tabela que o próprio usuário não edita. Nunca em `user_metadata` editável pelo cliente.
- [ ] Chave `service_role` / `sb_secret_` / chave admin só no servidor (edge function, backend). [auto]
- [ ] Função `security definer` com `set search_path = ''` e checagem de quem chama. [auto]
- [ ] Edge function com `verify_jwt = false` só para webhook, e nesse caso com assinatura do remetente validada. [auto]
- [ ] (V) **Restringir CORS** à lista de domínios do app. `*` junto com credenciais é proibido. [auto]
- [ ] Bucket de storage público só para arquivo realmente público. [auto]
- [ ] Chaves de terceiros com escopo mínimo (Stripe restricted key, token Meta com permissão mínima, chave Google restrita por domínio/API).
- [ ] App com IA (agente ou ferramenta): o modelo só chama ferramentas com a permissão do usuário logado; ação destrutiva pede confirmação humana (OWASP LLM: Excessive Agency).

## E: Entrada hostil

- [ ] (V) **Validar formulários no servidor**, com schema (zod, valibot, pydantic). Validar no front é UX, não segurança.
- [ ] (V) **Usar consultas parametrizadas.** Nada de concatenar SQL. [auto]
- [ ] (V) **Proteger contra XSS.** Nada de `dangerouslySetInnerHTML` / `innerHTML` com dado do usuário sem DOMPurify. [auto]
- [ ] (V) **Proteger contra CSRF.** Cookie de sessão com `SameSite=Lax/Strict` e token CSRF em formulário de sessão por cookie. Com bearer token no header, o risco é menor.
- [ ] (V) **Restringir tipo e tamanho no upload.** Checar o tipo real pelo conteúdo (magic bytes), não pela extensão; limite de tamanho; nome gerado pelo servidor; nunca servir o upload do mesmo domínio como HTML. [auto: multer sem limits]
- [ ] (V) **Conferir preços e pagamentos no servidor.** O valor vem do catálogo no backend, nunca do corpo da requisição. Webhook de pagamento com assinatura validada e idempotência. [auto: valor lido de req.body]
- [ ] Sem `eval`, `new Function`, `exec` com string montada, `shell=True`, `pickle.loads`, `yaml.load` sem SafeLoader. [auto]
- [ ] Redirecionamento só para lista de destinos permitidos (open redirect).
- [ ] Busca de URL informada pelo usuário (SSRF): bloquear IP interno e `169.254.169.254`.
- [ ] App com IA: texto do usuário, de documento ou de site é **entrada hostil para o modelo** (prompt injection). Saída do modelo nunca vira HTML, SQL ou comando sem tratamento (OWASP LLM: Improper Output Handling).

## C: Cripto ágil (detalhes em `cripto.md`)

- [ ] (V) **Fazer hash das senhas** com Argon2id ou bcrypt, ou deixar com o provedor de auth. [auto: md5/sha1]
- [ ] (V) **Configurar autenticação de verdade.** Usar provedor (Supabase Auth, Clerk, Auth.js, Firebase Auth), não login caseiro. Sessão expira; MFA para admin.
- [ ] (V) **Forçar HTTPS.** Redirecionar HTTP→HTTPS e mandar `Strict-Transport-Security` (HSTS).
- [ ] (V) **Fazer o link de redefinição de senha expirar.** Uso único, curto, invalidado ao trocar a senha.
- [ ] (V) **Proteger os cookies de sessão** com `HttpOnly`, `Secure` e `SameSite`. [auto]
- [ ] Token, OTP e id público gerados com aleatoriedade criptográfica. [auto: Math.random]
- [ ] JWT verificado com algoritmo fixo, nunca `none`. [auto]
- [ ] TLS sem `rejectUnauthorized: false` / `verify=False`. [auto]
- [ ] Inventário criptográfico preenchido (Regra 2) e dado cifrado versionado.

## H: Histórico e segredos

- [ ] (V) **Esconder as chaves de API.** Segredo só em variável de ambiente do servidor ou no cofre (Vault, Secret Manager). Nunca no código, nunca no front. [auto]
- [ ] (V) **Conferir as variáveis de ambiente.** `.env` no `.gitignore`, `.env.example` sem valor real. Nenhuma variável `VITE_`/`NEXT_PUBLIC_`/`EXPO_PUBLIC_` com segredo, porque elas vão para o navegador. [auto]
- [ ] (V) **Varrer o histórico do git atrás de segredo vazado.** Apagar o arquivo hoje não limpa os commits antigos. [auto]
- [ ] (V) **Revogar e trocar as chaves comprometidas.** Toda chave que esteve no git ou no front é considerada vazada: revogar no provedor primeiro e trocar depois. Limpar o histórico sem revogar não adianta.
- [ ] (V) **Procurar arquivos expostos:** `.env`, `.git/`, dump `.sql`, backup `.bak`/`.zip`, chave `.pem` em pasta pública ou no build. [auto]
- [ ] Segredo nunca impresso em log, erro ou resposta de API.

## A: Alarme e prova

- [ ] (V) **Adicionar cabeçalhos de segurança:** `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, e `frame-ancestors` (ou `X-Frame-Options`). Configurar no `vercel.json`, `_headers` (Cloudflare/Netlify), helmet ou middleware. [auto: nenhum configurado]
- [ ] (V) **Colocar limite de requisições** em login, cadastro, redefinição de senha, envio de e-mail/SMS, IA e qualquer endpoint que custe dinheiro. [auto: nenhum encontrado]
- [ ] (V) **Registrar e monitorar atividade suspeita:** login falho, troca de papel, exportação em massa, erro 401/403 em série. Com alerta, não só log.
- [ ] (V) **Desligar o modo debug em produção.** Sem stack trace para o usuário. [auto]
- [ ] (V) **Atualizar as dependências vulneráveis** (`npm audit`, `osv-scanner`, `pip-audit`). [ferramenta]
- [ ] (V) **Rodar uma revisão de segurança completa:** este checklist inteiro + scanner + ferramentas externas + leitura do código das rotas sensíveis.
- [ ] (V) **Testar as proteções** com um teste por barreira crítica: usuário A tentando ler dado do B, requisição sem token, preço adulterado, upload `.html`, 100 logins seguidos.
- [ ] (V) **Entregar o relatório** com o que foi achado e o que foi corrigido (modelo em `relatorio.md`).
- [ ] Backup testado (restaurado ao menos uma vez) e plano de resposta a incidente de uma página: quem revoga o quê.

## Por plataforma (onde app de IA costuma errar)

| Plataforma | Olhar primeiro |
|---|---|
| **Lovable / Supabase** | RLS em todas as tabelas; Security Advisor do painel (linter splinter); `service_role` fora do `src/`; edge functions com `verify_jwt=false`; bucket público; função `security definer`; segredos no Vault e não em migration |
| **Bolt / Vite / React SPA** | variável `VITE_` com segredo; chave de OpenAI ou Anthropic chamada direto do navegador (tem que passar por backend); `dangerouslySetInnerHTML` |
| **Next.js** | `NEXT_PUBLIC_` com segredo; Server Action sem checar sessão; rota `app/api` sem auth; `headers()` em `next.config` |
| **Firebase** | `firestore.rules` / `storage.rules` com `if true`; chave admin no cliente |
| **Node / Express** | helmet, express-rate-limit, cors com lista; `multer` com `limits`; `exec` |
| **Python (FastAPI/Flask/Django)** | `DEBUG=True`; `verify=False`; `shell=True`; `pickle`; SQL com f-string; `SECRET_KEY` fixa no código |
| **Electron / desktop** | `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`; sem `shell.openExternal` com URL do usuário; atualização assinada |
| **Extensão Chrome** | permissões mínimas no manifest; nada de `<all_urls>` sem necessidade; sem `eval`; mensagens entre scripts validadas |
| **Bot / automação (n8n, WhatsApp)** | webhook com segredo ou assinatura; token fora do workflow exportado; limite de envio |
