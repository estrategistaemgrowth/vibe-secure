# Regras de negócio: as falhas que nenhum scanner acha sozinho

Aqui o código não tem nada "errado" para uma ferramenta ver: cada linha faz o que promete, e é a regra de negócio que está furada. Por isso esta parte exige **ler o fluxo** e testar com dois usuários. Itens com [auto] o scanner pega em parte.

## 1. Acesso ao dado de outra pessoa (IDOR/BOLA)

O erro mais comum em app de IA: a rota recebe um `id` e devolve o registro sem conferir se ele é do usuário.

- [ ] Toda leitura e escrita por id confere o dono **no servidor ou na RLS** (`where id = $1 and org_id = <org do usuário>`).
- [ ] UUID não é proteção: ele aparece em URL, log e e-mail.
- [ ] Download de arquivo por id ou por caminho passa pela mesma checagem (URL assinada e curta no storage).
- **Teste:** crie os usuários A e B, pegue um id do B e chame a rota logado como A. Tem que voltar 403 ou 404. Com `brecha-probe.mjs --jwt <token de um usuário novo>`, o app inteiro é testado de uma vez: um usuário recém-criado não pode enxergar linha de ninguém.

## 2. Atribuição em massa (o usuário manda campos a mais) [auto: `mass-assignment`, `privileged-column-update`]

O front manda `{ nome }`, mas o atacante manda `{ nome, role: "admin", plan: "pro", credits: 99999, org_id: "<outra>" }` e a rota grava o objeto inteiro.

- [ ] Gravar só campos escolhidos: schema zod/pydantic (que descarta o resto) ou objeto montado campo a campo.
- [ ] Supabase: política de UPDATE em `profiles` libera **todas as colunas**, inclusive `role` e `plan`. Correção:
  ```sql
  revoke update on public.profiles from authenticated;
  grant update (nome, avatar_url, telefone) on public.profiles to authenticated;
  ```
  (Revogar só a coluna `role` não funciona enquanto existe o UPDATE da tabela inteira.) Alternativa: trigger `BEFORE UPDATE` que recusa mudança em `role`.
- [ ] Papel e plano ficam em tabela que só o servidor escreve (`user_roles`), nunca em `user_metadata` editável pelo cliente.

## 3. Condição de corrida (duas requisições ao mesmo tempo)

Cupom de uso único usado 10 vezes, saldo sacado duas vezes, último ingresso vendido para três pessoas. Acontece quando o código **lê, confere e depois grava**.

- [ ] Conferir e gravar numa operação só:
  ```sql
  update carteiras set saldo = saldo - 50 where id = $1 and saldo >= 50 returning saldo;  -- 0 linhas = recusado
  ```
- [ ] Uso único com restrição no banco: `unique (cupom_id, user_id)` ou `insert ... on conflict do nothing`.
- [ ] Pagamento e webhook com **chave de idempotência**: o mesmo evento processado duas vezes não credita duas vezes.
- **Teste:** dispare 20 requisições simultâneas de "usar cupom" (`Promise.all`). Só uma pode passar.

## 4. Autenticação além do login

- [ ] **Redefinição de senha:** link de uso único, expira em minutos, invalida as sessões abertas ao trocar a senha.
- [ ] **Enumeração de conta:** login, cadastro e "esqueci a senha" respondem igual para e-mail que existe e que não existe. [auto: `user-enumeration`]
- [ ] **Confirmação de e-mail** ligada quando o cadastro é aberto; sem ela, alguém cria conta com o e-mail de outra pessoa. [probe: `live-signup-no-confirm`]
- [ ] **Convite:** token aleatório, de uso único, preso ao e-mail convidado; o papel vem do convite gravado no servidor, não da URL.
- [ ] **Troca de e-mail** confirma no e-mail novo e avisa o antigo.
- [ ] **MFA** para admin e para quem mexe em dinheiro.
- [ ] Sessão expira; sair desloga no servidor (revoga o refresh token).

## 5. Dinheiro e plano

- [ ] Preço, desconto e frete calculados no servidor a partir do id. [auto: `price-from-client`]
- [ ] Webhook de pagamento valida assinatura **e** confere valor e moeda contra o pedido.
- [ ] Liberação de plano só pelo webhook do gateway, nunca por rota que o front chama ("/api/ativar-plano").
- [ ] Teste grátis amarrado a algo difícil de repetir (cartão, telefone verificado), com bloqueio de e-mail descartável quando o abuso aparecer.
- [ ] Recurso pago conferido no servidor a cada uso, não só escondido na tela.

## 6. Volume e exportação

- [ ] Paginação com teto no servidor (`limit` máximo); nada de "baixar tudo" sem papel de admin.
- [ ] Exportação em massa gera log e alerta (camada A).
- [ ] Busca e filtros não aceitam operador vindo do cliente (`{"$ne": null}`, `or=` livre no PostgREST). [auto: `nosql-injection`]

## 7. Arquivos

- [ ] Tipo conferido pelo conteúdo (magic bytes), tamanho máximo, nome gerado pelo servidor. [auto: `upload-no-limits`]
- [ ] SVG e HTML enviados por usuário nunca são servidos do domínio do app (XSS); servir com `Content-Disposition: attachment` ou de outro domínio.
- [ ] Caminho de arquivo nunca montado com entrada do usuário. [auto: `path-traversal`]
- [ ] Servidor que baixa URL informada pelo usuário (importar imagem, ler site) bloqueia IP interno. [auto: `ssrf`]
