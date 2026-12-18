# Camada C: Cripto ágil

Fontes: OWASP Password Storage, Cryptographic Storage, Key Management e Post-Quantum Cryptography Cheat Sheets (repositório OWASP/CheatSheetSeries, consultado em dez/2026); NIST FIPS 203/204/205; NIST IR 8547.

## Regra zero

**Nunca escreva algoritmo de criptografia.** Use biblioteca mantida e auditada:

| Ambiente | Biblioteca |
|---|---|
| Web e Node | Web Crypto (`crypto.subtle`) ou `node:crypto` |
| Uso geral | libsodium (jedisct1/libsodium) |
| JavaScript | noble-hashes / noble-post-quantum (paulmillr), auditadas e sem dependências |
| Java | Tink, nos repositórios por linguagem da org `tink-crypto`; o repo `tink-crypto/tink` antigo está arquivado |
| Pós-quântico em C | liboqs (open-quantum-safe), apenas para prototipar |
| Teste de biblioteca contra ataques conhecidos | Wycheproof (C2SP/wycheproof) |

## Senhas

Senha **nunca** é cifrada: ela recebe hash lento com salt.

| Preferência | Algoritmo | Parâmetro mínimo (OWASP) |
|---|---|---|
| 1 | Argon2id | 19 MiB de memória, 2 iterações, paralelismo 1 |
| 2 | scrypt | N=2^17, r=8, p=1 |
| legado | bcrypt | custo ≥ 10; limite de 72 bytes por senha |
| FIPS | PBKDF2-HMAC-SHA256 | ≥ 600.000 iterações |

Proibido para senha: MD5, SHA-1, SHA-256 puro e qualquer hash rápido sem custo.

Quando o projeto usa Supabase Auth, Firebase Auth, Clerk ou similar, o hash é do provedor. **Não reimplemente**; confira só que a senha não é gravada em outra tabela.

## Dados em repouso

- **Cifra autenticada:** AES-256-GCM ou ChaCha20-Poly1305. Nunca ECB; CBC só sem alternativa e com MAC.
- **IV/nonce:** único por mensagem, aleatório de 96 bits no GCM. Com nonce aleatório, limite de **2^32 cifragens por chave**; depois disso, troque a chave.
- **Envelope:** uma chave de dados (DEK) cifra o dado. Uma chave mestra (KEK) guardada em KMS ou HSM cifra a DEK. Para trocar a KEK, recifre só as DEKs.
- **A chave nunca mora no mesmo lugar que o dado cifrado.** Pela Regra 1, isso é barreira única.
- Prefira AES-256 a AES-128: dá mais margem contra ataque quântico. A NIST ainda permite os dois.

## Tokens, códigos e ids

- **Aleatoriedade:** `crypto.randomUUID()` ou `crypto.getRandomValues()` no navegador; `crypto.randomBytes()` no Node; `secrets` no Python. **`Math.random()` é proibido** para token, OTP, senha, id público ou link de redefinição.
- **Armazenamento:** grave o **hash** do token (SHA-256 basta, porque o token já é aleatório) e compare em tempo constante.
- **Link de redefinição de senha:** uso único, expira em minutos e é invalidado quando a senha muda.

## JWT

- Recuse o algoritmo `none` e fixe a lista de algoritmos aceitos no verificador.
- `jwt.decode()` não verifica nada; use `verify`.
- O segredo HS256 precisa ter pelo menos 256 bits aleatórios e morar no servidor.
- **ES256 (P-256):** a OWASP recomenda aposentar desde dez/2026. Se o JWT é emitido pelo provedor (Supabase, Auth0, Firebase), trate como **dependência bloqueada**: registre no inventário e acompanhe o plano do fornecedor. Não troque por conta própria.

## Agilidade criptográfica (Regra 2: troca em 1 dia)

1. **Formato versionado.** Todo dado cifrado leva algoritmo e id da chave, por exemplo `v1:k2025a:<nonce>:<ciphertext>`. A leitura aceita versões antigas; a gravação usa só a atual.
2. **Um módulo só.** Toda cifragem passa por uma função (`encrypt`/`decrypt`). Algoritmo espalhado pelo código não troca em 1 dia.
3. **Rotação testada.** O script de rotação existe e já rodou em staging antes de qualquer incidente.
4. **Inventário criptográfico.** Uma linha por uso, incluindo os que o provedor gerencia:

| Uso | Algoritmo | Onde | Quem controla | Vulnerável a quântico? | Plano |
|---|---|---|---|---|---|
| TLS do site | definido pela CDN | Cloudflare/Vercel | fornecedor | troca de chave: depende do grupo | confirmar `X25519MLKEM768` |
| JWT de sessão | ES256 | Supabase | fornecedor | sim (P-256) | acompanhar fornecedor |
| Coluna `cpf` | AES-256-GCM | app | nós | não (simétrico) | rotação anual da KEK |

## Pós-quântico: o que fazer hoje

- **Prioridade 1, confidencialidade de longo prazo** (dado que ainda precisa ser secreto daqui a anos): use troca de chave híbrida. Em TLS, `X25519MLKEM768` (RFC 10024); a OWASP também aceita `SecP384r1MLKEM1024`. Em app, a troca é quase sempre configuração da CDN ou do servidor, não código.
- **Prioridade 2, assinatura de longo prazo** (atualização de software, documento assinado): ML-DSA-65, ou híbrido com ECDSA P-384.
- **Curvas:** a OWASP aposenta P-256/ES256 e desaconselha X25519, X448 e EdDSA isolados. O fallback clássico é P-384 ou P-521. **RSA:** mínimo de 2048 bits; segundo a NIST IR 8547, a troca de chave por RSA fica obsoleta depois de 2030 e proibida depois de 2035.
- **O que não muda:** AES e hashes SHA-2/SHA-3 continuam valendo; o risco quântico está na criptografia de chave pública.
- **Sobre "migrar já" para PQC:** algoritmos pós-quânticos são novos e menos estudados (observação de Schneier). Por isso a recomendação é **híbrido** (clássico + pós-quântico): uma falha em um deles não basta para quebrar a proteção. É a Regra 1 aplicada à própria criptografia.

## Achados que o scanner marca nesta camada

`createHash('md5'|'sha1')` perto de senha, `Math.random()` perto de token, `createCipher` (obsoleto), modo ECB, `algorithms: ['none']`, segredo de JWT escrito no código, bcrypt com custo < 10, RSA-1024, `rejectUnauthorized: false` / `verify=False`. Usos de ES256, P-256, Ed25519 e X25519 entram como **inventário** (BAIXO), não como erro.
