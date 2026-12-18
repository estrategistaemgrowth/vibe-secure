# Método BRECHA

> Parta do princípio de que cada camada vai falhar, inclusive a criptografia.

## Por que um método próprio

Os checklists comuns tratam a segurança como uma lista de travas: ligou HTTPS, fez hash da senha, criptografou o banco, pronto. Essa lógica supõe que cada trava aguenta para sempre, e isso não é verdade:

- Em dezembro de 2026, a NSA recomendou a transição imediata para criptografia pós-quântica. Empresas de IA tinham comunicado ao governo americano descobertas que afetam sistemas criptográficos em uso (curvas elípticas como P-256, Ed25519 e X25519). A OWASP passou a tratar P-256 e ES256 como quebrados para ECDH e ECDSA. Fontes: OWASP Post-Quantum Cryptography Cheat Sheet; Bruce Schneier, "NSA Urging Rapid Transition to Post-Quantum Cryptography", dez/2026.
- Adversários já guardam tráfego cifrado para decifrar depois ("harvest now, decrypt later").
- Em app feito por IA, a falha mais comum nem é a cripto. É a chave no código, a tabela sem RLS, o preço vindo do navegador, a rota de admin protegida só no front.

O BRECHA troca a pergunta "o que está protegido?" pela pergunta **"quando esta proteção falhar, o que segura o atacante?"**.

## As duas regras

### Regra 1: duas falhas independentes

Todo ativo sensível só pode ser exposto se **duas barreiras independentes** falharem ao mesmo tempo. Ativo sensível inclui dado pessoal, pagamento, conta admin, chave, segredo de cliente e propriedade intelectual.

Duas barreiras só são independentes quando falham por causas diferentes. Dois exemplos:

- "Login + RLS" contam como duas barreiras: um bug no front não desliga a política do banco.
- "Criptografia AES + chave no mesmo servidor" contam como **uma** barreira: quem invade o servidor leva as duas.

Ativo com uma barreira só = achado **CRÍTICO**, chamado "barreira única". Isso vale mesmo que essa barreira esteja perfeita hoje.

### Regra 2: troca em 1 dia

Para cada uso de criptografia, responda: **"se este algoritmo ou esta chave quebrar amanhã, eu troco em 1 dia sem perder dados?"**

Se a resposta for não, falta agilidade criptográfica:
- o algoritmo e o id da chave precisam estar gravados junto com o dado cifrado (prefixo de versão);
- é preciso existir um procedimento de rotação testado;
- a lógica de cripto precisa estar em um só lugar.

Ver `cripto.md`.

## As seis camadas

Cada letra é uma camada que **presume a queda da anterior**.

| Letra | Camada | Pergunta-guia | Se a de cima cair, esta segura o quê |
|---|---|---|---|
| **B** | Base mínima | Esse dado ou essa superfície precisa existir? | Dado que não existe não vaza. Campo que não é coletado não precisa de cripto. |
| **R** | Raio de explosão | Se esta conta, chave ou rota for tomada, até onde o atacante vai? | Privilégio mínimo, RLS, chave por escopo, admin separado: um invasor não leva tudo. |
| **E** | Entrada hostil | Tudo que vem de fora (usuário, API, arquivo, IA) é tratado como ataque? | Validação no servidor, consulta parametrizada, sanitização, limite de upload: a entrada maliciosa morre na porta. |
| **C** | Cripto ágil | A cripto é padrão, versionada e trocável? | Se o algoritmo quebrar, troca-se em 1 dia; se a chave vazar, revoga-se sem reescrever o app. |
| **H** | Histórico e segredos | Algum segredo está, ou já esteve, onde não devia (código, git, log, front)? | Segredo fora do código, histórico varrido, chave vazada revogada: o passado não abre a porta. |
| **A** | Alarme e prova | Se alguém entrar, a gente fica sabendo? As proteções foram testadas? | Log, alerta, limite de requisições e teste que prova cada barreira: a invasão vira incidente detectado, não surpresa. |

A ordem importa. **B vem primeiro** porque é a única camada que não pode quebrar: dado inexistente não tem algoritmo a ser vencido. **A vem por último** porque sem prova a camada é só uma intenção.

## Mapa de barreiras (entregável central)

Toda auditoria BRECHA produz esta tabela, um ativo por linha:

| Ativo | Onde mora | Barreira 1 | Barreira 2 | Barreira 3 | Independentes? | Cripto trocável em 1 dia? | Veredito |
|---|---|---|---|---|---|---|---|
| CPF dos clientes | tabela `clientes` | RLS por dono | coluna cifrada com chave no KMS | log de leitura em massa | sim | sim (prefixo `v1:`) | OK |
| Chave da Stripe | `.env` do servidor | fora do git | chave restrita (rk_) | alerta de uso | sim | n/a | OK |
| Painel admin | rota `/admin` | checagem no front | (nenhuma) | (nenhuma) | **não** | n/a | **CRÍTICO: barreira única** |

## Teste da camada caída

Para cada barreira do mapa, simule a queda dela e descreva em uma frase o que acontece. Três exemplos:

- "Se o JWT for forjado, a RLS ainda filtra por `auth.uid()`?" Só vale se a política não confiar num campo que o próprio usuário consegue escrever.
- "Se a chave anon vazar (ela vaza, está no front), alguma tabela responde sem RLS?"
- "Se o modelo de IA for manipulado por prompt injection, que ferramenta ele consegue chamar?"

A resposta "nada segura" é o achado. Prove a barreira com teste (camada A) sempre que der.

## Severidade

| Nível | Critério |
|---|---|
| **CRÍTICO** | Segredo exposto (código, git, front), barreira única em ativo sensível, acesso sem autenticação a dado de terceiro, regra aberta no banco (`using (true)` em dado pessoal, Firebase `if true`) |
| **ALTO** | Injeção possível (SQL, comando, XSS), preço ou permissão confiando no cliente, função privilegiada sem checagem, cripto quebrada ou caseira |
| **MÉDIO** | Falta de limite de requisições, de cabeçalho de segurança ou de log; cookie sem flags; dependência vulnerável sem exploração conhecida |
| **BAIXO** | Endurecimento e higiene: source map em produção, pacote sem uso, inventário pós-quântico pendente |

## Nota BRECHA

Cada camada recebe uma nota: 0 (ausente), 1 (parcial) ou 2 (presente e provada por teste). Nota máxima: 12.

- Projeto com qualquer achado CRÍTICO aberto **não lança**, seja qual for a nota.
- Nota ≥ 10 sem crítico: pronto para lançar.
- Nota 6–9: lança com plano de correção datado.
- Nota < 6: não lança.
