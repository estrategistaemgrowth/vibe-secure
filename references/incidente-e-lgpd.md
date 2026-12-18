# Quando vaza: resposta a incidente e LGPD técnica

## Vazou uma chave: a ordem importa

1. **Revogar primeiro.** Chave que esteve no git, no front, num print ou num log é chave vazada. Apagar o arquivo não adianta: robôs varrem o GitHub público em minutos.
2. **Trocar no deploy:** gerar a nova chave, colocar na variável de ambiente do servidor e publicar.
3. **Conferir o estrago** no período em que a chave esteve exposta: fatura e uso no painel do provedor, logs de acesso, registros criados ou apagados.
4. **Limpar o histórico** (`git filter-repo`) só depois de revogar, e só com autorização: reescreve o histórico de todo mundo e exige force push.
5. **Registrar** no relatório: o que vazou, quando, quando foi revogado, o que o log mostrou.

Onde revogar (menus dos painéis; o nome exato pode mudar):

| Provedor | Onde | Atenção |
|---|---|---|
| OpenAI / Anthropic / Groq | painel do provedor > API Keys > apagar a chave | Criar alerta e teto de gasto |
| Supabase | Project Settings > API Keys | Chave nova (`sb_secret_`) revoga uma a uma. Chave legada (JWT `service_role`) só sai trocando o JWT secret, o que derruba a `anon` junto: avisar antes, porque o app para até o deploy da chave nova |
| Stripe | Developers > API keys > Roll key | Preferir restricted key com escopo mínimo |
| AWS | IAM > usuário > Security credentials > Deactivate e Delete | Olhar o CloudTrail: chave AWS vazada costuma virar mineração em minutos |
| GitHub | Settings > Developer settings > tokens > Delete | Conferir Security log |
| Google Cloud | APIs & Services > Credentials > regenerar ou apagar | Chave do navegador: restringir por domínio e API |
| Meta | Business Settings > System users > revogar o token; trocar o App Secret se ele vazou | |
| Banco (URL com senha) | trocar a senha do usuário do banco | Conferir conexões abertas e usuários criados |

## Plano de uma página (entregar junto com o relatório)

```
QUEM RESPONDE:   nome e contato de quem decide e de quem executa
COMO DESCOBRIMOS: alerta de gasto, log de erro, aviso de cliente, GitHub secret scanning
PRIMEIRA HORA:   revogar chaves · tirar do ar o que vaza (rota, bucket, função) · guardar os logs
PRIMEIRO DIA:    medir o alcance (quais dados, de quem, desde quando) · corrigir a causa · decidir a comunicação
COMUNICAÇÃO:     ANPD e titulares quando houver risco ou dano relevante (abaixo)
DEPOIS:          teste que prova a correção · item novo no checklist · relatório do incidente
```

## LGPD: a parte que é técnica

A LGPD (Lei 13.709/2018) exige medidas de segurança (art. 46) e comunicação de incidente com risco ou dano relevante à ANPD e aos titulares (art. 48). O **Regulamento de Comunicação de Incidente de Segurança (Resolução CD/ANPD nº 15/2024)** fixa o prazo de **3 dias úteis** a partir de quando o controlador sabe que o incidente atingiu dado pessoal (em dobro para agente de pequeno porte), com complemento em até 20 dias úteis. A decisão jurídica (base legal, se comunica ou não) é do responsável pelo app e do jurídico dele; o que a skill entrega é a parte técnica:

- [ ] **Mapa de dados pessoais:** quais tabelas e campos têm dado pessoal, e quais têm dado sensível (saúde, biometria, religião, dado de criança). Sai do Passo 1 (Mapear).
- [ ] **Minimização:** campo sem uso é removido (camada B).
- [ ] **Retenção:** prazo por tipo de dado, com rotina que apaga ou anonimiza sozinha.
- [ ] **Direitos do titular (art. 18):** dá para exportar e apagar os dados de uma pessoa? "Apagar" inclui storage, embeddings de IA, logs e ferramentas de terceiros (CRM, e-mail, analytics). Backup sai no ciclo de retenção dele.
- [ ] **Registro de acesso:** quem leu e quem exportou dado pessoal, com data (camada A). Serve de prova num incidente.
- [ ] **Terceiros e IA:** lista de para onde o dado vai (provedor de IA, e-mail, pagamento, analytics), com a região e a política de retenção de cada um.
- [ ] **Consentimento registrado** quando ele é a base legal (o quê, quando, qual versão do texto), e revogável.
- [ ] **Contato do encarregado (DPO)** visível na política de privacidade.
