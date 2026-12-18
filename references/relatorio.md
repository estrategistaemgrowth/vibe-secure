# Modelo do relatório BRECHA

Gravar em `SEGURANCA-BRECHA.md` na raiz do projeto auditado, ou em `docs/seguranca/` se a pasta existir. O texto é em português do Brasil, com acentuação, e **nenhum valor de segredo** aparece: só tipo, arquivo, linha e máscara (`sk-a…9x`).

```markdown
# Relatório de segurança BRECHA: <nome do projeto>

Data: <AAAA-MM-DD> · Commit auditado: <hash curto> · Stack: <ex.: Vite + React + Supabase>

## Resultado

| | Antes | Depois |
|---|---|---|
| Nota BRECHA (0–12) | 5 | 10 |
| Críticos | 3 | 0 |
| Altos | 4 | 1 |
| Médios | 6 | 2 |
| Pode lançar? | não | sim, com 1 pendência datada |

## Teste ativo (app publicado)
<saída resumida do brecha-probe antes e depois: cabeçalhos, arquivos expostos, tabelas legíveis sem login, limite medido>

## Mapa de barreiras
<tabela do metodo-brecha.md, um ativo por linha, com o veredito depois das correções>

## O que foi corrigido
| # | Camada | Severidade | Problema (arquivo:linha) | O que foi feito | Como foi provado |
|---|---|---|---|---|---|
| 1 | H | CRÍTICO | chave service_role em `src/lib/admin.ts:4` | movida para edge function; front usa a chave anon | scanner limpo + login de usuário comum sem acesso a `/admin` |

## O que depende de você (não dá para fazer pelo código)
| # | Ação | Onde | Por quê | Prazo sugerido |
|---|---|---|---|---|
| 1 | Revogar e gerar nova chave da OpenAI | painel da OpenAI > API keys | estava no histórico do git desde <data> | hoje |

## Pendências aceitas
<achado, motivo de não corrigir agora, risco residual, data de revisão>

## Inventário criptográfico
<tabela do cripto.md>

## Como reproduzir esta auditoria
node ~/.claude/skills/vibe-secure/scripts/brecha-scan.mjs <pasta>
node ~/.claude/skills/vibe-secure/scripts/brecha-probe.mjs <url> --meu-app --projeto <pasta>
<ferramentas externas que rodaram, com a versão>
```

Regra do relatório: cada linha de "corrigido" tem **prova**: um teste, uma saída de ferramenta ou um passo manual reproduzível. Correção sem prova vai para "pendências", não para "corrigido".
