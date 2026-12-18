# Ferramentas externas

Pesquisadas no GitHub em dez/2026: estrelas e último push conferidos via API. Todas são opcionais. A skill funciona só com `scripts/brecha-scan.mjs` e roda cada ferramenta abaixo **se estiver instalada**. Se não estiver, informa o comando de instalação e segue.

| Camada | Ferramenta | Repositório (estrelas) | Comando | Quando usar |
|---|---|---|---|---|
| H | Gitleaks | gitleaks/gitleaks (~32 mil) | `gitleaks git -v --redact .` | segredos no histórico inteiro do git |
| H | TruffleHog | trufflesecurity/trufflehog (~30 mil) | `trufflehog git file://. --results=verified --no-update` | confirma se o segredo ainda **funciona** (chama a API do provedor) |
| E, C | Semgrep | semgrep/semgrep (~18 mil) + semgrep/semgrep-rules | `semgrep scan --config auto --error` | injeção, XSS, cripto fraca, em várias linguagens |
| A | OSV-Scanner | google/osv-scanner (~12 mil) | `osv-scanner scan source -r .` | dependências vulneráveis em qualquer ecossistema |
| A | npm audit | (embutido no npm) | `npm audit --omit=dev` | dependências Node |
| A | pip-audit | pypa/pip-audit | `pip-audit` | dependências Python |
| E, C | Bandit | PyCQA/bandit (~8 mil) | `bandit -r . -q` | Python |
| E | eslint-plugin-security | eslint-community (~2 mil) | via ESLint | Node |
| H, A | Trivy | aquasecurity/trivy (~41 mil) | `trivy fs --scanners vuln,secret,misconfig .` | tudo junto, mais Docker e IaC |
| R | Checkov | bridgecrewio/checkov (~9 mil) | `checkov -d .` | Terraform, Docker, Kubernetes, GitHub Actions |
| R | Supabase Advisors | supabase/splinter | painel Supabase > Advisors, ou `supabase db lint` | RLS, security definer, views expostas |
| A | ZAP baseline | zaproxy/zaproxy (~16 mil) | `docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t <url>` | teste dinâmico passivo: **só no app do próprio usuário** |
| A | Nuclei | projectdiscovery/nuclei (~34 mil) | `nuclei -u <url> -severity medium,high,critical` | teste dinâmico com templates: **só no app do próprio usuário, com autorização** |
| A | OpenSSF Scorecard | ossf/scorecard (~6 mil) | `scorecard --repo=github.com/<dono>/<repo>` | higiene do repositório e da cadeia de suprimentos |
| H, R | zizmor | zizmorcore/zizmor (~7 mil) | `zizmor .github/workflows` | GitHub Actions: injeção, `pull_request_target`, permissões, action sem SHA |
| R | Hadolint | hadolint/hadolint (~12 mil) | `hadolint Dockerfile` | Dockerfile: root, versão solta, boas práticas |
| H | npm query | (embutido no npm 8.16+) | `npm query ":attr(scripts, [postinstall])"` | quais dependências rodam script na instalação |
| E | promptfoo | promptfoo/promptfoo (~28 mil) | `npx promptfoo redteam setup` | red team de app com IA (prompt injection, vazamento, jailbreak): **só no app do próprio usuário** |
| E | garak | NVIDIA/garak (~10 mil) | `python -m garak --target_type rest ...` | varredura de vulnerabilidades de LLM: **só no endpoint do próprio usuário** |
| A | brecha-probe (desta skill) | `scripts/brecha-probe.mjs` | `node brecha-probe.mjs <url> --meu-app` | teste ativo sem dependência: cabeçalhos, arquivos expostos, segredos no JS, tabelas do Supabase legíveis, limite medido |
| B | Presidio | data-privacy-stack/presidio (~12 mil) | biblioteca Python | encontrar dado pessoal em logs e exports |

Bibliotecas de correção mais usadas: **DOMPurify** (cure53, ~18 mil) contra XSS; **helmet** (~11 mil) para cabeçalhos no Express; **libsodium** (~14 mil) e **noble-*** para cripto; **zod** para validação.

Referências normativas:
- OWASP Cheat Sheet Series (~35 mil estrelas)
- OWASP ASVS 5.0
- OWASP Top 10 for LLM Applications
- NIST FIPS 203 (ML-KEM), 204 (ML-DSA) e 205 (SLH-DSA)
- NIST IR 8547

## Regras de uso

- **Teste dinâmico (ZAP, Nuclei, promptfoo, garak, brecha-probe) só contra URL do próprio usuário** (localhost, preview, produção dele) e com pedido explícito. Nunca contra terceiros.
- **TruffleHog com `--results=verified`** chama a API de cada provedor com a chave encontrada. Rode só no repositório do próprio usuário.
- **Saída sempre mascarada.** Gitleaks com `--redact`. Nenhum valor de segredo entra no relatório, no chat ou em commit.
