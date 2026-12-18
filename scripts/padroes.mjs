// brecha-ignore-file (as assinaturas abaixo contêm os próprios padrões que procuram)
// Assinaturas de segredo compartilhadas pelo scanner (brecha-scan) e pelo teste ativo (brecha-probe).
export const PLACEHOLDER = /x{5,}|your[_-]|example|placeholder|changeme|dummy|<[^>]*>|\*{3}|REMOVIDO|COLE_O|\.\.\.|\$\{|process\.env|import\.meta\.env|os\.environ|Deno\.env/i;

export const mask = s => (s.length <= 8 ? '****' : `${s.slice(0, 4)}…${s.slice(-2)}`);

export const SECRETS = [
  ['aws-key', 'CRÍTICO', /AKIA[0-9A-Z]{16}/g, 'Chave AWS'],
  ['github-token', 'CRÍTICO', /gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}/g, 'Token do GitHub'],
  ['slack-token', 'CRÍTICO', /xox[baprs]-[0-9A-Za-z-]{10,}/g, 'Token do Slack'],
  ['stripe-live', 'CRÍTICO', /(?:sk|rk)_live_[0-9a-zA-Z]{20,}/g, 'Chave secreta da Stripe (produção)'],
  ['anthropic-key', 'CRÍTICO', /sk-ant-[A-Za-z0-9_-]{20,}/g, 'Chave da Anthropic'],
  ['openai-key', 'CRÍTICO', /sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g, 'Chave da OpenAI'],
  ['groq-key', 'CRÍTICO', /gsk_[A-Za-z0-9]{40,}/g, 'Chave da Groq'],
  ['hf-token', 'CRÍTICO', /hf_[A-Za-z0-9]{30,}/g, 'Token do Hugging Face'],
  ['meta-token', 'CRÍTICO', /EAA[A-Za-z0-9]{60,}/g, 'Token da Meta (Facebook/Instagram)'],
  ['supabase-secret', 'CRÍTICO', /sb_secret_[A-Za-z0-9_-]{10,}/g, 'Chave secreta do Supabase'],
  ['private-key', 'CRÍTICO', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/g, 'Chave privada'],
  ['resend-key', 'CRÍTICO', /re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}/g, 'Chave da Resend'],
  ['sendgrid-key', 'CRÍTICO', /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g, 'Chave da SendGrid'],
  ['twilio-key', 'ALTO', /\bSK[0-9a-fA-F]{32}\b/g, 'Chave de API da Twilio'],
  ['db-url-password', 'CRÍTICO', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/'"]+:([^@\s'"]{6,})@/g, 'URL de banco com senha'],
  ['google-key', 'ALTO', /AIza[0-9A-Za-z_-]{35}/g, 'Chave do Google (aceitável no front só se restrita por domínio e API)'],
];
export const JWT = /eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}/g;
const GENERIC = /(?<!\?\s*["'`])\b(?:password|passwd|senha|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/gi;

export const jwtPayload = jwt => { try { return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString()); } catch { return null; } };

// report(sev, rule, index, label, valor) — o valor só é usado mascarado
export function scanSecrets(text, report, { generic = true } = {}) {
  for (const [rule, sev, re, label] of SECRETS) {
    re.lastIndex = 0;
    for (let m; (m = re.exec(text));) {
      const prev = text[m.index - 1] || ' ';
      if (/[A-Za-z0-9+/]/.test(prev) && rule !== 'private-key') continue; // dentro de base64 (imagem/fonte embutida)
      const val = m[1] || m[0];
      if (PLACEHOLDER.test(val)) continue;
      report(sev, rule, m.index, label, val);
    }
  }
  JWT.lastIndex = 0;
  for (let m; (m = JWT.exec(text));)
    if (jwtPayload(m[0])?.role === 'service_role') report('CRÍTICO', 'supabase-service-role-jwt', m.index, 'JWT service_role do Supabase (acesso total ao banco)', m[0]);
  if (!generic) return;
  GENERIC.lastIndex = 0;
  for (let m; (m = GENERIC.exec(text));) {
    if (PLACEHOLDER.test(m[1]) || /^(true|false|null|undefined|string|password|senha|(new|current)-password|one-time-code)$/i.test(m[1])) continue;
    report('MÉDIO', 'hardcoded-credential', m.index, 'Credencial escrita no código', m[1]);
  }
}
