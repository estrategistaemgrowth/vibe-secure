#!/usr/bin/env node
// brecha-ignore-file (as regras abaixo contêm os próprios padrões que procuram)
// Varredura estática do Método BRECHA. Zero dependências (Node 18+).
// Uso: node brecha-scan.mjs [pasta] [--json] [--no-history]
// Saída: relatório mascarado (nenhum segredo aparece inteiro). Exit 2 = crítico, 1 = alto, 0 = resto.
// Arquivos .env reais nunca são lidos: só se registra que existem e se estão versionados.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const args = process.argv.slice(2);
const ROOT = path.resolve(args.find(a => !a.startsWith('--')) || '.');
const JSON_OUT = args.includes('--json');
const NO_HISTORY = args.includes('--no-history');

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', 'coverage', '.venv', 'venv', '.venv312',
  '__pycache__', '.turbo', '.vercel', 'vendor', 'target', '.svelte-kit', '.nuxt', '.output', '.cache', '.parcel-cache', '.expo']);
const SKIP_EXT = /\.(png|jpe?g|gif|webp|avif|ico|bmp|svgz|pdf|zip|gz|tgz|rar|7z|mp4|mov|webm|mp3|wav|ogg|woff2?|ttf|otf|eot|lockb|exe|dll|so|dylib|bin|wasm|class|jar|pyc|sqlite|db)$/i;
const SKIP_FILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'poetry.lock', 'Cargo.lock', 'composer.lock']);
const ENV_REAL = /(^|\/)\.env(\.[^/]+)?$/;
const ENV_SAFE = /\.(example|sample|template|dist)$/i;
const PLACEHOLDER = /x{5,}|your[_-]|example|placeholder|changeme|dummy|<[^>]*>|\*{3}|REMOVIDO|COLE_O|\.\.\.|\$\{|process\.env|import\.meta\.env|os\.environ|Deno\.env/i;

const mask = s => (s.length <= 8 ? '****' : `${s.slice(0, 4)}…${s.slice(-2)}`);
const findings = [];
const add = (sev, layer, rule, file, line, msg, fix, sample) =>
  findings.push({ sev, layer, rule, file, line, msg, fix, ...(sample ? { sample: mask(sample) } : {}) });

// ---------- assinaturas de segredo (camada H) ----------
const SECRETS = [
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
const JWT = /eyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}/g;
const GENERIC = /(?<!\?\s*["'`])\b(?:password|passwd|senha|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/gi;

function scanSecrets(text, report, { generic = true } = {}) {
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
  for (let m; (m = JWT.exec(text));) {
    try {
      const p = JSON.parse(Buffer.from(m[1], 'base64url').toString());
      if (p.role === 'service_role') report('CRÍTICO', 'supabase-service-role-jwt', m.index, 'JWT service_role do Supabase (acesso total ao banco)', m[0]);
    } catch { /* não é JWT */ }
  }
  if (!generic) return;
  GENERIC.lastIndex = 0;
  for (let m; (m = GENERIC.exec(text));) {
    if (PLACEHOLDER.test(m[1]) || /^(true|false|null|undefined|string|password|senha|(new|current)-password|one-time-code)$/i.test(m[1])) continue;
    report('MÉDIO', 'hardcoded-credential', m.index, 'Credencial escrita no código', m[1]);
  }
}

// ---------- regras de código (por linha) ----------
// [id, camada, severidade, regex, mensagem, correção, filtro de caminho?, "a menos que o arquivo contenha"?]
const R = (id, layer, sev, re, msg, fix, pathRe, unless) => ({ id, layer, sev, re, msg, fix, pathRe, unless });
const CODE = /\.(m?[jt]sx?|cjs|vue|svelte|astro|py|rb|php|go|java|kt|cs|rs|html?)$/i;
const PY = /\.py$/i;
const RULES = [
  // E — entrada hostil
  R('xss-dangerously', 'E', 'ALTO', /dangerouslySetInnerHTML/, 'HTML injetado sem sanitização (XSS)', 'Sanitizar com DOMPurify.sanitize() ou renderizar como texto', CODE, /DOMPurify|sanitize/i),
  R('xss-innerhtml', 'E', 'MÉDIO', /\.(?:inner|outer)HTML\s*\+?=\s*(?!['"]\s*['"]|['"][^'"$]*['"]\s*;?\s*$)/, 'innerHTML com valor dinâmico (XSS)', 'Usar textContent ou DOMPurify', CODE, /DOMPurify|sanitize/i),
  R('eval', 'E', 'ALTO', /\beval\s*\(|new\s+Function\s*\(/, 'eval / new Function executa texto como código', 'Remover; usar JSON.parse ou um mapa de funções', CODE),
  R('cmd-injection', 'E', 'ALTO', /\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[^'"`),]+\+)/, 'Comando de shell montado com variável', 'execFile/spawn com array de argumentos', CODE),
  R('sql-concat', 'E', 'ALTO', /(?:query|execute|raw|unsafe|sql)\s*\(\s*`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{/i, 'SQL montado com template string (injeção)', 'Consulta parametrizada ($1, ?) ou query builder', CODE),
  R('sql-fstring', 'E', 'ALTO', /execute\s*\(\s*f["']|execute\s*\(\s*["'][^"']*["']\s*%\s*\(?[a-z_]/i, 'SQL montado com f-string/% (injeção)', 'cursor.execute(sql, params)', PY),
  R('shell-true', 'E', 'ALTO', /shell\s*=\s*True/, 'subprocess com shell=True', 'Passar lista de argumentos sem shell', PY),
  R('unsafe-deserialize', 'E', 'ALTO', /pickle\.loads?\(|yaml\.load\((?![^)]*Loader)/, 'Desserialização insegura', 'json ou yaml.safe_load', PY),
  R('price-from-client', 'E', 'ALTO', /\b(?:price|amount|unit_amount|valor|preco|preço|total)\b\s*[:=]\s*(?:req\.body|request\.json|body\.|await\s+req\.json\(\))/i, 'Preço/valor vindo do cliente', 'Buscar o preço no catálogo do servidor pelo id do produto', CODE),
  R('open-redirect', 'E', 'MÉDIO', /redirect\s*\(\s*(?:req\.query|request\.args|searchParams\.get)/i, 'Redirecionamento para URL informada pelo usuário', 'Aceitar só destinos de uma lista', CODE),
  // C — cripto ágil
  R('weak-hash', 'C', 'MÉDIO', /createHash\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\(/i, 'MD5/SHA-1 (inaceitável para senha ou assinatura)', 'Senha: Argon2id/bcrypt; integridade: SHA-256', CODE),
  R('weak-random', 'C', 'ALTO', /Math\.random\(\).*(?:token|otp|senha|password|secret|nonce|salt|invite|reset|verif|c[oó]digo|code)|(?:token|otp|senha|password|secret|nonce|salt|invite|reset|verif|c[oó]digo|code)\w*\s*[:=].*Math\.random\(\)/i, 'Math.random() gerando valor de segurança', 'crypto.randomUUID() / crypto.getRandomValues() / randomBytes()', CODE),
  R('deprecated-cipher', 'C', 'ALTO', /createCipher\s*\(/, 'crypto.createCipher (obsoleto, IV fixo)', 'createCipheriv com AES-256-GCM e IV aleatório', CODE),
  R('ecb-mode', 'C', 'ALTO', /aes-\d+-ecb|AES\/ECB|MODE_ECB/i, 'Modo ECB (vaza padrões do dado)', 'AES-256-GCM ou ChaCha20-Poly1305', CODE),
  R('jwt-none', 'C', 'CRÍTICO', /algorithms?\s*:\s*\[?[^\]\n]*['"]none['"]/i, 'JWT aceitando algoritmo "none"', 'Fixar a lista de algoritmos aceitos', CODE),
  R('jwt-hardcoded-secret', 'C', 'ALTO', /jwt\.sign\([^,\n]+,\s*['"][^'"]+['"]/, 'Segredo do JWT escrito no código', 'Segredo de ≥256 bits em variável de ambiente do servidor', CODE),
  R('jwt-decode', 'C', 'BAIXO', /jwt\.decode\(|jwtDecode\(/, 'jwt.decode não verifica assinatura', 'Confirmar que existe verify antes de confiar no conteúdo', CODE),
  R('bcrypt-low-cost', 'C', 'MÉDIO', /bcrypt\w*\.(?:hash|hashSync|genSalt|genSaltSync)\([^)\n]*\b[4-9]\s*\)/, 'bcrypt com custo menor que 10', 'Custo ≥ 10 (ou Argon2id)', CODE),
  R('tls-disabled', 'C', 'ALTO', /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/, 'Verificação de certificado TLS desligada', 'Remover; corrigir o certificado', CODE),
  R('weak-rsa', 'C', 'ALTO', /modulusLength\s*:\s*(?:512|1024)\b|key_size\s*=\s*(?:512|1024)\b/, 'RSA de 1024 bits ou menos', 'RSA ≥ 3072, ou ML-DSA/ML-KEM híbrido', CODE),
  R('pqc-inventory', 'C', 'BAIXO', /\b(?:ES256|P-256|prime256v1|secp256r1|Ed25519|X25519)\b/, 'Algoritmo em revisão pós-quântica (inventário, não erro)', 'Registrar no inventário criptográfico (cripto.md)', CODE),
  R('cookie-flags', 'C', 'MÉDIO', /httpOnly\s*:\s*false|secure\s*:\s*false|SESSION_COOKIE_SECURE\s*=\s*False/i, 'Cookie sem HttpOnly/Secure', 'HttpOnly + Secure + SameSite=Lax', CODE),
  // R — raio de explosão
  R('cors-wildcard', 'R', 'BAIXO', /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*["']\*["']|\bcors\(\s*\)/, 'CORS liberado para qualquer site (sem cookie, não é falha; confirmar)', 'Lista de domínios do app se houver sessão por cookie', CODE),
  R('public-bucket', 'R', 'MÉDIO', /createBucket\([^)\n]*public\s*:\s*true|storage\.buckets[^;\n]*\btrue\b/i, 'Bucket de storage público', 'Privado + URL assinada, salvo se o conteúdo é público mesmo', /\.(m?[jt]sx?|sql)$/i),
  R('electron-unsafe', 'R', 'ALTO', /nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|sandbox\s*:\s*false/, 'Electron com isolamento desligado', 'nodeIntegration false, contextIsolation true, sandbox true', CODE),
  R('ext-all-urls', 'R', 'MÉDIO', /"<all_urls>"/, 'Extensão pedindo acesso a todos os sites', 'Permissões mínimas no manifest', /manifest\.json$/),
  // B — base mínima / A — alarme
  R('debug-on', 'A', 'MÉDIO', /^\s*DEBUG\s*=\s*True|app\.run\([^)\n]*debug\s*=\s*True|app\.debug\s*=\s*true/, 'Modo debug ligado', 'Ler de variável de ambiente; falso em produção', CODE),
  R('log-secret', 'B', 'MÉDIO', /console\.(?:log|info|debug)\([^)\n]*\b(?:password|senha|secret|token)\b/i, 'Log imprimindo senha/token', 'Remover o log ou mascarar', CODE),
  R('password-localstorage', 'B', 'ALTO', /localStorage\.setItem\([^)\n]*(?:password|senha)/i, 'Senha gravada no localStorage', 'Nunca guardar senha no navegador', CODE),
  R('sourcemap-prod', 'B', 'BAIXO', /sourcemap\s*:\s*true|productionBrowserSourceMaps\s*:\s*true/, 'Source map publicado em produção', 'Desligar no build de produção', /(vite|next|webpack)\.config\./),
];

// ---------- caminhada ----------
const files = [];
const envFiles = [];
(function walk(dir) {
  let ents;
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of ents) {
    const full = path.join(dir, e.name);
    const rel = path.relative(ROOT, full).split(path.sep).join('/');
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full); continue; }
    if (ENV_REAL.test(rel) && !ENV_SAFE.test(rel)) { envFiles.push(rel); continue; }
    if (SKIP_EXT.test(e.name) || SKIP_FILES.has(e.name)) continue;
    try { if (fs.statSync(full).size > 2_000_000) continue; } catch { continue; }
    files.push(rel);
  }
})(ROOT);

const read = rel => { try { return fs.readFileSync(path.join(ROOT, rel), 'utf8'); } catch { return ''; } };
const lineOf = (text, idx) => text.slice(0, idx).split('\n').length;
const pkg = read('package.json');
const isSSR = /"(?:next|nuxt|astro|@remix-run\/[\w-]+|@sveltejs\/kit|@tanstack\/react-start|@tanstack\/start|@solidjs\/start|react-router)"\s*:/.test(pkg);
const isSvelteAstro = /"(?:@sveltejs\/kit|astro)"\s*:/.test(pkg);
const isClient = rel => /^(src|public|components|pages|app|static)\//.test(rel) && !/\/(api|server|functions|backend)\//.test(rel) && !/^src\/server\//.test(rel) && !/\.server\.[cm]?[jt]sx?$/.test(rel);
const stripComments = t => t.replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, '')).replace(/(^|[^:'"`\\])\/\/[^\n]*/g, '$1');
// rotas de API (TanStack/Next/Remix/Express/SvelteKit): precisam de guarda ou de limite
const API_ROUTE = /(^|\/)(?:src\/)?(?:routes|app|pages)\/api\/.+\.[cm]?[jt]sx?$|(^|\/)app\/(?:.+\/)?route\.[jt]s$|(^|\/)(?:src\/)?(?:server\/)?(?:api|routes)\/.+\.(?:py|[cm]?[jt]s)$/;
const ROUTE_GUARD = /\bauth\.|authenticate\w*\s*\(|\brequire[A-Z]\w*\s*\(|getUser\s*\(|getSession\s*\(|getServerSession|currentUser\s*\(|verify[A-Z]\w*\s*\(|[Ss]ignature|timingSafeEqual|secure\w*Equals?\s*\(|[Bb]earer|headers\.get\(\s*["'](?:authorization|x-[\w-]*(?:token|secret|key))["']|\.eq\(\s*["'][^"']*[Tt]oken|\b\w*[Tt]oken\b\s*[!=]==?|CRON_SECRET|Depends\(|login_required|@requires_auth/;
const TEST_FILE = /(^|\/)(?:tests?|__tests__|spec|e2e|fixtures?)\/|\.(?:test|spec)\.[cm]?[jt]sx?$|_test\.py$|(^|\/)test_[^/]+\.py$/;
const SAFE_HTML = /DOMPurify|sanitiz\w*\(|\bsafe\w*\(|\besc(?:ape)?(?:Html|HTML)?\s*\(|isSafe\w*\(|textContent/;
const ROUTE_LIMIT =/rate.?limit|ratelimit|limiter|createRateLimiter|throttl|MAX_HITS|slowapi/i;

const ignored = [];
// cabeçalho de segurança só conta onde é definido para as respostas do app web
const SEC_HEADER = /Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options|X-Frame-Options|frame-ancestors|\bhelmet\b/i;
const HEADER_CFG = /(^|\/)(?:vercel\.json|_headers|netlify\.toml|wrangler\.toml|firebase\.json|[\w.-]*\.conf|(?:next|nuxt|astro|svelte|vite)\.config\.[cm]?[jt]s)$/;
const NOT_WEBAPP = /(^|\/)(?:desktop|electron|[\w-]*extension[\w-]*|docs?|scripts|tests?|__tests__|examples?)\//;
let hasHeaders = false;
let corpus = ''; // usado nas checagens de presença (cabeçalhos, rate limit)
const sql = [];
for (const rel of files) {
  const text = read(rel);
  if (!text) continue;
  if (text.slice(0, 300).includes('brecha-ignore-file')) { ignored.push(rel); continue; } // sempre listado no relatório
  // presença de controle (cabeçalho, limite) só conta em código e configuração, nunca em documentação
  if (!hasHeaders && SEC_HEADER.test(text) && !NOT_WEBAPP.test(rel) &&
    (HEADER_CFG.test(rel) || /^(?:public\/|src\/)?index\.html$/.test(rel) || (CODE.test(rel) && !/\.html?$/i.test(rel) && /headers?\b|setHeader|helmet/i.test(text)))) hasHeaders = true;
  if (!/\.(md|mdx|txt|rst)$/i.test(rel) && corpus.length < 30_000_000) corpus += `\n${text}`;
  if (/\.sql$/i.test(rel)) sql.push([rel, text]);
  const isDoc = /\.(md|mdx|txt|rst)$/i.test(rel);
  scanSecrets(text, (sev, rule, idx, label, val) =>
    add(sev, 'H', rule, rel, lineOf(text, idx), `${label} no arquivo`, 'Revogar no provedor, trocar, mover para variável de ambiente do servidor e limpar o histórico', val),
  { generic: !isDoc && !/test|spec|fixture|mock/i.test(rel) });

  // variável pública com segredo: só conta quando é lida do ambiente ou declarada num arquivo .env*
  // (uma constante chamada PUBLIC_X num arquivo de servidor não vai para o navegador)
  const pubVar = /\b(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*\b/g;
  for (let m; (m = pubVar.exec(text));) {
    const name = m[0];
    const before = text.slice(Math.max(0, m.index - 24), m.index);
    const lineStart = text.lastIndexOf('\n', m.index - 1) + 1;
    const envDecl = /^\s*$/.test(text.slice(lineStart, m.index)) && /^\s*=/.test(text.slice(m.index + name.length, m.index + name.length + 4)) && /(^|\/)\.env/.test(rel);
    if (!envDecl && !/env\s*(?:\.|\[\s*['"`]|\(\s*['"`])$|getenv\(\s*['"]$/.test(before)) continue;
    if (name.startsWith('PUBLIC_') && !isSvelteAstro) continue; // PUBLIC_ só é exposto no SvelteKit/Astro
    if (/PUBLISHABLE|ANON|SITE_KEY|_URL$|_ID$|PROJECT_ID|MEASUREMENT|PIXEL|VAPID_PUBLIC/.test(name)) continue;
    const crit = /SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|GROQ|GEMINI|MISTRAL|STRIPE_SECRET|SUPABASE_SERVICE/.test(name);
    const high = /TOKEN|API_KEY|_KEY$/.test(name);
    if (crit || high) add(crit ? 'CRÍTICO' : 'ALTO', 'H', 'public-env-secret', rel, lineOf(text, m.index), `Variável ${name} vai para o navegador`, crit ? 'Mover a chamada para o servidor (edge function/API) e usar variável sem prefixo público' : 'Confirmar que a chave é pública por natureza e restrita por domínio; senão, mover para o servidor');
  }
  if (isClient(rel) && CODE.test(rel)) {
    // uso real (lida do ambiente), não menção em texto ou mensagem de erro
    const m = /(?:import\.meta\.env|process\.env)\s*(?:\.|\[\s*['"`])\w*SERVICE_ROLE\w*/.exec(stripComments(text));
    if (m) add(isSSR ? 'ALTO' : 'CRÍTICO', 'R', 'service-role-client', rel, lineOf(text, text.indexOf(m[0])), isSSR ? 'service_role lida em arquivo que pode rodar no navegador (framework SSR: conferir)' : 'service_role lida em código de navegador', 'Usar só em arquivo de servidor (.server.ts, API, edge function); no front, chave anon + RLS');
  }

  if (API_ROUTE.test(rel) && !/test|spec/i.test(rel)) {
    const code = stripComments(text);
    if (/\b(?:GET|POST|PUT|PATCH|DELETE)\b\s*[:(]|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\b|export\s+default/.test(code) && !ROUTE_GUARD.test(code) && !ROUTE_LIMIT.test(code))
      add('MÉDIO', 'A', 'public-route-no-guard', rel, 1, 'Rota de API sem login, assinatura ou limite de requisições aparente', 'Se for pública de propósito: limite por IP + validação + erro genérico. Se não for: exigir login');
  }

  if (isDoc || TEST_FILE.test(rel)) continue; // teste pode usar eval/HTML de propósito; segredo em teste já foi checado acima
  const lines = text.split('\n');
  const fileEscapes = SAFE_HTML.test(text);
  for (const rule of RULES) {
    if (rule.pathRe && !rule.pathRe.test(rel)) continue;
    if (rule.unless && rule.unless.test(text)) continue;
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].length > 4000) continue; // minificado / base64
      if (/^\s*(?:\/\/|\/?\*|#(?!!))/.test(lines[i])) continue; // comentário não executa
      if (rule.re.test(lines[i])) {
        if (rule.id.startsWith('xss-')) {
          if (SAFE_HTML.test(lines.slice(i, i + 3).join('\n'))) continue; // o valor passa por escape/sanitização na própria linha
          if (fileEscapes) { add('BAIXO', rule.layer, rule.id, rel, i + 1, `${rule.msg}; o arquivo tem função de escape/validação: conferir se ela cobre este valor`, rule.fix); continue; }
        }
        add(rule.sev, rule.layer, rule.id, rel, i + 1, rule.msg, rule.fix);
        if (rule.id === 'pqc-inventory' || rule.id === 'cors-wildcard') break; // 1 por arquivo basta
      }
    }
  }
  if (/Allow-Origin['"]?\s*[:,]\s*['"]\*|origin\s*:\s*['"]\*/.test(text) && /Allow-Credentials['"]?\s*[:,]\s*['"]?true|credentials\s*:\s*true/i.test(text)) add('ALTO', 'R', 'cors-credentials', rel, 1, 'CORS * junto com credenciais', 'Lista de domínios; nunca * com cookies');
  if (/multer\s*\(/.test(text) && !/limits\s*:/.test(text)) add('MÉDIO', 'E', 'upload-no-limits', rel, lineOf(text, text.search(/multer\s*\(/)), 'Upload (multer) sem limite de tamanho', 'multer({ limits: { fileSize }, fileFilter })');
  if (/(firestore|storage|database)\.rules$/.test(rel) && /if\s+true\b/.test(text)) add('CRÍTICO', 'R', 'firebase-open-rules', rel, lineOf(text, text.search(/if\s+true\b/)), 'Regra do Firebase aberta a qualquer um', 'Regra por usuário: request.auth.uid == resource.data.owner');
}

// ---------- SQL / Supabase ----------
// Migrations são lidas em ordem e só o ESTADO FINAL conta: política removida depois,
// tabela apagada e função recriada com search_path não são achados.
const norm = n => n.replace(/"/g, '').toLowerCase().replace(/^public\./, '');
const created = new Map(), rls = new Set(), policies = new Map(), funcs = new Map();
sql.sort(([a], [b]) => a.localeCompare(b));
for (const [rel, raw] of sql) {
  const text = raw.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, m => m.replace(/[^\n]/g, '')); // comentário não é código
  const STMT = /create\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)|alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([\w."]+)\s+enable\s+row\s+level\s+security|drop\s+table\s+(?:if\s+exists\s+)?([\w."]+)|create\s+policy\s+("[^"]+"|\S+)\s+on\s+([\w."]+)([^;]*);|drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\S+)\s+on\s+([\w."]+)|create\s+(?:or\s+replace\s+)?function\s+([\w."]+)([\s\S]*?\$(\w*)\$[\s\S]*?\$\11\$[^;]*;|[^;]*;)|alter\s+function\s+([\w."]+)[^;]*?set\s+search_path/gi;
  for (const m of text.matchAll(STMT)) {
    const line = lineOf(text, m.index);
    if (m[1]) { const n = norm(m[1]); if (!n.includes('.') && !created.has(n)) created.set(n, [rel, line]); }
    else if (m[2]) rls.add(norm(m[2]));
    else if (m[3]) { const t = norm(m[3]); created.delete(t); for (const k of [...policies.keys()]) if (k.endsWith(`@${t}`)) policies.delete(k); }
    else if (m[4]) policies.set(`${norm(m[4])}@${norm(m[5])}`, { rel, line, open: /using\s*\(\s*true\s*\)/i.test(m[6]), table: norm(m[5]) });
    else if (m[7]) policies.delete(`${norm(m[7])}@${norm(m[8])}`);
    else if (m[9]) funcs.set(norm(m[9]), { rel, line, definer: /security\s+definer/i.test(m[10]), path: /search_path/i.test(m[10]) });
    else if (m[12] && funcs.has(norm(m[12]))) funcs.get(norm(m[12])).path = true;
  }
}
for (const p of policies.values()) if (p.open)
  add('MÉDIO', 'R', 'policy-using-true', p.rel, p.line, `Política aberta (using true) na tabela ${p.table}, ainda ativa no fim das migrations`, 'Confirmar que a tabela é pública (ex.: texto de lei); senão, filtrar por auth.uid() / membro da organização');
for (const [name, f] of funcs) if (f.definer && !f.path)
  add('MÉDIO', 'R', 'definer-no-search-path', f.rel, f.line, `Função security definer ${name} sem search_path fixo`, "Adicionar SET search_path = '' e checar quem chama");
const hasSupabaseMigrations = sql.some(([rel]) => /supabase\/migrations\//.test(rel));
if (hasSupabaseMigrations) for (const [t, [rel, line]] of created) if (!rls.has(t))
  add('ALTO', 'R', 'table-no-rls', rel, line, `Tabela ${t} sem RLS ligada nas migrations`, `ALTER TABLE ${t} ENABLE ROW LEVEL SECURITY + políticas por dono`);

const cfg = read('supabase/config.toml');
const AUTH_INSIDE = /auth\.getUser|getClaims|jwtVerify|verifyJWT|constructEvent|x-hub-signature|createHmac|crypto\.subtle\.verify|signature|CRON_SECRET|x-cron-key|timingSafeEqual|webhook[_-]?secret|headers\.get\(\s*["'][^"']*(?:secret|signature|api-key|token)[^"']*["']\)/i;
for (const m of cfg.matchAll(/\[functions\.([\w-]+)\][^[]*?verify_jwt\s*=\s*false/g)) {
  let code = '';
  try { const d = path.join(ROOT, 'supabase/functions', m[1]); for (const f of fs.readdirSync(d)) if (/\.(t|j)s$/.test(f)) code += fs.readFileSync(path.join(d, f), 'utf8'); } catch { /* função sem pasta */ }
  if (AUTH_INSIDE.test(code)) add('BAIXO', 'R', 'verify-jwt-false', 'supabase/config.toml', lineOf(cfg, m.index), `Edge function ${m[1]} sem verify_jwt, mas valida login/assinatura por dentro`, 'Conferir que a validação vem antes de qualquer leitura ou escrita');
  else add('ALTO', 'R', 'verify-jwt-false', 'supabase/config.toml', lineOf(cfg, m.index), `Edge function ${m[1]} aceita chamada sem login e não valida nada por dentro`, 'verify_jwt = true; se for webhook, validar a assinatura do remetente');
}
try {
  for (const fn of fs.readdirSync(path.join(ROOT, 'supabase/functions')))
    if (/oneoff|one-off|debug|^tmp|^test|seed/i.test(fn)) add('MÉDIO', 'B', 'temp-function', `supabase/functions/${fn}`, 1, 'Função temporária/de teste no projeto', 'Apagar do código e do Supabase (supabase functions delete)');
} catch { /* sem supabase */ }

// ---------- arquivos expostos, .gitignore, .env versionado ----------
for (const rel of [...files, ...envFiles])
  if (/^(public|static|dist|build|www)\//.test(rel) && /(\.(sql|bak|dump|pem|key|zip|old)$|\/\.env|\/\.git\/)/i.test(rel))
    add('ALTO', 'H', 'exposed-file', rel, 1, 'Arquivo sensível em pasta pública', 'Remover da pasta pública e do deploy');
const gi = read('.gitignore');
const ignoresEnv = /^\s*\.env\*?\s*$|^\s*\.env\.\*|^\s*\*\.env/m.test(gi) || /^\s*\.env\s*$/m.test(gi);
if (!ignoresEnv && (envFiles.length || files.some(f => /package\.json$|requirements\.txt$|pyproject\.toml$/.test(f))))
  add(envFiles.length ? 'ALTO' : 'BAIXO', 'H', 'gitignore-env', '.gitignore', 1, '.env não está no .gitignore', 'Adicionar .env, .env.* e !.env.example');

const git = (...a) => spawnSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
const isRepo = git('rev-parse', '--is-inside-work-tree').stdout?.trim() === 'true';
if (isRepo) {
  for (const f of (git('ls-files').stdout || '').split('\n').filter(Boolean)) {
    if (ENV_REAL.test(f) && !ENV_SAFE.test(f)) add('CRÍTICO', 'H', 'env-tracked', f, 1, '.env versionado no git', 'git rm --cached, revogar TODAS as chaves dele e trocar');
    if (/(\.pem|\.key|id_rsa|id_ed25519|credentials\.json|service-account[^/]*\.json)$/i.test(f)) add('CRÍTICO', 'H', 'keyfile-tracked', f, 1, 'Arquivo de chave/credencial versionado', 'git rm --cached, revogar e trocar');
  }
  if (!NO_HISTORY) {
    const log = git('log', '--all', '-p', '--no-color', '--no-ext-diff', '-U0', '--format=@@@%h');
    if (log.error) add('BAIXO', 'H', 'history-skipped', '.git', 1, 'Histórico grande demais para varrer aqui', 'Rodar gitleaks git --redact');
    else {
      const seen = new Set(); let commit = '', file = '';
      for (const ln of (log.stdout || '').split('\n')) {
        if (ln.startsWith('@@@')) { commit = ln.slice(3); continue; }
        if (ln.startsWith('+++ ')) {
          file = ln.slice(6);
          if (ENV_REAL.test(file) && !ENV_SAFE.test(file) && !seen.has(`env:${file}`)) {
            seen.add(`env:${file}`);
            add('CRÍTICO', 'H', 'env-in-history', file, 1, `.env já foi versionado (commit ${commit})`, 'Revogar e trocar todas as chaves que ele tinha; limpar com git filter-repo');
          }
          continue;
        }
        if (!ln.startsWith('+') || ln.length > 4000 || ENV_REAL.test(file) && !ENV_SAFE.test(file)) continue;
        scanSecrets(ln.slice(1), (sev, rule, _i, label, val) => {
          const k = `${rule}:${val}`; if (seen.has(k)) return; seen.add(k);
          add(sev, 'H', `history-${rule}`, file, 0, `${label} no histórico do git (commit ${commit})`, 'Revogar e trocar; depois limpar o histórico (git filter-repo)', val);
        }, { generic: false });
      }
    }
  }
}

// ---------- presença de controles (camada A) ----------
const isWeb = files.some(f => /(^|\/)index\.html$|vite\.config|next\.config|nuxt\.config|astro\.config|svelte\.config/.test(f));
const hasServer = files.some(f => /supabase\/functions\/|(^|\/)(api|server|backend)\/|app\.py$|main\.py$|manage\.py$/.test(f)) || /express\(\)|fastify\(|FastAPI\(|Flask\(/.test(corpus);
if (isWeb && !hasHeaders)
  add('MÉDIO', 'A', 'no-security-headers', '(projeto)', 0, 'Nenhum cabeçalho de segurança definido no código ou no deploy (a hospedagem pode pôr alguns: conferir com curl -sI <url>)', 'CSP, HSTS, nosniff, Referrer-Policy, frame-ancestors (vercel.json / _headers / helmet)');
if (hasServer && !/rate.?limit|ratelimit|throttl|slowapi|limiter/i.test(corpus))
  add('MÉDIO', 'A', 'no-rate-limit', '(projeto)', 0, 'Nenhum limite de requisições encontrado', 'Limitar login, cadastro, reset de senha, envio de e-mail/SMS e IA');

// ---------- ferramentas externas disponíveis ----------
const tools = ['gitleaks', 'trufflehog', 'semgrep', 'osv-scanner', 'trivy'].map(t => {
  const r = spawnSync(process.platform === 'win32' ? 'where' : 'which', [t], { encoding: 'utf8' });
  return { tool: t, installed: r.status === 0 };
});

// ---------- saída ----------
const ORDER = { 'CRÍTICO': 0, 'ALTO': 1, 'MÉDIO': 2, 'BAIXO': 3 };
findings.sort((a, b) => ORDER[a.sev] - ORDER[b.sev] || a.layer.localeCompare(b.layer) || a.file.localeCompare(b.file));
const count = s => findings.filter(f => f.sev === s).length;
const summary = { root: ROOT, files: files.length, envFiles, ignored, critical: count('CRÍTICO'), high: count('ALTO'), medium: count('MÉDIO'), low: count('BAIXO') };

if (JSON_OUT) console.log(JSON.stringify({ summary, findings, tools }, null, 2));
else {
  console.log(`# Varredura BRECHA: ${ROOT}\n`);
  console.log(`${files.length} arquivos lidos · .env encontrados (conteúdo não lido): ${envFiles.join(', ') || 'nenhum'}\n`);
  if (ignored.length) console.log(`Ignorados por marcador brecha-ignore-file (conferir se é legítimo): ${ignored.join(', ')}\n`);
  console.log(`CRÍTICO ${summary.critical} · ALTO ${summary.high} · MÉDIO ${summary.medium} · BAIXO ${summary.low}\n`);
  for (const L of 'BRECHA') console.log(`- ${L}: ${findings.filter(f => f.layer === L).length} achado(s)`);
  console.log('\n| Sev | Camada | Regra | Onde | Problema | Correção |\n|---|---|---|---|---|---|');
  for (const f of findings) console.log(`| ${f.sev} | ${f.layer} | ${f.rule} | ${f.file}${f.line ? `:${f.line}` : ''} | ${f.msg}${f.sample ? ` (${f.sample})` : ''} | ${f.fix} |`);
  console.log(`\nFerramentas externas: ${tools.map(t => `${t.tool} ${t.installed ? 'instalada' : 'ausente'}`).join(' · ')}`);
}
process.exitCode = summary.critical ? 2 : summary.high ? 1 : 0;
