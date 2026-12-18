// brecha-ignore-file (fixtures de teste com falhas de propósito)
// Auto-teste do scanner: node brecha-scan.test.mjs
// Monta um projeto falso com uma falha de cada tipo e confere que o scanner acha todas,
// sem acusar base64 nem placeholder. Os segredos falsos são montados por concatenação
// para este arquivo não disparar outros scanners.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'brecha-'));
const w = (rel, txt) => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), txt); };
const git = (...a) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], { cwd: dir, encoding: 'utf8' });

const aws = 'AKIA' + 'Q7RM2KD9WP4TX8BN';
const ant = 'sk-' + 'ant-' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4';
const b64 = 'iVBORw0KGgo' + 'A'.repeat(40) + 'EAA' + 'b'.repeat(70) + 'C'.repeat(40);
const svc = ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', Buffer.from(JSON.stringify({ role: 'service_role', iss: 'supabase' })).toString('base64url'), 'c2lnbmF0dXJlc2lnbmF0dXJl'].join('.');

w('package.json', '{"name":"x","dependencies":{"react":"18"}}');
w('vite.config.ts', 'export default { build: { sourcemap: true } }');
w('index.html', '<div id="root"></div>');
w('desktop/splash.html', '<meta http-equiv="Content-Security-Policy" content="default-src self">'); // CSP de outro app não protege o site
w('docs/ROADMAP.md', 'Configurar Content-Security-Policy e rate limit no futuro.'); // documentação não é configuração
w('.gitignore', 'node_modules\n');
w('.env', 'NAO_DEVE_SER_LIDO=1');
w('.env.example', 'VITE_SUPABASE_URL=\n');
w('src/App.tsx', [
  `const k = import.meta.env.VITE_OPENAI_API_KEY;`,
  `const sb = createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);`,
  `const admin = "${svc}";`,
  `export const A = ({h}) => <div dangerouslySetInnerHTML={{ __html: h }} />;`,
  `const token = Math.random().toString(36);`,
  `const img = "data:image/png;base64,${b64}";`,
  `const placeholder = "sk-ant-your-key-here-xxxxxxxxxxxxxxxx";`,
].join('\n'));
w('server/pay.js', [
  `const cors = require('cors'); app.use(cors()); res.set({'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true'});`,
  `const r = ok ? "secret" : "integration_token_x";`,
  `const amount = req.body.amount;`,
  'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);',
  `const h = crypto.createHash('md5').update(password).digest('hex');`,
  `jwt.verify(t, k, { algorithms: ['none'] });`,
].join('\n'));
w('app.py', 'DEBUG = True\nsubprocess.run(cmd, shell=True)\n');
w('supabase/config.toml', '[functions.admin-create-oneoff]\nverify_jwt = false\n');
w('supabase/functions/admin-create-oneoff/index.ts', 'Deno.serve(() => new Response("ok"))');
w('supabase/migrations/001.sql', [
  'create table public.clientes (id uuid, cpf text);',
  'create table public.posts (id uuid);',
  'alter table public.posts enable row level security;',
  'create policy p on public.posts for select using (true);',
  'create function public.f() returns void language sql security definer as $$ select 1 $$;',
].join('\n'));
w('public/backup.sql', 'select 1;');
// estado final das migrations: política removida e função corrigida depois não contam;
// o que vem DEPOIS de uma função no mesmo arquivo continua sendo lido
w('supabase/migrations/002.sql', [
  'create policy q on public.posts for select using (true);',
  'create or replace function public.g() returns void language plpgsql security definer as $$ begin perform 1; end; $$;',
  'create table public.sem_rls_depois (id uuid);',
].join('\n'));
w('supabase/migrations/003.sql', "drop policy q on public.posts;\nalter function public.g() set search_path = '';\n");
// rota pública sem guarda (achado) e rota com login (não é achado)
w('src/routes/api/lead.ts', 'export async function POST(req) { const b = await req.json(); return Response.json(await db.insert(b)); }');
w('src/routes/api/me.ts', 'export async function GET(req) { const user = await requireUser(req); return Response.json(user); }');
// menções que NÃO são falha: comentário, autocomplete, texto de ajuda, arquivo de servidor
w('src/Safe.tsx', [
  '// nunca usar dangerouslySetInnerHTML aqui',
  'const ac = m ? "current-password" : "new-password";',
  'const msg = "Configure SUPABASE_SERVICE_ROLE_KEY no .env";',
].join('\n'));
w('src/lib/datajud.server.ts', 'const PUBLIC_DATAJUD_API_KEY = process.env.DATAJUD_API_KEY ?? "";\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n');

// v2: lógica de negócio, IA, CI, contêiner, mobile, pacotes
w('server/users.js', [
  'app.post("/u", async (req, res) => { await User.findByIdAndUpdate(req.user.id, req.body); });',
  'app.get("/f", (req, res) => res.sendFile(path.join(dir, req.query.name)));',
  'app.get("/p", async (req, res) => res.json(await fetch(req.query.url)));',
  'app.post("/l", async (req, res) => res.json(await db.users.findOne(req.body)));',
].join('\n'));
w('server/api/reset.js', 'if (!u) return res.status(404).json({ error: "E-mail não cadastrado" });');
w('server/api/chat.ts', 'export async function POST(req) { const user = await requireUser(req); return Response.json(await client.messages.create({ model, max_tokens: 500, messages })); }');
w('src/Chat.tsx', [
  'const ai = new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });',
  'const r = await fetch("https://api.openai.com/v1/chat/completions", opts);',
  'import rehypeRaw from "rehype-raw";',
].join('\n'));
w('mobile/auth.ts', 'await AsyncStorage.setItem("session_token", token);');
w('android/app/src/main/AndroidManifest.xml', '<application android:debuggable="true" android:usesCleartextTraffic="true">');
w('.github/workflows/pr.yml', [
  'on: pull_request_target',
  'jobs:',
  '  t:',
  '    steps:',
  '      - uses: actions/checkout@v4',
  '        with: { ref: "${{ github.event.pull_request.head.sha }}" }',
  '      - uses: someone/deploy-action@v2',
  '      - run: echo "${{ github.event.pull_request.title }}"',
].join('\n'));
w('Dockerfile', 'FROM node:latest\nENV API_KEY=abc123\nCOPY . .\nCMD ["node", "server.js"]\n');
w('docker-compose.yml', 'services:\n  db:\n    image: postgres:16\n    ports:\n      - "5432:5432"\n');
w('supabase/migrations/004.sql', [
  'create table public.profiles (id uuid primary key, nome text, role text default \'user\', credits int);',
  'alter table public.profiles enable row level security;',
  'create policy "dono edita" on public.profiles for update using (auth.uid() = id);',
  'create table public.notas (id uuid, plan text);',
  'alter table public.notas enable row level security;',
  'create policy n on public.notas for update using (auth.uid() = id);',
  'revoke update on public.notas from authenticated;',
].join('\n'));
w('package.json', JSON.stringify({ name: 'x', scripts: { postinstall: 'node baixa.js https://exemplo.invalid/pacote' }, dependencies: { react: '18', util: 'github:alguem/util', solto: 'latest' } }));

git('init', '-q');
w('old.js', `const KEY = "${ant}";`);
git('add', '-A'); git('commit', '-qm', 'c1');
fs.rmSync(path.join(dir, 'old.js')); w('src/aws.js', `const a = "${aws}";`);
git('add', '-A'); git('commit', '-qm', 'c2');

const scan = path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), 'brecha-scan.mjs');
const r = spawnSync(process.execPath, [scan, dir, '--json'], { encoding: 'utf8' });
const out = JSON.parse(r.stdout);
const rules = new Set(out.findings.map(f => f.rule));
const expect = ['aws-key', 'supabase-service-role-jwt', 'public-env-secret', 'service-role-client', 'xss-dangerously', 'weak-random',
  'cors-wildcard', 'cors-credentials', 'price-from-client', 'sql-concat', 'weak-hash', 'jwt-none', 'debug-on', 'shell-true', 'verify-jwt-false',
  'temp-function', 'table-no-rls', 'policy-using-true', 'definer-no-search-path', 'exposed-file', 'gitignore-env',
  'history-anthropic-key', 'sourcemap-prod', 'no-security-headers', 'no-rate-limit', 'public-route-no-guard',
  // v2
  'mass-assignment', 'path-traversal', 'ssrf', 'nosql-injection', 'user-enumeration', 'llm-browser', 'llm-client-call', 'llm-output-html',
  'ai-no-limit', 'mobile-token-storage', 'android-debuggable', 'android-cleartext', 'gha-pwn-request', 'gha-script-injection',
  'gha-no-permissions', 'gha-unpinned-action', 'docker-root', 'docker-secret', 'docker-unpinned-base', 'docker-copies-env',
  'compose-db-exposed', 'privileged-column-update', 'dep-remote', 'dep-unpinned', 'no-lockfile', 'install-script-download'];
const missing = expect.filter(e => !rules.has(e));
assert.deepEqual(missing, [], `regras não disparadas: ${missing.join(', ')}`);

assert.equal(out.findings.some(f => f.rule === 'meta-token'), false, 'acusou base64 de imagem como token');
assert.equal(out.findings.filter(f => f.rule === 'anthropic-key' && f.file === 'src/App.tsx').length, 0, 'acusou placeholder');
assert.equal(out.findings.some(f => f.rule === 'table-no-rls' && /posts/.test(f.msg)), false, 'posts tem RLS');
assert.ok(out.findings.some(f => f.rule === 'table-no-rls' && /clientes/.test(f.msg)), 'clientes sem RLS');
assert.ok(out.summary.envFiles.includes('.env'), '.env listado');
assert.equal(r.stdout.includes('NAO_DEVE_SER_LIDO'), false, 'leu o conteúdo do .env');
assert.equal(r.stdout.includes(aws) || r.stdout.includes(ant), false, 'segredo saiu sem máscara');
assert.equal(out.findings.some(f => f.rule === 'hardcoded-credential' && f.file === 'server/pay.js'), false, 'ternário acusado como credencial');
const of = (rule, file) => out.findings.filter(f => f.rule === rule && (!file || f.file === file));
assert.equal(of('policy-using-true').length, 1, 'só a política p continua ativa (q foi removida)');
assert.deepEqual(of('definer-no-search-path').map(f => f.msg.split(' ')[3]), ['f'], 'g foi corrigida por alter function');
assert.ok(of('table-no-rls').some(f => /sem_rls_depois/.test(f.msg)), 'tabela criada depois de uma função foi lida');
assert.equal(of('public-route-no-guard', 'src/routes/api/lead.ts').length, 1, 'rota sem guarda');
assert.equal(of('public-route-no-guard', 'src/routes/api/me.ts').length, 0, 'rota com requireUser não é achado');
assert.deepEqual(out.findings.filter(f => f.file === 'src/Safe.tsx' || f.file === 'src/lib/datajud.server.ts').map(f => f.rule), [], 'menção, comentário, autocomplete e arquivo .server não são falha');
assert.deepEqual(of('privileged-column-update').map(f => f.msg.split(' ')[4]), ['profiles'], 'profiles sem proteção de coluna; notas tem revoke');
assert.match(of('privileged-column-update')[0].msg, /role, credits/, 'aponta as colunas de privilégio');
assert.equal(of('docker-secret').every(f => !f.msg.includes('abc123')), true, 'segredo do Dockerfile não aparece');
assert.equal(r.status, 2, 'exit 2 com crítico');

fs.rmSync(dir, { recursive: true, force: true });
console.log(`ok: ${expect.length} regras dispararam, sem falso positivo em base64/placeholder, .env não lido, segredos mascarados`);
