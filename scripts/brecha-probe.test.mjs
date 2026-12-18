// brecha-ignore-file (servidor falso com falhas de propósito)
// Auto-teste do teste ativo: node brecha-probe.test.mjs
// Sobe um app falso em 127.0.0.1 com Supabase falso e confere o que o probe acha e o que ele NÃO pode acusar.
import http from 'node:http';
import path from 'node:path';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = role => ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', b64({ role, iss: 'supabase' }), 'c2lnbmF0dXJlc2lnbmF0dXJl'].join('.');
const anon = jwt('anon'), service = jwt('service_role');
const ENV_SECRET = 'SEGREDO_' + 'NAO_PODE_SAIR_123';
const ROWS = { clientes: 42, posts: 0, planos: 3 };
let hits = 0;

const app = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, body, type = 'text/html', extra = {}) => { res.writeHead(code, { 'content-type': type, ...extra }); res.end(req.method === 'HEAD' ? '' : body); };
  if (u.pathname === '/') return send(200, '<!doctype html><html><script type="module" src="/assets/index-abc.js"></script></html>', 'text/html', {
    'set-cookie': 'sid=1; Path=/', 'x-powered-by': 'Express 4.18.2',
    'access-control-allow-origin': req.headers.origin || '*', 'access-control-allow-credentials': 'true' });
  if (u.pathname === '/assets/index-abc.js') return send(200, `import("./chunk-1.js");const a="${anon}";`, 'application/javascript');
  if (u.pathname === '/assets/chunk-1.js') return send(200, `const s="${service}";const sb="https://abcdefghijklmnopqrst.supabase.co";`, 'application/javascript');
  if (u.pathname === '/assets/index-abc.js.map') return send(200, '{"version":3}', 'application/json');
  if (u.pathname === '/.env') return send(200, `${ENV_SECRET}=1\n`, 'text/plain');
  if (u.pathname.startsWith('/sb/rest/v1/')) {
    const t = decodeURIComponent(u.pathname.slice(12));
    if (!(t in ROWS)) return send(404, '{}', 'application/json');
    const n = ROWS[t]; return send(n ? 206 : 200, '[]', 'application/json', { 'content-range': n ? `0-0/${n}` : '*/0' });
  }
  if (u.pathname === '/sb/auth/v1/settings') return send(200, JSON.stringify({ disable_signup: false, mailer_autoconfirm: true }), 'application/json');
  if (u.pathname === '/api/aberta') return send(200, '{}', 'application/json');
  if (u.pathname === '/api/login') return send(++hits > 5 ? 429 : 200, '{}', 'application/json');
  return send(200, '<!doctype html><html>SPA</html>'); // fallback de SPA: /.git/HEAD responde 200 com HTML
});
await new Promise(r => app.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${app.address().port}`;
const probe = path.join(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), 'brecha-probe.mjs');
// o probe roda em processo filho assíncrono (spawnSync travaria o servidor deste processo)
const runAsync = (...a) => new Promise(res => { let out = ''; const p = spawn(process.execPath, [probe, ...a]); p.stdout.on('data', d => out += d); p.on('close', code => res({ code, out })); });

const refused = await runAsync(url);
assert.equal(refused.code, 3, 'sem --meu-app tem que recusar');

const r = await runAsync(url, '--meu-app', '--json', '--supabase-url', `${url}/sb`, '--anon-key', anon, '--tabelas', 'clientes,posts,planos', '--publicas', 'planos', '--rate', '/api/aberta', '--rate-n', '8');
const o = JSON.parse(r.out);
const rules = new Set(o.findings.map(f => f.rule));
const expect = ['live-no-csp', 'live-no-frame-protection', 'live-no-nosniff', 'live-no-referrer-policy', 'live-version-leak', 'live-cookie-flags',
  'live-cors-reflect', 'live-exposed-file', 'live-sourcemap', 'live-bundle-supabase-service-role-jwt', 'live-anon-read', 'live-signup-no-confirm', 'live-no-rate-limit'];
const missing = expect.filter(e => !rules.has(e));
assert.deepEqual(missing, [], `checagens que não dispararam: ${missing.join(', ')}`);
assert.deepEqual(o.findings.filter(f => f.rule === 'live-anon-read').map(f => f.where), ['clientes'], 'só clientes vaza (posts vazia, planos pública)');
assert.deepEqual(o.findings.filter(f => f.rule === 'live-exposed-file').map(f => f.where), ['/.env'], 'fallback de SPA não é .git exposto');
assert.equal(r.out.includes(ENV_SECRET) || r.out.includes(service), false, 'conteúdo do .env ou segredo saiu sem máscara');
assert.equal(o.rate.enviadas, 8);
assert.equal(r.code, 2, 'exit 2 com crítico');

hits = 0;
const lim = JSON.parse((await runAsync(url, '--meu-app', '--json', '--rate', '/api/login', '--rate-method', 'POST', '--rate-body', '{"login":"x"}')).out);
assert.equal(lim.rate.bloqueou_na, 6, 'limite detectado na 6ª');
assert.equal(lim.findings.some(f => f.rule === 'live-no-rate-limit'), false);
assert.equal(lim.supabase.discovered, true, 'achou o Supabase no JavaScript');

app.close();
console.log(`ok: ${expect.length} checagens ativas dispararam, fallback de SPA não acusado, segredo mascarado, limite medido`);
