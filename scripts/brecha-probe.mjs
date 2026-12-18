#!/usr/bin/env node
// brecha-ignore-file (as checagens abaixo contêm os próprios padrões que procuram)
// Teste ativo do Método BRECHA contra o app PUBLICADO do próprio usuário. Zero dependências (Node 18+).
// Vê o app como um atacante vê: cabeçalhos, arquivos expostos, segredos no JavaScript entregue,
// tabelas do Supabase legíveis sem login e limite de requisições de verdade.
//
// Uso: node brecha-probe.mjs <url> --meu-app [opções]
//   --supabase-url <u> --anon-key <k>   (sem isso, tenta achar os dois no JavaScript do site)
//   --projeto <pasta>                   lê os nomes das tabelas nas migrations locais
//   --tabelas a,b  --publicas a,b       tabelas a testar / tabelas públicas de propósito (catálogo, planos)
//   --jwt <token>                       repete a leitura como um usuário de teste recém-criado
//   --rate <caminho> [--rate-n 30] [--rate-method POST] [--rate-body '{"a":1}']
//   --json
// Só lê. Contagem de linhas sai por HEAD (nenhum dado é baixado). O único envio é o do --rate, que o usuário escolhe.
// Exit 2 = crítico, 1 = alto, 3 = recusado (faltou --meu-app).
import fs from 'node:fs';
import path from 'node:path';
import { scanSecrets, mask, jwtPayload } from './padroes.mjs';

const argv = process.argv.slice(2);
const opt = k => { const i = argv.indexOf(`--${k}`); return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : undefined; };
const list = k => (opt(k) || '').split(',').map(s => s.trim()).filter(Boolean);
const target = argv.find((a, i) => !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--') && !['--meu-app', '--json'].includes(argv[i - 1])));
const JSON_OUT = argv.includes('--json');

if (!target || !argv.includes('--meu-app')) {
  console.error('Teste ativo só roda contra app do próprio usuário. Uso: node brecha-probe.mjs <url> --meu-app [opções]');
  process.exit(3);
}
const base = new URL(target);
const local = /^(localhost|127\.|0\.0\.0\.0|\[::1\])/.test(base.hostname);
const findings = [];
const add = (sev, layer, rule, where, msg, fix) => findings.push({ sev, layer, rule, where, msg, fix });
const get = (u, init = {}) => fetch(u, { redirect: 'follow', ...init, signal: AbortSignal.timeout(15000) });
const safe = async p => { try { return await p; } catch (e) { return { error: e.cause?.code || e.name }; } };

// ---------- 1. página principal: cabeçalhos, cookies, CORS ----------
const home = await safe(get(base, { headers: { Origin: 'https://atacante.invalid' } }));
if (home.error) { console.error(`Não consegui abrir ${base.href}: ${home.error}`); process.exit(1); }
const html = await home.text();
const h = n => home.headers.get(n) || '';
const csp = h('content-security-policy');
if (!csp) add('MÉDIO', 'A', 'live-no-csp', base.href, 'Sem Content-Security-Policy: XSS que entrar executa à vontade', 'Publicar CSP (começar em Content-Security-Policy-Report-Only)');
else if (/script-src[^;]*'unsafe-inline'/.test(csp) && !/'nonce-|'sha256-/.test(csp)) add('BAIXO', 'A', 'live-csp-unsafe-inline', base.href, "CSP com 'unsafe-inline' em script-src (protege pouco contra XSS)", 'Trocar por nonce ou hash');
if (!/frame-ancestors/.test(csp) && !h('x-frame-options')) add('MÉDIO', 'A', 'live-no-frame-protection', base.href, 'Site pode ser aberto dentro de outro site (clickjacking)', "frame-ancestors 'self' na CSP (ou X-Frame-Options: DENY)");
if (!local && base.protocol === 'https:' && !h('strict-transport-security')) add('MÉDIO', 'C', 'live-no-hsts', base.href, 'Sem Strict-Transport-Security', 'Strict-Transport-Security: max-age=31536000; includeSubDomains');
if (!/nosniff/i.test(h('x-content-type-options'))) add('BAIXO', 'A', 'live-no-nosniff', base.href, 'Sem X-Content-Type-Options: nosniff', 'Adicionar o cabeçalho');
if (!h('referrer-policy')) add('BAIXO', 'B', 'live-no-referrer-policy', base.href, 'Sem Referrer-Policy (URL com token pode vazar para outros sites)', 'Referrer-Policy: strict-origin-when-cross-origin');
const ver = [h('server'), h('x-powered-by')].find(v => /\d/.test(v));
if (ver) add('BAIXO', 'B', 'live-version-leak', base.href, `Versão do servidor exposta (${ver})`, 'Remover X-Powered-By e a versão do Server');
for (const c of home.headers.getSetCookie?.() || []) {
  const name = c.split('=')[0];
  const miss = ['HttpOnly', 'Secure', 'SameSite'].filter(f => !new RegExp(`;\\s*${f}`, 'i').test(c) && !(f === 'Secure' && local));
  if (miss.length) add(/sess|auth|token|sid|jwt/i.test(name) ? 'MÉDIO' : 'BAIXO', 'C', 'live-cookie-flags', base.href, `Cookie ${name} sem ${miss.join(', ')}`, 'HttpOnly + Secure + SameSite=Lax');
}
const aco = h('access-control-allow-origin');
if (aco === 'https://atacante.invalid' && /true/i.test(h('access-control-allow-credentials'))) add('ALTO', 'R', 'live-cors-reflect', base.href, 'CORS devolve qualquer origem COM credenciais: outro site lê dados logados', 'Lista fixa de domínios do app');
if (!local && base.protocol === 'https:') {
  const http = await safe(get(`http://${base.host}${base.pathname}`, { redirect: 'manual' }));
  if (!http.error && !(http.status >= 300 && http.status < 400 && /^https:/.test(http.headers.get('location') || ''))) add('MÉDIO', 'C', 'live-no-https-redirect', `http://${base.host}`, 'HTTP não redireciona para HTTPS', 'Redirecionar 301/308 para https');
}

// ---------- 2. arquivos que nunca deveriam responder ----------
// SPA devolve index.html para qualquer caminho: só conta se o conteúdo tem a assinatura do arquivo
const EXPOSED = [
  ['/.env', /^\s*[A-Z][A-Z0-9_]*\s*=/m, 'CRÍTICO'], ['/.env.local', /^\s*[A-Z][A-Z0-9_]*\s*=/m, 'CRÍTICO'], ['/.env.production', /^\s*[A-Z][A-Z0-9_]*\s*=/m, 'CRÍTICO'],
  ['/.git/HEAD', /^ref: refs\//, 'CRÍTICO'], ['/.git/config', /\[core\]/, 'CRÍTICO'],
  ['/backup.sql', /\b(?:create table|insert into)\b/i, 'CRÍTICO'], ['/dump.sql', /\b(?:create table|insert into)\b/i, 'CRÍTICO'],
  ['/.DS_Store', /Bud1/, 'BAIXO'], ['/phpinfo.php', /PHP Version/, 'MÉDIO'],
];
for (const [p, sig, sev] of EXPOSED) {
  const r = await safe(get(new URL(p, base)));
  if (r.error || r.status !== 200) continue;
  const body = (await r.text()).slice(0, 20000);
  if (!/<html|<!doctype/i.test(body) && sig.test(body)) add(sev, 'H', 'live-exposed-file', p, `Arquivo ${p} acessível pela internet (conteúdo não exibido)`, 'Tirar do deploy e bloquear no servidor; se tinha chave, revogar');
}

// ---------- 3. JavaScript entregue ao navegador ----------
const sameOrigin = u => { try { const x = new URL(u, base); return x.origin === base.origin ? x.href : null; } catch { return null; } };
const queue = [...html.matchAll(/<(?:script[^>]+src|link[^>]+rel=["']?modulepreload["']?[^>]+href)=["']?([^"'\s>]+)/gi)].map(m => sameOrigin(m[1])).filter(Boolean);
const seen = new Set(); let bundles = '';
let sbUrl = opt('supabase-url'), anon = opt('anon-key');
while (queue.length && seen.size < 40) {
  const u = queue.shift(); if (seen.has(u)) continue; seen.add(u);
  const r = await safe(get(u)); if (r.error || r.status !== 200) continue;
  const js = await r.text(); bundles += `\n${js}`;
  // chunks importados: "./chunk.js", "/assets/x.js" ou "assets/x.js"
  for (const m of js.matchAll(/["'`]((?:\.{1,2}\/|\/)[\w./-]+\.m?js|(?:assets|_next\/static|static\/js)\/[\w./-]+\.m?js)["'`]/g)) {
    const n = sameOrigin(new URL(/^(?:assets|_next|static)\//.test(m[1]) ? `/${m[1]}` : m[1], u).href); if (n && !seen.has(n)) queue.push(n);
  }
  if (seen.size === 1 || /sourceMappingURL=/.test(js.slice(-300))) {
    const map = await safe(get(`${u}.map`, { method: 'HEAD' }));
    if (!map.error && map.status === 200 && /json|octet|javascript/.test(map.headers.get('content-type') || 'json')) add('BAIXO', 'B', 'live-sourcemap', new URL(u).pathname + '.map', 'Source map publicado: o código-fonte original fica legível', 'Desligar sourcemap no build de produção');
  }
}
const leaked = new Set();
scanSecrets(bundles, (sev, rule, _i, label, val) => {
  if (leaked.has(val)) return; leaked.add(val);
  if (rule === 'google-key') return add('MÉDIO', 'H', 'live-bundle-google-key', 'JavaScript do site', `Chave do Google no navegador (${mask(val)}): conferir restrição por domínio e API`, 'Restringir no Google Cloud (referenciador HTTP + APIs permitidas)');
  add(sev, 'H', `live-bundle-${rule}`, 'JavaScript do site', `${label} entregue ao navegador (${mask(val)})`, 'Revogar no provedor agora, trocar e mover a chamada para o servidor');
}, { generic: false });
if (!sbUrl) sbUrl = (bundles.match(/https:\/\/[a-z0-9]{20}\.supabase\.co/) || [])[0];
if (!anon) anon = (bundles.match(/sb_publishable_[\w-]{10,}/) || [])[0] || [...bundles.matchAll(/eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/g)].map(m => m[0]).find(t => jwtPayload(t)?.role === 'anon');

// ---------- 4. Supabase: o que um anônimo (e um usuário novo) consegue ler ----------
const SENSITIVE = /user|usuario|profile|perfil|client|lead|contact|contato|customer|member|membro|message|mensag|chat|conversa|payment|pagamento|invoice|fatura|order|pedido|document|case|processo|patient|paciente|employee|funcionario|address|endereco|phone|telefone|email|token|secret|session|sess[aã]o|audit|log|subscription(?!_plans?$)|assinatura(?!s?_planos?$)|billing|financ|cpf|cnpj/i;
let tables = list('tabelas');
const publicas = new Set(list('publicas'));
const supa = { url: sbUrl || null, discovered: !opt('supabase-url') && !!sbUrl, tables: {} };
if (sbUrl && anon) {
  const sbh = token => ({ apikey: anon, ...(token || anon.startsWith('eyJ') ? { Authorization: `Bearer ${token || anon}` } : {}) });
  if (!tables.length && opt('projeto')) tables = migrationTables(opt('projeto'));
  if (!tables.length) {
    const spec = await safe(get(`${sbUrl}/rest/v1/`, { headers: sbh() }));
    if (!spec.error && spec.status === 200) { try { tables = Object.keys((await spec.json()).paths || {}).map(p => p.slice(1)).filter(t => t && !t.startsWith('rpc/')); } catch { /* sem spec */ } }
  }
  if (!tables.length) add('BAIXO', 'R', 'live-no-table-list', sbUrl, 'Não deu para listar as tabelas (o que é bom); passe --projeto ou --tabelas para testar cada uma', 'Rodar de novo com --projeto <pasta do código>');
  const count = async (t, token) => {
    const r = await safe(get(`${sbUrl}/rest/v1/${encodeURIComponent(t)}?select=*`, { method: 'HEAD', headers: { ...sbh(token), Prefer: 'count=exact', 'Range-Unit': 'items', Range: '0-0' } }));
    if (r.error) return null;
    if (r.status >= 400 && r.status !== 416) return r.status === 404 ? 'nao-existe' : 'bloqueado';
    const total = Number((r.headers.get('content-range') || '').split('/')[1]);
    return Number.isFinite(total) ? total : 'bloqueado';
  };
  for (const t of tables.slice(0, 300)) {
    const anonRows = await count(t);
    const userRows = opt('jwt') ? await count(t, opt('jwt')) : undefined;
    supa.tables[t] = { anonimo: anonRows, ...(userRows !== undefined ? { usuario_teste: userRows } : {}) };
    if (publicas.has(t)) continue;
    if (typeof anonRows === 'number' && anonRows > 0) {
      // nome de tabela com cara de dado pessoal = crítico; o resto pode ser público de propósito (catálogo, página publicada)
      const pii = SENSITIVE.test(t);
      add(pii ? 'CRÍTICO' : 'ALTO', 'R', 'live-anon-read', `${t}`, `Qualquer pessoa sem login lê ${anonRows} linha(s) da tabela ${t}${pii ? '' : ' (conferir se é público de propósito)'}`, 'Se não é público: RLS com política por dono/organização. Se é: listar em --publicas e conferir que só colunas públicas saem');
    }
    else if (typeof userRows === 'number' && userRows > 0) add('ALTO', 'R', 'live-user-read', `${t}`, `Usuário de teste recém-criado lê ${userRows} linha(s) de ${t}`, 'Conferir a política: um usuário novo não devia ver dado de ninguém');
  }
  const settings = await safe(get(`${sbUrl}/auth/v1/settings`, { headers: { apikey: anon } }));
  if (!settings.error && settings.status === 200) {
    const s = await settings.json().catch(() => ({}));
    supa.auth = { cadastro_aberto: !s.disable_signup, confirma_email: !s.mailer_autoconfirm };
    if (!s.disable_signup && s.mailer_autoconfirm) add('MÉDIO', 'C', 'live-signup-no-confirm', `${sbUrl}/auth`, 'Cadastro aberto sem confirmar e-mail: qualquer um cria conta com e-mail de outra pessoa', 'Ligar "Confirm email" no Supabase Auth (ou fechar o cadastro)');
  }
} else if (sbUrl) add('BAIXO', 'R', 'live-no-anon-key', sbUrl, 'Supabase achado, mas sem a chave anon: passe --anon-key para testar as tabelas', 'Rodar com --anon-key (é a chave pública do app)');

// ---------- 5. limite de requisições, de verdade ----------
let rate;
if (opt('rate')) {
  const n = Math.min(Number(opt('rate-n') || 30), 200), method = (opt('rate-method') || 'GET').toUpperCase(), body = opt('rate-body');
  const codes = [];
  for (let i = 0; i < n; i++) {
    const r = await safe(get(new URL(opt('rate'), base), { method, ...(body ? { body, headers: { 'content-type': 'application/json' } } : {}) }));
    codes.push(r.error || r.status);
    if (r.status === 429) break;
  }
  rate = { caminho: opt('rate'), enviadas: codes.length, bloqueou_na: codes.includes(429) ? codes.indexOf(429) + 1 : null };
  if (!codes.includes(429)) add('MÉDIO', 'A', 'live-no-rate-limit', opt('rate'), `${codes.length} requisições seguidas em ${opt('rate')} sem nenhum bloqueio (429)`, 'Limite por IP/usuário nesse endpoint');
}

function migrationTables(dir) {
  const d = path.join(dir, 'supabase/migrations'); const set = new Set();
  let files = []; try { files = fs.readdirSync(d).filter(f => f.endsWith('.sql')).sort(); } catch { return []; }
  for (const f of files) {
    const t = fs.readFileSync(path.join(d, f), 'utf8').replace(/--[^\n]*/g, '');
    for (const m of t.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?"?(\w+)"?\s*\(|drop\s+table\s+(?:if\s+exists\s+)?(?:public\.)?"?(\w+)/gi)) m[1] ? set.add(m[1].toLowerCase()) : set.delete(m[2].toLowerCase());
  }
  return [...set];
}

// ---------- saída ----------
const ORDER = { 'CRÍTICO': 0, 'ALTO': 1, 'MÉDIO': 2, 'BAIXO': 3 };
findings.sort((a, b) => ORDER[a.sev] - ORDER[b.sev]);
const n = s => findings.filter(f => f.sev === s).length;
const summary = { alvo: base.href, scripts_lidos: seen.size, critical: n('CRÍTICO'), high: n('ALTO'), medium: n('MÉDIO'), low: n('BAIXO') };
if (JSON_OUT) console.log(JSON.stringify({ summary, supabase: supa, rate, findings }, null, 2));
else {
  console.log(`# Teste ativo BRECHA: ${base.href}\n\n${seen.size} arquivos JavaScript lidos · Supabase: ${sbUrl ? `${sbUrl}${supa.discovered ? ' (achado no JavaScript)' : ''}` : 'não encontrado'}`);
  if (Object.keys(supa.tables).length) console.log(`Tabelas testadas: ${Object.keys(supa.tables).length} · legíveis sem login: ${findings.filter(f => f.rule === 'live-anon-read').length}`);
  if (rate) console.log(`Limite em ${rate.caminho}: ${rate.bloqueou_na ? `bloqueou na ${rate.bloqueou_na}ª` : `nenhum bloqueio em ${rate.enviadas}`}`);
  console.log(`\nCRÍTICO ${summary.critical} · ALTO ${summary.high} · MÉDIO ${summary.medium} · BAIXO ${summary.low}\n`);
  console.log('| Sev | Camada | Regra | Onde | Problema | Correção |\n|---|---|---|---|---|---|');
  for (const f of findings) console.log(`| ${f.sev} | ${f.layer} | ${f.rule} | ${f.where} | ${f.msg} | ${f.fix} |`);
}
process.exitCode = summary.critical ? 2 : summary.high ? 1 : 0;
