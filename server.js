'use strict';
const http = require('node:http'), crypto = require('node:crypto'), fs = require('node:fs'), path = require('node:path');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const scryptAsync = promisify(crypto.scrypt);
const scrypt = (pass, salt, len) => scryptAsync(pass, salt, len, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 });
const PORT = +process.env.PORT || 3000, HOST = process.env.HOST || '127.0.0.1';
const PROD = process.env.NODE_ENV === 'production';
const ORIGIN = process.env.APP_ORIGIN || `http://localhost:${PORT}`;
const INVITE = process.env.INVITE_CODE || '';
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || '';
if (PROD && (!ORIGIN.startsWith('https://') || INVITE.length < 16)) { console.error('Set APP_ORIGIN=https://... and an INVITE_CODE of 16+ characters'); process.exit(1); }

const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'monarch.db'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, hash BLOB NOT NULL, state TEXT, version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);`);

const page = fs.readFileSync(path.join(__dirname, 'public/index.html'));
const hashes = [...page.toString().matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`).join(' ');
const CSP = `default-src 'none'; script-src ${hashes}; style-src 'unsafe-inline'; font-src data:; img-src 'self' data: blob:; manifest-src 'self'; connect-src 'self' https://api.aladhan.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

const manifest = JSON.stringify({ name: 'Arizel / Monarch System', short_name: 'Arizel', start_url: '/', display: 'standalone', background_color: '#000000', theme_color: '#000000', icons: [{ src: '/icon-512.png', sizes: '512x512', type: 'image/png' }] });
const assets = { '/manifest.webmanifest': ['application/manifest+json', Buffer.from(manifest)] };
for (const n of [180, 512]) assets[`/icon-${n}.png`] = ['image/png', fs.readFileSync(path.join(__dirname, `public/icon-${n}.png`))];
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
const hits = new Map();
const oauthStates = new Map();
setInterval(() => {
  hits.clear();
  const now = Date.now();
  db.prepare('DELETE FROM sessions WHERE expires < ?').run(now);
  for (const [k, exp] of oauthStates) if (exp < now) oauthStates.delete(k);
}, 15 * 60e3).unref();
const limited = (key, max) => { const n = (hits.get(key) || 0) + 1; hits.set(key, n); return n > max; };

function send(res, code, body, headers = {}) {
  const isJson = !Buffer.isBuffer(body);
  res.writeHead(code, {
    'Content-Type': isJson ? 'application/json' : 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
    'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'geolocation=(self), camera=(), microphone=()',
    ...(PROD ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}), ...headers });
  res.end(isJson ? JSON.stringify(body) : body);
}
const fail = (status, message) => Object.assign(new Error(message), { status });
async function readJson(req) {
  if (!String(req.headers['content-type']).startsWith('application/json')) throw fail(415, 'JSON only');
  const chunks = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > 512 * 1024) throw fail(413, 'Too large'); chunks.push(c); }
  let v; try { v = JSON.parse(Buffer.concat(chunks)); } catch { throw fail(400, 'Bad JSON'); }
  if (!v || typeof v !== 'object') throw fail(400, 'Bad JSON');
  return v;
}
const cookie = (value, age) => `sid=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${age}${PROD ? '; Secure' : ''}`;
const token = req => /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie || '')?.[1];
function user(req) {
  const t = token(req);
  return t && db.prepare('SELECT u.id,u.name,u.state,u.version FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?').get(sha(t), Date.now());
}
function startSession(res, id, name) {
  const t = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(t), id, Date.now() + 14 * 864e5);
  send(res, 200, { name }, { 'Set-Cookie': cookie(t, 14 * 86400) });
}
function redirectWithSession(res, id) {
  const t = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(sha(t), id, Date.now() + 14 * 864e5);
  res.writeHead(302, { Location: '/', 'Set-Cookie': cookie(t, 14 * 86400), 'Cache-Control': 'no-store' });
  res.end();
}

async function handle(req, res) {
  const parsed = new URL(req.url, ORIGIN);
  const url = parsed.pathname, m = req.method;
  const ip = process.env.TRUST_PROXY === '1' ? String(req.headers['x-forwarded-for'] || '').split(',').pop().trim() : req.socket.remoteAddress;
  if (limited(ip, 900)) throw fail(429, 'Slow down');
  if (m === 'GET' && (url === '/' || url === '/index.html')) return send(res, 200, page);
  if (m === 'GET' && Object.hasOwn(assets, url)) return send(res, 200, assets[url][1], { 'Content-Type': assets[url][0] });

  // --- Google OAuth ---
  if (m === 'GET' && url === '/auth/google') {
    if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET) throw fail(500, 'Google sign-in is not configured');
    const state = crypto.randomBytes(16).toString('hex');
    if (oauthStates.size > 1000) throw fail(429, 'Try later');
    oauthStates.set(state, Date.now() + 10 * 60e3);
    const params = new URLSearchParams({
      client_id: GOOGLE_CLIENT_ID,
      redirect_uri: `${ORIGIN}/auth/google/callback`,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      prompt: 'select_account'
    });
    res.writeHead(302, { 'Set-Cookie': `gs=${state}; HttpOnly; SameSite=Lax; Path=/auth; Max-Age=600${PROD ? '; Secure' : ''}`, Location: `https://accounts.google.com/o/oauth2/v2/auth?${params}` });
    return res.end();
  }

  if (m === 'GET' && url === '/auth/google/callback') {
    const code = parsed.searchParams.get('code');
    const state = parsed.searchParams.get('state');
    if (!code || !state || !(oauthStates.get(state) > Date.now()) || !String(req.headers.cookie || '').split('; ').includes(`gs=${state}`)) throw fail(400, 'Invalid or expired Google sign-in');
    oauthStates.delete(state);

    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        redirect_uri: `${ORIGIN}/auth/google/callback`,
        grant_type: 'authorization_code'
      })
    });
    if (!tokenRes.ok) throw fail(401, 'Google token exchange failed');
    const tokens = await tokenRes.json();

    const infoRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
      headers: { Authorization: `Bearer ${tokens.access_token}` }
    });
    if (!infoRes.ok) throw fail(401, 'Could not fetch Google profile');
    const info = await infoRes.json();
    const email = String(info.email || '').toLowerCase();
    if (!email || info.verified_email !== true || !info.id) throw fail(403, 'A verified Google email is required');
    // Keyed on Google's permanent ID. ':' is not allowed in password sign-up, so nobody can claim this name first.
    const name = `g:${info.id}`;
    let u = db.prepare('SELECT id FROM users WHERE name=?').get(name);
    if (!u) {
      const allowed = String(process.env.ALLOWED_EMAILS || '').toLowerCase().split(',').map(x => x.trim());
      if (!allowed.includes(email)) throw fail(403, 'This email has not been invited');
      const r = db.prepare('INSERT INTO users(name,salt,hash) VALUES(?,?,?)').run(name, crypto.randomBytes(16), crypto.randomBytes(64));
      u = { id: r.lastInsertRowid };
    }
    return redirectWithSession(res, u.id);
  }
  // --- End Google OAuth ---

  if (m !== 'GET' && req.headers.origin !== ORIGIN) throw fail(403, 'Bad origin');

  if (m === 'POST' && (url === '/api/register' || url === '/api/login')) {
    if (limited('auth:' + ip, 10)) throw fail(429, 'Too many attempts. Wait 15 minutes.');
    const b = await readJson(req);
    const name = String(b.name || '').toLowerCase(), pass = String(b.password || '');
    if (!/^[a-z0-9_.-]{3,32}$/.test(name) || pass.length < 10 || pass.length > 128) throw fail(400, 'Name: 3-32 characters. Password: 10-128.');
    if (url === '/api/register') {
      if (INVITE && !crypto.timingSafeEqual(Buffer.from(sha(String(b.invite || ''))), Buffer.from(sha(INVITE)))) throw fail(403, 'Wrong invite code');
      const salt = crypto.randomBytes(16), hash = await scrypt(pass, salt, 64);
      let r; try { r = db.prepare('INSERT INTO users(name,salt,hash) VALUES(?,?,?)').run(name, salt, hash); } catch { throw fail(409, 'Name unavailable'); }
      return startSession(res, r.lastInsertRowid, name);
    }
    if (limited('name:' + name, 20)) throw fail(429, 'Too many attempts. Wait 15 minutes.');
    const u = db.prepare('SELECT id,salt,hash FROM users WHERE name=?').get(name);
    const hash = await scrypt(pass, u ? u.salt : Buffer.alloc(16), 64);
    if (!u || !crypto.timingSafeEqual(hash, u.hash)) throw fail(401, 'Wrong name or password');
    return startSession(res, u.id, name);
  }
  const u = user(req);
  if (!u) throw fail(401, 'Please sign in');
  if (m === 'GET' && url === '/api/state') return send(res, 200, { name: u.name, version: u.version, state: u.state ? JSON.parse(u.state) : null });
  if (m === 'PUT' && url === '/api/state') {
    const b = await readJson(req);
    if (!b.state || !Array.isArray(b.state.quests) || !Number.isInteger(b.version)) throw fail(400, 'Invalid data');
    const r = db.prepare('UPDATE users SET state=?, version=version+1 WHERE id=? AND version=?').run(JSON.stringify(b.state), u.id, b.version);
    if (!r.changes) throw fail(409, 'Newer data on server');
    return send(res, 200, { version: b.version + 1 });
  }
  if (m === 'POST' && url === '/api/logout') {
    db.prepare('DELETE FROM sessions WHERE token=?').run(sha(token(req)));
    return send(res, 200, {}, { 'Set-Cookie': cookie('', 0) });
  }
  throw fail(404, 'Not found');
}
const server = http.createServer((req, res) => handle(req, res).catch(e => {
  if (!e.status) console.error(e);
  if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'Server error' });
}));
server.requestTimeout = 15000; server.headersTimeout = 10000;
server.listen(PORT, HOST, () => console.log(`Monarch on ${ORIGIN}`));
