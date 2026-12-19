// Serveur du portfolio ZeBrave : connexion Discord + votes. Node 18+, aucune dépendance.
// Lancer : node server.js  →  http://localhost:3000
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

// --- config (.env ou variables d'environnement) ---
try {
  fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split(/\r?\n/).forEach(l => {
    const m = l.match(/^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  });
} catch {}
const { DISCORD_CLIENT_SECRET: SECRET, SESSION_SECRET: KEY } = process.env;
const CID = process.env.DISCORD_CLIENT_ID || '1512045241149161553';
const SCOPE = process.env.DISCORD_SCOPES || 'identify email guilds.join';
const PORT = +process.env.PORT || 3000;
const BASE = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const REDIRECT = BASE + '/'; // = redirect_uri de ton URL Discord (http://localhost:3000/)
if (!SECRET || !KEY) console.warn('⚠ Renseigne DISCORD_CLIENT_SECRET et SESSION_SECRET dans .env');

// --- votes : un fichier JSON { discordId: { choice, name, at } } ---
const DB = path.join(__dirname, 'votes.json');
let votes = {};
try { votes = JSON.parse(fs.readFileSync(DB, 'utf8')); } catch {}
const save = () => fs.writeFileSync(DB, JSON.stringify(votes, null, 1));
const tally = () => { const c = { v1: 0, v2: 0 }; for (const k in votes) if (c[votes[k].choice] !== undefined) c[votes[k].choice]++; return c; };

// --- cookies signés (HMAC) ---
const sign = s => crypto.createHmac('sha256', KEY || 'dev').update(s).digest('base64url');
const pack = o => { const b = Buffer.from(JSON.stringify(o)).toString('base64url'); return b + '.' + sign(b); };
function unpack(v) {
  if (!v) return null;
  const [b, g] = v.split('.'); if (!b || !g) return null;
  const a = Buffer.from(g), e = Buffer.from(sign(b));
  if (a.length !== e.length || !crypto.timingSafeEqual(a, e)) return null;
  try { const o = JSON.parse(Buffer.from(b, 'base64url')); return o.exp > Date.now() ? o : null; } catch { return null; }
}
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim()).filter(Boolean).map(c => { const i = c.indexOf('='); return [c.slice(0, i), c.slice(i + 1)]; }));
const secure = BASE.startsWith('https') ? '; Secure' : '';
const setCookie = (name, val, age) => `${name}=${val}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure}`;
const session = req => unpack(cookies(req).zb);

// --- utilitaires ---
const json = (res, code, data, extra = {}) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra }); res.end(JSON.stringify(data)); };
const redirect = (res, to, cookie) => { res.writeHead(302, { Location: to, ...(cookie ? { 'Set-Cookie': cookie } : {}) }); res.end(); };
const body = req => new Promise((ok, ko) => { let d = ''; req.on('data', c => { d += c; if (d.length > 2000) { req.destroy(); ko(); } }); req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { ko(); } }); });

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css', '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.svg': 'image/svg+xml', '.webp': 'image/webp', '.ico': 'image/x-icon', '.mp3': 'audio/mpeg', '.mp4': 'video/mp4', '.woff2': 'font/woff2', '.txt': 'text/plain' };
const HIDDEN = new Set(['server.js', 'votes.json', 'package.json', 'package-lock.json', 'node_modules']);

function serve(req, res, pathname) {
  let rel;
  try { rel = decodeURIComponent(pathname); } catch { res.writeHead(400); return res.end(); }
  const file = path.normalize(path.join(__dirname, rel));
  const parts = path.relative(__dirname, file).split(path.sep);
  if (!file.startsWith(__dirname) || parts.some(p => p.startsWith('.') || HIDDEN.has(p))) { res.writeHead(404); return res.end('404'); }
  let target = file;
  try { if (fs.statSync(target).isDirectory()) target = path.join(target, 'index.html'); } catch { res.writeHead(404); return res.end('404'); }
  fs.readFile(target, (err, data) => {
    if (err) { res.writeHead(404); return res.end('404'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(target).toLowerCase()] || 'application/octet-stream' });
    res.end(data);
  });
}

// --- routes ---
http.createServer(async (req, res) => {
  const url = new URL(req.url, BASE);
  try {
    if (url.pathname === '/auth/login') {
      const state = crypto.randomBytes(16).toString('hex');
      const q = new URLSearchParams({ client_id: CID, redirect_uri: REDIRECT, response_type: 'code', scope: SCOPE, state });
      return redirect(res, 'https://discord.com/oauth2/authorize?' + q, setCookie('zb_state', state, 600));
    }
    if (url.pathname === '/' && url.searchParams.has('code')) { // Discord revient sur la racine
      const code = url.searchParams.get('code'), state = url.searchParams.get('state');
      if (!code || !state || state !== cookies(req).zb_state) return redirect(res, '/?error=1');
      const t = await fetch('https://discord.com/api/oauth2/token', {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: CID, client_secret: SECRET, grant_type: 'authorization_code', code, redirect_uri: REDIRECT }),
      }).then(r => r.json());
      if (!t.access_token) return redirect(res, '/?error=1');
      const u = await fetch('https://discord.com/api/users/@me', { headers: { Authorization: 'Bearer ' + t.access_token } }).then(r => r.json());
      if (!u.id) return redirect(res, '/?error=1');
      const avatar = u.avatar ? `https://cdn.discordapp.com/avatars/${u.id}/${u.avatar}.png?size=64` : `https://cdn.discordapp.com/embed/avatars/${Number((BigInt(u.id) >> 22n) % 6n)}.png`;
      const s = pack({ id: u.id, name: u.global_name || u.username, avatar, exp: Date.now() + 30 * 864e5 });
      res.writeHead(302, { Location: '/', 'Set-Cookie': [setCookie('zb', s, 30 * 86400), setCookie('zb_state', '', 0)] });
      return res.end();
    }
    if (url.pathname === '/auth/logout') return redirect(res, '/', setCookie('zb', '', 0));

    if (url.pathname === '/api/me') { const s = session(req); return json(res, 200, { user: s ? { name: s.name, avatar: s.avatar } : null }); }
    if (url.pathname === '/api/votes') { const s = session(req); return json(res, 200, { counts: tally(), mine: s && votes[s.id] ? votes[s.id].choice : null }); }
    if (url.pathname === '/api/vote' && req.method === 'POST') {
      const s = session(req); if (!s) return json(res, 401, { error: 'login' });
      const { choice } = await body(req);
      if (choice !== 'v1' && choice !== 'v2') return json(res, 400, { error: 'choice' });
      votes[s.id] = { choice, name: s.name, at: new Date().toISOString() }; save();
      return json(res, 200, { counts: tally(), mine: choice });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    serve(req, res, url.pathname);
  } catch (e) { console.error(e); json(res, 500, { error: 'server' }); }
}).listen(PORT, () => console.log(`Portfolio : ${BASE}`));