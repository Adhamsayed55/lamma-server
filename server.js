const http = require('http');
const crypto = require('crypto');
const SECRET = process.env.LAMMA_SECRET || crypto.randomBytes(16).toString('hex');
const PORT = process.env.PORT || 3000;
let pool = null;
const mem = { users: new Map(), msgs: [] };
let seq = 0;

async function initDb() {
    if (!process.env.DATABASE_URL) { console.log('no DATABASE_URL: memory mode'); return; }
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
    await pool.query('create table if not exists users (phone text primary key, name text not null, salt text not null, pin text not null)');
    await pool.query('create table if not exists messages (seq bigserial primary key, id text unique not null, frm text not null, "to" text not null, body text not null, at bigint not null)');
    await pool.query("alter table messages add column if not exists img text");
    await pool.query('create index if not exists msg_to on messages("to")');
    await pool.query('create index if not exists msg_frm on messages(frm)');
}
const hashPin = (pin, salt) => crypto.scryptSync(String(pin), salt, 32).toString('hex');
const tokenFor = (phone, pinhash) => crypto.createHmac('sha256', SECRET).update(phone + ':' + pinhash).digest('hex');
const normPhone = (p) => { let d = String(p || '').replace(/\D/g, ''); if (d.startsWith('00')) d = d.slice(2); if (d.startsWith('0')) d = '20' + d.slice(1); return d.length >= 8 && d.length <= 15 ? d : null; };

async function getUser(phone) {
    if (!pool) return mem.users.get(phone) || null;
    const r = await pool.query('select * from users where phone=$1', [phone]); return r.rows[0] || null;
}
async function putUser(u) {
    if (!pool) { mem.users.set(u.phone, u); return; }
    await pool.query('insert into users(phone,name,salt,pin) values($1,$2,$3,$4) on conflict (phone) do update set name=excluded.name', [u.phone, u.name, u.salt, u.pin]);
}
async function addMsg(m) {
    if (!pool) { if (mem.msgs.find((x) => x.id === m.id)) return null; m.seq = ++seq; mem.msgs.push(m); return m; }
    const r = await pool.query('insert into messages(id,frm,"to",body,at,img) values($1,$2,$3,$4,$5,$6) on conflict (id) do nothing returning seq', [m.id, m.from, m.to, m.text, m.at, m.img || null]);
    if (!r.rows[0]) return null; m.seq = Number(r.rows[0].seq); return m;
}
async function since(phone, s) {
    if (!pool) return mem.msgs.filter((m) => m.seq > s && (m.from === phone || m.to === phone));
    const r = await pool.query('select seq,id,frm,"to",body,at,img from messages where seq>$1 and (frm=$2 or "to"=$2) order by seq limit 500', [s, phone]);
    return r.rows.map((x) => ({ seq: Number(x.seq), id: x.id, from: x.frm, to: x.to, text: x.body, at: Number(x.at), img: x.img || undefined }));
}
async function names(phones) {
    const out = {};
    for (const p of phones) { const u = await getUser(p); if (u) out[p] = u.name; }
    return out;
}

const streams = new Map(); // phone -> Set(res)
function push(phone, m) { (streams.get(phone) || []).forEach((res) => res.write(JSON.stringify(m) + '\n')); }

const attempts = new Map();
function limited(ip) { const n = Date.now(), a = (attempts.get(ip) || []).filter((t) => n - t < 60000); a.push(n); attempts.set(ip, a); return a.length > 20; }

async function auth(req, url) {
    const phone = normPhone(url.searchParams.get('me')); const tk = req.headers['x-token'] || url.searchParams.get('t');
    if (!phone || !tk) return null;
    const u = await getUser(phone); if (!u) return null;
    const good = tokenFor(phone, u.pin);
    const a = Buffer.from(String(tk)), b = Buffer.from(good);
    return a.length === b.length && crypto.timingSafeEqual(a, b) ? { phone, user: u } : null;
}
const readBody = (req) => new Promise((res) => { let s = ''; req.on('data', (c) => { s += c; if (s.length > 400000) req.destroy(); }); req.on('end', () => { try { res(JSON.parse(s || '{}')); } catch { res({}); } }); });

const server = http.createServer(async (req, res) => {
    const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'content-type,x-token', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' };
    const json = (code, o) => { res.writeHead(code, { 'Content-Type': 'application/json', ...cors }); res.end(JSON.stringify(o)); };
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
    const url = new URL(req.url, 'http://x');
    try {
        if (url.pathname === '/' || url.pathname === '/health') return json(200, { ok: true, app: 'lamma' });
        if (url.pathname === '/api/login' && req.method === 'POST') {
            if (limited(req.socket.remoteAddress)) return json(429, { error: 'slow' });
            const b = await readBody(req); const phone = normPhone(b.phone); const pin = String(b.pin || '');
            if (!phone) return json(400, { error: 'phone' });
            if (!/^\d{4,8}$/.test(pin)) return json(400, { error: 'pin' });
            const name = String(b.name || '').trim().slice(0, 20);
            let u = await getUser(phone);
            if (!u) {
                if (!name) return json(400, { error: 'name' });
                const salt = crypto.randomBytes(8).toString('hex'); u = { phone, name, salt, pin: hashPin(pin, salt) };
                await putUser(u);
                return json(200, { phone, name, token: tokenFor(phone, u.pin), created: true });
            }
            if (hashPin(pin, u.salt) !== u.pin) return json(401, { error: 'wrong_pin' });
            return json(200, { phone, name: u.name, token: tokenFor(phone, u.pin) });
        }
        const a = await auth(req, url);
        if (!a) return json(401, { error: 'auth' });
        if (url.pathname === '/api/send' && req.method === 'POST') {
            const b = await readBody(req); const to = normPhone(b.to); const text = String(b.text || '').trim().slice(0, 1000); const id = String(b.id || '').slice(0, 40);
            const img = typeof b.img === 'string' && /^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(b.img) && b.img.length < 300000 ? b.img : null;
            if (!to || (!text && !img) || !id) return json(400, { error: 'bad' });
            const m = await addMsg({ id, from: a.phone, to, text, at: Date.now(), img });
            if (m) { push(m.to, m); if (m.to !== m.from) push(m.from, m); }
            return json(200, { ok: true, seq: m && m.seq });
        }
        if (url.pathname === '/api/names') {
            const list = String(url.searchParams.get('p') || '').split(',').map(normPhone).filter(Boolean).slice(0, 100);
            return json(200, await names(list));
        }
        if (url.pathname === '/api/sync') {
            return json(200, { msgs: await since(a.phone, Number(url.searchParams.get('since') || 0)) });
        }
        if (url.pathname === '/api/stream') {
            res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no', ...cors });
            res.write('{"hello":1}\n');
            const set = streams.get(a.phone) || new Set(); set.add(res); streams.set(a.phone, set);
            const ka = setInterval(() => res.write('{"ping":1}\n'), 15000);
            req.on('close', () => { clearInterval(ka); set.delete(res); });
            return;
        }
        json(404, { error: 'nf' });
    } catch (e) { console.error(e); json(500, { error: 'server' }); }
});
initDb().then(() => server.listen(PORT, () => console.log('lamma on', PORT))).catch((e) => { console.error(e); process.exit(1); });
