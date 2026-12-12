// Ruinenklinge – Cloudflare Worker (gleiche API wie server.js, aber mit D1 statt SQLite-Datei)
const MAX_LV = { hp: 5, ult: 4, sh: 3, slow: 3, gold: 3 };
const SESSION_MS = 1000 * 60 * 60 * 24 * 30;
const enc = new TextEncoder();

let ready = null;
function init(db) {
  if (!ready) {
    ready = db.batch([
      db.prepare(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        salt TEXT NOT NULL, hash TEXT NOT NULL, save TEXT NOT NULL, created INTEGER NOT NULL)`),
      db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, exp INTEGER NOT NULL)`),
      db.prepare(`CREATE TABLE IF NOT EXISTS fails (
        name TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)`)
    ]).catch((e) => { ready = null; throw e; });
  }
  return ready;
}

function clampInt(n, max) {
  n = Math.trunc(Number(n));
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(max, n));
}

function cleanSave(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const up = {};
  const srcUp = src.up && typeof src.up === 'object' ? src.up : {};
  for (const id of Object.keys(MAX_LV)) {
    const n = clampInt(srcUp[id], MAX_LV[id]);
    if (n) up[id] = n;
  }
  const b = {};
  const srcB = src.b && typeof src.b === 'object' ? src.b : {};
  for (const k of ['0', '1', '2', '3']) {
    const row = srcB[k];
    if (!row || typeof row !== 'object') continue;
    b[k] = { s: clampInt(row.s, 3), spm: clampInt(row.spm, 2000), acc: clampInt(row.acc, 100), score: clampInt(row.score, 1e9) };
  }
  const arena = src.arena && typeof src.arena === 'object' ? src.arena : {};
  const typeSec = Number(src.typeSec);
  return {
    u: clampInt(src.u, 3), b, up,
    gold: clampInt(src.gold, 10_000_000),
    arena: { score: clampInt(arena.score, 1e9), wave: clampInt(arena.wave, 100_000) },
    typeSec: Number.isFinite(typeSec) ? Math.max(0, Math.min(60 * 60 * 24 * 365 * 20, typeSec)) : 0,
    keys: clampInt(src.keys, 1e12)
  };
}

const toHex = (u8) => [...u8].map((x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));

async function hashPass(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256);
  return new Uint8Array(bits);
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

const validName = (n) => typeof n === 'string' && n.length >= 2 && /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,18}$/u.test(n);
const validPass = (p) => typeof p === 'string' && p.length >= 6 && p.length <= 72;

async function isLocked(db, name) {
  const row = await db.prepare('SELECT n, until FROM fails WHERE name = ?').bind(name.toLowerCase()).first();
  return !!(row && row.n >= 12 && row.until > Date.now());
}
async function markFail(db, name) {
  const key = name.toLowerCase();
  const row = await db.prepare('SELECT n, until FROM fails WHERE name = ?').bind(key).first();
  const now = Date.now();
  const fresh = !row || row.until < now;
  await db.prepare('INSERT OR REPLACE INTO fails (name, n, until) VALUES (?, ?, ?)')
    .bind(key, fresh ? 1 : row.n + 1, fresh ? now + 15 * 60 * 1000 : row.until).run();
}
const clearFail = (db, name) => db.prepare('DELETE FROM fails WHERE name = ?').bind(name.toLowerCase()).run();

function getCookie(req, key) {
  for (const part of (req.headers.get('Cookie') || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === key) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}

function json(code, obj, extra) {
  return new Response(JSON.stringify(obj), {
    status: code,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...(extra || {}) }
  });
}

function cookieStr(url, sid, maxAge) {
  return `rk=${encodeURIComponent(sid)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAge}${url.protocol === 'https:' ? '; Secure' : ''}`;
}

async function openSession(db, url, userId) {
  const id = toHex(crypto.getRandomValues(new Uint8Array(24)));
  const exp = Date.now() + SESSION_MS;
  await db.prepare('INSERT INTO sessions (id, user_id, exp) VALUES (?, ?, ?)').bind(id, userId, exp).run();
  return cookieStr(url, id, Math.floor(SESSION_MS / 1000));
}

async function sessionUser(db, req) {
  const sid = getCookie(req, 'rk');
  if (!sid) return null;
  const row = await db.prepare(`SELECT u.id, u.name, u.save, s.exp FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`).bind(sid).first();
  if (!row) return null;
  if (row.exp < Date.now()) {
    await db.prepare('DELETE FROM sessions WHERE id = ?').bind(sid).run();
    return null;
  }
  return { ...row, sid };
}

async function readBody(req) {
  const text = await req.text();
  if (text.length > 100_000) throw Object.assign(new Error('zu groß'), { status: 413 });
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw Object.assign(new Error('Ungültige Daten'), { status: 400 }); }
}

const publicUser = (row, save) => ({ user: { id: row.id, name: row.name }, save });

export default {
  async fetch(req, env) {
    try {
      const db = env.DB;
      const url = new URL(req.url);
      const path = url.pathname;
      if (!path.startsWith('/api/')) return env.ASSETS.fetch(req);
      await init(db);

      if (path === '/api/me' && req.method === 'GET') {
        const row = await sessionUser(db, req);
        if (!row) return json(200, { user: null, save: null });
        return json(200, publicUser(row, cleanSave(JSON.parse(row.save))));
      }

      if (path === '/api/logout' && req.method === 'POST') {
        const row = await sessionUser(db, req);
        if (row) await db.prepare('DELETE FROM sessions WHERE id = ?').bind(row.sid).run();
        return json(200, { ok: true }, { 'Set-Cookie': cookieStr(url, '', 0) });
      }

      if (path === '/api/save' && (req.method === 'PUT' || req.method === 'POST')) {
        const row = await sessionUser(db, req);
        if (!row) return json(401, { error: 'Bitte erneut anmelden.' });
        const body = await readBody(req);
        const save = cleanSave(body.save);
        await db.prepare('UPDATE users SET save = ? WHERE id = ?').bind(JSON.stringify(save), row.id).run();
        return json(200, { ok: true, save });
      }

      if (path === '/api/register' && req.method === 'POST') {
        const body = await readBody(req);
        const name = String(body.name || '').trim();
        const password = body.password;
        if (!validName(name)) return json(400, { error: 'Name: 2–20 Zeichen, mit einem Buchstaben oder einer Zahl beginnen.' });
        if (!validPass(password)) return json(400, { error: 'Passwort: mindestens 6 Zeichen.' });
        if (await isLocked(db, name)) return json(429, { error: 'Zu viele Versuche. Warte ein paar Minuten.' });
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hash = await hashPass(password, salt);
        const save = cleanSave(body.save);
        try {
          const info = await db.prepare('INSERT INTO users (name, salt, hash, save, created) VALUES (?, ?, ?, ?, ?)')
            .bind(name, toHex(salt), toHex(hash), JSON.stringify(save), Date.now()).run();
          const id = info.meta.last_row_id;
          await clearFail(db, name);
          return json(201, publicUser({ id, name }, save), { 'Set-Cookie': await openSession(db, url, id) });
        } catch (err) {
          if (String(err.message).includes('UNIQUE')) return json(409, { error: 'Dieser Name ist schon vergeben.' });
          throw err;
        }
      }

      if (path === '/api/login' && req.method === 'POST') {
        const body = await readBody(req);
        const name = String(body.name || '').trim();
        const password = String(body.password || '');
        if (await isLocked(db, name || 'x')) return json(429, { error: 'Zu viele Versuche. Warte ein paar Minuten.' });
        const row = validName(name) ? await db.prepare('SELECT id, name, salt, hash, save FROM users WHERE name = ?').bind(name).first() : null;
        const ok = row && validPass(password) && sameBytes(fromHex(row.hash), await hashPass(password, fromHex(row.salt)));
        if (!ok) {
          if (name) await markFail(db, name);
          return json(401, { error: 'Name oder Passwort stimmt nicht.' });
        }
        await clearFail(db, name);
        return json(200, publicUser(row, cleanSave(JSON.parse(row.save))), { 'Set-Cookie': await openSession(db, url, row.id) });
      }

      return json(404, { error: 'Nicht gefunden.' });
    } catch (err) {
      return json(err.status || 500, { error: err.status ? err.message : 'Serverfehler.' });
    }
  }
};
