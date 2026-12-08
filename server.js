import { createServer } from 'node:http';
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(fileURLToPath(import.meta.url));
const IS_RENDER = process.env.RENDER === 'true';
const DATA = IS_RENDER ? '/opt/render/project/src/data' : join(ROOT, 'data');
const PORT = Number(process.env.PORT) || (IS_RENDER ? 10000 : 8787);
const MAX_LV = { hp: 5, ult: 4, sh: 3, slow: 3, gold: 3 };

mkdirSync(DATA, { recursive: true });
const secretPath = join(DATA, 'secret.key');
if (!existsSync(secretPath)) writeFileSync(secretPath, randomBytes(32));

const db = new DatabaseSync(join(DATA, 'runenklinge.sqlite'));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    salt TEXT NOT NULL,
    hash TEXT NOT NULL,
    save TEXT NOT NULL,
    created INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    exp INTEGER NOT NULL
  );
`);

const fails = new Map();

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
    b[k] = {
      s: clampInt(row.s, 3),
      spm: clampInt(row.spm, 2000),
      acc: clampInt(row.acc, 100),
      score: clampInt(row.score, 1e9)
    };
  }
  const arena = src.arena && typeof src.arena === 'object' ? src.arena : {};
  const typeSec = Number(src.typeSec);
  return {
    u: clampInt(src.u, 3),
    b,
    up,
    gold: clampInt(src.gold, 10_000_000),
    arena: {
      score: clampInt(arena.score, 1e9),
      wave: clampInt(arena.wave, 100_000)
    },
    typeSec: Number.isFinite(typeSec) ? Math.max(0, Math.min(60 * 60 * 24 * 365 * 20, typeSec)) : 0,
    keys: clampInt(src.keys, 1e12)
  };
}

function blankSave() {
  return cleanSave({});
}

function publicUser(row, save) {
  return { user: { id: row.id, name: row.name }, save };
}

function hashPass(password, salt) {
  return scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
}

function validName(name) {
  return typeof name === 'string' && /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,18}$/u.test(name) && name.length >= 2;
}

function validPass(password) {
  return typeof password === 'string' && password.length >= 6 && password.length <= 72;
}

function locked(name) {
  const row = fails.get(name.toLowerCase());
  return !!(row && row.n >= 12 && row.until > Date.now());
}

function markFail(name) {
  const key = name.toLowerCase();
  const row = fails.get(key) || { n: 0, until: 0 };
  if (row.until < Date.now()) {
    row.n = 0;
    row.until = Date.now() + 15 * 60 * 1000;
  }
  row.n += 1;
  fails.set(key, row);
}

function clearFail(name) {
  fails.delete(name.toLowerCase());
}

function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > 100_000) {
        reject(Object.assign(new Error('zu groß'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('Ungültige Daten'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

function send(res, code, obj, extra) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    ...(extra || {})
  });
  res.end(body);
}

function cookie(sid, exp) {
  const max = Math.max(0, Math.floor((exp - Date.now()) / 1000));
  return `rk=${encodeURIComponent(sid)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${max}`;
}

function sessionUser(req) {
  const sid = cookies(req).rk;
  if (!sid) return null;
  const row = db.prepare(`
    SELECT u.id, u.name, u.save, s.exp
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.id = ?
  `).get(sid);
  if (!row) return null;
  if (row.exp < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sid);
    return null;
  }
  return { ...row, sid };
}

function openSession(res, userId) {
  const id = randomBytes(24).toString('base64url');
  const exp = Date.now() + 1000 * 60 * 60 * 24 * 30;
  db.prepare('INSERT INTO sessions (id, user_id, exp) VALUES (?, ?, ?)').run(id, userId, exp);
  return cookie(id, exp);
}

function checkPass(row, password) {
  const hash = hashPass(password, Buffer.from(row.salt, 'hex'));
  const stored = Buffer.from(row.hash, 'hex');
  return stored.length === hash.length && timingSafeEqual(stored, hash);
}

function indexHtml() {
  return readFileSync(join(ROOT, 'public', 'index.html'));
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', 'http://localhost');
    const path = url.pathname;

    if (req.method === 'GET' && (path === '/' || path === '/index.html')) {
      const html = indexHtml();
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Length': html.length
      });
      res.end(html);
      return;
    }

    if (path === '/api/me' && req.method === 'GET') {
      const row = sessionUser(req);
      if (!row) return send(res, 200, { user: null, save: null });
      return send(res, 200, publicUser(row, cleanSave(JSON.parse(row.save))));
    }

    if (path === '/api/logout' && req.method === 'POST') {
      const row = sessionUser(req);
      if (row) db.prepare('DELETE FROM sessions WHERE id = ?').run(row.sid);
      return send(res, 200, { ok: true }, { 'Set-Cookie': 'rk=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0' });
    }

    if (path === '/api/save' && (req.method === 'PUT' || req.method === 'POST')) {
      const row = sessionUser(req);
      if (!row) return send(res, 401, { error: 'Bitte erneut anmelden.' });
      const body = await readBody(req);
      const save = cleanSave(body.save);
      db.prepare('UPDATE users SET save = ? WHERE id = ?').run(JSON.stringify(save), row.id);
      return send(res, 200, { ok: true, save });
    }

    if (path === '/api/register' && req.method === 'POST') {
      const body = await readBody(req);
      const name = String(body.name || '').trim();
      const password = body.password;
      if (!validName(name)) return send(res, 400, { error: 'Name: 2–20 Zeichen, mit einem Buchstaben oder einer Zahl beginnen.' });
      if (!validPass(password)) return send(res, 400, { error: 'Passwort: mindestens 6 Zeichen.' });
      if (locked(name)) return send(res, 429, { error: 'Zu viele Versuche. Warte ein paar Minuten.' });
      const salt = randomBytes(16);
      const hash = hashPass(password, salt);
      const save = cleanSave(body.save);
      try {
        const info = db.prepare(
          'INSERT INTO users (name, salt, hash, save, created) VALUES (?, ?, ?, ?, ?)'
        ).run(name, salt.toString('hex'), hash.toString('hex'), JSON.stringify(save), Date.now());
        const row = db.prepare('SELECT id, name, save FROM users WHERE id = ?').get(Number(info.lastInsertRowid));
        clearFail(name);
        return send(res, 201, publicUser(row, save), { 'Set-Cookie': openSession(res, row.id) });
      } catch (err) {
        if (String(err.message).includes('UNIQUE')) return send(res, 409, { error: 'Dieser Name ist schon vergeben.' });
        throw err;
      }
    }

    if (path === '/api/login' && req.method === 'POST') {
      const body = await readBody(req);
      const name = String(body.name || '').trim();
      const password = String(body.password || '');
      if (locked(name || 'x')) return send(res, 429, { error: 'Zu viele Versuche. Warte ein paar Minuten.' });
      const row = validName(name)
        ? db.prepare('SELECT id, name, salt, hash, save FROM users WHERE name = ?').get(name)
        : null;
      if (!row || !validPass(password) || !checkPass(row, password)) {
        if (name) markFail(name);
        return send(res, 401, { error: 'Name oder Passwort stimmt nicht.' });
      }
      clearFail(name);
      return send(res, 200, publicUser(row, cleanSave(JSON.parse(row.save))), { 'Set-Cookie': openSession(res, row.id) });
    }

    send(res, 404, { error: 'Nicht gefunden.' });
  } catch (err) {
    if (!res.headersSent) send(res, err.status || 500, { error: err.status ? err.message : 'Serverfehler.' });
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Ruinenklinge läuft auf http://localhost:${PORT}`);
});
