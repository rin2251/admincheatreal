'use strict';
const crypto = require('node:crypto');

const PREFIX = (process.env.KEY_PREFIX || 'KEY').toUpperCase();
const SESSION_MS = 8 * 3600e3, ONLINE_MS = 5 * 60e3, DAY = 86400e3;
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const COOKIE_FLAGS = 'HttpOnly; SameSite=Strict; Path=/' + (process.env.VERCEL ? '; Secure' : '');
const K = 'kp:keys', A = 'kp:admins';

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

// ---------- Redis: Upstash REST (UPSTASH_REDIS_REST_* / KV_REST_API_*) or any Redis via REDIS_URL ----------
let tcp = null;
function tcpClient() {
  if (!tcp) {
    const c = require('redis').createClient({
      url: process.env.REDIS_URL, disableOfflineQueue: true,
      socket: { connectTimeout: 5000, reconnectStrategy: false }, // fail fast instead of hanging until the function times out
    });
    c.on('error', (e) => console.error('redis:', e.message));
    tcp = c.connect().then(() => c).catch((e) => { tcp = null; throw e; });
  }
  return tcp;
}
async function rd(...cmd) {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
  if (url) {
    const r = await fetch(url, { method: 'POST', headers: { Authorization: `Bearer ${token}` }, body: JSON.stringify(cmd) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) throw new Error('database error: ' + (j.error || r.status));
    return j.result;
  }
  for (let attempt = 0; ; attempt++) {
    try { return await (await tcpClient()).sendCommand(cmd.map(String)); }
    catch (e) { if (attempt) throw e; tcp = null; } // dead socket after a frozen lambda: reconnect once
  }
}
const hget = async (h, f) => { const v = await rd('HGET', h, f); return v ? JSON.parse(v) : null; };
const hset = (h, f, o) => rd('HSET', h, f, JSON.stringify(o));
async function hall(h) {
  const a = (await rd('HGETALL', h)) || [], out = [];
  for (let i = 0; i < a.length; i += 2) out.push(JSON.parse(a[i + 1]));
  return out;
}

// ---------- passwords / stateless sessions ----------
function hashPw(pw, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPw(pw, a) {
  const h = Buffer.from(crypto.scryptSync(pw, a.salt, 64).toString('hex')), e = Buffer.from(a.hash);
  return h.length === e.length && crypto.timingSafeEqual(h, e);
}
const mac = (p) => crypto.createHmac('sha256', process.env.SESSION_SECRET).update(p).digest('base64url');
function makeToken(user) {
  const p = Buffer.from(JSON.stringify({ u: user, exp: Date.now() + SESSION_MS })).toString('base64url');
  return `${p}.${mac(p)}`;
}
async function getSession(req) {
  const m = /(?:^|;\s*)sid=([\w-]+)\.([\w-]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  const good = Buffer.from(mac(m[1])), got = Buffer.from(m[2]);
  if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) return null;
  let p; try { p = JSON.parse(Buffer.from(m[1], 'base64url')); } catch { return null; }
  if (!p || p.exp < Date.now() || !(await hget(A, p.u))) return null; // deleted admins lose access at once
  return { user: p.u };
}

// ---------- helpers ----------
const validName = (s) => typeof s === 'string' && /^[A-Za-z0-9_.-]{3,32}$/.test(s);
const validPw = (s) => typeof s === 'string' && s.length >= 8 && s.length <= 128;
function newKey() {
  const part = () => Array.from(crypto.randomBytes(4), (b) => ALPHABET[b % 32]).join('');
  return `${PREFIX}-${part()}-${part()}-${part()}`;
}
function view(k, now) {
  const expired = k.expiresAt && k.expiresAt < now;
  const state = k.banned ? 'banned' : expired ? 'expired' : k.lastSeen && now - k.lastSeen < ONLINE_MS ? 'online' : 'active';
  return { key: k.key, days: k.days, note: k.note, state, activated: !!k.expiresAt,
    timeLeftMs: k.expiresAt ? Math.max(0, k.expiresAt - now) : k.days * DAY,
    deviceId: k.deviceId || null, deviceName: k.deviceName || null, createdAt: k.createdAt, createdBy: k.createdBy };
}
const send = (res, code, obj, headers = {}) => {
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(obj));
};
async function readJson(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body; // Vercel pre-parses JSON
  let size = 0; const chunks = [];
  for await (const c of req) { size += c.length; if (size > 16384) throw new HttpError(413, 'body too large'); chunks.push(c); }
  try { return chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}; } catch { throw new HttpError(400, 'bad json'); }
}

// ---------- routes ----------
async function route(req, res) {
  if (!process.env.SESSION_SECRET || !(process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || process.env.REDIS_URL))
    throw new HttpError(503, 'server not configured: set SESSION_SECRET and connect a Redis database (REDIS_URL or Upstash REST)');
  const url = new URL(req.url, 'http://x'), method = req.method;
  // /api?r=keys/generate always reaches this function (no routing rules needed); /api/keys/generate works when rewrites apply
  const r = url.searchParams.get('r');
  if (r !== null && !/^[A-Za-z0-9/_.-]{1,100}$/.test(r)) throw new HttpError(400, 'bad route');
  const p = r !== null ? '/api/' + r : url.pathname;
  const ip = String(req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  let body = {};
  if (method === 'POST') {
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) throw new HttpError(415, 'json required');
    body = await readJson(req);
  }

  if (p === '/api/verify' && method === 'POST') {
    const { key, deviceId, deviceName } = body;
    if (typeof key !== 'string' || typeof deviceId !== 'string' || deviceId.length < 4 || deviceId.length > 128)
      return send(res, 400, { valid: false, error: 'key and deviceId required' });
    const kn = key.trim().toUpperCase().slice(0, 64), k = await hget(K, kn), now = Date.now();
    if (!k) return send(res, 200, { valid: false, error: 'invalid key' });
    if (k.banned) return send(res, 200, { valid: false, error: 'key banned' });
    if (k.expiresAt && k.expiresAt < now) return send(res, 200, { valid: false, error: 'key expired' });
    if (k.deviceId && k.deviceId !== deviceId) return send(res, 200, { valid: false, error: 'key bound to another device' });
    if (!k.deviceId) { k.deviceId = deviceId; k.deviceName = String(deviceName || '').slice(0, 64); k.expiresAt = now + k.days * DAY; }
    k.lastSeen = now; await hset(K, k.key, k);
    return send(res, 200, { valid: true, expiresAt: k.expiresAt, note: k.note });
  }

  if (p === '/api/login' && method === 'POST') {
    const rl = 'kp:rl:' + ip;
    if (Number(await rd('GET', rl)) >= 5) throw new HttpError(429, 'too many attempts, try again in 15 minutes');
    if (!(await rd('HLEN', A)) && process.env.ADMIN_USER && process.env.ADMIN_PASS)   // first-run bootstrap
      await rd('HSETNX', A, process.env.ADMIN_USER, JSON.stringify({ username: process.env.ADMIN_USER, ...hashPw(process.env.ADMIN_PASS), createdAt: Date.now(), createdBy: 'setup' }));
    const a = typeof body.username === 'string' ? await hget(A, body.username) : null;
    if (!a || typeof body.password !== 'string' || !checkPw(body.password, a)) {
      if ((await rd('INCR', rl)) === 1) await rd('EXPIRE', rl, 900);
      throw new HttpError(401, 'wrong username or password');
    }
    await rd('DEL', rl);
    return send(res, 200, { username: a.username }, { 'Set-Cookie': `sid=${makeToken(a.username)}; ${COOKIE_FLAGS}; Max-Age=${SESSION_MS / 1000}` });
  }

  const s = await getSession(req);
  if (!s) throw new HttpError(401, 'not signed in');
  if (p === '/api/logout' && method === 'POST') return send(res, 200, { ok: true }, { 'Set-Cookie': `sid=; ${COOKIE_FLAGS}; Max-Age=0` });
  if (p === '/api/me') return send(res, 200, { username: s.user });

  if (p === '/api/keys' && method === 'GET') {
    const now = Date.now(), keys = (await hall(K)).sort((a, b) => b.createdAt - a.createdAt).map((k) => view(k, now));
    return send(res, 200, { keys, stats: { total: keys.length,
      active: keys.filter((k) => k.state === 'active' || k.state === 'online').length, online: keys.filter((k) => k.state === 'online').length } });
  }
  if (p === '/api/keys/generate' && method === 'POST') {
    const count = Number(body.count), days = Number(body.days);
    if (!Number.isInteger(count) || count < 1 || count > 100) throw new HttpError(400, 'count must be 1-100');
    if (!Number.isInteger(days) || days < 1 || days > 36500) throw new HttpError(400, 'days must be 1-36500');
    const note = String(body.note || '').slice(0, 80), made = [], args = [];
    for (let i = 0; i < count; i++) {
      const key = newKey(); made.push(key);
      args.push(key, JSON.stringify({ key, days, note, createdAt: Date.now(), createdBy: s.user, banned: false }));
    }
    await rd('HMSET', K, ...args);
    return send(res, 200, { keys: made });
  }
  const km = /^\/api\/keys\/([A-Z0-9-]+)(?:\/(unbind|ban|unban))?$/.exec(p);
  if (km) {
    const k = await hget(K, km[1]);
    if (!k) throw new HttpError(404, 'key not found');
    if (method === 'DELETE' && !km[2]) { await rd('HDEL', K, k.key); return send(res, 200, { ok: true }); }
    if (method !== 'POST' || !km[2]) throw new HttpError(405, 'method not allowed');
    if (km[2] === 'unbind') { k.deviceId = k.deviceName = null; k.expiresAt = null; k.lastSeen = null; }
    else k.banned = km[2] === 'ban';
    await hset(K, k.key, k);
    return send(res, 200, { ok: true });
  }

  if (p === '/api/admins' && method === 'GET')
    return send(res, 200, { me: s.user, admins: (await hall(A)).map((a) => ({ username: a.username, createdAt: a.createdAt, createdBy: a.createdBy })) });
  if (p === '/api/admins' && method === 'POST') {
    if (!validName(body.username)) throw new HttpError(400, 'username: 3-32 chars, letters, digits, _ . -');
    if (!validPw(body.password)) throw new HttpError(400, 'password must be 8-128 characters');
    if ((await hall(A)).some((a) => a.username.toLowerCase() === body.username.toLowerCase())) throw new HttpError(409, 'username already exists');
    await rd('HSETNX', A, body.username, JSON.stringify({ username: body.username, ...hashPw(body.password), createdAt: Date.now(), createdBy: s.user }));
    return send(res, 200, { ok: true });
  }
  const am = /^\/api\/admins\/([A-Za-z0-9_.-]+)$/.exec(p);
  if (am && method === 'DELETE') {
    if (am[1] === s.user) throw new HttpError(400, 'you cannot delete your own account');
    if (!(await rd('HDEL', A, am[1]))) throw new HttpError(404, 'admin not found');
    return send(res, 200, { ok: true });
  }
  throw new HttpError(404, 'not found');
}

module.exports = async (req, res) => {
  try { await route(req, res); }
  catch (e) {
    if (!e.status) console.error(e);
    send(res, e.status || 500, { error: e.status ? e.message : 'server error: ' + String(e.message).slice(0, 200) });
  }
};
